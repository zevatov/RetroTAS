"""Phase 4D P2 tests: Trace-Guided Concolic Z3 v2 (Main Loop, JSR/RTS, PHA/PLA, RAM,X, ROM LUT, V-flag, branch flip) & integrations."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import LOG_KEY, NesAsm, _emit_nes_warmup
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.analysis.concolic_z3 import (
    extract_taint_branches_from_trace,
    solve_concolic_branch_flip,
    solve_concolic_inputs,
)
from retrotas.analysis.ram_tracker import NesRamMap, auto_reach_gameplay_with_status
from retrotas.fuzz.go_explore import GoExploreConfig, run_go_explore_nes

HAS_Z3 = importlib.util.find_spec("z3") is not None
ROOT = Path(__file__).resolve().parents[1]
NOVA_ROM = ROOT / ".build/roms/nova.nes"
SBP_ROM = ROOT / ".build/roms/sbp/Super Bat Puncher Demo.nes"


def _build_mainloop_jsr_lut_bvs_rom() -> bytes:
    """Build synthetic NROM-128 ROM whose logic runs purely in Main Loop across JSR/PHA/ROM-LUT/RAM,X/V-flag/ROR."""
    nmi_cnt, prev_pad, pad1, pad2, idx_zp, win_bss = 0x00, 0x10, 0x11, 0x12, 0x14, 0x0350
    asm = NesAsm()
    _emit_nes_warmup(asm, [nmi_cnt, prev_pad, pad1, pad2, idx_zp])
    asm.emit(0xA9, 0x00, 0x8D, win_bss & 0xFF, win_bss >> 8)
    asm.emit(0xA9, 0x02, 0x85, idx_zp)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)  # enable NMI

    asm.label("main_loop")
    asm.emit(0xA5, nmi_cnt)
    asm.label("wait_nmi")
    asm.emit(0xC5, nmi_cnt)                 # CMP $00
    asm.branch(0xF0, "wait_nmi")            # BEQ wait_nmi
    asm.jsr("poll_two_ports")               # Level 1 JSR
    asm.jsr("eval_puzzle")                  # Level 1 JSR -> inner JSR + PHA/PLA + LUT + BVS + RAM,X
    asm.jump("main_loop")

    asm.label("poll_two_ports")
    # Standard interleaved P1+P2 ROR polling loop (`$4016` + `$4017` mixed): bit0=A .. bit7=R
    asm.emit(0xA9, 0x01, 0x8D, 0x16, 0x40, 0xA9, 0x00, 0x8D, 0x16, 0x40, 0xA2, 0x08)
    asm.label("poll_ror_loop")
    asm.emit(0xAD, 0x16, 0x40, 0x4A, 0x66, pad1)
    asm.emit(0xAD, 0x17, 0x40, 0x4A, 0x66, pad2)
    asm.emit(0xCA)
    asm.branch(0xD0, "poll_ror_loop")
    asm.emit(0x60)

    asm.label("eval_puzzle")
    # Frame 1 holds Left ($40 -> ROR bit 6 = $40), Frame 2 holds Down ($20 -> ROR bit 5 = $20):
    # First save pad1 via PHA, call helper `lut_add_v` to trigger signed overflow V=1 ($50 + $40 = $90 >= signed 128!)
    asm.emit(0xA5, pad1)                    # LDA pad1
    asm.emit(0x48)                          # PHA
    asm.emit(0xA5, prev_pad)                # LDA prev_pad
    asm.emit(0xC9, 0x40)                    # CMP #$40 (was previous frame exactly Left?)
    asm.branch(0xD0, "store_prev")          # if not, update prev_pad and return
    asm.emit(0x68)                          # PLA (current pad1)
    asm.emit(0x29, 0x20)                    # AND #$20 (Down held on ROR: A=01,B=02,Sel=04,St=08,U=10,D=20,L=40,R=80)
    asm.branch(0xF0, "fail_exit")
    asm.jsr("lut_add_v")                    # Level 2 JSR: test ROM LUT read + signed ADC V-flag + indexed ZP store
    asm.emit(0x50, 0x05)                    # BVC fail_exit
    asm.emit(0xA9, 0x01, 0x8D, win_bss & 0xFF, win_bss >> 8)
    asm.label("fail_exit")
    asm.emit(0xA5, pad1, 0x85, prev_pad)
    asm.emit(0x60)

    asm.label("store_prev")
    asm.emit(0x68)                          # PLA
    asm.emit(0x85, prev_pad)
    asm.emit(0x60)

    asm.label("lut_add_v")
    asm.emit(0xA6, idx_zp)                  # LDX #$02
    asm.emit(0xA9, 0x20)                    # LDA #$20
    asm.emit(0x95, 0x40)                    # STA $40,X (writes $0042 = $20)
    asm.emit(0xB5, 0x40)                    # LDA $40,X ($20)
    asm.emit(0x18)                          # CLC
    asm.emit(0x7D)                          # ADC lut_base,X  (lut[2] == $68 -> $20 + $68 = $88 -> V=1!)
    lut_fixup_off = len(asm.code)
    asm.emit(0x00, 0x00)
    asm.emit(0x60)

    lut_pc = asm.label("lut_base")
    asm.emit(0x10, 0x20, 0x68, 0x05)
    # Patch ADC lut_base,X address
    asm.code[lut_fixup_off] = lut_pc & 0xFF
    asm.code[lut_fixup_off + 1] = (lut_pc >> 8) & 0xFF

    # Pure minimal NMI: NEVER reads $4016! Only increments NMI counter.
    asm.label("nmi")
    asm.emit(0xE6, nmi_cnt)
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


def _build_branch_flip_target_rom() -> tuple[bytes, int]:
    """Synthetic ROM with a gated branch target reachable via Up+A on frame 1."""
    nmi_cnt, pad1, gate_var = 0x00, 0x10, 0x30
    asm = NesAsm()
    _emit_nes_warmup(asm, [nmi_cnt, pad1, gate_var])
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xE6, nmi_cnt)
    asm.emit_read_pad1(pad1)                # ROL encoding: A=$80, B=$40, Sel=$20, St=$10, U=$08, D=$04, L=$02, R=$01
    asm.emit(0xA5, pad1, 0xC9, 0x88)        # CMP #(A+U)
    asm.branch(0xD0, "skip_secret")
    target_pc = asm.label("secret_block")
    asm.emit(0xA9, 0x77, 0x85, gate_var)
    asm.label("skip_secret")
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom(), target_pc


class ConcolicV2Tests(unittest.TestCase):
    @unittest.skipUnless(chimera_available() and HAS_Z3, "libquickerNES/chimera-run and z3-solver required")
    def test_mainloop_nested_jsr_pha_ramx_lut_vflag_10x_cold(self) -> None:
        rom = _build_mainloop_jsr_lut_bvs_rom()
        with TemporaryDirectory(prefix="retrotas_v4d_con2_") as tmp:
            rom_path = Path(tmp) / "mainloop_jsr.nes"
            rom_path.write_bytes(rom)
            ad = ChimeraAdapter(rom_path)
            ckpt = ad.create_checkpoint([LOG_KEY] + ["|........|"] * 5, frame=4, diskless=True)
            try:
                res = solve_concolic_inputs(
                    ad,
                    ckpt,
                    target_ram_addr=0x0350,
                    target_op="==",
                    target_val=1,
                    min_frames=2,
                    max_frames=4,
                    allow_socd=False,
                    verify_runs=10,
                )
                self.assertTrue(res.solved, f"Trace-Guided Concolic v2 failed: {res.notes}")
                self.assertFalse(res.socd_used)
                self.assertTrue(res.condition_met_in_emu)
                self.assertEqual(res.actual_ram[0x0350], 1)
                self.assertIs(res.cold_verified, True, res.cold_detail)
            finally:
                ckpt.close()
                ad.close()

    @unittest.skipUnless(chimera_available() and HAS_Z3, "libquickerNES/chimera-run and z3-solver required")
    def test_targeted_branch_flip_and_go_explore_concolic_hook(self) -> None:
        rom, secret_pc = _build_branch_flip_target_rom()
        with TemporaryDirectory(prefix="retrotas_v4d_bflip_") as tmp:
            rom_path = Path(tmp) / "bflip.nes"
            rom_path.write_bytes(rom)
            ad = ChimeraAdapter(rom_path)
            ckpt = ad.create_checkpoint([LOG_KEY] + ["|........|"] * 4, frame=4, diskless=True)
            try:
                bf = solve_concolic_branch_flip(
                    ad,
                    ckpt,
                    seed_entries=["|........|", "|........|"],
                    target_pc=secret_pc,
                    allow_socd=False,
                    verify_runs=10,
                )
                self.assertTrue(bf.solved, f"Branch flip failed: {bf.notes}")
                self.assertFalse(bf.socd_used)
                self.assertTrue(bf.branch_flipped_in_emu)
                self.assertTrue(bf.target_reached_in_emu)
                self.assertIs(bf.cold_verified, True, bf.cold_detail)

                # Verify GoExploreConfig(use_concolic=True) executes cleanly with 0 errors
                rmap = NesRamMap(
                    controller_addr=0x10,
                    player_oam_slot=None,
                    player_x_addr=0x30,
                    player_y_addr=0x00,
                    x_vel_addr=None,
                    y_vel_addr=None,
                    room_addrs=(),
                    normal_max_dx=4,
                    normal_max_dy=4,
                    ppu_stack_pcs=(),
                    x_candidates=(0x30,),
                    y_candidates=(0x00,),
                    detail={},
                )
                g_res = run_go_explore_nes(
                    ad,
                    ckpt,
                    rmap,
                    cfg=GoExploreConfig(
                        waves=2,
                        cells_per_wave=2,
                        trials_per_cell=6,
                        horizon_frames=8,
                        workers=2,
                        use_concolic=True,
                        concolic_budget=1,
                        save_memory=False,
                        verify_runs=0,
                    ),
                )
                self.assertGreaterEqual(g_res.cells_discovered, 1)
            finally:
                ckpt.close()
                ad.close()

    @unittest.skipUnless(chimera_available() and HAS_Z3 and NOVA_ROM.exists(), "local nova.nes required")
    def test_nova_live_concolic_branch_flip_10x_cold(self) -> None:
        ad = ChimeraAdapter(NOVA_ROM)
        intro = auto_reach_gameplay_with_status(ad, max_intro_frames=1500)
        self.assertFalse(intro.used_fallback)
        ckpt = ad.create_checkpoint(intro.movie_lines, intro.frame, diskless=True)
        try:
            ft = ad.capture_frame_trace(ckpt, ["|........|", "|........|"], max_steps=160000)
            self.assertIsNotNone(ft)
            assert ft is not None
            branches = extract_taint_branches_from_trace(ft, ckpt.prg_rom, mapper_id=ckpt.mapper_id)
            self.assertGreaterEqual(len(branches), 4)

            bf = solve_concolic_branch_flip(
                ad,
                ckpt,
                seed_entries=["|........|", "|........|"],
                allow_socd=False,
                verify_runs=10,
            )
            self.assertTrue(bf.solved, f"Nova live branch flip failed: {bf.notes}")
            self.assertFalse(bf.socd_used)
            self.assertTrue(bf.branch_flipped_in_emu)
            self.assertIs(bf.cold_verified, True, bf.cold_detail)
        finally:
            ckpt.close()
            ad.close()

    @unittest.skipUnless(chimera_available() and HAS_Z3 and SBP_ROM.exists(), "local Super Bat Puncher Demo.nes required")
    def test_sbp_live_concolic_branch_flip_10x_cold(self) -> None:
        ad = ChimeraAdapter(SBP_ROM)
        intro = auto_reach_gameplay_with_status(ad, max_intro_frames=1500)
        self.assertFalse(intro.used_fallback)
        ckpt = ad.create_checkpoint(intro.movie_lines, intro.frame, diskless=True)
        try:
            bf = solve_concolic_branch_flip(
                ad,
                ckpt,
                seed_entries=["|........|", "|........|"],
                allow_socd=False,
                verify_runs=10,
            )
            self.assertTrue(bf.solved, f"SBP live branch flip failed: {bf.notes}")
            self.assertFalse(bf.socd_used)
            self.assertTrue(bf.branch_flipped_in_emu)
            self.assertIs(bf.cold_verified, True, bf.cold_detail)
        finally:
            ckpt.close()
            ad.close()


if __name__ == "__main__":
    unittest.main()
