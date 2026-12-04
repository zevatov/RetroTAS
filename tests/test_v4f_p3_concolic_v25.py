"""Phase 4F P3 tests: Multi-frame Concolic Z3 v2.5 (K=4..12 unrolling, Go-Explore/AutoResearch macro injection)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import LOG_KEY, NesAsm, _emit_nes_warmup
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.analysis.concolic_z3 import solve_concolic_branch_flip, solve_concolic_inputs
from retrotas.analysis.ram_tracker import auto_discover_nes_ram, auto_reach_gameplay_with_status
from retrotas.fuzz.autopilot import Phase4eCampaignConfig, run_phase4e_campaign

HAS_Z3 = importlib.util.find_spec("z3") is not None
ROOT = Path(__file__).resolve().parents[1]
NOVA_ROM = ROOT / ".build/roms/nova.nes"
SBP_ROM = ROOT / ".build/roms/sbp/Super Bat Puncher Demo.nes"
BOBL_ROM = Path.home() / "Downloads" / "böbl-1.1.nes"


def _build_multiframe_momentum_clip_rom() -> tuple[bytes, int]:
    """Build synthetic NES ROM needing >=6 consecutive frames holding Right to flip a wall-clip branch."""
    asm = NesAsm()
    _emit_nes_warmup(asm, [0x10, 0x20, 0x21, 0x22, 0x23, 0x24])
    # Set starting x = 8 ($23) and enable NMI
    asm.emit(0xA9, 0x08, 0x85, 0x23)        # lda #8; sta $23
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)  # lda #$80; sta $2000
    asm.label("main_idle")
    asm.jump("main_idle")

    asm.label("nmi")
    asm.emit_read_pad1(0x10)
    asm.emit(0xA5, 0x10, 0x29, 0x01)        # lda $10; and #$01 (Right)
    asm.branch(0xF0, "decay")               # beq decay

    # Held Right branch: accumulate subpixel $20, velocity $21, continuous hold counter $22
    asm.emit(0xA5, 0x20, 0x18, 0x69, 0x40, 0x85, 0x20)  # lda $20; clc; adc #$40; sta $20
    asm.branch(0x90, "no_carry")
    asm.emit(0xE6, 0x21)                    # inc $21
    asm.label("no_carry")
    asm.emit(0xE6, 0x22)                    # inc $22
    asm.jump("after_input")

    asm.label("decay")
    asm.emit(0xA9, 0x00, 0x85, 0x22, 0x85, 0x21)  # lda #0; sta $22; sta $21

    asm.label("after_input")
    asm.emit(0xA5, 0x22, 0xC9, 0x06)        # lda $22; cmp #6
    asm.branch(0x90, "normal_wall")         # bcc normal_wall

    clip_pc = asm.label("clip_wall")
    asm.emit(0xA9, 0x28, 0x85, 0x23)        # lda #$28 (40, past x=20 wall); sta $23
    asm.emit(0xA9, 0x01, 0x85, 0x24)        # lda #1; sta $24 (clipped flag)
    asm.jump("done_nmi")

    asm.label("normal_wall")
    asm.emit(0xA5, 0x23, 0x18, 0x65, 0x21)  # lda $23; clc; adc $21
    asm.emit(0xC9, 0x14)                    # cmp #20 (solid wall)
    asm.branch(0x90, "store_x")
    asm.emit(0xA9, 0x14)                    # lda #20 (clamp at wall)
    asm.label("store_x")
    asm.emit(0x85, 0x23)                    # sta $23

    asm.label("done_nmi")
    asm.emit(0x40)                          # rti

    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom(), clip_pc


class ConcolicV25MultiFrameTests(unittest.TestCase):
    @unittest.skipUnless(chimera_available() and HAS_Z3, "chimera-run and z3-solver required")
    def test_multiframe_momentum_subpixel_wall_clip_6f_10x_cold(self) -> None:
        rom_bytes, clip_pc = _build_multiframe_momentum_clip_rom()
        with TemporaryDirectory() as tmp:
            rom = Path(tmp) / "momentum_clip_6f.nes"
            rom.write_bytes(rom_bytes)
            ad = ChimeraAdapter(rom)
            ckpt = ad.create_checkpoint([LOG_KEY] + ["|........|"] * 5, frame=4, diskless=True)
            try:
                # Impossible in 1..4 frames: holding Right across >=6 consecutive frames required.
                res = solve_concolic_branch_flip(
                    ad,
                    ckpt,
                    seed_entries=["|........|", "|........|"],
                    target_pc=clip_pc,
                    allow_socd=False,
                    verify_runs=10,
                    max_candidates=8,
                    min_frames=4,
                    max_frames=10,
                    unroll_schedule=(4, 6, 8, 10),
                )
                self.assertTrue(res.solved, f"6f momentum unroll failed: {res.notes}")
                self.assertGreaterEqual(res.horizon_frames, 6)
                self.assertLessEqual(res.horizon_frames, 10)
                self.assertFalse(res.socd_used)
                self.assertTrue(res.target_reached_in_emu)
                self.assertIs(res.cold_verified, True, res.cold_detail)

                doms, _, _ = ad.read_domains_at(ckpt, res.candidate_entries, domains=("RAM",))
                ram_end = doms["RAM"]
                self.assertEqual(ram_end[0x24], 1, "clipped flag $24 should equal 1")
                self.assertEqual(ram_end[0x23], 0x28, "player x $23 should clip to 40 ($28)")

                # Also confirm solve_concolic_inputs solves goal RAM $24 == 1 across 6 frames
                c_goal = solve_concolic_inputs(
                    ad,
                    ckpt,
                    target_ram_addr=0x24,
                    target_val=1,
                    controller_addr=0x10,
                    min_frames=5,
                    max_frames=8,
                    allow_socd=False,
                    verify_runs=10,
                    seed_entries=["|........|", "|........|"],
                )
                self.assertTrue(c_goal.solved, c_goal.notes)
                self.assertGreaterEqual(c_goal.horizon_frames, 6)
                self.assertFalse(c_goal.socd_used)
                self.assertIs(c_goal.cold_verified, True, c_goal.cold_detail)
            finally:
                ckpt.close()
                ad.close()

    @unittest.skipUnless(chimera_available() and HAS_Z3, "chimera-run and z3-solver required")
    def test_campaign_concolic_v25_macro_injection_into_explore_and_autoresearch(self) -> None:
        rom_bytes, _clip_pc = _build_multiframe_momentum_clip_rom()
        with TemporaryDirectory() as tmp:
            rom = Path(tmp) / "campaign_concolic.nes"
            rom.write_bytes(rom_bytes)
            ad = ChimeraAdapter(rom)
            try:
                camp = run_phase4e_campaign(
                    ad,
                    cfg=Phase4eCampaignConfig(
                        max_intro_frames=8,
                        autopilot_frames=80,
                        segment_max_frames=60,
                        go_explore_waves=3,
                        go_explore_cells_per_wave=2,
                        go_explore_trials_per_cell=6,
                        go_explore_horizon=12,
                        autoresearch_max_segments=1,
                        autoresearch_route_variants=4,
                        workers=2,
                        allow_socd=False,
                        verify_runs=2,
                        save_memory=False,
                    ),
                )
                d = camp.to_dict()
                self.assertGreaterEqual(int(d.get("concolic_targets_solved", 0)), 1, d.get("concolic_flips"))
                self.assertTrue(any(f.get("solved") for f in d.get("concolic_flips", [])), d.get("concolic_flips"))
                self.assertFalse(bool(d.get("socd_used", False)))
            finally:
                ad.close()

    @unittest.skipUnless(chimera_available() and HAS_Z3 and BOBL_ROM.exists(), "local böbl-1.1.nes required")
    def test_bobl_live_concolic_v25_solves_gameplay_branches_10x_cold(self) -> None:
        ad = ChimeraAdapter(BOBL_ROM)
        intro = auto_reach_gameplay_with_status(ad, max_intro_frames=1500)
        ckpt0 = ad.create_checkpoint(intro.movie_lines, intro.frame, diskless=True)
        try:
            rmap = auto_discover_nes_ram(ad, ckpt0)
            res = solve_concolic_branch_flip(
                ad,
                ckpt0,
                seed_entries=["|........|", "|........|"],
                controller_addr=rmap.controller_addr,
                allow_socd=False,
                verify_runs=10,
                max_candidates=6,
                max_frames=8,
            )
            self.assertTrue(res.solved, f"Bobl concolic v2.5 failed: {res.notes}")
            self.assertFalse(res.socd_used)
            self.assertTrue(res.branch_flipped_in_emu)
            self.assertIs(res.cold_verified, True, res.cold_detail)
            # Targeting multiple static branch PCs (0xCF31, 0xCE47, 0xF4A1) should also resolve cleanly
            res_t = solve_concolic_branch_flip(
                ad,
                ckpt0,
                seed_entries=["|........|", "|........|"],
                target_pcs=(0xCF31, 0xCE47, 0xF4A1),
                controller_addr=rmap.controller_addr,
                allow_socd=False,
                verify_runs=10,
                max_candidates=8,
                max_frames=8,
            )
            self.assertTrue(res_t.solved, res_t.notes)
            self.assertTrue(res_t.target_reached_in_emu)
            self.assertIs(res_t.cold_verified, True, res_t.cold_detail)
        finally:
            ckpt0.close()
            ad.close()

    @unittest.skipUnless(
        chimera_available() and HAS_Z3 and NOVA_ROM.exists() and SBP_ROM.exists(),
        "local nova.nes and Super Bat Puncher Demo.nes required",
    )
    def test_nova_and_sbp_live_concolic_v25_10x_cold(self) -> None:
        for rom in (NOVA_ROM, SBP_ROM):
            ad = ChimeraAdapter(rom)
            intro = auto_reach_gameplay_with_status(ad, max_intro_frames=1500)
            ckpt0 = ad.create_checkpoint(intro.movie_lines, intro.frame, diskless=True)
            try:
                rmap = auto_discover_nes_ram(ad, ckpt0)
                res = solve_concolic_branch_flip(
                    ad,
                    ckpt0,
                    seed_entries=["|........|", "|........|"],
                    controller_addr=rmap.controller_addr,
                    allow_socd=False,
                    verify_runs=10,
                    max_candidates=6,
                    max_frames=8,
                )
                self.assertTrue(res.solved, f"{rom.name} failed: {res.notes}")
                self.assertFalse(res.socd_used)
                self.assertTrue(res.branch_flipped_in_emu)
                self.assertIs(res.cold_verified, True, res.cold_detail)
            finally:
                ckpt0.close()
                ad.close()
