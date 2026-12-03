"""Stage 1 v4 regression tests: WRAM/mirror safe access, strict ACE, BSS/baseline/fallback suppression, and long intro bypass."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import HEADER, NesAsm, _emit_nes_warmup
from retrotas.adapters.base import CpuStep, ProbeWatch
from retrotas.adapters.chimera_client import (
    ChimeraAdapter,
    chimera_available,
    normalize_nes_watch,
    read_nes_address_safe,
)
from retrotas.analysis.coverage import CoverageTracker
from retrotas.analysis.disasm6502 import disassemble_all_banks
from retrotas.analysis.ram_tracker import RamAddressStats, RamProfile, auto_reach_gameplay_with_status, profile_ram_timeline
from retrotas.fuzz.amplifier import amplify_nes_finding
from retrotas.fuzz.findings import FindingGraph
from retrotas.fuzz.hunter import AutonomousHuntConfig, hunt_autonomous_nes
from retrotas.probes.detectors import DetectorSuite, detect_nes_physics_clip_or_skip
from retrotas.probes.oracles import build_discovery_report, evaluate_ace_nes


def _build_wram_and_mirror_rom() -> bytes:
    """NROM-128 with battery/WRAM flag writing $0010 and $7268 when B is held."""
    tick, pad1, px, py = 0x00, 0x02, 0x10, 0x12
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, px, py])
    asm.emit(0xA9, 40, 0x85, px)
    asm.emit(0xA9, 80, 0x85, py)
    asm.emit(0xA9, 0x00, 0x8D, 0x68, 0x72, 0x8D, 0x69, 0x72)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.emit(0xA9, 0x18, 0x8D, 0x01, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)
    # Right moves X by +2
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "chk_b")
    asm.emit(0xE6, px, 0xE6, px)
    asm.label("chk_b")
    # B increments WRAM sink $7268
    asm.emit(0xA5, pad1, 0x29, 0x40)
    asm.branch(0xF0, "nmi_done")
    asm.emit(0xEE, 0x68, 0x72)
    asm.label("nmi_done")
    asm.emit(0x40)
    asm.label("irq")
    asm.emit(0x40)

    raw = bytearray(asm.build_rom())
    raw[6] = HEADER[6] | 0x02  # battery/PRG-RAM present
    return bytes(raw)


def _build_indirect_dispatcher_rom() -> tuple[bytes, int]:
    """Minimal NROM-128 containing a ROM-table JMP ($0086) dispatcher and a dead JSR $0095 branch."""
    tick, pad1 = 0x00, 0x02
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1])
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.emit(0xA9, 0x18, 0x8D, 0x01, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("rom_target_a")
    asm.emit(0xE6, 0x10)
    asm.jump("nmi_done")

    asm.label("nmi")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "nmi_done")
    # Indirect dispatch through dynamic ZP pointer ($0086)
    tgt_a = asm.addr_of("rom_target_a")
    asm.emit(0xA9, tgt_a & 0xFF, 0x85, 0x86)
    asm.emit(0xA9, (tgt_a >> 8) & 0xFF, 0x85, 0x87)
    jmp_pc = asm.label("jmp_ind")
    asm.emit(0x6C, 0x86, 0x00)  # JMP ($0086)
    asm.label("dead_ram_call")
    asm.emit(0x4C, 0x95, 0x00)  # JMP $0095 (unreached static ram_exec_target)
    asm.label("nmi_done")
    asm.emit(0x40)
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom(), jmp_pc


def _build_unskippable_title_rom() -> bytes:
    """ROM whose title screen animates OAM/RAM while ignoring all controller inputs."""
    tick, pad1 = 0x00, 0x02
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1])
    asm.emit(0xA2, 0x00, 0xA9, 0xFE)
    asm.label("clr")
    asm.emit(0x9D, 0x00, 0x02, 0xE8)
    asm.branch(0xD0, "clr")
    asm.emit(0xA9, 100, 0x8D, 0x00, 0x02)
    asm.emit(0xA9, 0x01, 0x8D, 0x01, 0x02)
    asm.emit(0xA9, 0x00, 0x8D, 0x02, 0x02)
    asm.emit(0xA9, 80, 0x8D, 0x03, 0x02)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.emit(0xA9, 0x18, 0x8D, 0x01, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)
    # Slowly oscillate decorative sprite X only by tick, ignoring controller
    asm.emit(0xA5, tick, 0x29, 0x0F, 0x18, 0x69, 80, 0x8D, 0x03, 0x02)
    asm.emit(0xA9, 0x02, 0x8D, 0x14, 0x40)
    asm.emit(0x40)
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


def _build_long_intro_rom(wait_frames: int = 440) -> bytes:
    """ROM with a 440-frame unskippable cutscene, then CIRAM transition + Start-gated gameplay."""
    tick_lo, tick_hi, pad1, mode, px, py = 0x00, 0x01, 0x02, 0x04, 0x10, 0x12
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick_lo, tick_hi, pad1, mode, px, py])
    asm.emit(0xA2, 0x00, 0xA9, 0xFE)
    asm.label("clr")
    asm.emit(0x9D, 0x00, 0x02, 0xE8)
    asm.branch(0xD0, "clr")
    asm.emit(0xA9, 64, 0x85, px)
    asm.emit(0xA9, 120, 0x85, py)
    asm.emit(0xA9, 0x01, 0x8D, 0x01, 0x02)
    asm.emit(0xA9, 0x00, 0x8D, 0x02, 0x02)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.emit(0xA9, 0x18, 0x8D, 0x01, 0x20)
    asm.label("idle")
    asm.jump("idle")

    lo_target = wait_frames & 0xFF
    hi_target = (wait_frames >> 8) & 0xFF

    asm.label("nmi")
    asm.emit(0xE6, tick_lo)
    asm.branch(0xD0, "no_hi")
    asm.emit(0xE6, tick_hi)
    asm.label("no_hi")
    asm.emit_read_pad1(pad1)
    asm.emit(0xA5, mode)
    asm.branch(0xD0, "in_game")

    # Wait until 16-bit frame counter reaches wait_frames
    asm.emit(0xA5, tick_hi, 0xC9, hi_target)
    asm.branch(0x90, "intro_wait")  # hi < hi_target
    asm.branch(0xD0, "can_start")   # hi > hi_target
    asm.emit(0xA5, tick_lo, 0xC9, lo_target)
    asm.branch(0x90, "intro_wait")  # lo < lo_target

    asm.label("can_start")
    # Write a visible banner stripe to CIRAM NT0 ($2100..$2107) when Start ($10) enters gameplay
    asm.emit(0xA5, pad1, 0x29, 0x10)
    asm.branch(0xF0, "intro_wait")
    asm.emit(0xA9, 0x01, 0x85, mode)
    asm.emit(0xAD, 0x02, 0x20)
    asm.emit(0xA9, 0x21, 0x8D, 0x06, 0x20)
    asm.emit(0xA9, 0x00, 0x8D, 0x06, 0x20)
    asm.emit(0xA2, 0x08, 0xA9, 0x2A)
    asm.label("nt_loop")
    asm.emit(0x8D, 0x07, 0x20, 0xCA)
    asm.branch(0xD0, "nt_loop")
    asm.emit(0xA9, 0x00, 0x8D, 0x05, 0x20, 0x8D, 0x05, 0x20)

    asm.label("intro_wait")
    asm.jump("nmi_end")

    asm.label("in_game")
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "chk_l")
    asm.emit(0xE6, px, 0xE6, px, 0xE6, px)
    asm.label("chk_l")
    asm.emit(0xA5, pad1, 0x29, 0x02)
    asm.branch(0xF0, "chk_a")
    asm.emit(0xC6, px, 0xC6, px, 0xC6, px)
    asm.label("chk_a")
    asm.emit(0xA5, pad1, 0x29, 0x80)
    asm.branch(0xF0, "stand_y")
    asm.emit(0xA9, 108, 0x85, py)
    asm.jump("nmi_end")
    asm.label("stand_y")
    asm.emit(0xA9, 120, 0x85, py)

    asm.label("nmi_end")
    asm.emit(0xA5, py, 0x8D, 0x00, 0x02)
    asm.emit(0xA5, px, 0x8D, 0x03, 0x02)
    asm.emit(0xA9, 0x02, 0x8D, 0x14, 0x40)
    asm.emit(0x40)
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


class RetroTasV4Stage1Tests(unittest.TestCase):
    def test_wram_and_mirror_safe_access_in_amplifier(self) -> None:
        w_mir = normalize_nes_watch(ProbeWatch("m", "RAM", 0x0810, 1))
        self.assertIsNotNone(w_mir)
        assert w_mir is not None
        self.assertEqual((w_mir.domain, w_mir.address), ("RAM", 0x0010))

        w_wram = normalize_nes_watch(ProbeWatch("w", "RAM", 0x7268, 1))
        self.assertIsNotNone(w_wram)
        assert w_wram is not None
        self.assertEqual((w_wram.domain, w_wram.address), ("WRAM", 0x1268))

        self.assertIsNone(normalize_nes_watch(ProbeWatch("bad", "RAM", 0x8000, 1)))
        self.assertEqual(read_nes_address_safe(bytes(range(256)) * 8, 0x0810, wram=b"\x42" * 0x2000), 0x10)
        self.assertEqual(read_nes_address_safe(bytes(2048), 0x7268, wram=b"\x77" * 0x2000), 0x77)
        self.assertIsNone(read_nes_address_safe(bytes(2048), 0x2000, wram=b""))
        if not chimera_available():
            self.skipTest("Chimera runner/core missing in .build/local/")

        with TemporaryDirectory() as tmp:
            rom_path = Path(tmp) / "wram_mirror.nes"
            rom_path.write_bytes(_build_wram_and_mirror_rom())
            adapter = ChimeraAdapter(rom_path)
            ckpt = adapter.create_checkpoint(["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"], 2)
            try:
                base_seq = ["|.......R|"] * 8
                seed_seq = ["|.B.....R|"] * 8
                tl = adapter.capture_full_ram_timeline(ckpt, base_seq)
                prof = profile_ram_timeline(tl)
                cov = CoverageTracker()
                _, b_trace, _ = adapter.inspect_sequence(ckpt, base_seq, trace_frames=4)
                cov.ingest_baseline(b_trace)
                res = amplify_nes_finding(
                    adapter,
                    ckpt,
                    seed_seq,
                    base_seq,
                    prof,
                    cov,
                    FindingGraph(),
                    target_watch=ProbeWatch("sink", "RAM", 0x7268, 1),
                    taint_targets=[0x7268, 0x0810],
                    forbid_ram_changes={0x0802: ckpt.ram[0x02], 0x7269: 0},
                    generations=1,
                    trials_per_gen=6,
                    workers=1,
                )
                self.assertEqual(res.trials_executed, 6)
                self.assertGreater(res.nodes_added, 0)
            finally:
                ckpt.close()

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_strict_ace_rejects_dynamic_rom_jmp_indirect_vs_ram_hijack(self) -> None:
        rom_bytes, jmp_pc = _build_indirect_dispatcher_rom()
        with TemporaryDirectory() as tmp:
            rom_path = Path(tmp) / "indirect_disp.nes"
            rom_path.write_bytes(rom_bytes)
            adapter = ChimeraAdapter(rom_path)
            ckpt = adapter.create_checkpoint(["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"], 2)
            try:
                all_banks = disassemble_all_banks(ckpt.prg_rom, mapper_id=ckpt.mapper_id)
                prof = RamProfile(
                    size=2048,
                    frames_sampled=10,
                    stats=[
                        RamAddressStats(0x0050, 0x00, 0x00, 0x00, 0x00, 0, 0, True, "constant"),
                        RamAddressStats(0x0086, 0x10, 0x10, 0x10, 0x30, 4, 0x20, False, "dynamic"),
                        RamAddressStats(0x0087, 0xC5, 0xC5, 0xC5, 0xC5, 0, 0, True, "constant"),
                    ],
                    constant_addresses=[0x0050, 0x0087],
                    counter_addresses=[],
                    dynamic_addresses=[0x0086],
                )
                base_ram = bytearray(2048)
                base_ram[0x0086] = 0x10
                base_ram[0x0087] = 0xC5
                dyn_ram = bytearray(base_ram)
                dyn_ram[0x0086] = 0x30  # dynamic dispatcher still pointing into ROM ($C530)

                cov = CoverageTracker()
                cov.ingest_baseline([CpuStep(frame=0, pc=0xC000, opcode=0xEA, a=0, x=0, y=0, sp=0xFF, p=0x24)])
                trace = [
                    CpuStep(frame=1, pc=jmp_pc, opcode=0x6C, a=0, x=0, y=0, sp=0xFD, p=0x24),
                    CpuStep(frame=1, pc=0xC530, opcode=0xEA, a=0, x=0, y=0, sp=0xFD, p=0x24),
                ]

                rep_false = evaluate_ace_nes(
                    adapter,
                    ckpt,
                    baseline_final_ram=bytes(base_ram),
                    ram_profile=prof,
                    coverage=cov,
                    all_banks=all_banks,
                    candidate_entries=["|.......R|"],
                    precomputed=(bytes(dyn_ram), trace, {"PC": 0xC530}),
                    precomputed_oam=(b"", b""),
                )
                self.assertEqual(rep_false.ace_tier, "none")
                jmp_matches = [m for m in rep_false.matched_static_flaws if m["kind"] == "unbounded_indirect_jmp"]
                self.assertTrue(jmp_matches)
                self.assertFalse(jmp_matches[0]["hijack_verified"])

                disc_false = build_discovery_report(
                    flaw=None,
                    candidate_entries=["|.......R|"],
                    ace_report=rep_false,
                    wr_report=None,
                    progress_res=None,
                    cold_verified=True,
                    cold_detail="10/10",
                )
                self.assertEqual(disc_false.tier, "FILTERED_NOISE")

                # Post-call ZP scratch reuse (`JMP ($0086)` executed, `non_rom_pcs=[]`, `$0086=$0091` later) -> FILTERED_NOISE
                scratch_ram = bytearray(base_ram)
                scratch_ram[0x0050] = 0x99
                scratch_ram[0x0086] = 0x91
                scratch_ram[0x0087] = 0x00
                rep_scratch = evaluate_ace_nes(
                    adapter,
                    ckpt,
                    baseline_final_ram=bytes(base_ram),
                    ram_profile=prof,
                    coverage=cov,
                    all_banks=all_banks,
                    candidate_entries=["|.......R|"],
                    precomputed=(bytes(scratch_ram), trace, {"PC": 0xC530}),
                    precomputed_oam=(b"", b""),
                )
                self.assertNotIn(rep_scratch.ace_tier, ("full_ace", "control_flow_hijack_primitive"))
                scratch_matches = [m for m in rep_scratch.matched_static_flaws if m["kind"] == "unbounded_indirect_jmp"]
                self.assertTrue(scratch_matches)
                self.assertFalse(scratch_matches[0]["hijack_verified"])
                disc_scratch = build_discovery_report(
                    flaw=None,
                    candidate_entries=["|.......R|"],
                    ace_report=rep_scratch,
                    wr_report=None,
                    progress_res=None,
                    cold_verified=True,
                    cold_detail="10/10",
                )
                self.assertEqual(disc_scratch.tier, "FILTERED_NOISE")

                # True latent hijack: pointer redirected to RAM (< $8000) before JMP executes + constant corruption -> TIER-3
                hijack_ram = bytearray(base_ram)
                hijack_ram[0x0050] = 0x99
                hijack_ram[0x0086] = 0x40
                hijack_ram[0x0087] = 0x03  # $0340 RAM target
                latent_trace = [CpuStep(frame=1, pc=0xC010, opcode=0xEA, a=0, x=0, y=0, sp=0xFD, p=0x24)]
                rep_true = evaluate_ace_nes(
                    adapter,
                    ckpt,
                    baseline_final_ram=bytes(base_ram),
                    ram_profile=prof,
                    coverage=cov,
                    all_banks=all_banks,
                    candidate_entries=["|.......R|"],
                    precomputed=(bytes(hijack_ram), latent_trace, {"PC": 0xC010}),
                    precomputed_oam=(b"", b""),
                )
                self.assertEqual(rep_true.ace_tier, "control_flow_hijack_primitive")
                disc_true = build_discovery_report(
                    flaw=None,
                    candidate_entries=["|.......R|"],
                    ace_report=rep_true,
                    wr_report=None,
                    progress_res=None,
                    cold_verified=True,
                    cold_detail="10/10",
                )
                self.assertEqual(disc_true.tier, "TIER-3 CONTROLLED_ACE")
            finally:
                ckpt.close()

    def test_bss_pool_baseline_respawn_and_intro_fallback_suppression(self) -> None:
        # 1. BSS $0300-$07FF stride table excluded from object_slot_overflow
        tl: list[bytes] = []
        for f in range(12):
            b = bytearray(2048)
            for idx in range(4):
                b[0x062A + idx * 2] = (f + idx) & 0xFF
            tl.append(bytes(b))
        prof = profile_ram_timeline(tl)
        self.assertFalse(any(0x0300 <= base <= 0x07FF for _, base, _ in prof.object_table_strides))

        prof.object_table_strides.append((2, 0x062A, 4))
        base_ram = bytearray(tl[-1])
        cand_ram = bytearray(tl[-1])
        cand_ram[0x0632] = 0x99
        events = DetectorSuite().evaluate_full_candidate(
            ram_profile=prof,
            baseline_ram=bytes(base_ram),
            candidate_ram=bytes(cand_ram),
        )
        self.assertFalse(any(e.kind == "object_slot_overflow" for e in events))

        # 2. Baseline-matched respawn jump X: 192 -> 73 at f15 suppressed
        base_seq = [{"x": 180 + i, "y": 120} if i < 14 else {"x": 73 + (i - 14), "y": 120} for i in range(24)]
        cand_seq = [{"x": 180 + i, "y": 120} if i < 14 else {"x": 73 + (i - 14), "y": 120} for i in range(24)]
        self.assertEqual(
            detect_nes_physics_clip_or_skip(
                cand_seq,
                x_key="x",
                y_key="y",
                normal_max_dx=4,
                baseline_timeline=base_seq,
            ),
            [],
        )
        self.assertTrue(
            detect_nes_physics_clip_or_skip(
                cand_seq,
                x_key="x",
                y_key="y",
                normal_max_dx=4,
                baseline_timeline=[{"x": 100 + i, "y": 120} for i in range(24)],
            )
        )

        # 3. Unskippable title ROM forces intro_fallback=True and suppresses gameplay false positives
        if not chimera_available():
            self.skipTest("Chimera runner/core missing in .build/local/")
        with TemporaryDirectory() as tmp:
            rom_path = Path(tmp) / "unskippable.nes"
            rom_path.write_bytes(_build_unskippable_title_rom())
            adapter = ChimeraAdapter(rom_path)
            res = hunt_autonomous_nes(
                adapter,
                cfg=AutonomousHuntConfig(
                    max_intro_frames=96,
                    frontier_waves=1,
                    wave_frames=8,
                    wall_clip_trials=4,
                    seam_clip_trials=4,
                    flaw_trials=4,
                    verify_runs=3,
                ),
            )
            self.assertTrue(res["intro_fallback"])
            self.assertEqual(res["confirmed_discoveries_count"], 0)

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_auto_reach_gameplay_skips_long_intro_over_420f(self) -> None:
        with TemporaryDirectory() as tmp:
            rom_path = Path(tmp) / "long_intro.nes"
            rom_path.write_bytes(_build_long_intro_rom(wait_frames=440))
            adapter = ChimeraAdapter(rom_path)
            intro = auto_reach_gameplay_with_status(adapter, max_intro_frames=900, step_frames=24)
            self.assertFalse(intro.used_fallback)
            self.assertGreater(intro.frame, 440)
            self.assertEqual(intro.tier, 3)
            ckpt = adapter.create_checkpoint(intro.movie_lines, intro.frame)
            try:
                self.assertEqual(ckpt.ram[0x0004], 1)
            finally:
                ckpt.close()


if __name__ == "__main__":
    unittest.main()
