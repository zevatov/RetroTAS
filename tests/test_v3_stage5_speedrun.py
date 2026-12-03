"""Tests for v3.1 speedrunner upgrades: Auto-RAM discovery, NMI PPU stack filter, CIRAM clips, and room WR skips."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import build_wrong_warp_rom, wrong_warp_normal_movie
from retrotas.adapters.base import CpuStep
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.analysis.coverage import CoverageReport, CoverageTracker
from retrotas.analysis.ram_tracker import auto_discover_nes_ram, profile_ram_timeline, segment_nes_movie_rooms
from retrotas.fuzz.mutators import has_socd_conflict, sanitize_socd_bits, targeted_hunt_mutations
from retrotas.probes.detectors import detect_nes_physics_clip_or_skip
from retrotas.probes.oracles import AceOracleReport, build_discovery_report, unexpected_progress_probe

ROOT = Path(__file__).resolve().parents[1]


class RetroTasSpeedrunPolishTests(unittest.TestCase):
    def test_coverage_suppresses_known_nmi_ppu_stack_pcs_only(self) -> None:
        cov = CoverageTracker()
        # Simulate baseline NMI unrolled PLA->STA $2007 PPU loop running at $D667 with SP=5.
        cov.ingest_baseline([CpuStep(frame=1, pc=0xD667, opcode=0x68, a=0, x=0, y=0, sp=5, p=0)])
        self.assertIn(0xD667, cov.known_ppu_stack_pcs)

        # Candidate executes deeper in the same unrolled PPU copy at $D670 with SP=4 -> NOT an anomaly.
        rep_ok = cov.evaluate_candidate([CpuStep(frame=2, pc=0xD670, opcode=0x68, a=0, x=0, y=0, sp=4, p=0)])
        self.assertEqual(rep_ok.stack_pointer_anomalies, [])

        # Candidate drops SP=4 at an unrelated gameplay/bug PC $9100 -> genuine stack anomaly!
        rep_bad = cov.evaluate_candidate([CpuStep(frame=2, pc=0x9100, opcode=0x9A, a=0, x=4, y=0, sp=4, p=0)])
        self.assertEqual(rep_bad.stack_pointer_anomalies, [(2, 4)])

    def test_strict_oracle_rejects_normal_walking_new_pcs(self) -> None:
        prof = profile_ram_timeline([bytes(256)] * 4)
        base = bytearray(256)
        cand = bytearray(256)
        cand[0x25] = 12  # Normal movement var changed (NOT in progress_addrs)
        cand[0x26] = 2
        cov = CoverageReport(
            baseline_pcs=40,
            candidate_pcs=110,
            new_prg_pcs=list(range(0x8200, 0x8250)),  # 80 new PCs from walking/jumping
            non_rom_pcs=[],
            stack_pointer_anomalies=[],
            max_frame_instructions=300,
        )
        prog = unexpected_progress_probe(
            ram_profile=prof,
            baseline_ram=bytes(base),
            candidate_ram=bytes(cand),
            coverage=cov,
            events=[],
            clip_events=[],
            progress_addrs=(0x49,),
        )
        self.assertFalse(prog.triggered)
        ace = AceOracleReport(
            ace_tier="memory_corruption_primitive",
            non_rom_pcs=[],
            new_prg_pcs_count=80,
            stack_anomalies=[],
            oam_diffs_count=4,
            constant_ram_corruptions=["$0025:0->12", "$0026:0->2"],
            matched_static_flaws=[],
            anomalies=[],
        )
        disc = build_discovery_report(
            flaw=None,
            candidate_entries=["|.......R|"] * 12,
            ace_report=ace,
            wr_report=None,
            progress_res=prog,
            cold_verified=True,
            cold_detail="10/10",
        )
        self.assertEqual(disc.tier, "FILTERED_NOISE")

    def test_detect_physics_zip_ciram_clip_and_room_warp(self) -> None:
        # Build CIRAM with solid tile 0x05 in cols 10..12
        nt0 = bytearray([0x00] * 960)
        for r in range(30):
            for c in range(10, 13):
                nt0[r * 32 + c] = 0x05
        ciram = bytes(nt0) + bytes(1088)

        # Normal walk at 2px/frame into solid tiles 10..12 -> triggers ciram_wall_clip; +20px frame -> zip!
        # Needs >=5 trailing frames after zip/warp to distinguish from respawn freeze.
        tl = [
            {"x": 68, "y": 100, "r": 1},
            {"x": 76, "y": 100, "r": 1},
            {"x": 82, "y": 100, "r": 1},
            {"x": 86, "y": 100, "r": 1},
            {"x": 90, "y": 100, "r": 1},
            {"x": 94, "y": 100, "r": 1},
            {"x": 118, "y": 100, "r": 1},  # +24px in 1f -> velocity_or_coord_jump!
            {"x": 122, "y": 100, "r": 1},
            {"x": 126, "y": 100, "r": 1},
            {"x": 130, "y": 100, "r": 1},
            {"x": 134, "y": 100, "r": 1},
            {"x": 136, "y": 100, "r": 99},  # unexpected mid-screen room warp!
            {"x": 136, "y": 100, "r": 99},
            {"x": 138, "y": 100, "r": 99},
            {"x": 140, "y": 100, "r": 99},
            {"x": 142, "y": 100, "r": 99},
        ]
        events = detect_nes_physics_clip_or_skip(
            tl,
            x_key="x",
            y_key="y",
            room_keys=("r",),
            normal_max_dx=6,
            normal_max_dy=8,
            baseline_rooms={(1,)},
            ciram_bytes=ciram,
            passable_tiles={0x00},
            solid_tiles={0x05},
        )
        kinds = {e.kind for e in events}
        self.assertIn("velocity_or_coord_jump", kinds)
        self.assertIn("ciram_wall_clip", kinds)
        self.assertIn("sequence_break_room", kinds)

        # Death/respawn freeze (jump followed by 5 identical frames) and normal screen-edge door walk must be ignored!
        tl_death_and_door = [
            {"x": 196, "y": 116, "r": 1},
            {"x": 158, "y": 104, "r": 1},
            {"x": 158, "y": 104, "r": 1},
            {"x": 158, "y": 104, "r": 1},
            {"x": 158, "y": 104, "r": 1},
            {"x": 158, "y": 104, "r": 1},
            *[{"x": x, "y": 110, "r": 1} for x in range(152, 4, -6)],
            {"x": 248, "y": 110, "r": 2},  # crosses normal left edge door into adjacent room 2
        ]
        ev_filtered = detect_nes_physics_clip_or_skip(
            tl_death_and_door,
            x_key="x",
            y_key="y",
            room_keys=("r",),
            normal_max_dx=6,
            normal_max_dy=8,
            baseline_rooms={(1,)},
            forward_later_rooms=set(),
        )
        self.assertEqual(ev_filtered, [])

    def test_socd_sanitization_and_room_segmentation(self) -> None:
        import random

        rng = random.Random(7)
        for _ in range(30):
            _, seq = targeted_hunt_mutations(["|........|"] * 12, rng, allow_socd=False)
            self.assertFalse(any(has_socd_conflict(line) for line in seq))
        self.assertEqual(sanitize_socd_bits(0xC0), 0x80)
        self.assertEqual(sanitize_socd_bits(0x30), 0x20)

        frames = [bytearray(32) for _ in range(70)]
        for i in range(25, 50):
            frames[i][0x10] = 2
        for i in range(50, 70):
            frames[i][0x10] = 3
        segs = segment_nes_movie_rooms([bytes(b) for b in frames], (0x10,), min_duration=10)
        self.assertEqual(len(segs), 3)
        self.assertEqual(segs[0].room_tuple, (0,))
        self.assertEqual(segs[0].next_room_tuple, (2,))
        self.assertEqual(segs[1].room_tuple, (2,))
        self.assertEqual(segs[2].room_tuple, (3,))

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_auto_discover_nes_ram_on_synthetic_rom(self) -> None:
        with TemporaryDirectory(prefix="retrotas-autorm-") as tmp:
            rom = Path(tmp) / "ww.nes"
            rom.write_bytes(build_wrong_warp_rom())
            mov = wrong_warp_normal_movie(70)
            ad = ChimeraAdapter(rom)
            ck = ad.create_checkpoint(mov, 2)
            try:
                rows = [l for l in mov if l.startswith("|")]
                rmap = auto_discover_nes_ram(ad, ck, movie_entries=rows[2:68], probe_frames=8)
                self.assertEqual(rmap.player_x_addr, 0x10)
                self.assertIn(0x13, rmap.room_addrs)
            finally:
                ck.close()


if __name__ == "__main__":
    unittest.main()
