"""Tests for RetroTAS v3-3 & v3-4: Seam Frontier, hunt_flaw orchestrator, taint amplifier, and DiscoveryReport."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import (
    build_slot_dispatch_rom,
    build_wrong_warp_rom,
    slot_dispatch_normal_movie,
    wrong_warp_normal_movie,
)
from retrotas import mcp_server
from retrotas.adapters.ccleste_adapter import CelesteAdapter
from retrotas.adapters.chimera_client import chimera_available
from retrotas.analysis.coverage import CoverageReport
from retrotas.analysis.ram_tracker import profile_ram_timeline
from retrotas.analysis.seam_frontier import find_celeste_seam_targets, find_nes_seam_targets
from retrotas.probes.oracles import (
    AceOracleReport,
    WrOracleReport,
    build_discovery_report,
    unexpected_progress_probe,
)

ROOT = Path(__file__).resolve().parents[1]
CELESTE_SRC = ROOT / ".build/ccleste-src"


class RetroTasV3Stage34Tests(unittest.TestCase):
    def test_nes_seam_frontier_corners_edges_and_two_object_overlap(self) -> None:
        # Synthetic 32x30 nametable: background 0x00, wall block 0x01 at cols 10..15, rows 10..15
        nt0 = bytearray([0x00] * 960)
        for r in range(10, 16):
            for c in range(10, 16):
                nt0[r * 32 + c] = 0x01
        ciram = bytes(nt0) + bytes(1088)
        # OAM: two distinct sprites within 12px of each other -> two_object_overlap
        oam = bytearray([0xFF] * 256)
        oam[0:4] = bytes([100, 0x10, 0x00, 80])
        oam[4:8] = bytes([104, 0x20, 0x01, 90])

        targets = find_nes_seam_targets(ciram, bytes(oam), player_x=80, player_y=100, max_targets=16)
        kinds = {t.kind for t in targets}
        self.assertIn("wall_corner", kinds)
        self.assertIn("screen_edge_seam", kinds)
        self.assertIn("two_object_overlap", kinds)

    @unittest.skipUnless((CELESTE_SRC / "celeste.c").exists(), "ccleste source missing")
    def test_celeste_seam_frontier_detects_room_hazards(self) -> None:
        ad = CelesteAdapter()
        ad.reset_with_room(27)  # 2800m has FALL_FLOOR, BALLOON, KEY, CHEST, spikes
        targets = find_celeste_seam_targets(ad, max_targets=12)
        self.assertGreater(len(targets), 0)

    def test_unexpected_progress_probe_and_discovery_tiers(self) -> None:
        prof = profile_ram_timeline([bytes(256)] * 4)
        base = bytearray(256)
        cand = bytearray(256)
        cand[0x13] = 1  # progress var changed
        cand[0x14] = 1
        cov = CoverageReport(
            baseline_pcs=20,
            candidate_pcs=70,
            new_prg_pcs=list(range(0x8100, 0x8130)),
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
            death_addrs=(0x15,),
            progress_addrs=(0x13,),
        )
        self.assertTrue(prog.triggered)
        self.assertFalse(prog.likely_death_or_softlock)

        wr_rep = WrOracleReport(
            target_kind="nes_ram_goal",
            goal_reached=True,
            baseline_finish_frame=63,
            candidate_finish_frame=10,
            net_timesave_frames=53,
            rta_window=[-2, 8],
            rta_window_width=11,
            rta_tier="RTA-friendly",
            passing_offsets=list(range(-2, 9)),
            cold_verified=True,
            cold_detail="10/10 cold runs identical",
        )
        d1 = build_discovery_report(
            flaw=None,
            candidate_entries=["|......L..|"] * 10,
            ace_report=None,
            wr_report=wr_rep,
            progress_res=prog,
            cold_verified=True,
            cold_detail="10/10 cold runs identical",
            ram_diffs_sample=["$0013:0->1"],
        )
        self.assertEqual(d1.tier, "TIER-1 NEW_WR_SKIP")

        ace_rep = AceOracleReport(
            ace_tier="full_ace",
            non_rom_pcs=["0x0027"],
            new_prg_pcs_count=2,
            stack_anomalies=[],
            oam_diffs_count=0,
            constant_ram_corruptions=["$0027:0->169", "$0040:0->165"],
            matched_static_flaws=[],
            anomalies=[],
            cold_verified=True,
            cold_detail="10/10 cold runs identical",
        )
        d3 = build_discovery_report(
            flaw=None,
            candidate_entries=["|A.......|"] * 12,
            ace_report=ace_rep,
            wr_report=None,
            progress_res=prog,
            cold_verified=True,
            cold_detail="10/10 cold runs identical",
        )
        self.assertEqual(d3.tier, "TIER-3 CONTROLLED_ACE")

        # Death/softlock must be filtered as FILTERED_NOISE
        cand_dead = bytearray(cand)
        cand_dead[0x15] = 1
        prog_dead = unexpected_progress_probe(
            ram_profile=prof,
            baseline_ram=bytes(base),
            candidate_ram=bytes(cand_dead),
            coverage=cov,
            events=[],
            death_addrs=(0x15,),
            progress_addrs=(0x13,),
        )
        self.assertTrue(prog_dead.likely_death_or_softlock)
        d_noise = build_discovery_report(
            flaw=None,
            candidate_entries=["|........|"],
            ace_report=None,
            wr_report=None,
            progress_res=prog_dead,
            cold_verified=True,
            cold_detail="10/10",
        )
        self.assertEqual(d_noise.tier, "FILTERED_NOISE")

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_mcp_hunt_flaw_end_to_end_wrong_warp_and_slot_ace(self) -> None:
        with TemporaryDirectory(prefix="retrotas-v3-hunt-") as tmp:
            tpath = Path(tmp)
            # 1. Wrong-Warp ROM -> autonomous hunt_flaw must rediscover TIER-1 NEW_WR_SKIP (10/10 cold)
            ww_rom = ROOT / ".build/bench-roms/v3_hunt_ww.nes"
            ww_mov = ROOT / ".build/bench-roms/v3_hunt_ww.txt"
            ww_rom.parent.mkdir(parents=True, exist_ok=True)
            ww_rom.write_bytes(build_wrong_warp_rom())
            ww_mov.write_text("\n".join(wrong_warp_normal_movie(70)) + "\n", encoding="ascii")

            s1 = mcp_server.open_nes_session(str(ww_rom), str(ww_mov), checkpoint_frame=0, horizon_frames=20)
            sid1 = s1["session_id"]
            try:
                seams = mcp_server.find_seam_targets(sid1)
                self.assertGreater(seams["count"], 0)
                hunt1 = mcp_server.hunt_flaw(
                    sid1,
                    auto_top_k=2,
                    ram_x_addr=0x10,
                    goal_ram_addr=0x13,
                    goal_ram_val=1,
                    baseline_finish_frame=63,
                    progress_addrs=[0x13],
                    fuzz_trials=24,
                    amplify_gens=1,
                    amplify_trials=12,
                    allowed_buttons="LR",
                    verify_runs=3,
                )
                tiers = [d["tier"] for d in hunt1["discoveries"]]
                self.assertIn("TIER-1 NEW_WR_SKIP", tiers, msg=hunt1)
            finally:
                mcp_server.close_nes_session(sid1)
                ww_rom.unlink(missing_ok=True)
                ww_mov.unlink(missing_ok=True)

            # 2. Slot-Dispatch ROM -> autonomous hunt_flaw + taint-directed amplifier
            sl_rom = ROOT / ".build/bench-roms/v3_hunt_slot.nes"
            sl_mov = ROOT / ".build/bench-roms/v3_hunt_slot.txt"
            sl_rom.write_bytes(build_slot_dispatch_rom())
            sl_mov.write_text("\n".join(slot_dispatch_normal_movie(30)) + "\n", encoding="ascii")
            s2 = mcp_server.open_nes_session(str(sl_rom), str(sl_mov), checkpoint_frame=0, horizon_frames=20)
            sid2 = s2["session_id"]
            try:
                hunt2 = mcp_server.hunt_flaw(
                    sid2,
                    auto_top_k=1,
                    fuzz_trials=40,
                    amplify_gens=2,
                    amplify_trials=24,
                    allowed_buttons="ABsSUDLR",
                    verify_runs=3,
                )
                self.assertEqual(hunt2["flaws_hunted"], 1)
                self.assertGreaterEqual(len(hunt2["discoveries"]), 1)
            finally:
                mcp_server.close_nes_session(sid2)
                sl_rom.unlink(missing_ok=True)
                sl_mov.unlink(missing_ok=True)
                _ = tpath


if __name__ == "__main__":
    unittest.main()
