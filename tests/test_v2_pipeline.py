"""Integration tests for RetroTAS v2 (v2-1..v2-4): inspectors, beam-search navigator, and WR/ACE oracles."""

from __future__ import annotations

from pathlib import Path
import unittest

from benchmarks.nes_glitch_roms import (
    build_clip_bounds_rom,
    build_slot_dispatch_rom,
    build_wrong_warp_rom,
    clip_bounds_bug_movie,
    clip_bounds_normal_movie,
    slot_dispatch_ace_movie,
    slot_dispatch_normal_movie,
    wrong_warp_normal_movie,
)
from retrotas import mcp_server
from retrotas.adapters.chimera_client import chimera_available

ROOT = Path(__file__).resolve().parents[1]
CELESTE_SRC = ROOT / ".build/ccleste-src"


class RetroTasV2Tests(unittest.TestCase):
    @unittest.skipUnless((CELESTE_SRC / "celeste.c").exists(), "ccleste source missing")
    def test_celeste_map_inspector_source_flaws_navigator_and_wr_oracle(self) -> None:
        src_flaws = mcp_server.scan_celeste_source_flaws()
        self.assertGreaterEqual(src_flaws["found"], 3)
        kinds = {f["kind"] for f in src_flaws["flaws"]}
        self.assertIn("wrap_delta_teleport", kinds)
        self.assertIn("directional_hazard_gate", kinds)

        # 1300m (level_index=12) has KEY + CHEST; navigator must solve key_skip cleanly and WR oracle measures timesave + RTA window.
        sess = mcp_server.open_celeste_session(level_index=12)
        sid = sess["session_id"]
        cmap = mcp_server.inspect_celeste_map(sid)
        self.assertEqual(cmap["meters"], 1300)
        obj_types = {o["type"] for o in cmap["objects"]}
        self.assertIn("KEY", obj_types)
        self.assertIn("CHEST", obj_types)

        nav = mcp_server.reach_celeste_target(
            sid,
            goal_kind="next_room",
            forbid_key=True,
            max_frames=220,
            beam_width=48,
        )
        self.assertTrue(nav["reached"], msg=nav["detail"])
        self.assertFalse(nav["final_state"]["has_key"])

        wr = mcp_server.evaluate_wr_candidate(
            sid,
            baseline_finish_frame=180,
            candidate_celeste_inputs=nav["inputs"],
            rta_radius=6,
            verify_runs=3,
        )
        self.assertTrue(wr["goal_reached"])
        self.assertGreater(wr["net_timesave_frames"], 0)
        self.assertGreaterEqual(wr["rta_window_width"], 1)
        self.assertTrue(wr["cold_verified"])

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_nes_v2_static_to_navigator_to_wr_and_ace_oracles(self) -> None:
        stage = ROOT / ".build/bench-roms"
        stage.mkdir(parents=True, exist_ok=True)
        clip_rom = stage / "v2_test_clip.nes"
        clip_mov = stage / "v2_test_clip.txt"
        clip_rom.write_bytes(build_clip_bounds_rom())
        clip_mov.write_text("\n".join(clip_bounds_normal_movie(45)) + "\n", encoding="ascii")

        s1 = mcp_server.open_nes_session(str(clip_rom), str(clip_mov), checkpoint_frame=0, horizon_frames=20)
        sid1 = s1["session_id"]
        try:
            flaws1 = mcp_server.scan_static_flaws(sid1, oracle_filter="WR")
            self.assertGreater(flaws1["flaws_returned"], 0)
            self.assertTrue(any(f["target_ram"] == "0x0011" for f in flaws1["flaws"]))

            xrefs1 = mcp_server.find_code_for_ram(sid1, 0x0011)
            self.assertGreater(xrefs1["matches_count"], 0)

            oam1 = mcp_server.inspect_nes_oam_and_ram(sid1, ram_ranges=[[0x0010, 0x0020]])
            self.assertIn("oam_sprites", oam1)
            self.assertEqual(len(oam1["ram_slices"]), 1)

            nav1 = mcp_server.reach_nes_target(
                sid1,
                goal_kind="ram_value",
                ram_x_addr=0x10,
                target_val=80,
                tolerance=2,
                stage_frames=32,
                chunk_frames=8,
                max_stages=2,
                beam_width=6,
                allowed_buttons="ABR",
            )
            self.assertTrue(nav1["reached"], msg=nav1["detail"])

            bug_rows = [l for l in clip_bounds_bug_movie() if l.startswith("|")]
            wr1 = mcp_server.evaluate_wr_candidate(
                sid1,
                baseline_finish_frame=45,
                candidate_nes_entries=bug_rows,
                goal_ram_addr=0x13,
                goal_ram_value=1,
                rta_radius=4,
                verify_runs=2,
            )
            self.assertTrue(wr1["goal_reached"])
            self.assertGreater(wr1["net_timesave_frames"], 0)
            self.assertTrue(wr1["cold_verified"])
        finally:
            mcp_server.close_nes_session(sid1)
            clip_rom.unlink(missing_ok=True)
            clip_mov.unlink(missing_ok=True)

        # ACE Oracle on slot-dispatch.nes
        slot_rom = stage / "v2_test_slot.nes"
        slot_mov = stage / "v2_test_slot.txt"
        slot_rom.write_bytes(build_slot_dispatch_rom())
        slot_mov.write_text("\n".join(slot_dispatch_normal_movie(30)) + "\n", encoding="ascii")

        s2 = mcp_server.open_nes_session(str(slot_rom), str(slot_mov), checkpoint_frame=0, horizon_frames=20)
        sid2 = s2["session_id"]
        try:
            flaws2 = mcp_server.scan_static_flaws(sid2, oracle_filter="ACE")
            self.assertTrue(any(f["kind"] == "unbounded_indirect_jmp" for f in flaws2["flaws"]))

            ace_rows = [l for l in slot_dispatch_ace_movie() if l.startswith("|")]
            ace_rep = mcp_server.evaluate_ace_candidate(sid2, ace_rows, verify_runs=2)
            self.assertEqual(ace_rep["ace_tier"], "full_ace")
            self.assertIn("0x0027", ace_rep["non_rom_pcs"])
            self.assertTrue(ace_rep["cold_verified"])
        finally:
            mcp_server.close_nes_session(sid2)
            slot_rom.unlink(missing_ok=True)
            slot_mov.unlink(missing_ok=True)

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_wrong_warp_signed_confusion_z3_navigator_and_wr_oracle(self) -> None:
        stage = ROOT / ".build/bench-roms"
        stage.mkdir(parents=True, exist_ok=True)
        ww_rom = stage / "v2_test_ww.nes"
        ww_mov = stage / "v2_test_ww.txt"
        ww_rom.write_bytes(build_wrong_warp_rom())
        ww_mov.write_text("\n".join(wrong_warp_normal_movie(70)) + "\n", encoding="ascii")

        sess = mcp_server.open_nes_session(str(ww_rom), str(ww_mov), checkpoint_frame=0, horizon_frames=20)
        sid = sess["session_id"]
        try:
            flaws = mcp_server.scan_static_flaws(sid, oracle_filter="WR", use_z3=True, max_findings=10)
            sign_flaws = [f for f in flaws["flaws"] if f["kind"] == "signed_unsigned_branch_confusion"]
            self.assertGreater(len(sign_flaws), 0)
            self.assertIsNotNone(sign_flaws[0]["z3_witness"])

            nav = mcp_server.reach_nes_target(
                sid,
                goal_kind="ram_value",
                ram_x_addr=0x10,
                goal_ram_addr=0x13,
                goal_ram_val=1,
                target_val=0,
                tolerance=0,
                stage_frames=24,
                chunk_frames=4,
                max_stages=2,
                beam_width=6,
                allowed_buttons="LR",
            )
            self.assertTrue(nav["reached"], msg=nav["detail"])
            wr = mcp_server.evaluate_wr_candidate(
                sid,
                baseline_finish_frame=63,
                candidate_nes_entries=nav["inputs"],
                goal_ram_addr=0x13,
                goal_ram_value=1,
                rta_radius=6,
                verify_runs=2,
            )
            self.assertTrue(wr["goal_reached"])
            self.assertGreater(wr["net_timesave_frames"], 40)
            self.assertTrue(wr["cold_verified"])
        finally:
            mcp_server.close_nes_session(sid)
            ww_rom.unlink(missing_ok=True)
            ww_mov.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
