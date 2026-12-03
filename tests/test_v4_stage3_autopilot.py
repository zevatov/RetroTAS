"""Stage 3 v4 tests: .fm2 conversion, AutoPILOT run_nes_controller wake events, sandbox, and segmented keep/discard AutoResearch."""

from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import NesAsm, _emit_nes_warmup
from retrotas import mcp_server
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.adapters.fm2 import (
    fm2_to_nes_entries,
    load_nes_movie_lines,
    nes_entries_to_fm2,
)
from retrotas.fuzz.autopilot import (
    AutoresearchConfig,
    ControllerConfig,
    run_autoresearch_segments,
    run_nes_controller,
)
from retrotas.verify.verifier import verify_chimera_cold


def _build_scene_reset_goal_rom() -> bytes:
    """NROM-128 ROM exercising CIRAM scene_change (Start), Left wall stagnation, Select reset, and goal."""
    tick, pad1, mode, px, py, room, goal = 0x00, 0x02, 0x04, 0x10, 0x12, 0x15, 0x16
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, mode, px, py, room, goal])
    asm.emit(0xA2, 0x00, 0xA9, 0xFE)
    asm.label("clr")
    asm.emit(0x9D, 0x00, 0x02, 0xE8)
    asm.branch(0xD0, "clr")
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.emit(0xA9, 0x18, 0x8D, 0x01, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)
    asm.emit(0xA5, mode)
    asm.branch(0xD0, "in_game")

    # Title screen: wait for Start ($10), then write CIRAM banner + palette change & enter gameplay
    asm.emit(0xA5, pad1, 0x29, 0x10)
    asm.branch(0xF0, "hide_oam")
    asm.emit(0xA9, 0x01, 0x85, mode)
    asm.emit(0xA9, 64, 0x85, px)
    asm.emit(0xA9, 120, 0x85, py)
    asm.emit(0xA9, 0x00, 0x85, room, 0x85, goal)
    asm.emit(0xAD, 0x02, 0x20)
    asm.emit(0xA9, 0x3F, 0x8D, 0x06, 0x20)
    asm.emit(0xA9, 0x00, 0x8D, 0x06, 0x20)
    asm.emit(0xA2, 0x08, 0xA9, 0x16)
    asm.label("pal_write")
    asm.emit(0x8D, 0x07, 0x20, 0xCA)
    asm.branch(0xD0, "pal_write")
    asm.emit(0xA9, 0x20, 0x8D, 0x06, 0x20)
    asm.emit(0xA9, 0x00, 0x8D, 0x06, 0x20)
    asm.emit(0xA2, 0x80, 0xA9, 0x33)
    asm.label("nt_write")
    asm.emit(0x8D, 0x07, 0x20, 0xCA)
    asm.branch(0xD0, "nt_write")
    asm.emit(0xA9, 0x00, 0x8D, 0x05, 0x20, 0x8D, 0x05, 0x20)
    asm.jump("sync_oam")

    asm.label("hide_oam")
    asm.emit(0xA9, 0xFE, 0x8D, 0x00, 0x02)
    asm.emit(0xA9, 0x00, 0x8D, 0x03, 0x02)
    asm.jump("dma")

    asm.label("in_game")
    # Select ($20): reset back to title mode with hidden OAM
    asm.emit(0xA5, pad1, 0x29, 0x20)
    asm.branch(0xF0, "chk_r")
    asm.emit(0xA9, 0x00, 0x85, mode, 0x85, room, 0x85, goal)
    asm.emit(0xA9, 64, 0x85, px)
    asm.jump("hide_oam")

    asm.label("chk_r")
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "chk_l")
    asm.emit(0xA5, px, 0x18, 0x69, 0x03, 0xC9, 195)
    asm.branch(0x90, "save_rx")
    asm.emit(0xA9, 195)
    asm.label("save_rx")
    asm.emit(0x85, px)

    asm.label("chk_l")
    asm.emit(0xA5, pad1, 0x29, 0x02)
    asm.branch(0xF0, "chk_prog")
    asm.emit(0xA5, px, 0x38, 0xE9, 0x03, 0xC9, 20)
    asm.branch(0xB0, "save_lx")
    asm.emit(0xA9, 20)
    asm.label("save_lx")
    asm.emit(0x85, px)

    asm.label("chk_prog")
    asm.emit(0xA5, px, 0xC9, 140)
    asm.branch(0x90, "sync_oam")
    asm.emit(0xA9, 0x01, 0x85, room)
    asm.emit(0xA5, px, 0xC9, 190)
    asm.branch(0x90, "sync_oam")
    asm.emit(0xA9, 0x01, 0x85, goal)

    asm.label("sync_oam")
    asm.emit(0xA5, py, 0x8D, 0x00, 0x02)
    asm.emit(0xA9, 0x01, 0x8D, 0x01, 0x02)
    asm.emit(0xA9, 0x00, 0x8D, 0x02, 0x02)
    asm.emit(0xA5, px, 0x8D, 0x03, 0x02)
    asm.label("dma")
    asm.emit(0xA9, 0x02, 0x8D, 0x14, 0x40)
    asm.emit(0x40)
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


def _build_two_room_autoresearch_rom() -> bytes:
    """Two-room platformer: room 0 allows B-sprint speedup (+4 vs +2), room 1 is fixed +4 (no speedup)."""
    tick, pad1, px, py, room = 0x00, 0x02, 0x10, 0x12, 0x15
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, px, py, room])
    asm.emit(0xA2, 0x00, 0xA9, 0xFE)
    asm.label("clr")
    asm.emit(0x9D, 0x00, 0x02, 0xE8)
    asm.branch(0xD0, "clr")
    asm.emit(0xA9, 20, 0x85, px)
    asm.emit(0xA9, 100, 0x85, py)
    asm.emit(0xA9, 0x01, 0x8D, 0x01, 0x02)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.emit(0xA9, 0x18, 0x8D, 0x01, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "sync")

    asm.emit(0xA5, room)
    asm.branch(0xD0, "room_1_speed")  # room != 0 -> fixed +4

    # Room 0: normal +2, with B ($40) -> +4
    asm.emit(0xA2, 0x02)
    asm.emit(0xA5, pad1, 0x29, 0x40)
    asm.branch(0xF0, "move_x")
    asm.emit(0xA2, 0x04)
    asm.jump("move_x")

    asm.label("room_1_speed")
    asm.emit(0xA2, 0x04)

    asm.label("move_x")
    asm.emit(0x8A, 0x18, 0x65, px, 0x85, px)
    asm.emit(0xC9, 100)
    asm.branch(0x90, "sync")
    asm.emit(0xE6, room)
    asm.emit(0xA9, 20, 0x85, px)

    asm.label("sync")
    asm.emit(0xA5, py, 0x8D, 0x00, 0x02)
    asm.emit(0xA5, px, 0x8D, 0x03, 0x02)
    asm.emit(0xA9, 0x02, 0x8D, 0x14, 0x40)
    asm.emit(0x40)
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


class RetroTasV4Stage3AutoPilotTests(unittest.TestCase):
    def test_fm2_conversion_roundtrip_and_socd_sanitization(self) -> None:
        chim_entries = [
            "|........|",
            "|A.......|",
            "|.B......|",
            "|..s.....|",
            "|...S....|",
            "|....U...| ",
            "|.....D..|",
            "|......L.|",
            "|.......R|",
            "|......LR|",  # SOCD conflict L+R
        ]
        chim_entries[5] = "|....U...|"
        fm2_txt, socd_sanitized = nes_entries_to_fm2(chim_entries, rom_name="demo.nes", allow_socd=False)
        self.assertFalse(socd_sanitized)
        fm2_rows = [l for l in fm2_txt.splitlines() if l.startswith("|")]
        self.assertEqual(
            fm2_rows,
            [
                "|0|........|||",
                "|0|.......A|||",
                "|0|......B.|||",
                "|0|.....S..|||",
                "|0|....T...|||",
                "|0|...U....|||",
                "|0|..D.....|||",
                "|0|.L......|||",
                "|0|R.......|||",
                "|0|R.......|||",  # Left stripped by SOCD sanitizer
            ],
        )
        roundtrip = fm2_to_nes_entries(fm2_txt, include_header=False, allow_socd=False)
        self.assertEqual(roundtrip[:9], chim_entries[:9])
        self.assertEqual(roundtrip[9], "|.......R|")

        # Audit allow_socd=True flag accurately records socd_used=True
        _, socd_allowed = nes_entries_to_fm2(["|......LR|"], allow_socd=True)
        self.assertTrue(socd_allowed)

        with TemporaryDirectory() as tmp:
            fp = Path(tmp) / "prefix.fm2"
            fp.write_text(fm2_txt, encoding="utf-8")
            loaded = load_nes_movie_lines(fp)
            self.assertTrue(loaded[0].startswith("LogKey:"))
            self.assertEqual(loaded[1:], roundtrip)

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_controller_sandbox_and_wake_events(self) -> None:
        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            rom_path = tdir / "wake_test.nes"
            rom_path.write_bytes(_build_scene_reset_goal_rom())
            ad = ChimeraAdapter(rom_path)
            hdr = "LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"
            ckpt0 = ad.create_checkpoint([hdr, "|........|"], 2)
            ckpt_game = None
            try:
                # 1. Sandbox must block imports and open()
                with self.assertRaises(ValueError):
                    run_nes_controller(ad, ckpt0, "import os\ndef run(api): pass")
                with self.assertRaises(ValueError):
                    run_nes_controller(ad, ckpt0, "def run(api):\n    open('/etc/passwd')")

                # 2. scene_change wake via CIRAM banner write when Start pressed
                res_scene = run_nes_controller(
                    ad,
                    ckpt0,
                    """
def run(api):
    api.act("none", 4)
    api.act("Start", 2)
    api.act("none", 20)
""",
                    cfg=ControllerConfig(
                        max_frames=60,
                        detect_scene_change=True,
                        scene_ciram_threshold=2,
                        scene_stabilize_frames=1,
                        export_fm2_path=tdir / "scene.fm2",
                    ),
                )
                self.assertEqual(res_scene.wake_reason, "scene_change")
                self.assertLessEqual(res_scene.wake_frame, 12)
                self.assertFalse(res_scene.socd_used)
                self.assertTrue((tdir / "scene.fm2").exists())

                # 3. goal wake in gameplay via closed-loop policy(obs) + L+R SOCD rejected
                ckpt_game = ad.advance_checkpoint(ckpt0, res_scene.chimera_entries)
                res_goal = run_nes_controller(
                    ad,
                    ckpt_game,
                    """
def policy(obs):
    x = obs["ram"][0x10]
    if x < 190:
        return ("L+R", 4)  # SOCD L+R must sanitize to Right and set socd_used=False
    return ("none", 2)
""",
                    cfg=ControllerConfig(
                        max_frames=120,
                        goal_ram_addr=0x16,
                        goal_ram_val=1,
                        progress_addrs=(0x10,),
                        room_addrs=(0x15,),
                        detect_scene_change=False,
                        allow_socd=False,
                        export_fm2_path=tdir / "goal.fm2",
                    ),
                )
                self.assertEqual(res_goal.wake_reason, "goal")
                self.assertFalse(res_goal.socd_used)
                self.assertEqual(res_goal.final_observation["ram"][0x16], 1)

                # 4. stagnation wake when holding Left against wall clamp x=20
                res_stag = run_nes_controller(
                    ad,
                    ckpt_game,
                    """
def run(api):
    for _ in range(10):
        obs = api.observe()
        api.act("L", 8)
""",
                    cfg=ControllerConfig(
                        max_frames=80,
                        progress_addrs=(0x10,),
                        stagnation_frames=16,
                        detect_scene_change=False,
                    ),
                )
                self.assertEqual(res_stag.wake_reason, "stagnation")

                # 5. reset wake when Select wipes OAM & RAM back to title state after movement
                res_reset = run_nes_controller(
                    ad,
                    ckpt_game,
                    """
def run(api):
    api.act("R", 8)
    api.act("Select", 2)
    api.act("none", 10)
""",
                    cfg=ControllerConfig(
                        max_frames=40,
                        progress_addrs=(0x10,),
                        reset_ram_addrs=(0x04,),
                        detect_scene_change=False,
                    ),
                )
                self.assertEqual(res_reset.wake_reason, "reset")
            finally:
                if ckpt_game is not None:
                    ckpt_game.close()
                ckpt0.close()
                ad.close()

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_segmented_autoresearch_keep_discard_and_mcp_tool(self) -> None:
        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            rom_path = tdir / "two_room.nes"
            rom_path.write_bytes(_build_two_room_autoresearch_rom())
            hdr = "LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"
            # Baseline: room 0 slow R-only (40 frames -> px 20..100), room 1 optimal B+R (24 frames -> room 2)
            base_rows = (["|.......R|"] * 40) + (["|.B.....R|"] * 24) + (["|........|"] * 20)
            mov_path = tdir / "base.txt"
            mov_path.write_text("\n".join([hdr] + base_rows) + "\n", encoding="utf-8")

            ad = ChimeraAdapter(rom_path)
            cache_dir = tdir / "cache"
            out_fm2 = tdir / "stitched_wr.fm2"
            res = run_autoresearch_segments(
                ad,
                [hdr] + base_rows,
                cfg=AutoresearchConfig(
                    start_frame=2,
                    max_segments=4,
                    min_timesave=1,
                    min_rta_width=3,
                    allow_socd=False,
                    route_variants=24,
                    workers=2,
                    verify_runs=4,
                    room_addrs=(0x15,),
                    ram_x_addr=0x10,
                    ram_y_addr=0x12,
                    export_fm2_path=out_fm2,
                    cache_dir=cache_dir,
                    use_cache=True,
                ),
            )
            self.assertEqual(res["kept_segments"], 1)
            self.assertGreaterEqual(res["total_timesave_frames"], 8)
            self.assertFalse(res["socd_used"])
            self.assertEqual(res["autoresearch_log"][0]["decision"], "keep")
            self.assertEqual(res["autoresearch_log"][1]["decision"], "discard")
            self.assertTrue(out_fm2.exists())
            self.assertTrue(Path(res["cache_file"]).exists())

            # Stitched movie reaches room 2 in 100% deterministic cold replay
            ver = verify_chimera_cold(ad, res["stitched_movie_lines"], runs=4)
            self.assertTrue(ver.passed, msg=ver.detail)
            assert ver.final_ram is not None
            self.assertGreaterEqual(ver.final_ram[0x15], 2)

            # Verify MCP run_nes_controller + hunt_flaw(autoresearch=True) integration
            # Stage files inside workspace .build/ for sandbox validation
            stage = Path(__file__).resolve().parents[1] / ".build/test-stage3"
            stage.mkdir(parents=True, exist_ok=True)
            s_rom = stage / "stage3_two_room.nes"
            s_mov = stage / "stage3_base.txt"
            s_fm2 = stage / "stage3_ctrl.fm2"
            s_rom.write_bytes(_build_two_room_autoresearch_rom())
            s_mov.write_text("\n".join([hdr] + base_rows) + "\n", encoding="utf-8")
            sess = mcp_server.open_nes_session(str(s_rom), str(s_mov), checkpoint_frame=2, horizon_frames=20)
            sid = sess["session_id"]
            new_sid: str | None = None
            try:
                ctrl_rep = mcp_server.run_nes_controller(
                    sid,
                    """
def run(api):
    while not api.done and api.ram(0x15) < 1:
        api.act("B+R", 4)
""",
                    max_frames=40,
                    goal_rooms=[[1]],
                    room_addrs=[0x15],
                    progress_addrs=[0x10],
                    detect_scene_change=False,
                    export_fm2_path=str(s_fm2),
                    advance_checkpoint=True,
                )
                self.assertEqual(ctrl_rep["wake_reason"], "goal")
                self.assertTrue(s_fm2.exists())
                new_sid = ctrl_rep["new_session_id"]

                hunt_rep = mcp_server.hunt_flaw(
                    sid,
                    playthrough_movie_path=str(s_mov),
                    autoresearch=True,
                    min_timesave=1,
                    min_rta_width=3,
                    fuzz_trials=24,
                    verify_runs=4,
                    ram_x_addr=0x10,
                    ram_y_addr=0x12,
                    room_addrs=[0x15],
                )
                self.assertEqual(hunt_rep["kept_segments"], 1)
                self.assertGreaterEqual(hunt_rep["total_timesave_frames"], 8)
            finally:
                if new_sid is not None:
                    mcp_server.close_nes_session(new_sid)
                mcp_server.close_nes_session(sid)
                for p in (s_rom, s_mov, s_fm2):
                    p.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
