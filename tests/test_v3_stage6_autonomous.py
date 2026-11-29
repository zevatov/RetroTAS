"""Stage 6 autonomous discovery tests (zero-movie title skip, 16-bit scroll RAM, wall-barrier clip hunting)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import build_mario_like_title_scroll_clip_rom
from retrotas.adapters.chimera_client import ChimeraAdapter
from retrotas.analysis.ram_tracker import auto_discover_nes_ram, auto_reach_gameplay
from retrotas.fuzz.hunter import AutonomousHuntConfig, hunt_autonomous_nes, probe_wall_barriers

ROOT = Path(__file__).resolve().parents[1]


class AutonomousMarioLikeTests(unittest.TestCase):
    def test_zero_movie_title_scroll_and_turnaround_clip_pipeline(self) -> None:
        with TemporaryDirectory() as tmp:
            rom_path = Path(tmp) / "mario_like_clip.nes"
            rom_path.write_bytes(build_mario_like_title_scroll_clip_rom())
            adapter = ChimeraAdapter(rom_path)

            # 1. Skip title screen without any movie file
            intro_frame, intro_lines = auto_reach_gameplay(adapter, max_intro_frames=96, step_frames=24)
            self.assertGreater(intro_frame, 2)
            ckpt = adapter.create_checkpoint(intro_lines, intro_frame)
            try:
                self.assertEqual(ckpt.ram[0x0004], 1, "expected Start screen gate ($0004) bypassed")

                # 2. Discover 16-bit scrolling X ($11:$10) & Y ($12) with zero user movie
                rollout = (["|.......R|"] * 24) + (["|A......R|"] * 8) + (["|.B.....R|"] * 24)
                ram_tl = adapter.capture_full_ram_timeline(ckpt, rollout)
                ram_map = auto_discover_nes_ram(adapter, ckpt, movie_entries=rollout, ram_timeline=ram_tl)
                self.assertEqual(ram_map.player_x_addr, 0x0010)
                self.assertEqual(ram_map.player_x_hi_addr, 0x0011)
                self.assertEqual(ram_map.player_y_addr, 0x0012)

                # 3. Verify normal run stalls on pipe at world_x=267 and probe_wall_barriers locates it
                barriers = probe_wall_barriers(
                    adapter,
                    ckpt,
                    x_addr=ram_map.player_x_addr,
                    x_hi_addr=ram_map.player_x_hi_addr,
                    y_addr=ram_map.player_y_addr,
                    horizon=32,
                )
                self.assertTrue(barriers, "expected blocking wall at world_x=267")
                self.assertEqual(barriers[0][0].direction, "R")
                self.assertEqual(barriers[0][0].wall_x, 267)
            finally:
                ckpt.close()

            # 4. Run end-to-end ZERO-MOVIE autonomous hunt and assert 10/10 cold-verified pipe clip
            res = hunt_autonomous_nes(
                adapter,
                cfg=AutonomousHuntConfig(
                    max_intro_frames=96,
                    frontier_waves=2,
                    wave_frames=16,
                    frontier_beam_width=2,
                    wall_clip_trials=32,
                    seam_clip_trials=24,
                    flaw_trials=16,
                    top_flaws_per_wave=1,
                    workers=4,
                    verify_runs=10,
                ),
            )
            self.assertEqual(res["ram_map"]["player_x_hex"], "0x0010")
            self.assertEqual(res["ram_map"]["player_x_hi_hex"], "0x0011")
            self.assertGreater(res["confirmed_discoveries_count"], 0, f"expected autonomous discovery: {res}")
            discs = res["discoveries"]
            self.assertTrue(all(d["cold_verified"] for d in discs))
            clip_kinds = {
                ev["kind"]
                for d in discs
                for ev in d.get("evidence", {}).get("clip_events", [])
            }
            self.assertTrue(
                bool(clip_kinds & {"wall_bypass_clip", "sequence_break_room"}),
                f"expected wall_bypass_clip or sequence_break_room in {clip_kinds}",
            )

    def test_cli_autonomous_flag_without_movie(self) -> None:
        with TemporaryDirectory() as tmp:
            rom_path = Path(tmp) / "mario_cli.nes"
            out_path = Path(tmp) / "auto.json"
            rom_path.write_bytes(build_mario_like_title_scroll_clip_rom())
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "retrotas.cli",
                    "hunt",
                    "--game",
                    str(rom_path),
                    "--autonomous",
                    "--waves",
                    "1",
                    "--trials",
                    "24",
                    "--amplify-trials",
                    "16",
                    "--verify",
                    "5",
                    "--out",
                    str(out_path),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            payload = json.loads(proc.stdout)
            self.assertTrue(out_path.exists())
            self.assertEqual(payload["ram_map"]["player_x_hex"], "0x0010")
            self.assertGreaterEqual(payload["confirmed_discoveries_count"], 1)


if __name__ == "__main__":
    unittest.main()
