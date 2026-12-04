"""Phase 4F P5 tests: MCP 34 tools (`run_campaign_nes`, `verify_with_mesen2`) and visual `--report-dir` generator."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from typing import Any, cast
import unittest

from benchmarks.nes_glitch_roms import LOG_KEY, build_clip_bounds_rom, build_subpixel_zip_rom, clip_bounds_bug_movie
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.adapters.fm2 import nes_entries_to_fm2
from retrotas.mcp_server import mcp as retrotas_mcp, run_campaign_nes, verify_with_mesen2
from retrotas.verify.mesen_cross_check import mesen_available
from retrotas.verify.report import tga_to_png, write_speedrunner_report

ROOT = Path(__file__).resolve().parents[1]


class Phase4fP5McpAndReportTests(unittest.TestCase):
    def test_tga_to_png_pure_python_and_34_mcp_tools(self) -> None:
        # 1. Verify 34 registered MCP tools cleanly via FastMCP + validate pure-Python TGA->PNG
        with TemporaryDirectory() as tmp:
            tga = Path(tmp) / "test.tga"
            png = Path(tmp) / "test.png"
            # Minimal valid 2x2 32-bpp BGRA TGA (header + 4 BGRA pixels)
            hdr = struct.pack("<BBBHHBHHHHBB", 0, 0, 2, 0, 0, 0, 0, 0, 2, 2, 32, 8)
            pix = bytes([10, 20, 30, 255] * 4)
            tga.write_bytes(hdr + pix)
            tga_to_png(tga, png)
            raw = png.read_bytes()
            self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"))
            w, h = struct.unpack(">II", raw[16:24])
            self.assertEqual((w, h), (2, 2))
            self.assertIn(b"IEND", raw)

        # Confirm MCP registry exposes exactly 34 tools including the 2 new P5 tools
        registered = getattr(retrotas_mcp, "_tool_manager", None)
        if registered is not None and hasattr(registered, "_tools"):
            names = set(registered._tools.keys())
            self.assertEqual(len(names), 34)
            self.assertIn("run_campaign_nes", names)
            self.assertIn("verify_with_mesen2", names)

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_cli_hunt_report_dir_generates_png_frames_markdown_and_fm2(self) -> None:
        with TemporaryDirectory(prefix="retrotas_p5_cli_") as tmp:
            tdir = Path(tmp)
            rom_p = tdir / "subpixel_zip.nes"
            rom_p.write_bytes(build_subpixel_zip_rom())
            rep_dir = tdir / "report_out"
            out_json = tdir / "campaign.json"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "retrotas.cli",
                    "hunt",
                    "--game",
                    str(rom_p),
                    "--phase4e",
                    "--autopilot-frames",
                    "120",
                    "--waves",
                    "4",
                    "--trials",
                    "10",
                    "--max-segments",
                    "2",
                    "--min-rta-width",
                    "2",
                    "--workers",
                    "2",
                    "--verify",
                    "2",
                    "--report-dir",
                    str(rep_dir),
                    "--out",
                    str(out_json),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data.get("report_path"), "report.md")
            self.assertFalse(bool(data.get("socd_used", False)))

            rep_md = rep_dir / "report.md"
            self.assertTrue(rep_md.exists())
            md_txt = rep_md.read_text(encoding="utf-8")
            self.assertIn("autopilot_loop_trim_frames", md_txt)
            self.assertIn("level_route_timesave_frames", md_txt)
            self.assertIn("before.png", md_txt)
            self.assertIn("trigger.png", md_txt)
            self.assertIn("after.png", md_txt)
            self.assertIn("subpixel_zip_route.fm2", md_txt)
            self.assertNotIn("/" + "Users/", md_txt)

            for fname in ("before.png", "trigger.png", "after.png", "subpixel_zip_route.fm2", "summary.json"):
                fp = rep_dir / fname
                self.assertTrue(fp.exists(), f"missing report artifact: {fp}")
                if fname.endswith(".png"):
                    png_raw = fp.read_bytes()
                    self.assertTrue(png_raw.startswith(b"\x89PNG\r\n\x1a\n"))
                    w, h = struct.unpack(">II", png_raw[16:24])
                    self.assertEqual((w, h), (256, 240))

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_mcp_run_campaign_nes_and_verify_with_mesen2(self) -> None:
        # Stage inside ROOT/.build to satisfy _resolve_workspace_or_allowed sandbox
        stage_base = ROOT / ".build"
        stage_base.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(prefix="p5_mcp_", dir=stage_base) as tmp:
            tdir = Path(tmp)
            rom_sub = tdir / "clip_campaign.nes"
            rom_sub.write_bytes(build_clip_bounds_rom())
            rep_dir = tdir / "mcp_report"

            # Direct MCP tool call: verify_with_mesen2 on clip_bounds_bug_movie
            clip_fm2_p = tdir / "clip.fm2"
            clip_rows = [l for l in clip_bounds_bug_movie() if l.startswith("|")]
            fm2_txt, _ = nes_entries_to_fm2(clip_rows, rom_name=rom_sub.name, allow_socd=False)
            clip_fm2_p.write_text(fm2_txt, encoding="utf-8")
            vres = verify_with_mesen2(
                rom_path=str(rom_sub),
                movie_path=str(clip_fm2_p),
                check_addrs=[0x00, 0x02, 0x10, 0x11, 0x13, 0x14, 0x15],
                compare_chimera=True,
                allow_socd=False,
            )
            self.assertEqual(vres["available"], mesen_available())
            if mesen_available():
                self.assertTrue(vres["passed"], vres)
                self.assertTrue(vres["active_addrs_match"], vres)
            else:
                self.assertEqual(vres["detail"], "mesen2_not_installed")

            # Direct MCP tool call: run_campaign_nes with report_dir
            cres = run_campaign_nes(
                rom_path=str(rom_sub),
                max_intro_frames=20,
                autopilot_frames=80,
                segment_max_frames=60,
                go_explore_waves=3,
                go_explore_cells_per_wave=2,
                go_explore_trials_per_cell=6,
                go_explore_horizon=12,
                autoresearch_max_segments=1,
                autoresearch_route_variants=4,
                min_rta_width=2,
                workers=2,
                verify_runs=2,
                allow_socd=False,
                report_dir=str(rep_dir),
                cycle_accurate_check=False,
            )
            self.assertEqual(cres.get("report_path"), "report.md")
            self.assertFalse(bool(cres.get("socd_used", False)))
            self.assertTrue((rep_dir / "report.md").exists())
            self.assertTrue((rep_dir / "trigger.png").exists())

        # Also validate direct write_speedrunner_report API signature cleanly
        with TemporaryDirectory() as tmp2:
            t2 = Path(tmp2)
            r2 = t2 / "dummy.nes"
            r2.write_bytes(build_clip_bounds_rom())
            ad2 = ChimeraAdapter(r2)
            try:
                out_md = write_speedrunner_report(
                    ad2,
                    cast(dict[str, Any], {"intro_frames": 4, "socd_used": False}),
                    t2 / "rep2",
                    fallback_movie_lines=[LOG_KEY] + ["|........|"] * 6,
                )
                self.assertTrue(out_md.exists())
                self.assertTrue((t2 / "rep2" / "before.png").exists())
            finally:
                ad2.close()
