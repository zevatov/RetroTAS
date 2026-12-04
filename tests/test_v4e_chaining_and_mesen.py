"""Phase 4E tests: Smart AutoPILOT anti-oscillation, spatial waypoint AutoResearch, target_pcs Concolic v2, Mesen2 verifier, and closed-loop campaign."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import (
    build_clip_bounds_rom,
    build_dpcm_hazard_rom,
    build_jmp_indirect_page_wrap_rom,
    build_lag_pause_bypass_rom,
    build_subpixel_zip_rom,
)
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.analysis.concolic_z3 import solve_concolic_branch_flip
from retrotas.analysis.disasm6502 import disassemble_all_banks
from retrotas.analysis.ram_tracker import NesRamMap, segment_nes_movie_waypoints
from retrotas.analysis.static_flaws import scan_static_flaws
from retrotas.fuzz.autopilot import (
    AutoresearchConfig,
    ControllerApi,
    ControllerConfig,
    Phase4eCampaignConfig,
    build_universal_explorer_code,
    run_autoresearch_segments,
    run_nes_controller,
    run_phase4e_campaign,
)
from retrotas.verify.mesen_cross_check import mesen_available, verify_nes_with_mesen2
from retrotas.verify.verifier import verify_chimera_cold

HAS_Z3 = importlib.util.find_spec("z3") is not None


class Phase4eChainingAndMesenTests(unittest.TestCase):
    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_stagnation_ignores_oam_flicker_and_explorer_stops_oscillation(self) -> None:
        with TemporaryDirectory() as tmp:
            rom = Path(tmp) / "clip.nes"
            rom.write_bytes(build_clip_bounds_rom())
            ad = ChimeraAdapter(rom)
            ckpt = ad.create_checkpoint(
                ["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"],
                4,
                diskless=True,
            )
            api: ControllerApi | None = None
            try:
                api = ControllerApi(
                    ad,
                    ckpt,
                    ControllerConfig(
                        progress_addrs=(0x10,),
                        detect_scene_change=False,
                        stagnation_frames=32,
                        max_frames=120,
                    ),
                )
                row_a = {"prog_0010": 63, "oam0": (64 << 24) | 80, "oam1": 0x11223344}
                row_b = {"prog_0010": 63, "oam0": (64 << 24) | 80, "oam1": 0x55667788}
                self.assertEqual(api._stagnation_signature(row_a), api._stagnation_signature(row_b))

                # On clip-bounds wall (x=63), anti-oscillation explorer code must hand off early rather than spin forever
                rmap = NesRamMap(
                    controller_addr=0x02,
                    player_oam_slot=None,
                    player_x_addr=0x10,
                    player_y_addr=None,
                    x_vel_addr=0x11,
                    y_vel_addr=None,
                    room_addrs=(),
                    normal_max_dx=4,
                    normal_max_dy=4,
                )
                code = build_universal_explorer_code(rmap, cycle_frames=18, max_steps=40)
                res = run_nes_controller(
                    ad,
                    ckpt,
                    code,
                    cfg=ControllerConfig(
                        max_frames=600,
                        progress_addrs=(0x10,),
                        stagnation_frames=72,
                        detect_scene_change=False,
                    ),
                    ram_map=rmap,
                )
                self.assertIn(res.wake_reason, ("handoff", "stagnation"))
                self.assertLess(res.wake_frame, 580)
            finally:
                if api is not None:
                    api.close()
                ckpt.close()
                ad.close()

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_waypoint_segmentation_and_autoresearch_on_scrolling_rom(self) -> None:
        with TemporaryDirectory() as tmp:
            rom = Path(tmp) / "scroll.nes"
            rom.write_bytes(build_clip_bounds_rom())
            ad = ChimeraAdapter(rom)
            hdr = "LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"
            # Deliberately waste 12 idle frames at start before walking to wall x=63 (43px gain, no room transitions!)
            slow_rows = (["|........|"] * 12) + (["|.......R|"] * 20)
            try:
                ckpt0 = ad.create_checkpoint([hdr] + slow_rows, 0, diskless=True)
                try:
                    tl = ad.capture_full_ram_timeline(ckpt0, slow_rows)
                    rmap = NesRamMap(
                        controller_addr=0x02,
                        player_oam_slot=None,
                        player_x_addr=0x10,
                        player_y_addr=None,
                        x_vel_addr=0x11,
                        y_vel_addr=None,
                        room_addrs=(),
                        normal_max_dx=4,
                        normal_max_dy=4,
                    )
                    wps = segment_nes_movie_waypoints(tl, rmap, min_duration=10, step_px=36, min_progress_px=24)
                    self.assertGreaterEqual(len(wps), 1)
                finally:
                    ckpt0.close()

                ar = run_autoresearch_segments(
                    ad,
                    [hdr] + slow_rows,
                    cfg=AutoresearchConfig(
                        start_frame=0,
                        max_segments=4,
                        min_timesave=4,
                        min_rta_width=3,
                        allow_socd=False,
                        route_variants=24,
                        workers=2,
                        verify_runs=4,
                        ram_x_addr=0x10,
                        optimize_waypoints=True,
                        use_cache=False,
                    ),
                )
                self.assertGreaterEqual(ar["kept_segments"], 1)
                self.assertGreaterEqual(ar["total_timesave_frames"], 6)
                self.assertFalse(ar["socd_used"])
                vc = verify_chimera_cold(ad, ar["stitched_movie_lines"], runs=4)
                self.assertTrue(vc.passed, msg=vc.detail)
                assert vc.final_ram is not None
                self.assertGreaterEqual(vc.final_ram[0x10], 56)
            finally:
                ad.close()

    @unittest.skipUnless(chimera_available() and HAS_Z3, "Chimera runner/core and z3-solver required")
    def test_concolic_target_pcs_solves_jmp_indirect_page_wrap_10x(self) -> None:
        with TemporaryDirectory() as tmp:
            rom = Path(tmp) / "jmp_wrap.nes"
            rom_bytes = build_jmp_indirect_page_wrap_rom()
            rom.write_bytes(rom_bytes)
            banks = disassemble_all_banks(rom_bytes[16:], mapper_id=0, ines_header=rom_bytes[:16])
            flaws = scan_static_flaws(banks, oracle_filter="all", filter_noise=True, use_z3=False)
            wrap_flaws = [f for f in flaws if f.kind == "jmp_indirect_page_wrap"]
            self.assertGreaterEqual(len(wrap_flaws), 1)

            ad = ChimeraAdapter(rom)
            ckpt = ad.create_checkpoint(
                ["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"],
                3,
                diskless=True,
            )
            try:
                res = solve_concolic_branch_flip(
                    ad,
                    ckpt,
                    seed_entries=["|........|", "|........|"],
                    target_pcs=[wrap_flaws[0].pc],
                    controller_addr=0x02,
                    allow_socd=False,
                    verify_runs=10,
                    max_candidates=6,
                )
                self.assertTrue(res.solved, msg=str(res.notes))
                self.assertTrue(res.cold_verified)
                self.assertFalse(res.socd_used)
                vc = verify_chimera_cold(ad, ckpt.movie_prefix + res.candidate_entries, runs=4)
                self.assertTrue(vc.passed)
                assert vc.final_ram is not None
                self.assertEqual(vc.final_ram[0x15], 0x5A)
            finally:
                ckpt.close()
                ad.close()

    def test_mesen2_cross_check_unavailable_and_cli_runner(self) -> None:
        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            rom = tdir / "dummy.nes"
            rom.write_bytes(build_dpcm_hazard_rom())

            # 1. Honest reporting when Mesen2 is missing
            self.assertFalse(mesen_available(override_bin=tdir / "missing_mesen2"))
            miss = verify_nes_with_mesen2(rom, ["|........|"], mesen_bin=tdir / "missing_mesen2")
            self.assertFalse(miss.available)
            self.assertFalse(miss.executed)
            self.assertIsNone(miss.passed)
            self.assertEqual(miss.detail, "mesen2_not_installed")

            # 2. Static DPCM hazard retains honest requires_cycle_accurate_emu=True
            banks = disassemble_all_banks(rom.read_bytes()[16:], mapper_id=0, ines_header=rom.read_bytes()[:16])
            dpcm_flaws = [f for f in scan_static_flaws(banks, filter_noise=True) if f.kind == "dpcm_controller_glitch"]
            self.assertGreaterEqual(len(dpcm_flaws), 1)
            self.assertTrue(all(f.requires_cycle_accurate_emu for f in dpcm_flaws))

            # 3. Executable CLI runner verifying real Mesen2 --testRunner [switches] [lua] [rom] protocol
            mock_bin = tdir / "mock_mesen2.py"
            mock_bin.write_text(
                "#!/usr/bin/env python3\n"
                "from pathlib import Path\n"
                "import re, sys\n"
                "args = sys.argv[1:]\n"
                "assert args[0] == '--testRunner', args\n"
                "lua_p = Path([a for a in args if a.endswith('.lua')][0])\n"
                "rom_p = Path([a for a in args if not a.startswith('--') and not a.endswith('.lua')][0])\n"
                "assert rom_p.exists()\n"
                "lua = lua_p.read_text(encoding='utf-8')\n"
                "assert 'emu.setInput' in lua and 'emu.stop(0)' in lua\n"
                "m = re.search(r'io\\.open\\(\"([^\"]+)\"', lua)\n"
                "assert m, lua\n"
                "out = Path(m.group(1))\n"
                "out.write_bytes(bytes([0x5A]) * 2048)\n",
                encoding="utf-8",
            )
            os.chmod(mock_bin, os.stat(mock_bin).st_mode | stat.S_IXUSR)

            good_ram = bytes([0x5A]) * 2048
            ok_res = verify_nes_with_mesen2(rom, ["|.......R|", "|A......R|"], expected_ram=good_ram, mesen_bin=mock_bin)
            self.assertTrue(ok_res.available)
            self.assertTrue(ok_res.executed)
            self.assertTrue(ok_res.passed)
            self.assertTrue(ok_res.ram_match)

            bad_res = verify_nes_with_mesen2(rom, ["|.......R|"], expected_ram=bytes(2048), mesen_bin=mock_bin)
            self.assertFalse(bad_res.passed)
            self.assertFalse(bad_res.ram_match)
            self.assertIn("ram_mismatch", bad_res.detail)

            socd_rej = verify_nes_with_mesen2(rom, ["|......LR|"], allow_socd=False, mesen_bin=mock_bin)
            self.assertFalse(socd_rej.executed)
            self.assertFalse(socd_rej.passed)
            self.assertEqual(socd_rej.detail, "socd_rejected_before_mesen2_run")

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_phase4e_closed_loop_campaign_subpixel_zip_and_pause_bypass(self) -> None:
        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            rom_sub = tdir / "subpixel_zip.nes"
            rom_sub.write_bytes(build_subpixel_zip_rom())
            out_fm2 = tdir / "subpixel_campaign.fm2"
            ad = ChimeraAdapter(rom_sub)
            try:
                res = run_phase4e_campaign(
                    ad,
                    cfg=Phase4eCampaignConfig(
                        max_intro_frames=120,
                        autopilot_frames=180,
                        segment_max_frames=120,
                        go_explore_waves=8,
                        go_explore_cells_per_wave=3,
                        go_explore_trials_per_cell=16,
                        go_explore_horizon=20,
                        autoresearch_max_segments=4,
                        autoresearch_route_variants=20,
                        min_rta_width=2,
                        workers=4,
                        verify_runs=4,
                        allow_socd=False,
                        save_memory=False,
                        export_fm2_path=out_fm2,
                        cycle_accurate_check=True,
                    ),
                )
                self.assertFalse(res.intro_fallback)
                self.assertGreater(res.go_explore_cells, 2)
                self.assertGreater(res.go_explore_frames_emulated, 1000)
                self.assertTrue(res.full_cold_verified)
                self.assertFalse(res.socd_used)
                self.assertTrue(out_fm2.exists())
                self.assertEqual(res.cycle_accurate_check["available"], mesen_available())
            finally:
                ad.close()


if __name__ == "__main__":
    unittest.main()
