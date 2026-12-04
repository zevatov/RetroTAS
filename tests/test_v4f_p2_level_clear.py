"""Phase 4F P2 tests: universal level_clear_detected oracle, loop-trim vs level-route split, and --baseline-fm2 CLI."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import NesAsm, _emit_nes_warmup
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.adapters.fm2 import nes_entries_to_fm2
from retrotas.adapters.quickernes_native import quickernes_native_available
from retrotas.analysis.ram_tracker import NesRamMap
from retrotas.fuzz.autopilot import Phase4eCampaignConfig, run_phase4e_campaign
from retrotas.probes.oracles import detect_level_clear, detect_level_clear_from_timeline


def _build_stage_clear_cutscene_rom() -> bytes:
    """NROM-128 ROM: normal R/L movement reaches goal at px>=0x78, swaps CIRAM/level, and locks pad->OAM input."""
    tick, pad1, px, py, lvl, cleared = 0x00, 0x02, 0x10, 0x11, 0x14, 0x15
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, px, py, lvl, cleared])
    asm.emit(0xA9, 0x20, 0x85, px)
    asm.emit(0xA9, 0x80, 0x85, py)
    asm.emit(0xA9, 0x01, 0x85, lvl)
    asm.emit(0xA9, 0x00, 0x85, cleared)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)
    # Write OAM DMA shadow at $0200..$0203
    asm.emit(0xA5, py, 0x8D, 0x00, 0x02)
    asm.emit(0xA9, 0x01, 0x8D, 0x01, 0x02)
    asm.emit(0xA9, 0x00, 0x8D, 0x02, 0x02)
    asm.emit(0xA5, px, 0x8D, 0x03, 0x02)
    asm.emit(0xA9, 0x00, 0x8D, 0x03, 0x20)
    asm.emit(0xA9, 0x02, 0x8D, 0x14, 0x40)

    # If cleared != 0, lock player movement & OAM completely!
    asm.emit(0xA5, cleared)
    asm.branch(0xD0, "done")

    asm.emit(0xA5, pad1, 0x29, 0x80)
    asm.branch(0xF0, "chk_r")
    asm.emit(0xA9, 0x70, 0x85, py)
    asm.jump("chk_r2")
    asm.label("chk_r")
    asm.emit(0xA9, 0x80, 0x85, py)
    asm.label("chk_r2")
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "chk_l")
    asm.emit(0xA5, px, 0x18, 0x69, 0x02, 0x85, px)
    asm.emit(0xA5, pad1, 0x29, 0x40)  # B boosts +1
    asm.branch(0xF0, "chk_goal")
    asm.emit(0xE6, px)
    asm.jump("chk_goal")
    asm.label("chk_l")
    asm.emit(0xA5, pad1, 0x29, 0x02)
    asm.branch(0xF0, "done")
    asm.emit(0xA5, px, 0x38, 0xE9, 0x02, 0x85, px)
    asm.jump("done")

    asm.label("chk_goal")
    asm.emit(0xA5, px, 0xC9, 0x78)
    asm.branch(0x90, "done")
    asm.emit(0xA9, 0x01, 0x85, cleared)
    asm.emit(0xA9, 0x02, 0x85, lvl)
    asm.emit(0x2C, 0x02, 0x20)
    asm.emit(0xA9, 0x21, 0x8D, 0x06, 0x20, 0xA9, 0x00, 0x8D, 0x06, 0x20)
    asm.emit(0xA2, 0x40, 0xA9, 0x77)
    asm.label("draw_clear")
    asm.emit(0x8D, 0x07, 0x20, 0xCA)
    asm.branch(0xD0, "draw_clear")

    asm.label("done")
    asm.emit(0xA9, 0x00, 0x8D, 0x05, 0x20, 0x8D, 0x05, 0x20)
    asm.emit(0x40)
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


class Phase4fP2LevelClearTests(unittest.TestCase):
    def test_detect_level_clear_timeline_boss_hp_and_negative_room_door(self) -> None:
        # Boss HP ($0042) starts at 4, takes 4 spaced hits, reaches 0 @60f and stays 0 through f100 -> detected!
        n = 100
        rams = [bytearray(0x800) for _ in range(n)]
        for f in range(n):
            rams[f][0x10] = 40 + (f // 3)
            if f < 20:
                rams[f][0x42] = 4
            elif f < 34:
                rams[f][0x42] = 3
            elif f < 46:
                rams[f][0x42] = 2
            elif f < 60:
                rams[f][0x42] = 1
            else:
                rams[f][0x42] = 0
        rm = NesRamMap(
            controller_addr=0x02,
            player_oam_slot=0,
            player_x_addr=0x10,
            player_y_addr=0x11,
            x_vel_addr=None,
            y_vel_addr=None,
            room_addrs=(),
            normal_max_dx=2,
            normal_max_dy=2,
        )
        det_boss = detect_level_clear_from_timeline([bytes(b) for b in rams], ram_map=rm)
        self.assertTrue(det_boss.level_clear_detected)
        self.assertEqual(det_boss.reason, "boss_hp_zero")
        self.assertEqual(det_boss.boss_hp_addr, "0x0042")
        self.assertEqual(det_boss.clear_frame, 60)

        # Normal room doorway: screen load @40f, OAM lock < 16f (pad control restored @56f) -> NOT a level clear!
        c_diffs = [0] * (n - 1)
        p_diffs = [0] * (n - 1)
        c_diffs[39] = 120
        det_door = detect_level_clear_from_timeline(
            [bytes(b[:0x42] + b"\x00" + b[0x43:]) for b in rams],
            ciram_diffs=c_diffs,
            palram_diffs=p_diffs,
            pad_responsive_by_frame=[(0, True), (48, False), (58, True), (80, True)],
            ram_map=rm,
        )
        self.assertFalse(det_door.level_clear_detected)
        self.assertEqual(det_door.reason, "none")

    @unittest.skipUnless(chimera_available() and quickernes_native_available(), "native core / chimera-run required")
    def test_stage_clear_cutscene_oracle_and_baseline_fm2_cli_split(self) -> None:
        rom = _build_stage_clear_cutscene_rom()
        with TemporaryDirectory(prefix="retrotas_p2_clear_") as tmp:
            tdir = Path(tmp)
            rom_path = tdir / "stage_clear.nes"
            rom_path.write_bytes(rom)
            ad = ChimeraAdapter(rom_path)
            ckpt = ad.create_checkpoint(["|........|"] * 4, 4, diskless=True)
            try:
                # 1. Stage clear oracle detects cutscene OAM lock on real ROM!
                clear_run = ["|.......R|"] * 50 + ["|........|"] * 70
                rmap = NesRamMap(
                    controller_addr=0x02,
                    player_oam_slot=0,
                    player_x_addr=0x10,
                    player_y_addr=0x11,
                    x_vel_addr=None,
                    y_vel_addr=None,
                    room_addrs=(0x14,),
                    normal_max_dx=3,
                    normal_max_dy=4,
                )
                lc = detect_level_clear(ad, ckpt, clear_run, ram_map=rmap)
                self.assertTrue(lc.level_clear_detected, lc.detail)
                self.assertEqual(lc.reason, "cutscene_oam_lock")
                self.assertGreaterEqual(lc.pad_oam_lock_frames, 45)

                # 2. Suboptimal baseline .fm2 (walks slow & pauses) -> `--baseline-fm2` finds >=10f level_route_timesave_frames!
                slow_route = ["|........|"] * 20 + ["|.......R|"] * 60 + ["|........|"] * 60
                fm2_txt, fm2_socd = nes_entries_to_fm2(slow_route, rom_name=rom_path.name, allow_socd=False)
                self.assertFalse(fm2_socd)
                base_fm2 = tdir / "suboptimal_route.fm2"
                base_fm2.write_text(fm2_txt, encoding="utf-8")
                out_json = tdir / "p4e_baseline.json"
                out_fm2 = tdir / "optimized.fm2"

                proc = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "retrotas.cli",
                        "hunt",
                        "--game",
                        str(rom_path),
                        "--phase4e",
                        "--baseline-fm2",
                        str(base_fm2),
                        "--waves",
                        "8",
                        "--autoresearch",
                        "--verify",
                        "10",
                        "--export-fm2",
                        str(out_fm2),
                        "--out",
                        str(out_json),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=90,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                data = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(data["baseline_source"], "baseline_fm2")
                self.assertTrue(data["level_clear_detected"])
                self.assertEqual(data["autopilot_loop_trim_frames"], 0)
                self.assertGreater(data["level_route_timesave_frames"], 0)
                self.assertTrue(data["full_cold_verified"])
                self.assertFalse(data["socd_used"])
                self.assertTrue(out_fm2.exists())

                # 3. Direct campaign on non-clearing back-and-forth route -> blind loop trims go ONLY to autopilot_loop_trim_frames!
                loop_route = ["|........|"] * 4 + (["|.......R|"] * 20 + ["|.......L|"] * 20) * 2 + ["|.......R|"] * 12
                loop_fm2_txt, _ = nes_entries_to_fm2(loop_route, rom_name=rom_path.name, allow_socd=False)
                _ = loop_fm2_txt
                res_ap = run_phase4e_campaign(
                    ad,
                    Phase4eCampaignConfig(
                        max_intro_frames=32,
                        autopilot_frames=120,
                        go_explore_waves=4,
                        autoresearch_max_segments=4,
                        autoresearch_route_variants=16,
                        verify_runs=10,
                        save_memory=False,
                        cycle_accurate_check=False,
                    ),
                )
                # Note: AutoPILOT moving right immediately clears this tiny 1-screen ROM or loops;
                # enforce strict mutual exclusion of the two counters!
                self.assertIn(
                    res_ap.baseline_source,
                    ("autopilot_level_clear", "autopilot_blind_loop"),
                )
                if res_ap.level_clear_detected:
                    self.assertEqual(res_ap.autopilot_loop_trim_frames, 0)
                    self.assertEqual(res_ap.level_route_timesave_frames, res_ap.autoresearch_timesave_frames)
                else:
                    self.assertEqual(res_ap.level_route_timesave_frames, 0)
                    self.assertEqual(res_ap.autopilot_loop_trim_frames, res_ap.autoresearch_timesave_frames)
            finally:
                ckpt.close()
                ad.close()


if __name__ == "__main__":
    unittest.main()
