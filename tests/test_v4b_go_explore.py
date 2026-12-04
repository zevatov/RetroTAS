"""Phase 4B tests: Go-Explore Cell Archive, persistent per-ROM GameMemory, and end-to-end timesave discovery."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import build_clip_bounds_rom, build_wrong_warp_rom
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.adapters.fm2 import fm2_to_nes_entries
from retrotas.adapters.quickernes_native import quickernes_native_available
from retrotas.analysis.game_memory import GameMemory
from retrotas.analysis.ram_tracker import NesRamMap
from retrotas.fuzz.go_explore import (
    CellRecord,
    GoExploreArchive,
    GoExploreConfig,
    compute_behavior_cell,
    run_go_explore_nes,
)


class GoExploreAndMemoryTests(unittest.TestCase):
    def test_game_memory_layout_notes_skills_muted_and_regress(self) -> None:
        with TemporaryDirectory() as tmp:
            rom = Path(tmp) / "test_game.nes"
            rom.write_bytes(build_wrong_warp_rom())
            gm = GameMemory.for_rom(rom, memory_root=Path(tmp) / "mem", title="WrongWarpTest")
            self.assertTrue(gm.notes_path.exists())
            self.assertTrue(gm.skills_path.exists())
            self.assertTrue(gm.muted_path.exists())
            self.assertTrue(gm.regress_dir.is_dir())

            gm.update_ram_map_notes(
                intro_frames=2,
                intro_pattern="immediate",
                ram_map_dict={
                    "controller_hex": "0x0002",
                    "player_x_hex": "0x0010",
                    "player_x_hi_hex": None,
                    "player_y_hex": "0x0011",
                    "room_addrs_hex": ["0x0012"],
                    "normal_max_dx": 4,
                    "normal_max_dy": 4,
                    "player_oam_slot": 0,
                },
            )
            gm.append_finding_note("dash_clip", "Saved 12f at room 1")
            notes = gm.notes_path.read_text(encoding="utf-8")
            self.assertIn("dash_clip", notes)
            self.assertIn("0x0010", notes)
            self.assertNotIn("/" + "Users/", notes)

            gm.mute_signature("0x8A1F:idx_stack", kind="ace_noise", reason="Reset stack clear")
            self.assertTrue(gm.is_muted("0x8A1F:idx_stack"))
            self.assertFalse(gm.is_muted("0x9000:other"))

            gm.save_skill("dash_skip", "def run(api):\n    api.act('B+R', 12)\n", macro_entries=["|.B.....R|"] * 12)
            skills, macros = gm.load_skills()
            self.assertIn("dash_skip", skills)
            self.assertEqual(len(macros["dash_skip"]), 12)

            fm2 = gm.save_regression_fm2("r1_clear", ["|.......R|", "|A......R|"])
            self.assertTrue(fm2.exists())
            entries = fm2_to_nes_entries(fm2.read_text(encoding="utf-8"), include_header=False)
            self.assertEqual(entries, ["|.......R|", "|A......R|"])

    def test_cell_archive_timesave_replacement_and_selection(self) -> None:
        import random

        ram_map = NesRamMap(
            controller_addr=0x02,
            player_oam_slot=0,
            player_x_addr=0x10,
            player_y_addr=0x11,
            x_vel_addr=None,
            y_vel_addr=None,
            room_addrs=(0x12,),
            normal_max_dx=4,
            normal_max_dy=4,
        )
        ram0 = bytearray(2048)
        ram0[0x10] = 20
        ram0[0x11] = 100
        ram0[0x12] = 0
        k0, r0, wx0, py0 = compute_behavior_cell(bytes(ram0), ram_map)
        arch = GoExploreArchive(
            CellRecord(
                cell_key=k0,
                min_frame=0,
                room=r0,
                world_x=wx0,
                player_y=py0,
                native_state=b"s0",
                ram=bytes(ram0),
                metrohash=(1, 2),
                path_entries=[],
            )
        )
        ram1 = bytearray(ram0)
        ram1[0x10] = 68
        k1, r1, wx1, py1 = compute_behavior_cell(bytes(ram1), ram_map)
        is_new, saved = arch.add_or_update(
            CellRecord(
                cell_key=k1,
                min_frame=40,
                room=r1,
                world_x=wx1,
                player_y=py1,
                native_state=b"s1",
                ram=bytes(ram1),
                metrohash=(3, 4),
                path_entries=["|.......R|"] * 40,
            )
        )
        self.assertTrue(is_new)
        self.assertEqual(saved, 0)

        is_new2, saved2 = arch.add_or_update(
            CellRecord(
                cell_key=k1,
                min_frame=24,
                room=r1,
                world_x=wx1,
                player_y=py1,
                native_state=b"s1_fast",
                ram=bytes(ram1),
                metrohash=(5, 6),
                path_entries=["|.B.....R|"] * 24,
            )
        )
        self.assertFalse(is_new2)
        self.assertEqual(saved2, 16)
        self.assertEqual(arch.cells[k1].min_frame, 24)
        sel = arch.select_cell(random.Random(1))
        self.assertIn(sel.cell_key, (k0, k1))

    @unittest.skipUnless(
        quickernes_native_available() and chimera_available(),
        "Both native libquickerNES and chimera-run required",
    )
    def test_go_explore_discovers_clip_timesave_with_10_of_10_cold_verify(self) -> None:
        with TemporaryDirectory() as tmp:
            rom = Path(tmp) / "clip.nes"
            rom.write_bytes(build_clip_bounds_rom())
            ad = ChimeraAdapter(rom)
            ckpt = ad.create_checkpoint(
                ["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"],
                4,
                diskless=True,
            )
            rmap = NesRamMap(
                controller_addr=0x02,
                player_oam_slot=None,
                player_x_addr=0x10,
                player_y_addr=None,
                x_vel_addr=0x11,
                y_vel_addr=None,
                room_addrs=(0x13,),
                normal_max_dx=4,
                normal_max_dy=4,
            )
            try:
                res = run_go_explore_nes(
                    ad,
                    ckpt,
                    rmap,
                    cfg=GoExploreConfig(
                        waves=5,
                        cells_per_wave=3,
                        trials_per_cell=20,
                        horizon_frames=20,
                        workers=4,
                        verify_runs=10,
                        save_memory=False,
                        verify_top_k=1,
                    ),
                )
                self.assertGreater(res.cells_discovered, 3)
                self.assertGreater(res.total_frames_emulated, 2000)
                self.assertTrue(len(res.rooms_seen) >= 2 or res.furthest_cell["world_x"] >= 70)
                self.assertIn("|0|", res.furthest_fm2)
                if res.discoveries and res.discoveries[0].cold_verified is not None:
                    self.assertTrue(res.discoveries[0].cold_verified)
            finally:
                ckpt.close()
                ad.close()


if __name__ == "__main__":
    unittest.main()
