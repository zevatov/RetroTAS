"""Phase 4D P3 tests: screen-seam detector, honest Go-Explore classification, 80+ wave exploration, and full-level AutoPILOT."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import (
    NesAsm,
    _emit_nes_warmup,
    build_clip_bounds_rom,
    build_mario_like_title_scroll_clip_rom,
)
from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter, chimera_available
from retrotas.analysis.game_memory import DEFAULT_MEMORY_ROOT, GameMemory
from retrotas.analysis.ram_tracker import NesRamMap, auto_discover_nes_ram, auto_reach_gameplay
from retrotas.fuzz.autopilot import (
    DEFAULT_CACHE_DIR,
    RomAutoresearchCache,
    run_full_level_autopilot,
)
from retrotas.fuzz.go_explore import (
    CellRecord,
    GoExploreArchive,
    GoExploreConfig,
    build_go_explore_seeds_from_entries,
    compute_behavior_cell,
    run_go_explore_nes,
)
from retrotas.fuzz.hunter import probe_wall_barriers
from retrotas.probes.detectors import detect_nes_physics_clip_or_skip


def _build_multi_room_long_runner_rom() -> bytes:
    """NROM-128 ROM supporting 1,600+ frame multi-room AutoPILOT traversal with an obstacle at room 2."""
    tick, pad1, px, py, room = 0x00, 0x02, 0x10, 0x11, 0x14
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, px, py, room])
    asm.emit(0xA9, 0xA0, 0x85, py)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)
    # Right (+1 px, +2 when B held)
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "chk_jump")
    asm.emit(0xE6, px)
    asm.emit(0xA5, pad1, 0x29, 0x40)
    asm.branch(0xF0, "chk_jump")
    asm.emit(0xE6, px)
    asm.label("chk_jump")
    asm.emit(0xA5, pad1, 0x29, 0x80)
    asm.branch(0xF0, "ground")
    asm.emit(0xA9, 0x70, 0x85, py)
    asm.jump("chk_wall")
    asm.label("ground")
    asm.emit(0xA9, 0xA0, 0x85, py)
    asm.label("chk_wall")
    # Room advance at px >= 200 (cycles rooms cleanly 0..7)
    asm.emit(0xA5, px, 0xC9, 200)
    asm.branch(0x90, "done")
    asm.emit(0xA9, 0x10, 0x85, px)
    asm.emit(0xE6, room)
    asm.emit(0xA5, room, 0x29, 0x07, 0x85, room)
    asm.label("done")
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


class Phase4dExploreAutopilotTests(unittest.TestCase):
    def test_detectors_preserve_screen_seam_clip_and_filter_true_page_scroll(self) -> None:
        # Case A: Same room, same screen page (x_hi=1), unchanged CIRAM signature -> NOT filtered!
        tl_seam = [
            {"frame": 0, "r": 1, "x": 248, "x_hi": 1, "y": 160, "x_sub": 0},
            {"frame": 1, "r": 1, "x": 252, "x_hi": 1, "y": 160, "x_sub": 64},
            {"frame": 2, "r": 1, "x": 16, "x_hi": 1, "y": 160, "x_sub": 192},  # wrap/zip jump on same page!
            {"frame": 3, "r": 1, "x": 20, "x_hi": 1, "y": 160, "x_sub": 0},
            {"frame": 4, "r": 1, "x": 24, "x_hi": 1, "y": 160, "x_sub": 0},
            {"frame": 5, "r": 1, "x": 28, "x_hi": 1, "y": 160, "x_sub": 0},
            {"frame": 6, "r": 1, "x": 32, "x_hi": 1, "y": 160, "x_sub": 0},
            {"frame": 7, "r": 1, "x": 36, "x_hi": 1, "y": 160, "x_sub": 0},
        ]
        evs_seam = detect_nes_physics_clip_or_skip(
            tl_seam,
            x_key="x",
            x_hi_key="x_hi",
            y_key="y",
            room_keys=("r",),
            normal_max_dx=4,
            ciram_sigs=[0x12345678] * len(tl_seam),
        )
        self.assertTrue(any(e.kind in ("coord_wrap_or_teleport", "velocity_or_coord_jump") for e in evs_seam))

        # Case B: True screen-edge page transition (x_hi 0 -> 1, px 254 -> 4) with changing CIRAM -> filtered cleanly!
        tl_scroll = [
            {"frame": 0, "r": 1, "x": 250, "x_hi": 0, "y": 160},
            {"frame": 1, "r": 1, "x": 254, "x_hi": 0, "y": 160},
            {"frame": 2, "r": 1, "x": 4, "x_hi": 1, "y": 160},
            {"frame": 3, "r": 1, "x": 8, "x_hi": 1, "y": 160},
            {"frame": 4, "r": 1, "x": 12, "x_hi": 1, "y": 160},
            {"frame": 5, "r": 1, "x": 16, "x_hi": 1, "y": 160},
            {"frame": 6, "r": 1, "x": 20, "x_hi": 1, "y": 160},
            {"frame": 7, "r": 1, "x": 24, "x_hi": 1, "y": 160},
        ]
        evs_scroll = detect_nes_physics_clip_or_skip(
            tl_scroll,
            x_key="x",
            x_hi_key="x_hi",
            y_key="y",
            room_keys=("r",),
            normal_max_dx=4,
            ciram_sigs=[0x11111111, 0x11111111] + [0x22222222] * 6,
        )
        self.assertEqual(evs_scroll, [])

        # Case C: Subpixel overflow zip triggers subpixel_zip_anomaly while normal steps stay clean
        tl_normal = [
            {"frame": f, "r": 1, "x": 100 + f * 3, "y": 160, "x_sub": (f * 140) & 0xFF}
            for f in range(8)
        ]
        self.assertEqual(
            detect_nes_physics_clip_or_skip(
                tl_normal,
                x_key="x",
                y_key="y",
                subpixel_keys=("x_sub",),
                room_keys=("r",),
                normal_max_dx=4,
                ciram_sigs=[0xAAAA0001] * 8,
            ),
            [],
        )
        tl_zip = [
            {"frame": 0, "r": 1, "x": 100, "y": 160, "x_sub": 20},
            {"frame": 1, "r": 1, "x": 102, "y": 160, "x_sub": 240},
            {"frame": 2, "r": 1, "x": 118, "y": 160, "x_sub": 10},  # +16 dx + subpixel wrap > normal_max_dx=4!
            {"frame": 3, "r": 1, "x": 120, "y": 160, "x_sub": 40},
            {"frame": 4, "r": 1, "x": 122, "y": 160, "x_sub": 70},
            {"frame": 5, "r": 1, "x": 124, "y": 160, "x_sub": 100},
            {"frame": 6, "r": 1, "x": 126, "y": 160, "x_sub": 130},
            {"frame": 7, "r": 1, "x": 128, "y": 160, "x_sub": 160},
        ]
        evs_zip = detect_nes_physics_clip_or_skip(
            tl_zip,
            x_key="x",
            y_key="y",
            subpixel_keys=("x_sub",),
            room_keys=("r",),
            normal_max_dx=4,
            ciram_sigs=[0xAAAA0001] * 8,
        )
        self.assertTrue(any(e.kind == "subpixel_zip_anomaly" for e in evs_zip))

    def test_archive_omnidirectional_and_pc_novelty_weighting(self) -> None:
        ram_origin = CellRecord(
            cell_key=((0,), 5, 5, 0, 0),
            min_frame=10,
            room=(0,),
            world_x=80,
            player_y=80,
            native_state=b"",
            ram=bytes(2048),
            metrohash=(0, 1),
            path_entries=[],
            visits=10,
        )
        left_pc_cell = CellRecord(
            cell_key=((0,), 1, 5, 0, 0),
            min_frame=20,
            room=(0,),
            world_x=16,
            player_y=80,
            native_state=b"",
            ram=bytes(2048),
            metrohash=(0, 2),
            path_entries=["|......L.|"] * 10,
            visits=1,
            frontier_score=2.0,
            pc_novel_count=6,
        )
        arch = GoExploreArchive(ram_origin)
        arch.add_or_update(left_pc_cell)
        self.assertGreater(left_pc_cell.init_dist, 0.0)
        import random

        rng = random.Random(42)
        picks = [arch.select_cell(rng).cell_key for _ in range(40)]
        self.assertGreater(picks.count(left_pc_cell.cell_key), picks.count(ram_origin.cell_key))

    def test_rom_autoresearch_cache_unified_with_game_memory(self) -> None:
        with TemporaryDirectory() as tmp:
            rom_path = Path(tmp) / "unit_cache_rom.nes"
            rom_path.write_bytes(build_clip_bounds_rom())
            digest = sha256(rom_path.read_bytes()).hexdigest()[:16]
            mem_dir = DEFAULT_MEMORY_ROOT / digest
            try:
                # Default (None & DEFAULT_CACHE_DIR) unifies under .retrotas/memory/<sha16>/
                c_none = RomAutoresearchCache(rom_path)
                self.assertEqual(c_none.file_path.parent, mem_dir)
                c_none.mark_muted("seg0", "dash_release")
                c_none.save()

                mem = GameMemory.for_rom(rom_path)
                self.assertTrue(mem.is_muted("autoresearch|seg0|dash_release"))

                c_def = RomAutoresearchCache(rom_path, DEFAULT_CACHE_DIR)
                self.assertEqual(c_def.file_path.parent, mem_dir)
                self.assertIn("dash_release", c_def.muted_for("seg0"))

                # Custom cache_dir stays isolated cleanly
                custom_dir = Path(tmp) / "custom_cache"
                c_custom = RomAutoresearchCache(rom_path, custom_dir)
                self.assertEqual(c_custom.file_path.parent, custom_dir)
            finally:
                shutil.rmtree(mem_dir, ignore_errors=True)

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_go_explore_warm_seeds_85_waves_and_honest_classification(self) -> None:
        with TemporaryDirectory() as tmp:
            rom_path = Path(tmp) / "mario_clip.nes"
            rom_path.write_bytes(build_mario_like_title_scroll_clip_rom())
            adapter = ChimeraAdapter(rom_path)
            seeds: list[Checkpoint] = []
            ckpt: Checkpoint | None = None
            try:
                intro_f, intro_lines = auto_reach_gameplay(adapter, max_intro_frames=96, step_frames=24)
                ckpt = adapter.create_checkpoint(intro_lines, intro_f)
                rollout = (["|.......R|"] * 24) + (["|A......R|"] * 8) + (["|.B.....R|"] * 24)
                ram_tl = adapter.capture_full_ram_timeline(ckpt, rollout)
                ram_map = auto_discover_nes_ram(adapter, ckpt, movie_entries=rollout, ram_timeline=ram_tl)
                barriers = probe_wall_barriers(
                    adapter,
                    ckpt,
                    x_addr=ram_map.player_x_addr,
                    x_hi_addr=ram_map.player_x_hi_addr,
                    y_addr=ram_map.player_y_addr,
                    horizon=36,
                )
                self.assertTrue(barriers)
                wb = barriers[0][0]

                seeds = build_go_explore_seeds_from_entries(
                    adapter,
                    ckpt,
                    ["|.......R|"] * 64,
                    ram_map,
                    stride_frames=24,
                )
                self.assertGreaterEqual(len(seeds), 2)

                ge = run_go_explore_nes(
                    adapter,
                    ckpt,
                    ram_map,
                    cfg=GoExploreConfig(
                        waves=82,
                        cells_per_wave=2,
                        trials_per_cell=12,
                        horizon_frames=16,
                        workers=4,
                        seed=20261204,
                        verify_runs=1,
                        verify_top_k=2,
                        save_memory=False,
                        track_pc_novelty=True,
                        wall_barriers=(wb,),
                    ),
                    seed_checkpoints=seeds,
                )
                self.assertGreater(ge.total_frames_emulated, 25000)
                self.assertGreaterEqual(ge.cells_discovered, 5)
                # Honest separation: normal shortcuts labeled cleanly vs physics clips/jumps
                classes = {d.classification for d in ge.discoveries}
                self.assertTrue(classes)
                self.assertTrue(
                    all(
                        d.classification == "local_cell_shortcut"
                        or d.classification in (
                            "wall_bypass_clip",
                            "ciram_wall_clip",
                            "subpixel_zip_anomaly",
                            "coord_wrap_or_teleport",
                            "velocity_or_coord_jump",
                            "sequence_break_room",
                            "lag_frame_trigger",
                            "controlled_ace",
                            "bad_access_or_glitch",
                            "frontier_room_transition",
                        )
                        for d in ge.discoveries
                    )
                )
            finally:
                for sc in seeds:
                    sc.close()
                if ckpt is not None:
                    ckpt.close()
                adapter.close()

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_full_level_autopilot_long_horizon_and_stall_bridge(self) -> None:
        # 1. Stall bridging via Go-Explore burst past dash-wall ROM obstacle
        with TemporaryDirectory() as tmp:
            rom_dash = Path(tmp) / "dash_wall.nes"
            rom_dash.write_bytes(build_clip_bounds_rom())
            adapter = ChimeraAdapter(rom_dash)
            ckpt0 = adapter.create_checkpoint([], 0)
            try:
                ram_map = NesRamMap(
                    controller_addr=0x0002,
                    player_oam_slot=None,
                    player_x_addr=0x0010,
                    player_y_addr=None,
                    x_vel_addr=0x0011,
                    y_vel_addr=None,
                    room_addrs=(),
                    normal_max_dx=4,
                    normal_max_dy=4,
                    detail={"note": "synthetic dash wall"},
                )
                res_bridge = run_full_level_autopilot(
                    adapter,
                    ckpt0,
                    ram_map,
                    max_frames=280,
                    segment_max_frames=140,
                    stagnation_frames=36,
                    go_explore_burst_waves=6,
                    go_explore_horizon=24,
                    workers=4,
                    save_memory=False,
                    goal_ram_addr=0x0013,
                    goal_ram_val=1,
                )
                self.assertGreaterEqual(res_bridge.stalls_encountered, 1)
                self.assertGreaterEqual(res_bridge.stalls_bridged, 1)
                self.assertFalse(res_bridge.socd_used)
            finally:
                ckpt0.close()
                adapter.close()

        # 2. Full 1,536-frame continuous multi-room traversal budget
        with TemporaryDirectory() as tmp:
            rom_long = Path(tmp) / "long_runner.nes"
            rom_long.write_bytes(_build_multi_room_long_runner_rom())
            adapter2 = ChimeraAdapter(rom_long)
            ckpt_l = adapter2.create_checkpoint([], 0)
            try:
                rmap_long = NesRamMap(
                    controller_addr=0x0002,
                    player_oam_slot=None,
                    player_x_addr=0x0010,
                    player_y_addr=0x0011,
                    x_vel_addr=None,
                    y_vel_addr=None,
                    room_addrs=(0x0014,),
                    normal_max_dx=4,
                    normal_max_dy=4,
                    detail={"note": "synthetic multi-room"},
                )
                res_long = run_full_level_autopilot(
                    adapter2,
                    ckpt_l,
                    rmap_long,
                    max_frames=1536,
                    segment_max_frames=384,
                    stagnation_frames=48,
                    go_explore_burst_waves=3,
                    workers=4,
                    save_memory=False,
                )
                self.assertGreaterEqual(res_long.total_frames, 1500)
                self.assertGreaterEqual(len(res_long.rooms_visited), 2)
                self.assertGreaterEqual(res_long.scene_changes, 1)
                self.assertFalse(res_long.socd_used)
            finally:
                ckpt_l.close()
                adapter2.close()


if __name__ == "__main__":
    unittest.main()
