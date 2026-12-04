"""Phase 4F P0 tests: HUD-masked CIRAM diff/sig filtering, prev_hi!=0 wraps, and frontier_room_transition classification."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from benchmarks.nes_glitch_roms import NesAsm, _emit_nes_warmup
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.adapters.quickernes_native import QuickerNesHandle, quickernes_native_available
from retrotas.analysis.ram_tracker import NesRamMap
from retrotas.fuzz.go_explore import CellRecord, GoExploreConfig, _classify_explore_discovery, run_go_explore_nes
from retrotas.probes.detectors import (
    detect_nes_physics_clip_or_skip,
    hud_masked_ciram_diff,
    hud_masked_ciram_sig,
)


def _build_hud_timer_and_nametable_room_rom() -> bytes:
    """NROM-128 NES ROM whose HUD row 0 ticks constantly and Right->screen swap redraws playfield without room RAM."""
    tick, pad1, px, py = 0x00, 0x02, 0x10, 0x11
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, px, py])
    asm.emit(0xA9, 0x28, 0x85, px)
    asm.emit(0xA9, 0x80, 0x85, py)
    # Draw initial playfield tile in nametable $2080..$237F (rows 2..27) and HUD at $2000
    asm.emit(0xA9, 0x20, 0x8D, 0x06, 0x20, 0xA9, 0x00, 0x8D, 0x06, 0x20)
    asm.emit(0xA2, 0x00, 0xA9, 0x11)
    asm.label("fill_p1")
    asm.emit(0x8D, 0x07, 0x20, 0xCA)
    asm.branch(0xD0, "fill_p1")
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)
    # Always mutate HUD row 0 ($2004/$2005) every frame to verify HUD masking.
    asm.emit(0x2C, 0x02, 0x20)
    asm.emit(0xA9, 0x20, 0x8D, 0x06, 0x20, 0xA9, 0x04, 0x8D, 0x06, 0x20)
    asm.emit(0xA5, tick, 0x8D, 0x07, 0x20)
    # Move Right (+4 px) and when px >= 0x48, trigger room transition redraw (rows 4..10) + wrap px->0x20.
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "done")
    asm.emit(0xA5, px, 0x18, 0x69, 0x04, 0x85, px)
    asm.emit(0xC9, 0x48)
    asm.branch(0x90, "done")
    asm.emit(0xA9, 0x20, 0x85, px)
    asm.emit(0xA9, 0x20, 0x8D, 0x06, 0x20, 0xA9, 0x80, 0x8D, 0x06, 0x20)
    asm.emit(0xA2, 0x40, 0xA9, 0x55)
    asm.label("swap_nt")
    asm.emit(0x8D, 0x07, 0x20, 0xCA)
    asm.branch(0xD0, "swap_nt")
    asm.label("done")
    asm.emit(0xA9, 0x00, 0x8D, 0x05, 0x20, 0x8D, 0x05, 0x20)
    asm.emit(0x40)
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


class Phase4fP0CiramTests(unittest.TestCase):
    def test_hud_masked_ciram_sig_and_diff_ignore_hud_and_attrs(self) -> None:
        base = bytearray(2048)
        mut_hud = bytearray(base)
        # Mutate top 2 rows (0..63), bottom 2 rows (896..959), and attributes (960..1023) in both NTs
        for nt_base in (0, 1024):
            for i in range(0, 64):
                mut_hud[nt_base + i] = (i + 1) & 0xFF
            for i in range(896, 1024):
                mut_hud[nt_base + i] = (i + 7) & 0xFF

        self.assertEqual(hud_masked_ciram_sig(bytes(base)), hud_masked_ciram_sig(bytes(mut_hud)))
        self.assertEqual(hud_masked_ciram_diff(bytes(base), bytes(mut_hud)), 0)

        mut_playfield = bytearray(base)
        for i in range(128, 176):
            mut_playfield[i] = 0x42
        self.assertNotEqual(hud_masked_ciram_sig(bytes(base)), hud_masked_ciram_sig(bytes(mut_playfield)))
        self.assertEqual(hud_masked_ciram_diff(bytes(base), bytes(mut_playfield)), 48)

    def test_prev_hi_nonzero_edge_wrap_and_ciram_midscreen_respawn_filtered(self) -> None:
        # Case 1: 16-bit screen page cross with prev_hi != 0 (99 -> 100, ppx=16) + CIRAM change -> filtered!
        tl_hi_cross = [
            {"x_lo": 16, "x_hi": 99, "y_lo": 100},
            {"x_lo": 16, "x_hi": 99, "y_lo": 100},
            {"x_lo": 80, "x_hi": 100, "y_lo": 100},
            {"x_lo": 84, "x_hi": 100, "y_lo": 100},
        ]
        c0 = bytes([0] * 2048)
        c1 = bytearray(c0)
        for i in range(200, 264):
            c1[i] = 0x33
        evs_cross = detect_nes_physics_clip_or_skip(
            tl_hi_cross,
            x_key="x_lo",
            x_hi_key="x_hi",
            y_key="y_lo",
            room_keys=(),
            normal_max_dx=6,
            normal_max_dy=6,
            ciram_bytes=c0,
            end_ciram_bytes=bytes(c1),
            ciram_sigs=[0x11111111, 0x11111111, 0x22222222, 0x22222222],
        )
        self.assertEqual(evs_cross, [])

        # Case 2: Mid-screen respawn (x=48->0, y=120->200) with room_addrs=[] and true playfield CIRAM diff -> filtered!
        tl_mid_respawn = [
            {"x_lo": 48, "y_lo": 120},
            {"x_lo": 48, "y_lo": 120},
            {"x_lo": 0, "y_lo": 200},
            {"x_lo": 4, "y_lo": 200},
        ]
        evs_mid = detect_nes_physics_clip_or_skip(
            tl_mid_respawn,
            x_key="x_lo",
            y_key="y_lo",
            room_keys=(),
            normal_max_dx=4,
            normal_max_dy=4,
            ciram_bytes=c0,
            end_ciram_bytes=bytes(c1),
            ciram_sigs=[0x11111111, 0x11111111, 0x33333333, 0x33333333],
        )
        self.assertEqual(evs_mid, [])

        # Case 3: Transient camera peek / excursion (25392 -> 25024 -> 25344 -> 25392) with unchanged CIRAM -> filtered!
        tl_revert = [
            {"x_lo": 48, "x_hi": 99, "y_lo": 100},
            {"x_lo": 192, "x_hi": 97, "y_lo": 100},
            {"x_lo": 192, "x_hi": 97, "y_lo": 100},
            {"x_lo": 0, "x_hi": 99, "y_lo": 100},
            {"x_lo": 48, "x_hi": 99, "y_lo": 100},
        ]
        evs_revert = detect_nes_physics_clip_or_skip(
            tl_revert,
            x_key="x_lo",
            x_hi_key="x_hi",
            y_key="y_lo",
            room_keys=(),
            normal_max_dx=16,
            normal_max_dy=4,
            ciram_bytes=c0,
            end_ciram_bytes=c0,
            ciram_sigs=[0xAAAAAAAA] * len(tl_revert),
        )
        self.assertEqual(evs_revert, [])

        # Case 4: Real sustained mid-room clip with identical CIRAM -> STILL detected!
        tl_real_clip = [
            {"x_lo": 48, "x_hi": 99, "y_lo": 100},
            {"x_lo": 160, "x_hi": 100, "y_lo": 100},
            {"x_lo": 164, "x_hi": 100, "y_lo": 100},
            {"x_lo": 168, "x_hi": 100, "y_lo": 100},
            {"x_lo": 172, "x_hi": 100, "y_lo": 100},
            {"x_lo": 176, "x_hi": 100, "y_lo": 100},
            {"x_lo": 180, "x_hi": 100, "y_lo": 100},
        ]
        evs_real = detect_nes_physics_clip_or_skip(
            tl_real_clip,
            x_key="x_lo",
            x_hi_key="x_hi",
            y_key="y_lo",
            room_keys=(),
            normal_max_dx=8,
            normal_max_dy=4,
            ciram_bytes=c0,
            end_ciram_bytes=c0,
            ciram_sigs=[0xAAAAAAAA] * len(tl_real_clip),
        )
        self.assertTrue(any(e.kind == "coord_wrap_or_teleport" for e in evs_real))

    def test_classify_reclassifies_ciram_transition_as_frontier(self) -> None:
        rmap = NesRamMap(
            controller_addr=0x02,
            player_oam_slot=None,
            player_x_addr=0x10,
            player_y_addr=0x11,
            x_vel_addr=None,
            y_vel_addr=None,
            room_addrs=(),
            normal_max_dx=4,
            normal_max_dy=4,
        )
        c0 = bytes([0] * 2048)
        c1 = bytearray(c0)
        for i in range(128, 192):
            c1[i] = 0x55
        cell = CellRecord(
            cell_key=((), 3, 8, 0, 0),
            min_frame=10,
            room=(),
            world_x=48,
            player_y=128,
            native_state=b"",
            ram=bytes(2048),
            metrohash=(0, 0),
            path_entries=[],
            ciram_sig=hud_masked_ciram_sig(c0),
            ciram_bytes=c0,
        )
        c_frames = [
            SimpleNamespace(world_x=0, world_y=128, room_packed=0, x_sub=0, y_sub=0, frame_flags=0, ciram_sig=hud_masked_ciram_sig(bytes(c1))),
            SimpleNamespace(world_x=4, world_y=128, room_packed=0, x_sub=0, y_sub=0, frame_flags=0, ciram_sig=hud_masked_ciram_sig(bytes(c1))),
        ]
        cls, det = _classify_explore_discovery(
            base_kind="timesave",
            saved_frames=4,
            c_frames=c_frames,
            row_off=0,
            tlen=2,
            cell=cell,
            rm_end=(),
            wx_end=4,
            max_abs_dx=48,
            max_abs_dy=0,
            bad_acc=False,
            end_pc=0xC000,
            lag_frames=0,
            ram_map=rmap,
            n_rooms=0,
            earlier_rooms=set(),
            ciram_bytes=c0,
            end_ciram_bytes=bytes(c1),
            wall_barriers=(),
        )
        self.assertEqual(cls, "frontier_room_transition")
        self.assertTrue(det.get("ciram_transition"))
        self.assertGreaterEqual(int(det.get("ciram_diff", 0)), 24)

    @unittest.skipUnless(chimera_available() and quickernes_native_available(), "native core / chimera-run required")
    def test_native_ciram_sig_matches_python_and_filters_hud_tick_transitions(self) -> None:
        rom = _build_hud_timer_and_nametable_room_rom()
        with TemporaryDirectory(prefix="retrotas_p0_ciram_") as tmp:
            rom_path = Path(tmp) / "hud_ciram.nes"
            rom_path.write_bytes(rom)
            with QuickerNesHandle(rom) as qh:
                qh.step_many(["|........|"] * 6, render=False)
                c_a = qh.read_domain("CIRAM (nametables)")
                qh.step_many(["|........|"] * 6, render=False)
                c_b = qh.read_domain("CIRAM (nametables)")
                # HUD row 0 ticks every frame, so raw ciram changed, yet HUD-masked signature stays equal!
                self.assertNotEqual(c_a[:32], c_b[:32])
                self.assertEqual(hud_masked_ciram_sig(c_a), hud_masked_ciram_sig(c_b))
                self.assertEqual(hud_masked_ciram_diff(c_a, c_b), 0)

            ad = ChimeraAdapter(rom_path)
            ckpt = ad.create_checkpoint(["|........|"] * 4, 4, diskless=True)
            try:
                rmap = NesRamMap(
                    controller_addr=0x02,
                    player_oam_slot=None,
                    player_x_addr=0x10,
                    player_y_addr=0x11,
                    x_vel_addr=None,
                    y_vel_addr=None,
                    room_addrs=(),
                    normal_max_dx=4,
                    normal_max_dy=4,
                )
                ge_res = run_go_explore_nes(
                    ad,
                    ckpt,
                    rmap,
                    cfg=GoExploreConfig(
                        waves=12,
                        cells_per_wave=3,
                        trials_per_cell=12,
                        horizon_frames=16,
                        verify_top_k=0,
                        verify_runs=0,
                        save_memory=False,
                        seed=7,
                    ),
                )
                bad = [
                    d for d in ge_res.discoveries
                    if d.classification in ("coord_wrap_or_teleport", "velocity_or_coord_jump")
                ]
                self.assertEqual(bad, [], f"Expected 0 room-swap jump FPs with room_addrs=[], got: {bad}")
                self.assertTrue(
                    any(d.classification == "frontier_room_transition" for d in ge_res.discoveries),
                    "Expected real nametable room transition to be reclassified as frontier_room_transition",
                )
            finally:
                ckpt.close()
                ad.close()

    def test_noisy_baseline_multiplexed_axis_suppresses_swap_jump(self) -> None:
        # When idle baseline repeatedly toggles an axis > dy_limit (e.g. multiplexed Y 94 <-> 58),
        # pressing an action button that shifts Y to 172 must not emit a noisy physics clip.
        base_tl = [
            {"x_lo": 65, "y_lo": 94 if i % 2 == 0 else 58}
            for i in range(16)
        ]
        cand_tl = (
            [{"x_lo": 65, "y_lo": 94 if i % 2 == 0 else 58} for i in range(6)]
            + [{"x_lo": 65, "y_lo": 172 - (i * 4)} for i in range(10)]
        )
        evs = detect_nes_physics_clip_or_skip(
            cand_tl,
            x_key="x_lo",
            y_key="y_lo",
            room_keys=(),
            normal_max_dx=4,
            normal_max_dy=4,
            baseline_timeline=base_tl,
        )
        self.assertEqual(evs, [])


if __name__ == "__main__":
    unittest.main()
