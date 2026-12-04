"""Phase 4D P4 calibration unit tests: zero-FP 9-ROM detectors, subpixel/room guards, OAM flicker streak, precomputed_flaws."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import build_clip_bounds_rom
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.analysis.ram_tracker import (
    NesRamMap,
    _infer_room_addrs,
    _infer_subpixel_addr,
    refine_ram_map_from_timeline,
)
from retrotas.analysis.static_flaws import StaticFlaw
from retrotas.fuzz.autopilot import ControllerApi, ControllerConfig, _WakeSignal
from retrotas.fuzz.hunter import HuntConfig, hunt_nes_flaws
from retrotas.probes.detectors import detect_nes_physics_clip_or_skip


class Phase4dP4CalibrationTests(unittest.TestCase):
    def test_subpixel_rejects_4step_periodic_timer_keeps_continuous_accum(self) -> None:
        # Frame timeline with smooth pixel X + 4-step periodic counter ($4B) vs real accumulator ($41).
        timer_cycle = (140, 204, 12, 76)
        frames: list[bytes] = []
        for f in range(48):
            buf = bytearray(0x0800)
            # Still for first 12 frames, moving right on frames 12..47 at 1.375 px/f (352/256)
            sub_val = (max(0, f - 11) * 352) & 0xFF
            px_val = 40 + ((max(0, f - 11) * 352) >> 8)
            buf[0x40] = px_val
            buf[0x41] = sub_val
            # Timer ticks every frame regardless of motion, even during still period
            buf[0x4B] = timer_cycle[f % 4]
            frames.append(bytes(buf))

        # First test ONLY periodic timer present (no true subpixel): must return None
        frames_no_sub = [bytearray(b) for b in frames]
        for b in frames_no_sub:
            b[0x41] = 0
        self.assertIsNone(
            _infer_subpixel_addr([bytes(b) for b in frames_no_sub], 0x40, exclude=set())
        )

        # With real subpixel accumulator $41 adjacent to $40: selects $41
        self.assertEqual(_infer_subpixel_addr(frames, 0x40, exclude=set()), 0x41)

    def test_room_inference_and_refinement_reject_signed_y_vel_impulse(self) -> None:
        # Model Nova-like RAM: $27 = smooth Y coord, $2C = signed Y velocity (0 -> -80 = 0xB0 on jump),
        # no scene transitions across 120 frames -> _infer_room_addrs must return () cleanly.
        frames_ram: list[bytes] = []
        for f in range(120):
            buf = bytearray(0x0800)
            px = 60 + (f // 2)
            py = 140
            y_vel = 0
            if 40 <= f <= 48:
                y_vel = (256 - 80 + (f - 40) * 10) & 0xFF
                py = 140 - (f - 39) * 4
            buf[0x23] = px
            buf[0x27] = py
            buf[0x2C] = y_vel
            frames_ram.append(bytes(buf))

        self.assertEqual(
            _infer_room_addrs(frames_ram, exclude={0x23, 0x27}, x_addr=0x23, y_addr=0x27),
            (),
        )
        rmap_init = NesRamMap(
            controller_addr=0x15,
            player_oam_slot=6,
            player_x_addr=0x23,
            player_y_addr=0x27,
            x_vel_addr=None,
            y_vel_addr=None,
            room_addrs=(),
            normal_max_dx=6,
            normal_max_dy=6,
        )
        refined = refine_ram_map_from_timeline(rmap_init, frames_ram)
        self.assertEqual(refined.room_addrs, ())
        self.assertNotIn(0x2C, refined.room_addrs)

    def test_detectors_transient_zero_glitch_and_punch_hitbox_margin(self) -> None:
        # 1. Single-frame transient 0 glitch on Y (71 -> 0 -> 73) must NOT emit physics clip FP
        base_tl = [{"frame": f + 1, "px": 30 + f * 2, "py": 71} for f in range(20)]
        cand_zero = [{"frame": f + 1, "px": 30 + f * 2, "py": (0 if f == 6 else 71 + (f > 6) * 2)} for f in range(20)]
        evs_zero = detect_nes_physics_clip_or_skip(
            cand_zero,
            x_key="px",
            y_key="py",
            normal_max_dx=6,
            normal_max_dy=6,
            baseline_timeline=base_tl,
        )
        self.assertEqual(evs_zero, [])

        # 2. With normal_max_dx=10, 35px punch-hitbox camera/sprite shift is within 3.8x (38px) -> 0 FP,
        #    while a genuine 45px shift during active motion IS detected.
        cand_35 = [{"frame": f + 1, "px": 40 + f * 2 + (35 if f >= 8 else 0), "py": 100} for f in range(20)]
        evs_35 = detect_nes_physics_clip_or_skip(
            cand_35,
            x_key="px",
            y_key="py",
            normal_max_dx=10,
            normal_max_dy=6,
            baseline_timeline=base_tl,
        )
        self.assertEqual(evs_35, [])

        cand_45 = [{"frame": f + 1, "px": 40 + f * 2 + (45 if f >= 8 else 0), "py": 100} for f in range(20)]
        evs_45 = detect_nes_physics_clip_or_skip(
            cand_45,
            x_key="px",
            y_key="py",
            normal_max_dx=10,
            normal_max_dy=6,
            baseline_timeline=base_tl,
        )
        self.assertTrue(any(e.kind in {"velocity_or_coord_jump", "coord_wrap_or_teleport"} for e in evs_45))

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_hunt_nes_flaws_precomputed_flaws_skips_topk_miss(self) -> None:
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
            custom = StaticFlaw(
                flaw_id="custom_deep_flaw_999",
                kind="subpixel_zipping_candidate",
                oracle_track="WR",
                severity="medium",
                bank_index=0,
                cpu_base=0x8000,
                pc=0x8020,
                target_ram=0x10,
                confidence="cfg",
                title="Synthetic deep target",
                rationale="Test precomputed_flaws lookup beyond top-K",
            )
            try:
                res = hunt_nes_flaws(
                    ad,
                    ckpt,
                    ram_map=rmap,
                    baseline_entries=["|........|"] * 12,
                    precomputed_flaws=[custom],
                    cfg=HuntConfig(
                        flaw_id="custom_deep_flaw_999",
                        auto_top_k=1,
                        ram_x_addr=0x10,
                        room_addrs=(0x13,),
                        allow_socd=False,
                        nav_max_stages=1,
                        nav_stage_frames=8,
                        nav_chunk_frames=4,
                        nav_beam_width=2,
                        fuzz_trials=4,
                        amplify_gens=1,
                        amplify_trials=4,
                        workers=2,
                        verify_runs=0,
                    ),
                )
                self.assertEqual(res["flaws_hunted"], 1)
                self.assertEqual(res["flaw_runs"][0]["flaw_id"], "custom_deep_flaw_999")
            finally:
                ckpt.close()
                ad.close()

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_controller_api_1f_oam_flicker_does_not_false_reset(self) -> None:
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
                        room_addrs=(0x13,),
                        detect_scene_change=False,
                        stagnation_frames=999,
                        max_frames=100,
                    ),
                )
                init_row = dict(api._init_row)
                api._init_row["oam0"] = 0
                flicker_row = dict(api._init_row)
                visible_word = (64 << 24) | 80
                api._oam_ever_visible = True
                api._oam_missing_streak = 0
                api._prog_ever_changed = True

                # 2-frame OAM flicker back to init_row signature must NOT reset (_oam_missing_streak < 10)
                for step_i in range(2):
                    self.assertIsNone(
                        api._process_watch_row(flicker_row, local_k=15 + step_i, rel_f=15 + step_i, core_stopped=False)
                    )
                self.assertEqual(api._oam_missing_streak, 2)

                # Recovery clears streak
                active_row = dict(init_row)
                active_row["oam0"] = visible_word
                self.assertIsNone(api._process_watch_row(active_row, local_k=18, rel_f=18, core_stopped=False))
                self.assertEqual(api._oam_missing_streak, 0)

                # Sustained 10-frame disappearance back to init_sig DOES trigger reset wake
                with self.assertRaises(_WakeSignal) as wake_ctx:
                    for step_i in range(10):
                        api._process_watch_row(flicker_row, local_k=20 + step_i, rel_f=20 + step_i, core_stopped=False)
                self.assertEqual(wake_ctx.exception.reason, "reset")
                self.assertTrue(wake_ctx.exception.details.get("oam_wiped_to_init"))
            finally:
                if api is not None:
                    api.close()
                ckpt.close()
                ad.close()


if __name__ == "__main__":
    unittest.main()
