"""Stage 6 autonomous discovery tests (zero-movie title skip, 16-bit scroll RAM, wall-barrier clip hunting)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import NesAsm, _emit_nes_warmup, build_mario_like_title_scroll_clip_rom
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.analysis.coverage import CoverageReport
from retrotas.analysis.ram_tracker import _infer_room_addrs, auto_discover_nes_ram, auto_reach_gameplay, profile_ram_timeline
from retrotas.fuzz.hunter import AutonomousHuntConfig, hunt_autonomous_nes, probe_wall_barriers
from retrotas.probes.detectors import AnomalyEvent, detect_nes_physics_clip_or_skip
from retrotas.probes.oracles import unexpected_progress_probe

ROOT = Path(__file__).resolve().parents[1]


class AutonomousMarioLikeTests(unittest.TestCase):
    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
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

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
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

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_auto_reach_gameplay_skips_world_map_level_selector(self) -> None:
        """World-map selector (L/R moves cursor, A enters level with RAM overhaul) must NOT halt early."""
        tick, pad1, prev_pad, new_pad, mode, map_x, px, py = 0x00, 0x02, 0x03, 0x04, 0x05, 0x10, 0x11, 0x12
        asm = NesAsm()
        _emit_nes_warmup(asm, [tick, pad1, prev_pad, new_pad, mode, map_x, px, py])
        asm.emit(0xA2, 0x00, 0xA9, 0xFE)
        asm.label("clr_oam")
        asm.emit(0x9D, 0x00, 0x02, 0xE8)
        asm.branch(0xD0, "clr_oam")
        asm.emit(0xA9, 80, 0x85, map_x)
        asm.emit(0xA9, 64, 0x85, px)
        asm.emit(0xA9, 120, 0x85, py)
        asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
        asm.emit(0xA9, 0x18, 0x8D, 0x01, 0x20)
        asm.label("idle")
        asm.jump("idle")

        asm.label("nmi")
        asm.emit(0xE6, tick)
        asm.emit_read_pad1(pad1)
        asm.emit(0xA5, pad1, 0x45, prev_pad, 0x25, pad1, 0x85, new_pad)
        asm.emit(0xA5, pad1, 0x85, prev_pad)

        # mode 0: title waits for Start -> mode 1 (world map)
        asm.emit(0xA5, mode)
        asm.branch(0xD0, "check_world_map")
        asm.emit(0xA9, 100, 0x8D, 0x00, 0x02)
        asm.emit(0xA9, 100, 0x8D, 0x03, 0x02)
        asm.emit(0xA9, 0x02, 0x8D, 0x14, 0x40)
        asm.emit(0xA5, new_pad, 0x29, 0x10)
        asm.branch(0xF0, "nmi_done")
        asm.emit(0xA9, 0x01, 0x85, mode)
        asm.jump("nmi_done")

        # mode 1: world-map selector where L/R moves cursor X, A enters real level (mode 2 + wipes WRAM $0300..$039F)
        asm.label("check_world_map")
        asm.emit(0xA5, mode, 0xC9, 0x01)
        asm.branch(0xD0, "in_level")
        asm.emit(0xA5, pad1, 0x29, 0x01)
        asm.branch(0xF0, "wm_left")
        asm.emit(0xE6, map_x, 0xE6, map_x)
        asm.label("wm_left")
        asm.emit(0xA5, pad1, 0x29, 0x02)
        asm.branch(0xF0, "wm_draw")
        asm.emit(0xC6, map_x, 0xC6, map_x)
        asm.label("wm_draw")
        asm.emit(0xA9, 140, 0x8D, 0x00, 0x02)
        asm.emit(0xA5, map_x, 0x8D, 0x03, 0x02)
        asm.emit(0xA9, 0x02, 0x8D, 0x14, 0x40)
        asm.emit(0xA5, new_pad, 0x29, 0x80)
        asm.branch(0xF0, "nmi_done")
        # Transition to mode 2 (level gameplay): wipe $0301..$03A0 (160 bytes) so RAM shift mirrors real stage load.
        asm.emit(0xA2, 0xA0, 0xA9, 0x55)
        asm.label("fill_lvl")
        asm.emit(0x9D, 0x00, 0x03, 0xCA)
        asm.branch(0xD0, "fill_lvl")
        asm.emit(0xA9, 0x02, 0x85, mode)
        asm.jump("nmi_done")

        # mode 2: real level gameplay (L/R moves px, A jumps py = 110 vs 120)
        asm.label("in_level")
        asm.emit(0xA5, pad1, 0x29, 0x01)
        asm.branch(0xF0, "lvl_left")
        asm.emit(0xE6, px, 0xE6, px, 0xE6, px)
        asm.label("lvl_left")
        asm.emit(0xA5, pad1, 0x29, 0x02)
        asm.branch(0xF0, "lvl_jump")
        asm.emit(0xC6, px, 0xC6, px, 0xC6, px)
        asm.label("lvl_jump")
        asm.emit(0xA5, pad1, 0x29, 0x80)
        asm.branch(0xF0, "lvl_ground")
        asm.emit(0xA9, 110, 0x85, py)
        asm.jump("lvl_oam")
        asm.label("lvl_ground")
        asm.emit(0xA9, 120, 0x85, py)
        asm.label("lvl_oam")
        asm.emit(0xA5, py, 0x8D, 0x00, 0x02)
        asm.emit(0xA5, px, 0x8D, 0x03, 0x02)
        asm.emit(0xA9, 0x02, 0x8D, 0x14, 0x40)

        asm.label("nmi_done")
        asm.emit(0x40)
        asm.label("irq")
        asm.emit(0x40)

        with TemporaryDirectory() as tmp:
            rom_path = Path(tmp) / "worldmap_stage.nes"
            rom_path.write_bytes(asm.build_rom())
            adapter = ChimeraAdapter(rom_path)
            intro_frame, intro_lines = auto_reach_gameplay(adapter, max_intro_frames=120, step_frames=24)
            ckpt = adapter.create_checkpoint(intro_lines, intro_frame)
            try:
                self.assertEqual(ckpt.ram[mode], 2, f"expected real level mode=2, got mode={ckpt.ram[mode]} at f={intro_frame}")
            finally:
                ckpt.close()

    def test_screen_edge_transition_filtered_and_clean_room_addrs(self) -> None:
        # 1. Screen-edge jumps (px <= 16 or >= 240) must NOT emit velocity_or_coord_jump or physics/slot noise.
        edge_tl = [
            {"x": 10, "y": 120, "r": 185},
            {"x": 7, "y": 120, "r": 185},
            {"x": 4, "y": 120, "r": 185},
            {"x": 23, "y": 120, "r": 185},
            {"x": 24, "y": 120, "r": 185},
            {"x": 25, "y": 120, "r": 185},
            {"x": 26, "y": 120, "r": 185},
            {"x": 27, "y": 120, "r": 185},
        ]
        self.assertEqual(
            detect_nes_physics_clip_or_skip(edge_tl, x_key="x", y_key="y", room_keys=("r",), normal_max_dx=4),
            [],
        )

        # unexpected_progress_probe must suppress invariant jump noise on screen-edge / room transitions
        frames = []
        for i in range(18):
            b = bytearray(0x800)
            b[0x03] = 184
            b[0x07] = 10 + i
            b[0x08] = 120
            frames.append(bytes(b))
        prof = profile_ram_timeline(frames)
        base_ram = bytearray(frames[-1])
        cand_ram = bytearray(frames[-1])
        cand_ram[0x03] = 185
        cand_ram[0x07] = 6  # crossed screen edge into room 185
        cov = CoverageReport(
            baseline_pcs=40,
            candidate_pcs=60,
            new_prg_pcs=[0x8100],
            non_rom_pcs=[],
            stack_pointer_anomalies=[],
            max_frame_instructions=200,
        )
        ov_ev = AnomalyEvent(
            kind="object_slot_overflow",
            severity="critical",
            trial_id=1,
            frame=None,
            address=0x0320,
            description="slot table tail changed on room transition",
        )
        edge_prog = unexpected_progress_probe(
            ram_profile=prof,
            baseline_ram=bytes(base_ram),
            candidate_ram=bytes(cand_ram),
            coverage=cov,
            events=[ov_ev],
            x_addr=0x07,
            y_addr=0x08,
            room_addrs=(0x03,),
        )
        self.assertFalse(edge_prog.triggered)

        # Mid-screen overflow with same room & mid-screen px/py MUST still trigger
        mid_frames = []
        for i in range(18):
            mb = bytearray(0x800)
            mb[0x03] = 184
            mb[0x07] = 80 + i
            mb[0x08] = 120
            mid_frames.append(bytes(mb))
        mid_prof = profile_ram_timeline(mid_frames)
        mid_base = bytearray(mid_frames[-1])
        mid_cand = bytearray(mid_frames[-1])
        mid_cand[0x07] = 100
        mid_prog = unexpected_progress_probe(
            ram_profile=mid_prof,
            baseline_ram=bytes(mid_base),
            candidate_ram=bytes(mid_cand),
            coverage=cov,
            events=[ov_ev],
            x_addr=0x07,
            y_addr=0x08,
            room_addrs=(0x03,),
        )
        self.assertTrue(mid_prog.triggered)

        # 2. _infer_room_addrs on short 64f rollout rejects early-settle {0,1} flags and A->B->A action toggles.
        roll = [bytearray(0x800) for _ in range(64)]
        for i in range(64):
            roll[i][0x07] = 40 + i
            roll[i][0x08] = 120
            roll[i][0x03] = 184 if i < 58 else 185
            roll[i][0x1D] = 0 if i < 11 else 1  # early-settle binary flag
            if i < 11:
                roll[i][0x25] = 0
            elif i < 27:
                roll[i][0x25] = 17
            elif i < 45:
                roll[i][0x25] = 12  # A->B->A action state ping-pong
            elif i < 58:
                roll[i][0x25] = 17
            else:
                roll[i][0x25] = 15
                for a in range(0x300, 0x340):
                    roll[i][a] = 0xAA  # WRAM room-load burst on transition frame 58
        inferred = _infer_room_addrs([bytes(b) for b in roll], exclude={0x07, 0x08}, x_addr=0x07, y_addr=0x08)
        self.assertIn(0x03, inferred)
        self.assertNotIn(0x1D, inferred)
        self.assertNotIn(0x25, inferred)


if __name__ == "__main__":
    unittest.main()
