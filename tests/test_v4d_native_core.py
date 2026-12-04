"""Phase 4D P0 tests: persistent C++ pool, WRAM/OAM MetroHash, state mask, 100% PC bitmap, 0 ResourceWarning, >=180k Go-Explore fps."""

from __future__ import annotations

import gc
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import warnings

from benchmarks.nes_glitch_roms import build_clip_bounds_rom, build_wrong_warp_rom
from retrotas.adapters.base import ProbeWatch
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.adapters.quickernes_native import (
    FLAG_MASK_ALL,
    FLAG_MASK_APUR,
    QuickerNesAdapter,
    QuickerNesError,
    QuickerNesHandle,
    QuickerNesWorkerPool,
    pc_bitmap_has,
    quickernes_native_available,
)
from retrotas.analysis.ram_tracker import NesRamMap
from retrotas.fuzz.autopilot import ControllerConfig, run_nes_controller
from retrotas.fuzz.go_explore import GoExploreConfig, run_go_explore_nes


def _build_wram_oam_midframe_pc_rom() -> bytes:
    """Build deterministic NROM-128 test ROM exercising WRAM ($6010), OAM DMA ($4014), and frame-15-only PC ($8200).

    - Polls $4016 (standard ROL -> bit7=A, bit6=B, bit0=Right) into $0002, increments frame counter $0001.
    - If A ($80) pressed: writes $0001 into WRAM $6010 and immediately clears $0002 -> 2 KB low_mem is IDENTICAL
      to pressing nothing once $0002 is cleared!
    - If B ($40) pressed: sets OAM shadow byte $0200 = $40, runs OAM DMA ($4014 = $02), then restores $0200 = $FF
      and clears $0002 -> 2 KB low_mem is IDENTICAL to pressing nothing while hardware spr_mem()[0] differs!
    - Only when frame counter $0001 == 15: JSR $8200 (mid-window subroutine that v0.6.0 dropped in frames 1..N-3).
    """
    prg = bytearray([0xEA] * 0x4000)

    def emit(off: int, data: list[int]) -> int:
        prg[off : off + len(data)] = bytes(data)
        return off + len(data)

    # Reset @ $8000
    c = 0x0000
    c = emit(c, [0x78, 0xD8, 0xA2, 0xFF, 0x9A])  # SEI; CLD; LDX #$FF; TXS
    # Clear low RAM $0000-$07FF to $00, set $0200..$02FF to $FF
    c = emit(
        c,
        [
            0xA9, 0x00, 0xAA,
            0x95, 0x00, 0x9D, 0x00, 0x03, 0x9D, 0x00, 0x04,
            0xE8, 0xD0, 0xF5,
            0xA9, 0xFF,
            0x9D, 0x00, 0x02,
            0xE8, 0xD0, 0xFA,
            # Enable NMI ($2000 = $80) and sprites ($2001 = $1E)
            0xA9, 0x80, 0x8D, 0x00, 0x20,
            0xA9, 0x1E, 0x8D, 0x01, 0x20,
        ],
    )
    # Main spin loop @ $8030: JMP $8030
    prg[0x0030:0x0033] = bytes([0x4C, 0x30, 0x80])

    # Mid-window target subroutine @ $8200:LDA #$5A; LDY #$33; RTS
    emit(0x0200, [0xA9, 0x5A, 0xA0, 0x33, 0x60])

    # NMI @ $8100
    n = 0x0100
    n = emit(
        n,
        [
            0x48, 0x8A, 0x48, 0x98, 0x48,  # PHA; TXA; PHA; TYA; PHA
            # Strobe $4016
            0xA9, 0x01, 0x8D, 0x16, 0x40,
            0xA9, 0x00, 0x8D, 0x16, 0x40,
            0x85, 0x02,
            0xA2, 0x08,
            # poll loop: LDA $4016; LSR A; ROL $02; DEX; BNE -9
            0xAD, 0x16, 0x40,
            0x4A,
            0x26, 0x02,
            0xCA,
            0xD0, 0xF7,
            # INC $01 (frame counter)
            0xE6, 0x01,
            # Check Right ($01): INC $10 (player_x)
            0xA5, 0x02,
            0x29, 0x01,
            0xF0, 0x02,
            0xE6, 0x10,
            # Check A ($80): write $01 -> $6010 (WRAM only!)
            0xA5, 0x02,
            0x29, 0x80,
            0xF0, 0x05,
            0xA5, 0x01,
            0x8D, 0x10, 0x60,
            # Check B ($40): write #$40 -> $0200, OAMDMA #$02 -> $4014, restore #$FF -> $0200 (15 bytes = 0x0F)
            0xA5, 0x02,
            0x29, 0x40,
            0xF0, 0x0F,
            0xA9, 0x40, 0x8D, 0x00, 0x02,
            0xA9, 0x02, 0x8D, 0x14, 0x40,
            0xA9, 0xFF, 0x8D, 0x00, 0x02,
            # Clear $02 so 2 KB RAM is identical whether A, B, or idle was pressed!
            0xA9, 0x00, 0x85, 0x02,
            # Only when $01 == 15: JSR $8200
            0xA5, 0x01,
            0xC9, 0x0F,
            0xD0, 0x03,
            0x20, 0x00, 0x82,
            # Restore regs & RTI
            0x68, 0xA8, 0x68, 0xAA, 0x68, 0x40,
        ],
    )

    # Vectors: NMI=$8100, RESET=$8000, IRQ=$8030
    prg[0x3FFA:0x4000] = bytes([0x00, 0x81, 0x00, 0x80, 0x30, 0x80])
    # 16KB PRG (1), 0KB CHR-RAM (0), Mapper 0 + PRG-RAM battery flag (0x02)
    ines_hdr = b"NES\x1a\x01\x00\x02\x00" + b"\x00" * 8
    return ines_hdr + bytes(prg)


class NativeCoreV4dTests(unittest.TestCase):
    @unittest.skipUnless(quickernes_native_available(), "Native libquickerNES shared lib missing in .build/local/")
    def test_metrohash_wram_and_oam_sensitivity(self) -> None:
        rom = _build_wram_oam_midframe_pc_rom()
        with QuickerNesHandle(rom) as h:
            h.step_many(["|........|"] * 4, render=False)
            st_base = h.save_state()

            # Branch 1: idle
            h.load_state(st_base)
            h.step_many(["|........|"], render=False)
            ram_idle = h.ram_bytes()
            mh_idle = h.metrohash128(include_phase=False)

            # Branch 2: press A -> mutates WRAM $6010 ONLY; 2 KB low_mem is byte-identical!
            h.load_state(st_base)
            h.step_many(["|A.......|"], render=False)
            ram_wram = h.ram_bytes()
            wram_val = h.read_domain("WRAM", 0x10, 1)
            mh_wram = h.metrohash128(include_phase=False)
            self.assertEqual(ram_wram, ram_idle, "Test setup: 2 KB low_mem must match so only WRAM differs")
            self.assertNotEqual(wram_val, b"\xff")
            self.assertNotEqual(mh_wram, mh_idle, "MetroHash128 must distinguish WRAM ($6000-$7FFF) mutations")

            # Branch 3: press B -> mutates hardware OAM spr_mem()[0] via $4014 ONLY; 2 KB low_mem is byte-identical!
            h.load_state(st_base)
            h.step_many(["|.B......|"], render=False)
            ram_oam = h.ram_bytes()
            oam_b0 = h.read_domain("OAM", 0, 1)
            mh_oam = h.metrohash128(include_phase=False)
            self.assertEqual(ram_oam, ram_idle, "Test setup: 2 KB low_mem must match so only hardware OAM differs")
            self.assertEqual(oam_b0, b"\x40")
            self.assertNotEqual(mh_oam, mh_idle, "MetroHash128 must distinguish hardware spr_mem() OAM mutations")
            self.assertNotEqual(mh_oam, mh_wram)

        # Also verify pool L1/L2 dedup does NOT falsely deduplicate idle vs WRAM-mutated vs OAM-mutated trials
        with QuickerNesWorkerPool(rom, st_base, workers=2, dedup_mode=2) as pool:
            res = pool.run_batch_fast(
                [
                    (0, ["|........|"]),
                    (1, ["|A.......|"]),
                    (2, ["|.B......|"]),
                ]
            )
            self.assertEqual(res["flags"], [0, 0, 0], "Distinct WRAM/OAM states must not collide in L1/L2 dedup")

    @unittest.skipUnless(quickernes_native_available(), "Native libquickerNES shared lib missing in .build/local/")
    def test_state_mask_consistency_and_mismatch_guard(self) -> None:
        rom = build_wrong_warp_rom()
        with QuickerNesHandle(rom) as h:
            h.step_many(["|.......R|"] * 8, render=False)
            full_st = h.save_state()
            masked_st = h.convert_state(full_st, 0, FLAG_MASK_ALL)
            self.assertLess(len(masked_st), len(full_st))
            # Loading masked state into unmasked handle must raise QuickerNesError (-4), never corrupt memory
            with self.assertRaises(QuickerNesError):
                h.load_state(masked_st)

        with QuickerNesWorkerPool(rom, full_st, workers=4, dedup_mode=2) as pool:
            watches = [ProbeWatch("px", "RAM", 0x10, 1)]
            trials = [(i, ["|.......R|"] * 16) for i in range(12)]
            unmasked = pool.run_batch_fast(trials, watches=watches, state_mask_flags=0)
            masked = pool.run_batch_fast(trials, watches=watches, state_mask_flags=FLAG_MASK_APUR)
            self.assertEqual(masked["watch_final"], unmasked["watch_final"])
            # Switching back to unmasked full_st works seamlessly
            again = pool.run_batch_fast(trials, watches=watches, state_mask_flags=0)
            self.assertEqual(again["watch_final"], unmasked["watch_final"])

    @unittest.skipUnless(quickernes_native_available(), "Native libquickerNES shared lib missing in .build/local/")
    def test_lossless_pc_bitmap_and_frame_trace_on_long_windows(self) -> None:
        rom = _build_wram_oam_midframe_pc_rom()
        with TemporaryDirectory() as tmp:
            rpath = Path(tmp) / "pc_mid.nes"
            rpath.write_bytes(rom)
            ad = QuickerNesAdapter(rpath)
            try:
                ckpt0 = ad.create_checkpoint(
                    ["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"],
                    0,
                    diskless=True,
                )
                try:
                    # Run 36 frames (>24f window); $8200 executes ONLY on frame index 14 (15th NMI)!
                    seq36 = ["|........|"] * 36
                    bmap, hits, lag_f, bad = ad.run_pc_probe(ckpt0, seq36, watch_pcs=(0x8200,))
                    self.assertEqual(len(bmap), 8192)
                    self.assertFalse(bad)
                    self.assertLessEqual(lag_f, 2)
                    self.assertTrue(pc_bitmap_has(bmap, 0x8200), "pc_bitmap must capture mid-window PC $8200")
                    self.assertFalse(pc_bitmap_has(bmap, 0x8350))
                    self.assertEqual(len(hits), 1)
                    self.assertEqual(hits[0].pc, 0x8200)
                    self.assertEqual(hits[0].opcode, 0xA9)
                    self.assertEqual(hits[0].raw_b1, 0x5A)
                    self.assertEqual(hits[0].ram[0x01], 0x0F)

                    # Also verify inspect_sequence / rt_qn_run_trace no longer drops frames 1..N-3!
                    _, trace_steps, _ = ad.inspect_sequence(ckpt0, seq36, trace_frames=36)
                    visited_pcs = {s.pc for s in trace_steps}
                    self.assertIn(0x8200, visited_pcs, "rt_qn_run_trace must retain unique ROM PCs across frames 1..N-3")

                    # Verify capture_frame_trace captures active-bank operands and $4016 joypad_read_ordinal tags
                    ck_14 = ad.advance_checkpoint(ckpt0, ["|........|"] * 13, diskless=True)
                    try:
                        ftrace = ad.capture_frame_trace(ck_14, ["|.......R|", "|.......R|", "|.......R|"])
                        self.assertGreater(len(ftrace.steps), 50)
                        joy_steps = [s for s in ftrace.steps if s.joypad_read_ordinal > 0]
                        self.assertGreaterEqual(len(joy_steps), 8, "Must tag all 8 $4016 joypad reads per active frame")
                        self.assertTrue(all(s.raw_op == 0xAD and s.raw_b1 == 0x16 and s.raw_b2 == 0x40 for s in joy_steps))
                    finally:
                        ck_14.close()
                finally:
                    ckpt0.close()
            finally:
                ad.close()

    @unittest.skipUnless(
        quickernes_native_available() and chimera_available(),
        "Both native libquickerNES and chimera-run required",
    )
    def test_zero_resource_warnings_shared_pool_and_incremental_autopilot_parity(self) -> None:
        with TemporaryDirectory() as tmp:
            rpath = Path(tmp) / "ww.nes"
            rpath.write_bytes(build_wrong_warp_rom())
            hdr = "LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"

            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                ad = ChimeraAdapter(rpath)
                ck0 = ad.create_checkpoint([hdr], 4, diskless=True)
                self.assertIsNone(ck0.work_dir, "diskless native checkpoint must not allocate TemporaryDirectory")

                pool_ids: set[int] = set()
                cur = ck0
                derived = []
                for step_i in range(12):
                    nxt = ad.advance_checkpoint(cur, ["|.......R|"] * 4, diskless=True)
                    self.assertIsNone(nxt.work_dir)
                    derived.append(nxt)
                    with ad.spawn_pool(nxt, workers=4, expected_trials=64) as lease:
                        pool_ids.add(id(lease._pool))
                        lease.run_batch([(0, ["|.......R|"] * 6)], [ProbeWatch("px", "RAM", 0x10, 1)])
                    cur = nxt
                self.assertEqual(len(pool_ids), 1, "All checkpoints on a ROM must share one native C++ worker pool")
                self.assertEqual(len(ad._pools), 1)

                # Incremental O(N) ControllerApi parity vs reference ChimeraAdapter(use_native=False) across >200 frames
                code = (
                    "def run(api):\n"
                    "    for i in range(220):\n"
                    "        btn = 'R' if (i % 16) < 12 else 'A+R'\n"
                    "        if api.act(btn, 1) is not None:\n"
                    "            break\n"
                )
                cfg = ControllerConfig(
                    max_frames=220,
                    reanchor_every=48,
                    stagnation_frames=500,
                    detect_scene_change=False,
                    progress_addrs=(0x10,),
                )
                res_nat = run_nes_controller(ad, ck0, code, cfg=cfg)

                for d in derived:
                    d.close()
                ck0.close()
                ad.close()
                del derived, ck0, ad
                gc.collect()

                res_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
                self.assertEqual(res_warnings, [], f"Expected 0 ResourceWarning, got: {res_warnings}")

            # Compare res_nat against non-native reference ChimeraAdapter(use_native=False)
            ref_ad = ChimeraAdapter(rpath, use_native=False)
            try:
                ck_ref = ref_ad.create_checkpoint([hdr], 4, diskless=False)
                try:
                    res_ref = run_nes_controller(ref_ad, ck_ref, code, cfg=cfg)
                    self.assertEqual(res_nat.chimera_entries, res_ref.chimera_entries)
                    self.assertEqual(
                        res_nat.final_observation["ram"],
                        res_ref.final_observation["ram"],
                        "Incremental O(N) native ControllerApi must be 0-byte identical to reference Chimera",
                    )
                finally:
                    ck_ref.close()
            finally:
                ref_ad.close()

    @unittest.skipUnless(
        quickernes_native_available() and chimera_available(),
        "Both native libquickerNES and chimera-run required",
    )
    def test_go_explore_real_throughput_exceeds_180k_fps(self) -> None:
        with TemporaryDirectory() as tmp:
            rpath = Path(tmp) / "clip_fast.nes"
            rpath.write_bytes(build_clip_bounds_rom())
            ad = ChimeraAdapter(rpath)
            ck = ad.create_checkpoint(
                ["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"],
                4,
                diskless=True,
            )
            rmap = NesRamMap(
                controller_addr=0x02,
                player_oam_slot=0,
                player_x_addr=0x10,
                player_y_addr=None,
                x_vel_addr=0x11,
                y_vel_addr=None,
                room_addrs=(0x13,),
                normal_max_dx=4,
                normal_max_dy=4,
            )
            try:
                # Warmup pool once, then benchmark real multi-wave Go-Explore search loop
                run_go_explore_nes(
                    ad,
                    ck,
                    rmap,
                    cfg=GoExploreConfig(
                        waves=2,
                        cells_per_wave=4,
                        trials_per_cell=32,
                        horizon_frames=24,
                        workers=8,
                        verify_runs=0,
                        save_memory=False,
                    ),
                )
                res = run_go_explore_nes(
                    ad,
                    ck,
                    rmap,
                    cfg=GoExploreConfig(
                        waves=20,
                        cells_per_wave=8,
                        trials_per_cell=48,
                        horizon_frames=24,
                        workers=8,
                        verify_runs=0,
                        save_memory=False,
                    ),
                )
                self.assertGreaterEqual(
                    res.emu_fps,
                    180_000.0,
                    f"Expected Go-Explore real throughput >= 180,000 emu-fps, got {res.emu_fps:,.0f} fps",
                )
            finally:
                ck.close()
                ad.close()


if __name__ == "__main__":
    unittest.main()
