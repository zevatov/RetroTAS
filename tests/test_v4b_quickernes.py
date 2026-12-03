"""Phase 4B tests: native libquickerNES C ABI, chimera-run parity, MetroHash L1/L2 dedup, state masking, and speed."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest

from benchmarks.nes_glitch_roms import build_clip_bounds_rom, build_slot_dispatch_rom, build_wrong_warp_rom
from retrotas.adapters.base import ProbeWatch
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.adapters.quickernes_native import (
    FLAG_MASK_APUR,
    QuickerNesAdapter,
    QuickerNesHandle,
    QuickerNesLib,
    QuickerNesWorkerPool,
    quickernes_native_available,
)


class QuickerNesNativeTests(unittest.TestCase):
    @unittest.skipUnless(quickernes_native_available(), "Native libquickerNES shared lib missing in .build/local/")
    def test_state_mask_metrohash_l1_l2_dedup_and_domains(self) -> None:
        rom = build_slot_dispatch_rom()
        with QuickerNesHandle(rom) as h:
            full_sz = h.state_size()
            self.assertGreater(full_sz, 2048)
            h.set_state_mask("APUR", False)
            masked_sz = h.state_size()
            self.assertLess(masked_sz, full_sz)
            h.set_state_mask("APUR", True)
            self.assertEqual(h.state_size(), full_sz)

            h.step_many(["|........|"] * 6, render=False)
            st0 = h.save_state()
            ram0 = h.ram_bytes()
            mh0_ram = h.metrohash128(include_phase=False)
            self.assertEqual(len(ram0), 2048)
            self.assertGreater(h.joypad_reads(), 0)
            self.assertFalse(h.bad_access())

            seq_step = ["|.......R|"] * 8
            h.step_many(seq_step, render=False)
            mh_after = h.metrohash128(include_phase=True)
            self.assertNotEqual(mh_after, mh0_ram)
            h.load_state(st0)
            self.assertEqual(h.ram_bytes(), ram0)
            self.assertEqual(h.metrohash128(include_phase=False), mh0_ram)
            h.step_many(seq_step, render=False)
            self.assertEqual(h.metrohash128(include_phase=True), mh_after)

            doms = {d.name: d.size for d in h.list_memory()}
            self.assertEqual(doms.get("RAM"), 2048)
            self.assertEqual(doms.get("OAM"), 256)
            self.assertEqual(len(h.read_domain("PALRAM")), 32)

        # Pool L1/L2 dedup across identical & distinct trials
        with QuickerNesWorkerPool(rom, st0, workers=2, dedup_mode=2) as pool:
            watches = [ProbeWatch("px", "RAM", 0x10, 1), ProbeWatch("py", "RAM", 0x11, 1)]
            batch = [(i, ["|........|"] * 6 if i < 6 else ["|.......R|"] * 6) for i in range(10)]
            outs = pool.run_batch(batch, watches, each_frame=True)
            self.assertEqual(len(outs), 10)
            self.assertGreaterEqual(pool.dedup_l1_hits + pool.dedup_l2_hits, 4)
            self.assertEqual(len(outs[0].watches_per_frame), 6)
            self.assertEqual(FLAG_MASK_APUR, 4)

    @unittest.skipUnless(
        quickernes_native_available() and chimera_available(),
        "Both native libquickerNES and chimera-run required for parity test",
    )
    def test_byte_exact_ram_parity_vs_chimera_reference(self) -> None:
        cases = [
            ("wrong_warp", build_wrong_warp_rom(), ["|........|", "|........|"] + ["|.......R|"] * 18 + ["|......L.|"] * 6),
            ("clip_bounds", build_clip_bounds_rom(), ["|........|"] * 4 + ["|.B.....R|"] * 6 + ["|A......R|"] * 4),
            ("slot_dispatch", build_slot_dispatch_rom(), ["|........|", "|........|"] + ["|A......R|"] * 24),
        ]
        with TemporaryDirectory() as tmp:
            for name, rom_bytes, seq in cases:
                rpath = Path(tmp) / f"{name}.nes"
                rpath.write_bytes(rom_bytes)
                ref = ChimeraAdapter(rpath, use_native=False)
                nat = QuickerNesAdapter(rpath)
                try:
                    ck_ref = ref.create_checkpoint(["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"], 2)
                    ck_nat = nat.create_checkpoint(["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"], 2)
                    try:
                        tl_ref = ref.capture_full_ram_timeline(ck_ref, seq)
                        tl_nat = nat.capture_full_ram_timeline(ck_nat, seq)
                        self.assertEqual(len(tl_nat), len(tl_ref), f"{name} timeline length mismatch")
                        self.assertEqual(tl_nat, tl_ref, f"{name} byte-exact 2 KB RAM timeline parity failed")

                        dom_ref, regs_ref, _ = ref.read_domains_at(ck_ref, seq[:8], domains=("OAM", "RAM"))
                        dom_nat, regs_nat, _ = nat.read_domains_at(ck_nat, seq[:8], domains=("OAM", "RAM"))
                        self.assertEqual(dom_nat.get("RAM"), dom_ref.get("RAM"), f"{name} RAM domain parity")
                        self.assertEqual(regs_nat.get("PC"), regs_ref.get("PC"), f"{name} PC parity")
                    finally:
                        ck_ref.close()
                        ck_nat.close()
                finally:
                    ref.close()
                    nat.close()

            # Check native adapter still runs cold verification through chimera-run 10/10
            nat_ad = QuickerNesAdapter(Path(tmp) / "wrong_warp.nes")
            try:
                hdr = "LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"
                v = nat_ad.cold_replay_verify([hdr] + ["|.......R|"] * 12, runs=10)
                self.assertTrue(v.passed)
                self.assertEqual(v.runs, 10)
            finally:
                nat_ad.close()

    @unittest.skipUnless(quickernes_native_available(), "Native libquickerNES shared lib missing in .build/local/")
    def test_native_pool_throughput_exceeds_100k_fps(self) -> None:
        # Measure realistic multi-worker savestate restore + 24f headless batch execution
        lib = QuickerNesLib.get()
        self.assertTrue(lib.path.exists())
        rom = build_wrong_warp_rom()
        with QuickerNesHandle(rom) as h:
            h.step_many(["|........|"] * 16, render=False)
            st0 = h.save_state()
        n_trials = 1600
        trials = [(i, ["|.......R|"] * 24) for i in range(n_trials)]
        with QuickerNesWorkerPool(rom, st0, workers=8, dedup_mode=2) as pool:
            # Warmup once
            pool.run_batch_fast(trials[:16])
            t0 = time.perf_counter()
            res = pool.run_batch_fast(trials, need_ram=False)
            dt = max(1e-6, time.perf_counter() - t0)
            fps = res["frames_total"] / dt
            self.assertGreaterEqual(fps, 100_000.0, f"Expected >=100k emu-fps, got {fps:,.0f} fps")


if __name__ == "__main__":
    unittest.main()
