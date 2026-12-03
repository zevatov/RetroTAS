"""Stage 2 v4 tests: persistent ChimeraWorkerPool reuse, 1-pipe auto-select, anchor-prefix replay, and inspect_sequence parity."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import build_mario_like_title_scroll_clip_rom, build_wrong_warp_rom
from retrotas.adapters.base import ProbeWatch
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available


@unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
class RetroTasV4Stage2PoolTests(unittest.TestCase):
    def test_persistent_pool_reuse_and_small_batch_one_pipe(self) -> None:
        with TemporaryDirectory() as tmp:
            rom = Path(tmp) / "ww.nes"
            rom.write_bytes(build_wrong_warp_rom())
            ad = ChimeraAdapter(rom)
            ckpt = ad.create_checkpoint(["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"], 10)
            try:
                watches = [ProbeWatch("px", "RAM", 0x10, 1), ProbeWatch("tick", "RAM", 0x00, 1)]
                small_batch = [(i, ["|.......R|" if i % 2 == 0 else "|A......R|"] * 12) for i in range(12)]

                # Small batch cold pool auto-selects 1 worker pipe
                with ad.spawn_pool(ckpt, workers=4, expected_trials=len(small_batch)) as p1:
                    self.assertEqual(p1.workers_count, 1)
                    out1 = p1.run_batch(small_batch, watches, each_frame=True)
                self.assertEqual(len(ad._pools), 1)

                # Larger batch scales existing cached pool cleanly to 4 workers without losing worker 0
                big_batch = [(i, ["|.......R|" if i % 2 == 0 else "|A......R|"] * 12) for i in range(60)]
                with ad.spawn_pool(ckpt, workers=4, expected_trials=len(big_batch)) as p4:
                    self.assertEqual(p4.workers_count, 4)
                    out4 = p4.run_batch(big_batch, watches, each_frame=True)
                self.assertEqual(len(ad._pools), 1)
                self.assertEqual(
                    [o.watches_final for o in out1],
                    [o.watches_final for o in out4[:12]],
                )

                # Subsequent 1-worker request reuses cached 4-worker pool with zero new spawns
                with ad.spawn_pool(ckpt, workers=1, expected_trials=1) as p_again:
                    self.assertEqual(p_again.workers_count, 4)
                    out_single = p_again.run_trial(0, small_batch[1][1], watches, each_frame=True)
                self.assertEqual(out_single.watches_final, out1[1].watches_final)
                self.assertEqual(out_single.watches_per_frame, out1[1].watches_per_frame)
            finally:
                ckpt.close()
                self.assertEqual(len(ad._pools), 0)
                ad.close()

    def test_derived_checkpoint_parent_pool_reuse_and_inspect_parity(self) -> None:
        with TemporaryDirectory() as tmp:
            rom = Path(tmp) / "mario.nes"
            rom.write_bytes(build_mario_like_title_scroll_clip_rom())
            ad = ChimeraAdapter(rom)
            hdr = "LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"
            base_lines = [hdr, "|........|", "|........|", "|...S....|", "|........|"]
            ckpt0 = ad.create_checkpoint(base_lines, 4)
            adv_ckpt = None
            try:
                watches = [
                    ProbeWatch("px_lo", "RAM", 0x10, 1),
                    ProbeWatch("px_hi", "RAM", 0x11, 1),
                    ProbeWatch("py", "RAM", 0x12, 1),
                ]
                # Warm parent 4-worker pool on ckpt0
                with ad.spawn_pool(ckpt0, workers=4) as root_pool:
                    self.assertEqual(root_pool.workers_count, 4)

                # Derive child checkpoint + compare parent-prefixed pool vs direct unpooled child run
                prefix = ["|.......R|"] * 12
                suffix_batch = [
                    (0, ["|.B.....R|"] * 10),
                    (1, ["|A......R|"] * 10),
                ]
                adv_ckpt = ad.advance_checkpoint(ckpt0, prefix)
                with ad.spawn_pool(adv_ckpt, workers=4, expected_trials=2) as reused_pool:
                    reused_out = reused_pool.run_batch(suffix_batch, watches, each_frame=True)
                with ad.spawn_pool(adv_ckpt, workers=1, persistent=False) as direct_pool:
                    direct_out = direct_pool.run_batch(suffix_batch, watches, each_frame=True)

                self.assertEqual(len(ad._pools), 1)
                self.assertEqual(
                    [(o.watches_final, o.watches_per_frame) for o in reused_out],
                    [(o.watches_final, o.watches_per_frame) for o in direct_out],
                )

                # Parallel inspect_sequence (trace_frames=10) == inspect_sequence(trace_frames=-1) == capture_full_ram_timeline[-1]
                seq = ["|.B.....R|"] * 10
                ram_tr, steps_tr, regs_tr = ad.inspect_sequence(adv_ckpt, seq, trace_frames=10)
                ram_only, steps_only, regs_only = ad.inspect_sequence(adv_ckpt, seq, trace_frames=-1)
                tl = ad.capture_full_ram_timeline(adv_ckpt, seq)
                doms, regs_dom, _ = ad.read_domains_at(adv_ckpt, None, domains=("OAM", "RAM"))

                self.assertEqual(ram_tr, ram_only)
                self.assertEqual(len(tl), 10)
                self.assertEqual(tl[-1], ram_tr)
                self.assertEqual(steps_only, [])
                self.assertEqual(regs_only, {})
                self.assertGreater(len(steps_tr), 0)
                self.assertGreaterEqual(regs_tr.get("PC", 0), 0x8000)
                self.assertEqual(doms.get("RAM"), adv_ckpt.ram)
                self.assertEqual(len(doms.get("OAM", b"")), 256)
                self.assertEqual(regs_dom.get("PC"), adv_ckpt.registers.get("PC"))
            finally:
                if adv_ckpt is not None:
                    adv_ckpt.close()
                ckpt0.close()
                ad.close()
                self.assertEqual(len(ad._pools), 0)


if __name__ == "__main__":
    unittest.main()
