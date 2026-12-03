"""Reproducible Stage 2 benchmark measuring ChimeraWorkerPool reuse, single-pipe auto-select, and inspect_sequence speedup."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from typing import Any

from benchmarks.nes_glitch_roms import build_wrong_warp_rom
from retrotas.adapters.base import ProbeWatch
from retrotas.adapters.chimera_client import ChimeraAdapter
from retrotas.analysis.ram_tracker import auto_discover_nes_ram


def run_benchmark(rom_path: Path | None = None) -> dict[str, Any]:
    """Run before/after timing comparisons for pooled workers, small-batch 1-pipe, and inspect_sequence."""
    with TemporaryDirectory(prefix="retrotas-bench-pool-") as tmp:
        if rom_path is None or not rom_path.exists():
            rpath = Path(tmp) / "wrong-warp.nes"
            rpath.write_bytes(build_wrong_warp_rom())
        else:
            rpath = rom_path

        ad = ChimeraAdapter(rpath)
        watches = [
            ProbeWatch("px", "RAM", 0x10, 1),
            ProbeWatch("py", "RAM", 0x12, 1),
            ProbeWatch("tick", "RAM", 0x00, 1),
        ]
        batch48 = [(i, ["|.......R|" if i % 2 == 0 else "|A......R|"] * 24) for i in range(48)]
        batch24 = batch48[:24]

        t0 = time.perf_counter()
        ckpt = ad.create_checkpoint(["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"], 10)
        t_ckpt = (time.perf_counter() - t0) * 1000.0
        adv_ckpt = None
        try:
            # 1. Cold parallel 4-worker pool (persistent=False baseline)
            t1 = time.perf_counter()
            with ad.spawn_pool(ckpt, workers=4, persistent=False) as cold4:
                t_cold4_spawn = (time.perf_counter() - t1) * 1000.0
                t2 = time.perf_counter()
                out_cold = cold4.run_batch(batch48, watches, each_frame=True)
                t_cold4_batch = (time.perf_counter() - t2) * 1000.0

            # 2. Cold 1-pipe auto-selection on small batch (expected_trials=24 <= 48)
            t3 = time.perf_counter()
            with ad.spawn_pool(ckpt, workers=4, expected_trials=len(batch24), persistent=False) as auto1:
                auto1_workers = auto1.workers_count
                t_auto1_spawn = (time.perf_counter() - t3) * 1000.0
                t4 = time.perf_counter()
                _ = auto1.run_batch(batch24, watches, each_frame=True)
                t_auto1_batch = (time.perf_counter() - t4) * 1000.0

            # 3. Persistent warm 4-worker pool: first acquire + zero-spawn reuse
            t5 = time.perf_counter()
            with ad.spawn_pool(ckpt, workers=4) as warm1:
                t_warm_first_spawn = (time.perf_counter() - t5) * 1000.0
                _ = warm1.run_batch(batch48, watches, each_frame=True)

            t6 = time.perf_counter()
            with ad.spawn_pool(ckpt, workers=4) as warm2:
                t_warm_reuse_spawn = (time.perf_counter() - t6) * 1000.0
                t7 = time.perf_counter()
                out_warm = warm2.run_batch(batch48, watches, each_frame=True)
                t_warm_reuse_batch = (time.perf_counter() - t7) * 1000.0

            batch_parity_ok = [o.watches_final for o in out_cold] == [o.watches_final for o in out_warm]

            # 4. Derived checkpoint reusing parent warm pool (0ms spawn)
            t8 = time.perf_counter()
            adv_ckpt = ad.advance_checkpoint(ckpt, ["|.......R|"] * 24)
            t_adv_ckpt = (time.perf_counter() - t8) * 1000.0
            t9 = time.perf_counter()
            with ad.spawn_pool(adv_ckpt, workers=4, expected_trials=24) as adv_pool:
                t_adv_spawn = (time.perf_counter() - t9) * 1000.0
                t10 = time.perf_counter()
                _ = adv_pool.run_batch(batch24, watches, each_frame=True)
                t_adv_batch = (time.perf_counter() - t10) * 1000.0

            # 5. Parallel inspect_sequence (trace_frames=24 & trace_frames=-1), capture_full_ram_timeline, read_domains_at, auto_discover
            t11 = time.perf_counter()
            ram_tr, steps_tr, regs_tr = ad.inspect_sequence(ckpt, ["|.......R|"] * 24, trace_frames=24)
            t_inspect_trace24 = (time.perf_counter() - t11) * 1000.0

            t12 = time.perf_counter()
            ram_only, _, _ = ad.inspect_sequence(ckpt, ["|.......R|"] * 24, trace_frames=-1)
            t_inspect_ram_only = (time.perf_counter() - t12) * 1000.0

            t13 = time.perf_counter()
            tl = ad.capture_full_ram_timeline(ckpt, ["|.......R|"] * 24)
            t_timeline24 = (time.perf_counter() - t13) * 1000.0

            t14 = time.perf_counter()
            doms, _, _ = ad.read_domains_at(ckpt, None, domains=("OAM", "RAM"))
            t_read_dom_none = (time.perf_counter() - t14) * 1000.0

            t15 = time.perf_counter()
            rmap = auto_discover_nes_ram(ad, ckpt, movie_entries=["|.......R|"] * 24, ram_timeline=tl)
            t_auto_discover = (time.perf_counter() - t15) * 1000.0

            v3_baseline_ms = {
                "spawn_pool_4": 566.4,
                "pool_4_batch48_total": 628.1,
                "inspect_sequence_trace24": 808.5,
                "inspect_sequence_ram_only": 145.8,
                "capture_full_ram_timeline_24": 282.1,
                "read_domains_at_none": 192.4,
            }

            return {
                "rom": str(rpath),
                "v3_baseline_ms": v3_baseline_ms,
                "v4_stage2_ms": {
                    "create_checkpoint_f10": round(t_ckpt, 2),
                    "cold4_parallel_spawn": round(t_cold4_spawn, 2),
                    "cold4_batch48_exec": round(t_cold4_batch, 2),
                    "auto1_workers": auto1_workers,
                    "auto1_spawn": round(t_auto1_spawn, 2),
                    "auto1_batch24_exec": round(t_auto1_batch, 2),
                    "warm_first_spawn": round(t_warm_first_spawn, 2),
                    "warm_reuse_spawn": round(t_warm_reuse_spawn, 2),
                    "warm_reuse_batch48_exec": round(t_warm_reuse_batch, 2),
                    "warm_reuse_total_48": round(t_warm_reuse_spawn + t_warm_reuse_batch, 2),
                    "advance_checkpoint_24f": round(t_adv_ckpt, 2),
                    "adv_parent_reuse_spawn": round(t_adv_spawn, 2),
                    "adv_parent_reuse_batch24": round(t_adv_batch, 2),
                    "inspect_sequence_trace24": round(t_inspect_trace24, 2),
                    "inspect_sequence_ram_only": round(t_inspect_ram_only, 2),
                    "capture_full_ram_timeline_24": round(t_timeline24, 2),
                    "read_domains_at_none": round(t_read_dom_none, 2),
                    "auto_discover_nes_ram": round(t_auto_discover, 2),
                },
                "speedup_vs_v3": {
                    "warm_pool_48trials_x": round(628.1 / max(0.1, t_warm_reuse_spawn + t_warm_reuse_batch), 2),
                    "cold4_spawn_x": round(566.4 / max(0.1, t_cold4_spawn), 2),
                    "inspect_sequence_trace24_x": round(808.5 / max(0.1, t_inspect_trace24), 2),
                    "inspect_sequence_ram_only_x": round(145.8 / max(0.1, t_inspect_ram_only), 2),
                    "timeline24_x": round(282.1 / max(0.1, t_timeline24), 2),
                    "read_domains_none_x": round(192.4 / max(0.1, t_read_dom_none), 2),
                },
                "parity": {
                    "batch_parity_ok": batch_parity_ok,
                    "ram_trace_eq_ram_only": ram_tr == ram_only,
                    "ram_timeline_final_eq": len(tl) == 24 and tl[-1] == ram_tr,
                    "trace_steps": len(steps_tr),
                    "regs_pc": f"0x{regs_tr.get('PC', 0):04X}",
                    "oam_bytes": len(doms.get("OAM", b"")),
                    "player_x_addr": rmap.player_x_addr,
                },
            }
        finally:
            if adv_ckpt is not None:
                adv_ckpt.close()
            ckpt.close()
            ad.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark Stage 2 ChimeraWorkerPool speedup")
    parser.add_argument("--rom", type=Path, default=Path(".build/bench-roms/wrong-warp.nes"))
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    report = run_benchmark(args.rom if args.rom.exists() else None)
    text = json.dumps(report, indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
