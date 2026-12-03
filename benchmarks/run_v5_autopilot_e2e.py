"""End-to-end Phase 4B benchmark: AutoPILOT -> Go-Explore Cell Archive -> AutoResearch -> .fm2 (10/10 cold check)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import time
from typing import Any

from retrotas.adapters.chimera_client import ChimeraAdapter
from retrotas.adapters.fm2 import nes_entries_to_fm2
from retrotas.adapters.quickernes_native import quickernes_native_available
from retrotas.analysis.game_memory import GameMemory
from retrotas.analysis.ram_tracker import auto_discover_nes_ram, auto_reach_gameplay_with_status
from retrotas.fuzz.autopilot import (
    AutoresearchConfig,
    ControllerConfig,
    run_autoresearch_segments,
    run_nes_controller,
)
from retrotas.fuzz.go_explore import GoExploreConfig, run_go_explore_nes

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR_DEFAULT = ROOT / "results/v5-autopilot"

# Universal exploratory controller (no ROM-specific addresses/patterns): advances forward, clears jumps/obstacles, detects transitions.
UNIVERSAL_AUTOPILOT_CODE = """
def run(api):
    for step in range(48):
        if step % 4 == 1:
            wake = api.act("A+B+R", 14)
        elif step % 4 == 3:
            wake = api.act("A+R", 10)
        else:
            wake = api.act("B+R", 14)
        if wake in ("goal", "reset"):
            break
        if wake == "stagnation":
            api.act("A+L", 10)
            api.act("A+B+R", 16)
"""


def _find_bobl_rom() -> Path | None:
    local = ROOT / ".build/roms/bobl/böbl-1.1.nes"
    if local.exists():
        return local
    alt = Path.home() / "Downloads" / "böbl-1.1.nes"
    return alt if alt.exists() else None


def _default_rom_roster() -> list[tuple[str, str, Path]]:
    candidates: list[tuple[str, str, Path | None]] = [
        ("bobl", "Böbl 1.1", _find_bobl_rom()),
        ("sbp", "Super Bat Puncher Demo", ROOT / ".build/roms/sbp/Super Bat Puncher Demo.nes"),
        ("miedow", "Miedow", ROOT / ".build/roms/blind/miedow.nes"),
        ("nova", "Nova the Squirrel v1.0.6a", ROOT / ".build/roms/nova.nes"),
    ]
    return [(k, title, p) for k, title, p in candidates if p is not None and p.exists()]


def run_single_rom_e2e(
    key: str,
    title: str,
    rom_path: Path,
    *,
    out_dir: Path,
    waves: int = 8,
    verify_runs: int = 10,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    adapter = ChimeraAdapter(rom_path)
    memory = GameMemory.for_rom(rom_path, title=title)
    try:
        intro = auto_reach_gameplay_with_status(adapter, max_intro_frames=1500, step_frames=24)
        ckpt = adapter.create_checkpoint(intro.movie_lines, intro.frame, diskless=True)
        try:
            # First run a short closed-loop AutoPILOT trajectory to feed multi-room RAM/speed profiling
            ctrl_pre = run_nes_controller(
                adapter,
                ckpt,
                UNIVERSAL_AUTOPILOT_CODE,
                cfg=ControllerConfig(max_frames=280, detect_scene_change=False, allow_socd=False),
            )
            pilot_seq = ctrl_pre.chimera_entries if len(ctrl_pre.chimera_entries) >= 32 else (["|.......R|"] * 48)
            tl = adapter.capture_full_ram_timeline(ckpt, pilot_seq)
            ram_map = auto_discover_nes_ram(adapter, ckpt, ram_timeline=tl)
            rmap_dict = ram_map.to_dict()
            memory.update_ram_map_notes(
                intro_frames=intro.frame,
                intro_pattern=intro.pattern_name,
                ram_map_dict=rmap_dict,
            )

            # Full AutoPILOT pass equipped with discovered RAM watches & room addrs
            prog_addrs = tuple(a for a in (ram_map.player_x_addr, ram_map.player_y_addr) if a is not None)
            ctrl = run_nes_controller(
                adapter,
                ckpt,
                UNIVERSAL_AUTOPILOT_CODE,
                cfg=ControllerConfig(
                    max_frames=420,
                    progress_addrs=prog_addrs,
                    room_addrs=ram_map.room_addrs,
                    detect_scene_change=False,
                    stagnation_frames=72,
                    allow_socd=False,
                ),
            )

            # High-throughput Go-Explore cell archive in native libquickerNES
            ge = run_go_explore_nes(
                adapter,
                ckpt,
                ram_map,
                cfg=GoExploreConfig(
                    waves=waves,
                    cells_per_wave=3,
                    trials_per_cell=28,
                    horizon_frames=24,
                    workers=8,
                    allow_socd=False,
                    verify_runs=verify_runs,
                    save_memory=True,
                    verify_top_k=2,
                ),
            )

            header_lines = [l for l in intro.movie_lines if not l.startswith("|")]
            intro_body = [l for l in intro.movie_lines if l.startswith("|")]
            ge_suffix = ge.furthest_path[len(intro_body) :] if len(ge.furthest_path) > len(intro_body) else []
            baseline_suffix = ge_suffix if len(ge_suffix) >= len(ctrl.chimera_entries) // 2 else ctrl.chimera_entries
            full_baseline_movie = header_lines + intro_body + baseline_suffix

            # Export pre-optimization AutoPILOT .fm2 cleanly
            baseline_fm2_path = out_dir / f"{key}_autopilot.fm2"
            base_fm2_txt, base_socd = nes_entries_to_fm2(
                intro_body + baseline_suffix,
                allow_socd=False,
                comment=f"{title} AutoPILOT+GoExplore baseline route",
            )
            baseline_fm2_path.write_text(base_fm2_txt, encoding="utf-8")

            # Feed generated baseline route into segmented AutoResearch WR-skip mining
            opt_fm2_path = out_dir / f"{key}_autoresearch.fm2"
            ar = run_autoresearch_segments(
                adapter,
                full_baseline_movie,
                cfg=AutoresearchConfig(
                    start_frame=intro.frame,
                    max_segments=6,
                    min_timesave=2,
                    min_rta_width=1,
                    allow_socd=False,
                    route_variants=36,
                    flaw_trials=16,
                    workers=8,
                    verify_runs=verify_runs,
                    ram_x_addr=ram_map.player_x_addr,
                    ram_y_addr=ram_map.player_y_addr,
                    room_addrs=ram_map.room_addrs,
                    export_fm2_path=opt_fm2_path,
                    use_cache=False,
                ),
            )

            final_entries = ar.get("stitched_movie_lines") or full_baseline_movie
            cold = adapter.cold_replay_verify(list(final_entries), runs=verify_runs)

            ge_best_ts = max((d.timesave_frames for d in ge.discoveries if d.timesave_frames > 0), default=0)
            ar_ts = int(ar.get("total_timesave_frames", 0))
            if cold.passed and ar_ts > 0:
                memory.save_regression_fm2(f"{key}_autoresearch_opt", [l for l in final_entries if l.startswith("|")], allow_socd=False)
                memory.append_finding_note(
                    "E2E AutoPILOT->AutoResearch verified",
                    f"autoresearch_timesave={ar_ts}f goexplore_timesave={ge_best_ts}f cold={cold.detail}",
                )

            elapsed = time.perf_counter() - t0
            return {
                "key": key,
                "title": title,
                "native_core": quickernes_native_available(),
                "elapsed_sec": round(elapsed, 3),
                "intro_frames": intro.frame,
                "intro_pattern": intro.pattern_name,
                "intro_fallback": intro.used_fallback,
                "ram_map": {
                    "player_x_hex": rmap_dict.get("player_x_hex"),
                    "player_y_hex": rmap_dict.get("player_y_hex"),
                    "room_addrs_hex": rmap_dict.get("room_addrs_hex"),
                },
                "autopilot_frames": len(ctrl.chimera_entries),
                "go_explore": {
                    "cells_discovered": ge.cells_discovered,
                    "rooms_seen": len(ge.rooms_seen),
                    "frames_emulated": ge.total_frames_emulated,
                    "emu_fps": round(ge.emu_fps, 1),
                    "dedup_l1_hits": ge.dedup_l1_hits,
                    "dedup_l2_hits": ge.dedup_l2_hits,
                    "furthest_cell": ge.furthest_cell,
                    "best_timesave_frames": ge_best_ts,
                    "discoveries_count": len(ge.discoveries),
                },
                "autoresearch": {
                    "segments_analyzed": int(ar.get("segments_evaluated", 0)),
                    "segments_improved": int(ar.get("kept_segments", 0)),
                    "total_timesave_frames": ar_ts,
                    "stitched_frames": int(ar.get("stitched_frames", len(final_entries))),
                    "socd_used": bool(ar.get("socd_used", base_socd)),
                },
                "cold_verify": {
                    "passed": cold.passed,
                    "runs": cold.runs,
                    "detail": cold.detail,
                },
                "socd_used": bool(base_socd or ar.get("socd_used", False)),
                "fm2_files": [baseline_fm2_path.name, opt_fm2_path.name],
                "memory_slug": memory.memory_dir.name,
            }
        finally:
            ckpt.close()
    finally:
        adapter.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run E2E AutoPILOT -> GoExplore -> AutoResearch NES pipeline.")
    parser.add_argument("--waves", type=int, default=8)
    parser.add_argument("--verify", type=int, default=10)
    parser.add_argument("--out-dir", type=Path, default=OUT_DIR_DEFAULT)
    args = parser.parse_args(argv)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, Any]] = []
    for key, title, rom_path in _default_rom_roster():
        res = run_single_rom_e2e(key, title, rom_path, out_dir=args.out_dir, waves=args.waves, verify_runs=args.verify)
        results.append(res)
        print(
            f"[{key}] elapsed={res['elapsed_sec']}s cells={res['go_explore']['cells_discovered']} "
            f"fps={res['go_explore']['emu_fps']:,.0f} ge_ts={res['go_explore']['best_timesave_frames']}f "
            f"ar_ts={res['autoresearch']['total_timesave_frames']}f cold={res['cold_verify']['passed']} "
            f"socd={res['socd_used']}",
            flush=True,
        )

    summary_path = args.out_dir / "e2e_summary.json"
    summary_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
