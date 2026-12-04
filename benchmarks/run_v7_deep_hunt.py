"""Phase 4D v0.7.0 autonomous deep-hunt & verification suite (Nova, Super Bat Puncher, Bobl)."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import time
from typing import Any

from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter, chimera_available
from retrotas.analysis.concolic_z3 import solve_concolic_branch_flip
from retrotas.analysis.disasm6502 import disassemble_all_banks
from retrotas.analysis.ram_tracker import (
    auto_discover_nes_ram,
    auto_reach_gameplay_with_status,
    refine_ram_map_from_timeline,
)
from retrotas.analysis.static_flaws import scan_static_flaws
from retrotas.fuzz.autopilot import (
    AutoresearchConfig,
    run_autoresearch_segments,
    run_full_level_autopilot,
)
from retrotas.fuzz.go_explore import (
    GoExploreConfig,
    GoExploreDiscovery,
    build_go_explore_seeds_from_entries,
    run_go_explore_nes,
)
from retrotas.fuzz.hunter import _ram_map_to_known_vars, probe_wall_barriers
from retrotas.fuzz.mutators import has_socd_conflict
from retrotas.probes.detectors import WallBarrier

ROOT = Path(__file__).resolve().parents[1]


def _sanitize_text(text: str) -> str:
    home_str = str(Path.home())
    if home_str:
        return text.replace(home_str, "~")
    return text


def _find_bobl_rom() -> Path:
    for cand in (
        ROOT / ".build/roms/böbl-1.1.nes",
        ROOT / ".build/roms/bobl/böbl-1.1.nes",
        ROOT / ".build/roms/blind/böbl-1.1.nes",
        Path.home() / "Downloads/böbl-1.1.nes",
    ):
        if cand.exists():
            return cand
    return ROOT / ".build/roms/böbl-1.1.nes"


TARGET_ROMS: list[tuple[str, str, Path]] = [
    ("nova", "Nova the Squirrel v1.0.6a", ROOT / ".build/roms/nova.nes"),
    ("sbp", "Super Bat Puncher Demo", ROOT / ".build/roms/sbp/Super Bat Puncher Demo.nes"),
    ("bobl", "Bobl 1.1", _find_bobl_rom()),
]


def _ines_info(rom_path: Path) -> tuple[int, int, int]:
    hdr = rom_path.read_bytes()[:16]
    if len(hdr) < 16 or hdr[:4] != b"NES\x1a":
        return 0, 0, 0
    mapper = (hdr[6] >> 4) | (hdr[7] & 0xF0)
    prg_kb = int(hdr[4]) * 16
    chr_kb = int(hdr[5]) * 8
    return mapper, prg_kb, chr_kb


def run_deep_hunt_for_rom(
    key: str,
    title: str,
    rom_path: Path,
    *,
    waves: int = 120,
    cells_per_wave: int = 4,
    trials_per_cell: int = 24,
    horizon: int = 24,
    autopilot_frames: int = 2400,
    verify_runs: int = 10,
    workers: int = 8,
    out_dir: Path,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    mapper, prg_kb, chr_kb = _ines_info(rom_path)
    adapter = ChimeraAdapter(rom_path)
    ckpt0: Checkpoint | None = None
    seeds: list[Checkpoint] = []

    try:
        # 1. Autonomous Intro / Title Bypass
        intro_res = auto_reach_gameplay_with_status(adapter, max_intro_frames=1800)
        ckpt0 = adapter.create_checkpoint(intro_res.movie_lines, intro_res.frame)

        # 2. Initial RAM & 16-bit Auto-Discovery + Lossless Coverage
        rollout = (["|.......R|"] * 24) + (["|A......R|"] * 8) + (["|.B.....R|"] * 24) + (["|A......R|"] * 8)
        tl_init = adapter.capture_full_ram_timeline(ckpt0, rollout)
        ram_map_init = auto_discover_nes_ram(adapter, ckpt0, movie_entries=rollout, ram_timeline=tl_init)
        bmap0, _, _, _ = adapter.run_pc_probe(ckpt0, rollout)

        # 3. Full-Level AutoPILOT Traversal (1,500-2,400+ frames) with Go-Explore Stall Bridging
        ap_res = run_full_level_autopilot(
            adapter,
            ckpt0,
            ram_map_init,
            max_frames=autopilot_frames,
            segment_max_frames=400,
            stagnation_frames=72,
            go_explore_burst_waves=6,
            go_explore_horizon=horizon,
            workers=workers,
            allow_socd=False,
            save_memory=True,
        )

        # 4. Long-Timeline RAM Refinement & Refined Wall Probing
        refine_seq = ap_res.chimera_entries[:600] if ap_res.chimera_entries else rollout
        tl_long = adapter.capture_full_ram_timeline(ckpt0, refine_seq)
        ram_map = refine_ram_map_from_timeline(
            ram_map_init,
            tl_long,
            scene_transitions=None,
        )

        # 5. Clean Universal Static 6502 Flaw Scan
        all_banks = disassemble_all_banks(
            ckpt0.prg_rom,
            mapper_id=ckpt0.mapper_id,
            ines_header=ckpt0.ines_header or None,
        )
        static_flaws = scan_static_flaws(
            all_banks,
            oracle_filter="all",
            filter_noise=True,
            use_z3=True,
            max_findings=60,
            known_vars=_ram_map_to_known_vars(ram_map),
            visited_pc_bitmap=bmap0,
        )
        flaws_by_kind: dict[str, int] = {}
        for sf in static_flaws:
            flaws_by_kind[sf.kind] = flaws_by_kind.get(sf.kind, 0) + 1

        # 6. Warm-Start Seeds & Wall Barriers along Full-Level Trajectory
        seeds_all = build_go_explore_seeds_from_entries(
            adapter,
            ckpt0,
            ap_res.chimera_entries,
            ram_map,
            stride_frames=48,
        )
        # Keep evenly spaced + room transition + wall seeds capped cleanly
        if len(seeds_all) > 36:
            step = max(1, len(seeds_all) // 36)
            seeds = seeds_all[::step][:36]
            for s in seeds_all:
                if s not in seeds:
                    s.close()
        else:
            seeds = seeds_all

        all_barriers: list[WallBarrier] = []
        seen_w: set[tuple[str, int]] = set()
        probe_pts: list[Checkpoint] = [ckpt0] + [seeds[i] for i in (len(seeds) // 3, (2 * len(seeds)) // 3) if 0 <= i < len(seeds)]
        for pt in probe_pts:
            bs = probe_wall_barriers(
                adapter,
                pt,
                x_addr=ram_map.player_x_addr,
                x_hi_addr=ram_map.player_x_hi_addr,
                y_addr=ram_map.player_y_addr,
                horizon=32,
            )
            for wb, _pfx in bs:
                wk = (wb.direction, wb.wall_x // 8)
                if wk not in seen_w:
                    seen_w.add(wk)
                    all_barriers.append(wb)

        # 7. Deep Warm-Started Go-Explore v2 Search (100+ waves, 200k-500k+ frames)
        ge_res = run_go_explore_nes(
            adapter,
            ckpt0,
            ram_map,
            cfg=GoExploreConfig(
                waves=waves,
                cells_per_wave=cells_per_wave,
                trials_per_cell=trials_per_cell,
                horizon_frames=horizon,
                workers=workers,
                allow_socd=False,
                verify_runs=verify_runs,
                verify_top_k=5,
                save_memory=True,
                use_concolic=True,
                concolic_budget=3,
                track_pc_novelty=True,
                wall_barriers=tuple(all_barriers),
            ),
            seed_checkpoints=seeds,
        )

        # Ensure every genuine anomaly (excluding local_cell_shortcut & frontier_room_transition) goes through 10/10 cold replay
        header_lines = [l for l in ckpt0.movie_prefix if not l.startswith("|")]
        if not header_lines:
            header_lines = [f"LogKey:{ckpt0.input_key}"]
        verified_anomalies: list[dict[str, Any]] = []
        local_shortcuts = 0
        frontier_transitions = 0
        for d in ge_res.discoveries:
            if d.classification == "local_cell_shortcut":
                local_shortcuts += 1
                continue
            if d.classification == "frontier_room_transition":
                frontier_transitions += 1
                continue
            socd_flag = d.socd_used or any(has_socd_conflict(line) for line in d.entries)
            if d.cold_verified is None and verify_runs > 0 and len(verified_anomalies) < 12:
                v = adapter.cold_replay_verify(header_lines + d.entries, runs=verify_runs)
                d.cold_verified = v.passed
                d.cold_detail = _sanitize_text(v.detail)
            if d.cold_verified and not socd_flag:
                verified_anomalies.append(
                    {
                        "source": "go_explore",
                        "classification": d.classification,
                        "kind": d.kind,
                        "frame": d.frame,
                        "timesave_frames": d.timesave_frames,
                        "world_x": d.world_x,
                        "room": list(d.room),
                        "entries_count": len(d.entries),
                        "cold_verified": True,
                        "cold_detail": _sanitize_text(d.cold_detail),
                        "socd_used": False,
                        "requires_cycle_accurate_emu": d.requires_cycle_accurate_emu,
                        "details": d.details,
                    }
                )

        # 8. Concolic Z3 v2 Branch Flip Checks (at gameplay start + frontier wall seed)
        concolic_flips: list[dict[str, Any]] = []
        for tag, target_ckpt in [("gameplay_start", ckpt0)] + ([("frontier_mid", seeds[len(seeds) // 2])] if seeds else []):
            try:
                c_res = solve_concolic_branch_flip(
                    adapter,
                    target_ckpt,
                    seed_entries=["|........|", "|........|"],
                    controller_addr=ram_map.controller_addr,
                    allow_socd=False,
                    verify_runs=verify_runs,
                    max_candidates=4,
                )
                concolic_flips.append(
                    {
                        "anchor": tag,
                        "anchor_frame": target_ckpt.frame,
                        "solved": c_res.solved,
                        "branch_pc": f"0x{c_res.branch_pc:04X}" if c_res.branch_pc is not None else None,
                        "alt_pc": f"0x{c_res.alt_pc:04X}" if c_res.alt_pc is not None else None,
                        "target_pc": f"0x{c_res.target_pc:04X}" if c_res.target_pc is not None else None,
                        "branch_flipped_in_emu": c_res.branch_flipped_in_emu,
                        "taint_branches_seen": c_res.taint_branches_seen,
                        "frames_solved": len(c_res.candidate_entries),
                        "cold_verified": c_res.cold_verified,
                        "cold_detail": _sanitize_text(c_res.cold_detail),
                        "socd_used": c_res.socd_used,
                    }
                )
            except Exception as exc:
                concolic_flips.append({"anchor": tag, "solved": False, "error": _sanitize_text(f"{type(exc).__name__}: {exc}")})

        # Export longest verified Go-Explore .fm2 cleanly into out_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{key}_furthest.fm2").write_text(ge_res.furthest_fm2, encoding="utf-8")

        return {
            "key": key,
            "title": title,
            "rom_file": rom_path.name,
            "mapper": mapper,
            "prg_kb": prg_kb,
            "chr_kb": chr_kb,
            "status": "completed",
            "elapsed_sec": round(time.perf_counter() - t0, 3),
            "intro": {
                "frames_skipped": intro_res.frame,
                "fallback": intro_res.used_fallback,
                "pattern": intro_res.pattern_name,
            },
            "ram_map_initial": ram_map_init.to_dict(),
            "ram_map_refined": ram_map.to_dict(),
            "static_scan": {
                "flaws_total": len(static_flaws),
                "flaws_by_kind": flaws_by_kind,
                "dpcm_false_positives": flaws_by_kind.get("dpcm_controller_glitch", 0),
            },
            "autopilot": ap_res.to_dict(),
            "wall_barriers_found": [asdict(wb) for wb in all_barriers],
            "go_explore": {
                "cells_discovered": ge_res.cells_discovered,
                "rooms_seen": ge_res.rooms_seen,
                "unique_states_hashed": ge_res.unique_states_hashed,
                "total_frames_emulated": ge_res.total_frames_emulated,
                "emu_fps": round(ge_res.emu_fps, 1),
                "dedup_l1_hits": ge_res.dedup_l1_hits,
                "dedup_l2_hits": ge_res.dedup_l2_hits,
                "furthest_cell": ge_res.furthest_cell,
                "local_cell_shortcuts_count": local_shortcuts,
                "frontier_transitions_count": frontier_transitions,
                "verified_anomalies_count": len(verified_anomalies),
                "verified_anomalies": verified_anomalies,
            },
            "concolic_v2": concolic_flips,
        }
    finally:
        for sc in seeds:
            sc.close()
        if ckpt0 is not None:
            ckpt0.close()
        adapter.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Phase 4D v0.7.0 deep live ROM hunt & verification")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "results/v7-deep-hunt")
    parser.add_argument("--waves", type=int, default=120)
    parser.add_argument("--cells-per-wave", type=int, default=4)
    parser.add_argument("--trials-per-cell", type=int, default=24)
    parser.add_argument("--horizon", type=int, default=24)
    parser.add_argument("--autopilot-frames", type=int, default=2400)
    parser.add_argument("--verify", type=int, default=10)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--roms", type=str, default="nova,sbp,bobl")
    args = parser.parse_args()

    if not chimera_available():
        raise SystemExit("chimera-run / core missing in .build/local/")

    wanted = {k.strip().lower() for k in args.roms.split(",") if k.strip()}
    results: list[dict[str, Any]] = []
    args.out_dir.mkdir(parents=True, exist_ok=True)

    for key, title, rom_path in TARGET_ROMS:
        if key not in wanted:
            continue
        if not rom_path.exists():
            print(f"[{key}] SKIPPED (ROM missing locally: {rom_path.name})", flush=True)
            continue
        print(f"[{key}] Starting deep hunt ({title})...", flush=True)
        entry = run_deep_hunt_for_rom(
            key,
            title,
            rom_path,
            waves=args.waves,
            cells_per_wave=args.cells_per_wave,
            trials_per_cell=args.trials_per_cell,
            horizon=args.horizon,
            autopilot_frames=args.autopilot_frames,
            verify_runs=args.verify,
            workers=args.workers,
            out_dir=args.out_dir,
        )
        # Segmented AutoResearch verification pass on first 480f of AutoPILOT path
        ad_ar = ChimeraAdapter(rom_path)
        intro_f = int(entry["intro"]["frames_skipped"])
        ar_summary: dict[str, Any]
        try:
            fm2_raw = (args.out_dir / f"{key}_furthest.fm2").read_text(encoding="utf-8").splitlines()
            hdr = [l for l in fm2_raw if l.startswith("LogKey:")]
            rows = [l for l in fm2_raw if l.startswith("|")]
            slice_movie = hdr + rows[: intro_f + 480]
            ar_res = run_autoresearch_segments(
                ad_ar,
                movie_lines=slice_movie,
                cfg=AutoresearchConfig(
                    start_frame=intro_f,
                    max_segments=3,
                    route_variants=24,
                    flaw_trials=12,
                    min_rta_width=2,
                    workers=args.workers,
                    allow_socd=False,
                    verify_runs=args.verify,
                ),
            )
            ar_summary = {
                "segments_evaluated": ar_res["segments_evaluated"],
                "kept_segments": ar_res["kept_segments"],
                "discarded_segments": ar_res["discarded_segments"],
                "total_timesave_frames": ar_res["total_timesave_frames"],
                "socd_used": ar_res["socd_used"],
            }
        except Exception as exc:
            ar_summary = {"error": _sanitize_text(f"{type(exc).__name__}: {exc}")}
        entry["autoresearch"] = ar_summary
        results.append(entry)

        ge = entry["go_explore"]
        ap = entry["autopilot"]
        print(
            f"[{key}] done in {entry['elapsed_sec']}s | intro={intro_f}f (fb={entry['intro']['fallback']}) | "
            f"AutoPILOT={ap['total_frames']}f (rooms={len(ap['rooms_visited'])}, bridged={ap['stalls_bridged']}/{ap['stalls_encountered']}) | "
            f"GoExplore={ge['cells_discovered']} cells, {ge['total_frames_emulated']:,}f @ {ge['emu_fps']:,.0f} fps, "
            f"anomalies={ge['verified_anomalies_count']} (local_shortcuts={ge['local_cell_shortcuts_count']}) | "
            f"Concolic={[c.get('solved') for c in entry['concolic_v2']]}",
            flush=True,
        )

    (args.out_dir / "deep_hunt_summary.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    md_lines = [
        "# RetroTAS v0.7.0 Deep Live Hunt Report (Phase 4D)",
        "",
        "| ROM | Intro | Refined RAM (X / X_hi / Y / Room) | AutoPILOT | Go-Explore | Verified Anomalies | Concolic Z3 v2 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in results:
        rmap = r["ram_map_refined"]
        ap = r["autopilot"]
        ge = r["go_explore"]
        c_ok = sum(1 for c in r["concolic_v2"] if c.get("solved") and c.get("cold_verified"))
        c_tot = len(r["concolic_v2"])
        md_lines.append(
            f"| {r['title']} | {r['intro']['frames_skipped']}f (fb={r['intro']['fallback']}) | "
            f"`{rmap['player_x_hex']}` / `{rmap['player_x_hi_hex']}` / `{rmap['player_y_hex']}` / `{rmap['room_addrs_hex']}` | "
            f"{ap['total_frames']}f ({len(ap['rooms_visited'])} rooms, bridged {ap['stalls_bridged']}/{ap['stalls_encountered']}) | "
            f"{ge['cells_discovered']} cells, {ge['total_frames_emulated']:,}f @ {ge['emu_fps']:,.0f} fps | "
            f"{ge['verified_anomalies_count']} verified ({ge['local_cell_shortcuts_count']} local shortcuts) | "
            f"{c_ok}/{c_tot} cold 10/10 |"
        )
    (args.out_dir / "DEEP_HUNT_REPORT.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
