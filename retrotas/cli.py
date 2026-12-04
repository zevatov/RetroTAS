"""Unified CLI for RetroTAS (MCP server, static 6502/C scan, beam-search reach, fuzzing, Track B timing, and audits)."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
from typing import Any

from retrotas import __version__
from retrotas.adapters.base import CpuStep
from retrotas.adapters.ccleste_adapter import CelesteAdapter
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.adapters.fm2 import load_nes_movie_lines
from retrotas.adapters.quickernes_native import _parse_ines_rom, find_quickernes_lib, quickernes_native_available
from retrotas.analysis.coverage import CoverageTracker
from retrotas.analysis.disasm6502 import disassemble_all_banks, disassemble_prg
from retrotas.analysis.ram_tracker import profile_ram_timeline
from retrotas.analysis.static_flaws import (
    analyze_with_radare2,
    find_code_for_ram,
    scan_c_source_flaws,
    scan_static_flaws,
)
from retrotas.fuzz.amplifier import amplify_nes_finding
from retrotas.fuzz.autopilot import Phase4eCampaignConfig, run_phase4e_campaign
from retrotas.fuzz.findings import FindingGraph, FindingNode
from retrotas.fuzz.fuzzer import ChimeraFuzzConfig, ChimeraFuzzer
from retrotas.fuzz.hunter import (
    AutonomousHuntConfig,
    HuntConfig,
    PlaythroughHuntConfig,
    hunt_autonomous_nes,
    hunt_nes_flaws,
    hunt_playthrough_nes,
)
from retrotas.fuzz.mutators import NES_BUTTON_CHARS
from retrotas.fuzz.navigator import (
    CelesteNavConfig,
    NesNavConfig,
    reach_celeste_target,
    reach_nes_target,
)
from retrotas.mcp_server import main as run_mcp_server
from retrotas.paths import (
    normalized_host_arch,
    resolve_ccleste_paths,
    resolve_default_core,
    resolve_default_runner,
    resolve_retrotas_root,
)
from retrotas.probes.detectors import DetectorConfig, DetectorSuite
from retrotas.timing.scenario import ScenarioConfig, run_scenario
from retrotas.verify.mesen_cross_check import find_mesen2_binary
from retrotas.verify.report import write_speedrunner_report
from retrotas.verify.verifier import verify_celeste_cold, verify_chimera_cold


def _button_mask(chars: str) -> int:
    mask = 0
    for i, ch in enumerate(NES_BUTTON_CHARS):
        if ch in chars:
            mask |= 1 << i
    return mask


def _parse_int(value: str) -> int:
    s = value.strip()
    if s.startswith("$"):
        return int(s[1:], 16)
    return int(s, 0)


def _load_movie_lines(movie_path: Path | None) -> list[str]:
    if movie_path is None:
        return ["|........|"] * 5
    return load_nes_movie_lines(movie_path, allow_socd=False)


def _write_json_or_print(payload: dict[str, Any], out: Path | None) -> None:
    text = json.dumps(payload, indent=2)
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
    print(text)


def _load_nes_prg_with_optional_trace(
    game: Path,
    movie: Path | None,
    frame: int,
) -> tuple[bytes, bytes, int, list[CpuStep], bool]:
    """Load PRG/mapper cleanly in pure Python when static, adding live Chimera CPU traces when staged."""
    if not game.is_file():
        raise SystemExit(f"ROM file not found: {game}")
    if chimera_available():
        lines = _load_movie_lines(movie)
        adapter = ChimeraAdapter(game)
        ckpt = adapter.create_checkpoint(lines, frame)
        try:
            _, trace, _ = adapter.inspect_sequence(ckpt, ["|........|"] * 5, trace_frames=5)
            return ckpt.prg_rom, ckpt.ines_header, ckpt.mapper_id, trace, True
        finally:
            ckpt.close()
            adapter.close()
    if movie is not None or frame != 0:
        raise SystemExit(
            "Runtime checkpointing (--movie / --frame != 0) requires chimera-run and quickerNES core. "
            "Run './scripts/setup_chimera.sh' or 'retrotas doctor' to diagnose."
        )
    hdr, prg_rom, mapper_id = _parse_ines_rom(game.read_bytes())
    return prg_rom, hdr, mapper_id, [], False


def _cmd_doctor(args: argparse.Namespace) -> None:
    import platform

    root = resolve_retrotas_root()
    runner = resolve_default_runner(root)
    core = resolve_default_core(root)
    qlib = find_quickernes_lib()
    mesen_bin = find_mesen2_binary()
    celeste_src, celeste_lib = resolve_ccleste_paths(root)
    fixture_rom = root / "results/timing-race/timing-race.nes"
    pkgs = {pkg: (importlib.util.find_spec(pkg) is not None) for pkg in ("mcp", "z3", "capstone", "r2pipe", "mypy")}

    chimera_ok = runner.exists() and core.exists()
    qnative_ok = qlib is not None
    mesen_ok = mesen_bin is not None
    celeste_src_ok = (celeste_src / "celeste.c").is_file()

    hints: list[str] = []
    if not pkgs["z3"] or not pkgs["capstone"]:
        hints.append('pip install -e ".[analysis]"   # enables Concolic Z3 & capstone')
    if not chimera_ok:
        hints.append("./scripts/setup_chimera.sh     # stages chimera-run (required for 10/10 cold proofs)")
    if not qnative_ok:
        hints.append("./scripts/build_quickernes.sh  # optional in-process libquickerNES (>250k emu-fps)")
    if not mesen_ok:
        hints.append("./scripts/setup_mesen2.sh      # optional cycle-accurate Mesen 2.1.1 cross-checks")

    report: dict[str, Any] = {
        "retrotas_version": __version__,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "host_arch": normalized_host_arch(),
        "workspace_root": str(root),
        "packages": pkgs,
        "backends": {
            "chimera_runner": {"path": str(runner), "exists": runner.exists()},
            "chimera_core": {"path": str(core), "exists": core.exists()},
            "libquickernes": {"path": str(qlib) if qlib else None, "available": qnative_ok},
            "mesen2": {"path": str(mesen_bin) if mesen_bin else None, "available": mesen_ok},
            "ccleste": {
                "source_dir": str(celeste_src),
                "source_exists": celeste_src_ok,
                "shared_lib": str(celeste_lib),
                "shared_lib_exists": celeste_lib.is_file(),
            },
            "fixture_rom": {"path": str(fixture_rom), "exists": fixture_rom.is_file()},
        },
        "capabilities": {
            "static_nes_scan_and_disasm": True,
            "concolic_z3": pkgs["z3"],
            "live_nes_fuzz_and_10x_cold_proof": chimera_ok,
            "high_speed_go_explore_native": qnative_ok,
            "cycle_accurate_mesen2_parity": mesen_ok,
            "celeste_research": celeste_src_ok,
        },
        "recommended_setup_commands": hints,
    }
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return

    print(f"RetroTAS {__version__} ({report['python_version']}, {report['host_arch']})")
    print(f"Workspace root: {root}")
    print(
        "Optional Python packages: "
        + ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in pkgs.items())
    )
    print(f"  chimera-run    : {'OK' if runner.exists() else 'MISSING'} ({runner})")
    print(f"  chimeraCore    : {'OK' if core.exists() else 'MISSING'} ({core})")
    print(f"  libquickerNES  : {'OK' if qnative_ok else 'missing'} ({qlib or 'not built'})")
    print(f"  Mesen 2.1.1    : {'OK' if mesen_ok else 'missing'} ({mesen_bin or 'not installed'})")
    print(f"  ccleste C host : {'OK' if celeste_src_ok else 'missing'} ({celeste_src})")
    print(f"  timing fixture : {'OK' if fixture_rom.is_file() else 'missing'} ({fixture_rom})")
    if hints:
        print("\nNext optional setup steps:")
        for h in hints:
            print(f"  {h}")


def _cmd_disasm(args: argparse.Namespace) -> None:
    prg_rom, ines_hdr, mapper_id, trace, live_trace = _load_nes_prg_with_optional_trace(
        args.game, args.movie, args.frame
    )
    cov = CoverageTracker()
    if trace:
        cov.ingest_baseline(trace)
    if args.all_banks:
        ab = disassemble_all_banks(
            prg_rom,
            visited_steps=trace,
            mapper_id=mapper_id,
            ines_header=ines_hdr or None,
        )
        summary = {
            "mapper_id": ab.mapper_id,
            "runtime_trace_available": live_trace,
            "total_prg_bytes": ab.total_prg_bytes,
            "bank_size": ab.bank_size,
            "num_banks": ab.num_banks,
            "mapping_note": ab.mapping_note,
            "pointer_tables": [t.to_dict() for t in ab.pointer_tables],
            "vectors": {k: f"0x{v:04X}" for k, v in ab.vectors.items()},
            "banks": [
                {
                    "bank": b.bank_index,
                    "cpu_base": f"0x{b.cpu_base:04X}",
                    "instructions": len(b.instructions),
                    "cfg_count": b.cfg_count,
                    "island_count": b.island_count,
                }
                for b in ab.banks
            ],
        }
        print(json.dumps(summary, indent=2))
        if args.bank is not None and 0 <= args.bank < ab.num_banks:
            print(
                "\n"
                + "\n".join(
                    i.format_line(visited=(i.address in cov.visited_pcs))
                    for i in ab.banks[args.bank].instructions[: args.limit]
                )
            )
    else:
        rep = disassemble_prg(prg_rom, visited_steps=trace)
        print(rep.format_text(visited_pcs=cov.visited_pcs, limit=args.limit))


def _cmd_scan(args: argparse.Namespace) -> None:
    if args.celeste_src is not None:
        flaws = scan_c_source_flaws(args.celeste_src)
        _write_json_or_print(
            {"source": str(args.celeste_src), "found": len(flaws), "flaws": flaws},
            args.out,
        )
        return

    if args.game is None:
        raise SystemExit("scan requires either --game <rom.nes> or --celeste-src <celeste.c>")

    prg_rom, ines_hdr, mapper_id, trace, live_trace = _load_nes_prg_with_optional_trace(
        args.game, args.movie, args.frame
    )
    ab = disassemble_all_banks(
        prg_rom,
        visited_steps=trace,
        mapper_id=mapper_id,
        ines_header=ines_hdr or None,
    )
    if args.ram_addr is not None:
        addr = _parse_int(args.ram_addr)
        refs = find_code_for_ram(ab, addr, bank_index=args.bank, limit=args.limit)
        payload: dict[str, Any] = {
            "ram_address": f"0x{addr:04X}",
            "runtime_trace_available": live_trace,
            "num_banks": ab.num_banks,
            "matches_count": len(refs),
            "matches": [r.to_dict() for r in refs],
        }
        _write_json_or_print(payload, args.out)
        return

    static_flaws = scan_static_flaws(
        ab,
        bank_index=args.bank,
        oracle_filter=args.oracle,
        max_findings=args.limit,
        use_z3=args.z3,
    )
    by_kind: dict[str, int] = {}
    for f in static_flaws:
        by_kind[f.kind] = by_kind.get(f.kind, 0) + 1
    payload = {
        "game": str(args.game),
        "runtime_trace_available": live_trace,
        "num_banks": ab.num_banks,
        "mapping_note": ab.mapping_note,
        "total_decoded_instructions": sum(len(b.instructions) for b in ab.banks),
        "total_cfg_instructions": sum(b.cfg_count for b in ab.banks),
        "flaws_returned": len(static_flaws),
        "counts_by_kind": by_kind,
        "flaws": [f.to_dict() for f in static_flaws],
    }
    if args.r2:
        target_bank = args.bank if args.bank is not None else ab.active_hi_idx
        cpu_base = ab.banks[target_bank].cpu_base if 0 <= target_bank < ab.num_banks else 0xC000
        payload["radare2"] = analyze_with_radare2(
            prg_rom,
            bank_index=target_bank,
            bank_size=ab.bank_size,
            cpu_base=cpu_base,
        )
    _write_json_or_print(payload, args.out)


def _cmd_reach(args: argparse.Namespace) -> None:
    if args.celeste:
        adapter_c = CelesteAdapter()
        if args.level is not None:
            adapter_c.reset_with_room(args.level)
        else:
            adapter_c.reset_with_prefix([])
        ckpt_state = adapter_c.save_state()
        res_c = reach_celeste_target(
            adapter_c,
            ckpt_state,
            CelesteNavConfig(
                goal_kind=args.goal_kind,
                target_x=args.target_x,
                target_y=args.target_y,
                target_object=args.target_obj,
                tolerance=args.tolerance,
                forbid_key=args.forbid_key,
                beam_width=args.beam_width,
                max_frames=args.max_frames,
                chunk_frames=args.chunk_frames,
            ),
        )
        cold_ok: bool | None = None
        cold_detail = ""
        if args.verify > 0 and res_c.inputs:
            cold_ok, _st, digests = verify_celeste_cold(
                adapter_c,
                res_c.inputs,
                runs=args.verify,
                start_level=args.level,
            )
            cold_detail = f"{args.verify}/{args.verify} identical ({digests[0]})" if cold_ok else f"mismatch: {digests}"
        payload_c: dict[str, Any] = {
            "target": "celeste",
            "level": args.level,
            "reached": res_c.reached,
            "frames_used": res_c.frames_used,
            "evaluations": res_c.evaluations,
            "elapsed_sec": res_c.elapsed_sec,
            "best_distance": res_c.best_distance,
            "detail": res_c.detail,
            "trigger_events": res_c.trigger_events,
            "inputs": res_c.inputs,
            "cold_verified": cold_ok,
            "cold_detail": cold_detail,
        }
        _write_json_or_print(payload_c, args.out)
        return

    if args.game is None:
        raise SystemExit("reach requires --celeste or --game <rom.nes>")

    lines = _load_movie_lines(args.movie)
    adapter = ChimeraAdapter(args.game)
    ckpt = adapter.create_checkpoint(lines, args.frame)
    try:
        res_n = reach_nes_target(
            adapter,
            ckpt,
            NesNavConfig(
                goal_kind=args.goal_kind,
                ram_x_addr=_parse_int(args.ram_x) if args.ram_x else None,
                ram_y_addr=_parse_int(args.ram_y) if args.ram_y else None,
                ram_x_hi_addr=_parse_int(args.ram_x_hi) if args.ram_x_hi else None,
                ram_y_hi_addr=_parse_int(args.ram_y_hi) if args.ram_y_hi else None,
                goal_ram_addr=_parse_int(args.goal_ram) if args.goal_ram else None,
                goal_ram_val=_parse_int(args.goal_val),
                oam_slot=args.oam_slot,
                oam_tile_id=_parse_int(args.oam_tile) if args.oam_tile else None,
                oam_tile_ids=tuple(_parse_int(t) for t in args.oam_tiles.split(",") if t.strip()) if args.oam_tiles else (),
                target_x=int(args.target_x),
                target_y=int(args.target_y),
                target_val=_parse_int(args.target_val),
                target_pc=_parse_int(args.target_pc) if args.target_pc else None,
                tolerance=int(args.tolerance),
                beam_width=args.beam_width,
                stage_frames=args.stage_frames,
                chunk_frames=args.chunk_frames,
                max_stages=args.max_stages,
                workers=args.workers,
                allowed_buttons=_button_mask(args.buttons),
            ),
        )
        cold_ok_n: bool | None = None
        cold_detail_n = ""
        if args.verify > 0 and res_n.inputs:
            ver = verify_chimera_cold(adapter, ckpt.movie_prefix + res_n.inputs, runs=args.verify)
            cold_ok_n = ver.passed
            cold_detail_n = ver.detail
        payload_n: dict[str, Any] = {
            "target": "nes",
            "game": str(args.game),
            "reached": res_n.reached,
            "frames_used": res_n.frames_used,
            "evaluations": res_n.evaluations,
            "elapsed_sec": res_n.elapsed_sec,
            "best_score": res_n.best_score,
            "target_pc_hit": res_n.target_pc_hit,
            "final_watches": res_n.final_watches,
            "detail": res_n.detail,
            "inputs": res_n.inputs,
            "cold_verified": cold_ok_n,
            "cold_detail": cold_detail_n,
        }
        _write_json_or_print(payload_n, args.out)
    finally:
        ckpt.close()


def _cmd_fuzz(args: argparse.Namespace) -> None:
    lines = args.movie.read_text(encoding="utf-8").splitlines()
    rows = [l for l in lines if l.startswith("|")]
    suffix = rows[args.checkpoint : args.checkpoint + args.horizon]
    if len(suffix) < args.horizon:
        width = len(rows[0]) if rows else 10
        suffix.extend(["|" + "." * (width - 2) + "|"] * (args.horizon - len(suffix)))

    adapter = ChimeraAdapter(args.game)
    ckpt = adapter.create_checkpoint(lines, args.checkpoint)
    try:
        ram_tl = adapter.capture_full_ram_timeline(ckpt, suffix)
        prof = profile_ram_timeline(ram_tl)
        _, base_trace, _ = adapter.inspect_sequence(ckpt, suffix, trace_frames=min(len(suffix), 60))
        cov = CoverageTracker()
        cov.ingest_baseline(base_trace)
        suite = DetectorSuite(config=DetectorConfig())
        fuzzer = ChimeraFuzzer(adapter, ckpt, suffix, prof, detector_suite=suite, coverage_tracker=cov)
        hits, stats = fuzzer.run(
            ChimeraFuzzConfig(
                trials=args.trials,
                workers=args.workers,
                seed=args.seed,
                allowed_buttons=_button_mask(args.buttons),
            )
        )
        graph = FindingGraph()
        for h in hits:
            if h.anomalies and h.final_ram is not None:
                fp = graph.fingerprint_ram(h.final_ram, extra=str(h.coverage.non_rom_pcs if h.coverage else []))
                node = FindingNode(
                    node_id=f"n_{fp[:8]}",
                    title=h.anomalies[0].kind,
                    kind="ace" if (h.coverage and h.coverage.non_rom_pcs) else "anomaly",
                    state_fingerprint=fp,
                    controlled_primitives=[f"${d.address:04X}:{d.before}->{d.after}" for d in h.ram_diffs_vs_baseline[:10]],
                    checkpoint_frame=args.checkpoint,
                    suffix_entries=h.entries,
                    evidence={"events": [a.description for a in h.anomalies]},
                )
                graph.add_node(node)

        amp_summary = None
        if args.amplify and hits:
            amp = amplify_nes_finding(
                adapter,
                ckpt,
                hits[0].entries,
                suffix,
                prof,
                cov,
                graph,
                workers=args.workers,
                allowed_buttons=_button_mask(args.buttons),
            )
            amp_summary = amp.summary

        args.out.mkdir(parents=True, exist_ok=True)
        for node in list(graph.nodes.values())[:3]:
            ver = verify_chimera_cold(
                adapter,
                ckpt.movie_prefix + node.suffix_entries,
                runs=args.verify,
                export_dir=args.out / node.node_id,
            )
            node.cold_verified = ver.passed
            node.verification_detail = ver.detail

        graph.save(args.out / "finding_graph.json")
        out_report = {"stats": stats, "ram_profile": prof.summary_dict(), "amplification": amp_summary}
        (args.out / "report.json").write_text(json.dumps(out_report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(out_report, indent=2))
    finally:
        ckpt.close()


def _cmd_audit(args: argparse.Namespace) -> None:
    if args.suite in ("track-a", "all"):
        from benchmarks.run_track_a import run_all_track_a

        summary = run_all_track_a()
        print(json.dumps({"track_a_sections": list(summary.keys())}, indent=2))
    if args.suite in ("v2", "all"):
        from benchmarks.run_v2_audit import main as run_v2_main

        run_v2_main()
    if args.suite in ("v3", "all"):
        from benchmarks.run_v3_hunt import main as run_v3_main

        run_v3_main()


def _cmd_concolic(args: argparse.Namespace) -> None:
    from retrotas.analysis.concolic_z3 import solve_concolic_branch_flip, solve_concolic_inputs

    adapter = ChimeraAdapter(args.game)
    lines = _load_movie_lines(args.movie)
    ckpt = adapter.create_checkpoint(lines, args.frame, diskless=True)
    try:
        rows = [l for l in lines if l.startswith("|")]
        seed_seq = rows[args.frame : args.frame + max(1, args.seed_frames)] or ["|........|"] * max(1, args.seed_frames)
        btn_mask = _button_mask(args.buttons)
        if args.goal_ram is not None:
            res = solve_concolic_inputs(
                adapter,
                ckpt,
                target_ram_addr=_parse_int(args.goal_ram),
                target_op=args.target_op,
                target_val=_parse_int(args.goal_val),
                controller_addr=_parse_int(args.ctrl_addr) if args.ctrl_addr else None,
                min_frames=args.min_frames,
                max_frames=args.max_frames,
                allowed_buttons=btn_mask,
                allow_socd=args.allow_socd,
                verify_runs=args.verify,
                seed_entries=seed_seq,
            )
            payload: dict[str, Any] = {
                "mode": "ram_goal",
                "solved": res.solved,
                "controller_addr": f"0x{res.controller_addr:04X}",
                "target_desc": res.target_desc,
                "horizon_frames": res.horizon_frames,
                "candidate_entries": res.candidate_entries,
                "socd_used": res.socd_used,
                "z3_model": res.z3_model,
                "condition_met_in_emu": res.condition_met_in_emu,
                "cold_verified": res.cold_verified,
                "cold_detail": res.cold_detail,
                "notes": res.notes,
            }
        else:
            bf = solve_concolic_branch_flip(
                adapter,
                ckpt,
                seed_entries=seed_seq,
                target_pc=_parse_int(args.target_pc) if args.target_pc else None,
                controller_addr=_parse_int(args.ctrl_addr) if args.ctrl_addr else None,
                allowed_buttons=btn_mask,
                allow_socd=args.allow_socd,
                verify_runs=args.verify,
            )
            payload = {"mode": "branch_flip", **bf.to_dict()}
        _write_json_or_print(payload, args.out)
    finally:
        ckpt.close()
        adapter.close()


def _cmd_go_explore(args: argparse.Namespace) -> None:
    from dataclasses import replace as _dc_replace

    from retrotas.analysis.ram_tracker import auto_discover_nes_ram, auto_reach_gameplay_with_status
    from retrotas.fuzz.go_explore import GoExploreConfig, run_go_explore_nes

    adapter = ChimeraAdapter(args.game)
    ckpt: Any = None
    try:
        if args.movie is not None:
            lines = _load_movie_lines(args.movie)
            ckpt = adapter.create_checkpoint(lines, args.frame, diskless=True)
            intro_frame = args.frame
        else:
            intro = auto_reach_gameplay_with_status(adapter, max_intro_frames=args.max_intro_frames)
            intro_frame = intro.frame
            ckpt = adapter.create_checkpoint(intro.movie_lines, intro_frame, diskless=True)
        roll = (["|.......R|"] * 24) + (["|A......R|"] * 8) + (["|.B.....R|"] * 24) + (["|A......R|"] * 8)
        rmap = auto_discover_nes_ram(adapter, ckpt, movie_entries=roll)
        if args.ram_x or args.ram_y or args.room_addrs:
            rooms = tuple(_parse_int(a) for a in args.room_addrs.split(",") if a.strip()) if args.room_addrs else rmap.room_addrs
            rmap = _dc_replace(
                rmap,
                player_x_addr=_parse_int(args.ram_x) if args.ram_x else rmap.player_x_addr,
                player_y_addr=_parse_int(args.ram_y) if args.ram_y else rmap.player_y_addr,
                room_addrs=rooms,
            )
        res = run_go_explore_nes(
            adapter,
            ckpt,
            rmap,
            cfg=GoExploreConfig(
                waves=args.waves,
                cells_per_wave=args.cells_per_wave,
                trials_per_cell=args.trials_per_cell,
                horizon_frames=args.horizon,
                workers=args.workers,
                allow_socd=args.allow_socd,
                dedup_mode=args.dedup_mode,
                use_concolic=args.use_concolic,
                verify_runs=args.verify,
            ),
        )
        _write_json_or_print({"intro_frame": intro_frame, "ram_map": rmap.to_dict(), **res.to_dict()}, args.out)
    finally:
        if ckpt is not None:
            ckpt.close()
        adapter.close()


def _cmd_hunt(args: argparse.Namespace) -> None:
    adapter = ChimeraAdapter(args.game)
    room_addrs = tuple(_parse_int(a) for a in args.room_addrs.split(",") if a.strip()) if args.room_addrs else ()
    try:
        if args.phase4e:
            eff_export_fm2 = args.export_fm2
            if args.report_dir is not None and eff_export_fm2 is None:
                eff_export_fm2 = args.report_dir / f"{args.game.stem}_route.fm2"
            res_p4e = run_phase4e_campaign(
                adapter,
                cfg=Phase4eCampaignConfig(
                    autopilot_frames=args.autopilot_frames,
                    go_explore_waves=max(1, args.waves),
                    go_explore_horizon=max(8, args.horizon),
                    go_explore_trials_per_cell=max(8, args.trials),
                    autoresearch_max_segments=args.max_segments,
                    min_timesave=args.min_timesave,
                    min_rta_width=args.min_rta_width,
                    workers=args.workers,
                    verify_runs=args.verify,
                    allow_socd=args.allow_socd,
                    allowed_buttons=_button_mask(args.buttons) & 0xF3 if not args.allow_socd else _button_mask(args.buttons),
                    export_fm2_path=eff_export_fm2,
                    baseline_fm2_path=args.baseline_fm2,
                    mesen_bin=args.mesen_bin,
                ),
            )
            res_p4e_dict = res_p4e.to_dict()
            if args.report_dir is not None:
                rep_md = write_speedrunner_report(
                    adapter,
                    res_p4e_dict,
                    args.report_dir,
                    fm2_path=eff_export_fm2,
                )
                res_p4e_dict["report_path"] = rep_md.name
            _write_json_or_print(res_p4e_dict, args.out)
            return
        if args.autonomous:
            res = hunt_autonomous_nes(
                adapter,
                cfg=AutonomousHuntConfig(
                    frontier_waves=max(1, args.waves),
                    wall_clip_trials=max(24, args.trials),
                    seam_clip_trials=max(24, args.trials),
                    flaw_trials=max(16, args.amplify_trials),
                    top_flaws_per_wave=max(1, args.top_k),
                    allow_socd=args.allow_socd,
                    allowed_buttons=_button_mask(args.buttons),
                    workers=args.workers,
                    verify_runs=args.verify,
                ),
            )
            if args.report_dir is not None:
                rep_md = write_speedrunner_report(adapter, res, args.report_dir)
                res["report_path"] = rep_md.name
            _write_json_or_print(res, args.out)
            return
        lines = _load_movie_lines(args.movie)
        if args.playthrough:
            if args.movie is None:
                raise ValueError("--playthrough requires --movie (or use --autonomous for movie-free hunting)")
            eff_pt_fm2 = args.export_fm2
            if args.report_dir is not None and eff_pt_fm2 is None:
                eff_pt_fm2 = args.report_dir / f"{args.game.stem}_route.fm2"
            res = hunt_playthrough_nes(
                adapter,
                lines,
                cfg=PlaythroughHuntConfig(
                    start_frame=args.frame,
                    max_segments=args.max_segments,
                    allow_socd=args.allow_socd,
                    route_variants=max(24, args.trials),
                    clip_trials=max(24, args.trials),
                    flaw_trials=max(16, args.amplify_trials),
                    top_flaws_per_segment=max(1, args.top_k),
                    workers=args.workers,
                    allowed_buttons=_button_mask(args.buttons),
                    verify_runs=args.verify,
                    ram_x_addr=_parse_int(args.ram_x) if args.ram_x else None,
                    ram_y_addr=_parse_int(args.ram_y) if args.ram_y else None,
                    room_addrs=room_addrs,
                    autoresearch=args.autoresearch,
                    min_timesave=args.min_timesave,
                    min_rta_width=args.min_rta_width,
                    export_fm2_path=eff_pt_fm2,
                ),
            )
            if args.report_dir is not None:
                rep_md = write_speedrunner_report(
                    adapter,
                    res,
                    args.report_dir,
                    fm2_path=eff_pt_fm2,
                    fallback_movie_lines=lines,
                )
                res["report_path"] = rep_md.name
            _write_json_or_print(res, args.out)
            return
    finally:
        if not (args.autonomous or args.playthrough or args.phase4e):
            pass
        else:
            adapter.close()

    ckpt = adapter.create_checkpoint(lines, args.frame)
    try:
        rows = [l for l in lines if l.startswith("|")]
        base_seq = rows[args.frame : args.frame + args.horizon]
        if len(base_seq) < args.horizon:
            width = len(rows[0]) if rows else 10
            base_seq.extend(["|" + "." * (width - 2) + "|"] * (args.horizon - len(base_seq)))
        res = hunt_nes_flaws(
            adapter,
            ckpt,
            baseline_entries=base_seq,
            cfg=HuntConfig(
                flaw_id=args.flaw_id,
                auto_top_k=args.top_k,
                ram_x_addr=_parse_int(args.ram_x) if args.ram_x else None,
                ram_x_hi_addr=_parse_int(args.ram_x_hi) if args.ram_x_hi else None,
                ram_y_addr=_parse_int(args.ram_y) if args.ram_y else None,
                oam_tile_ids=tuple(_parse_int(t) for t in args.oam_tiles.split(",") if t.strip()) if args.oam_tiles else (),
                goal_ram_addr=_parse_int(args.goal_ram) if args.goal_ram else None,
                goal_ram_val=_parse_int(args.goal_val),
                baseline_finish_frame=args.baseline_finish,
                death_addrs=tuple(_parse_int(a) for a in args.death_addrs.split(",") if a.strip()) if args.death_addrs else (),
                progress_addrs=tuple(_parse_int(a) for a in args.progress_addrs.split(",") if a.strip()) if args.progress_addrs else (),
                room_addrs=room_addrs,
                auto_discover_ram=args.auto_ram,
                allow_socd=args.allow_socd,
                fuzz_trials=args.trials,
                amplify_gens=args.amplify_gens,
                amplify_trials=args.amplify_trials,
                workers=args.workers,
                allowed_buttons=_button_mask(args.buttons),
                verify_runs=args.verify,
            ),
        )
        if args.report_dir is not None:
            rep_md = write_speedrunner_report(
                adapter,
                res,
                args.report_dir,
                fallback_movie_lines=lines,
            )
            res["report_path"] = rep_md.name
        _write_json_or_print(res, args.out)
    finally:
        ckpt.close()
        adapter.close()


def main() -> None:
    parser = argparse.ArgumentParser(prog="retrotas", description="RetroTAS glitch-hunting lab & timing analyzer")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subs = parser.add_subparsers(dest="cmd", required=True)

    subs.add_parser("mcp", help="Run the retrotas-mcp stdio MCP server")
    doc = subs.add_parser("doctor", help="Check local dependencies, Chimera runner/core, libquickerNES, Mesen2, and ccleste setup")
    doc.add_argument("--json", action="store_true", help="Print JSON diagnostic payload")

    dis = subs.add_parser("disasm", help="Disassemble 6502 PRG ROM from a NES game (static fallback at frame 0)")
    dis.add_argument("--game", type=Path, required=True)
    dis.add_argument("--movie", type=Path, default=None)
    dis.add_argument("--frame", type=int, default=0)
    dis.add_argument("--limit", type=int, default=120)
    dis.add_argument("--all-banks", action="store_true", help="Summarize all PRG banks instead of active window")
    dis.add_argument("--bank", type=int, default=None, help="Print disassembly for a specific bank when --all-banks is set")

    sc = subs.add_parser("scan", help="Scan all 6502 PRG banks (or ccleste C source) for WR/ACE static flaws")
    sc.add_argument("--game", type=Path, default=None)
    sc.add_argument("--movie", type=Path, default=None)
    sc.add_argument("--frame", type=int, default=0)
    sc.add_argument("--oracle", choices=["all", "WR", "ACE"], default="all")
    sc.add_argument("--bank", type=int, default=None)
    sc.add_argument("--ram-addr", default=None, help="Find all-bank code xrefs for RAM address (e.g. 0x0025 or $10)")
    sc.add_argument("--z3", action="store_true", help="Attach Z3 bitvector witnesses when z3-solver is installed")
    sc.add_argument("--r2", action="store_true", help="Cross-check bank functions via radare2/r2pipe")
    sc.add_argument("--limit", type=int, default=60)
    sc.add_argument("--celeste-src", type=Path, default=None, help="Scan celeste.c instead of a NES ROM")
    sc.add_argument("--out", type=Path, default=None)

    rch = subs.add_parser("reach", help="Beam-search navigator toward NES RAM/OAM/PC targets or Celeste room goals")
    rch.add_argument("--celeste", action="store_true", help="Run Celeste Classic navigator instead of NES")
    rch.add_argument("--level", type=int, default=None, help="Celeste room index 0..30")
    rch.add_argument("--game", type=Path, default=None)
    rch.add_argument("--movie", type=Path, default=None)
    rch.add_argument("--frame", type=int, default=0)
    rch.add_argument("--goal-kind", default="ram_coord", help="NES: ram_value|ram_coord|oam_coord|oam_tile|target_pc; Celeste: coord|object|next_room|platform_wrap")
    rch.add_argument("--ram-x", default=None)
    rch.add_argument("--ram-y", default=None)
    rch.add_argument("--ram-x-hi", default=None)
    rch.add_argument("--ram-y-hi", default=None)
    rch.add_argument("--goal-ram", default=None)
    rch.add_argument("--goal-val", default="1")
    rch.add_argument("--oam-slot", type=int, default=0)
    rch.add_argument("--oam-tile", default=None, help="Target OAM tile ID for goal_kind=oam_tile (e.g. 0x10)")
    rch.add_argument("--oam-tiles", default=None, help="Comma-separated OAM tile IDs (animation frames) for goal_kind=oam_tile")
    rch.add_argument("--target-x", type=float, default=128.0)
    rch.add_argument("--target-y", type=float, default=128.0)
    rch.add_argument("--target-val", default="1")
    rch.add_argument("--target-pc", default=None)
    rch.add_argument("--target-obj", default="KEY")
    rch.add_argument("--forbid-key", action="store_true")
    rch.add_argument("--tolerance", type=float, default=6.0)
    rch.add_argument("--beam-width", type=int, default=8)
    rch.add_argument("--max-frames", type=int, default=240)
    rch.add_argument("--stage-frames", type=int, default=40)
    rch.add_argument("--chunk-frames", type=int, default=8)
    rch.add_argument("--max-stages", type=int, default=4)
    rch.add_argument("--workers", type=int, default=4)
    rch.add_argument("--buttons", default="ABUDLR")
    rch.add_argument("--verify", type=int, default=0, help="Run N cold replays from frame 0 if goal is reached")
    rch.add_argument("--out", type=Path, default=None)

    fuzz = subs.add_parser("fuzz", help="Run parallel savestate fuzzing + Layer 1 detectors + optional amplification")
    fuzz.add_argument("--game", type=Path, required=True)
    fuzz.add_argument("--movie", type=Path, required=True)
    fuzz.add_argument("--checkpoint", type=int, required=True)
    fuzz.add_argument("--horizon", type=int, default=30)
    fuzz.add_argument("--trials", type=int, default=150)
    fuzz.add_argument("--workers", type=int, default=4)
    fuzz.add_argument("--seed", type=int, default=42)
    fuzz.add_argument("--buttons", default="ABsSUDLR")
    fuzz.add_argument("--amplify", action="store_true")
    fuzz.add_argument("--verify", type=int, default=10)
    fuzz.add_argument("--out", type=Path, required=True)

    scen = subs.add_parser("scenario", help="Run a declarative Track B timing scenario")
    scen.add_argument("--config", type=Path, required=True)
    scen.add_argument("--out", type=Path, required=True)
    scen.add_argument("--overwrite", action="store_true")

    aud = subs.add_parser("audit", help="Run Track A, v2, and/or v3 benchmark audit suites")
    aud.add_argument("--suite", choices=["track-a", "v2", "v3", "all"], default="v2")

    hnt = subs.add_parser("hunt", help="Run autonomous v3 flaw-to-skip/ACE discovery loop on a NES ROM")
    hnt.add_argument("--game", type=Path, required=True)
    hnt.add_argument("--movie", type=Path, default=None)
    hnt.add_argument("--frame", type=int, default=0)
    hnt.add_argument("--horizon", type=int, default=24)
    hnt.add_argument("--flaw-id", default=None)
    hnt.add_argument("--top-k", type=int, default=2)
    hnt.add_argument("--ram-x", default=None)
    hnt.add_argument("--ram-x-hi", default=None)
    hnt.add_argument("--ram-y", default=None)
    hnt.add_argument("--oam-tiles", default=None)
    hnt.add_argument("--goal-ram", default=None)
    hnt.add_argument("--goal-val", default="1")
    hnt.add_argument("--baseline-finish", type=int, default=None)
    hnt.add_argument("--death-addrs", default=None)
    hnt.add_argument("--progress-addrs", default=None)
    hnt.add_argument("--room-addrs", default=None, help="Comma-separated room/stage RAM addresses")
    hnt.add_argument("--auto-ram", action="store_true", help="Auto-discover controller, X/Y, rooms, and PPU stack PCs")
    hnt.add_argument("--autonomous", action="store_true", help="Movie-free zero-prior exploration & wall-clip/glitch hunting from frame 0")
    hnt.add_argument("--phase4e", action="store_true", help="Run full Phase 4E closed-loop AutoPILOT -> Concolic v2 -> Go-Explore -> AutoResearch campaign")
    hnt.add_argument("--autopilot-frames", type=int, default=2400)
    hnt.add_argument("--baseline-fm2", type=Path, default=None, help="Optional baseline .fm2 route for honest level-route WR comparison in --phase4e")
    hnt.add_argument("--mesen-bin", type=Path, default=None, help="Optional Mesen2 executable path for cycle-accurate DPCM cross-checks")
    hnt.add_argument("--waves", type=int, default=6, help="Frontier waves for --autonomous / --phase4e mode")
    hnt.add_argument("--playthrough", action="store_true", help="Hunt routes, CIRAM clips, and flaws across all rooms of --movie")
    hnt.add_argument("--autoresearch", action="store_true", help="Run segmented keep/discard WR-skip search with .fm2 export")
    hnt.add_argument("--min-timesave", type=int, default=1)
    hnt.add_argument("--min-rta-width", type=int, default=3)
    hnt.add_argument("--export-fm2", type=Path, default=None)
    hnt.add_argument("--max-segments", type=int, default=12)
    hnt.add_argument("--allow-socd", action="store_true", help="Permit hardware-illegal simultaneous L+R / U+D inputs")
    hnt.add_argument("--trials", type=int, default=40)
    hnt.add_argument("--amplify-gens", type=int, default=2)
    hnt.add_argument("--amplify-trials", type=int, default=24)
    hnt.add_argument("--workers", type=int, default=4)
    hnt.add_argument("--buttons", default="ABsSUDLR")
    hnt.add_argument("--verify", type=int, default=10)
    hnt.add_argument("--report-dir", type=Path, default=None, help="Generate speedrunner Markdown report + PNG frames (before/trigger/after) + .fm2")
    hnt.add_argument("--out", type=Path, default=None)

    con = subs.add_parser("concolic", help="Run Trace-Guided Concolic Z3 v2 RAM solve or branch flip")
    con.add_argument("--game", type=Path, required=True)
    con.add_argument("--movie", type=Path, default=None)
    con.add_argument("--frame", type=int, default=0)
    con.add_argument("--seed-frames", type=int, default=3)
    con.add_argument("--goal-ram", default=None)
    con.add_argument("--target-op", default="==")
    con.add_argument("--goal-val", default="1")
    con.add_argument("--target-pc", default=None)
    con.add_argument("--ctrl-addr", default=None)
    con.add_argument("--min-frames", type=int, default=2)
    con.add_argument("--max-frames", type=int, default=8)
    con.add_argument("--buttons", default="ABsSUDLR")
    con.add_argument("--allow-socd", action="store_true")
    con.add_argument("--verify", type=int, default=10)
    con.add_argument("--out", type=Path, default=None)

    gex = subs.add_parser("go-explore", help="Run native Go-Explore cell exploration on a NES ROM")
    gex.add_argument("--game", type=Path, required=True)
    gex.add_argument("--movie", type=Path, default=None)
    gex.add_argument("--frame", type=int, default=0)
    gex.add_argument("--max-intro-frames", type=int, default=1500)
    gex.add_argument("--waves", type=int, default=12)
    gex.add_argument("--cells-per-wave", type=int, default=4)
    gex.add_argument("--trials-per-cell", type=int, default=28)
    gex.add_argument("--horizon", type=int, default=24)
    gex.add_argument("--workers", type=int, default=8)
    gex.add_argument("--dedup-mode", type=int, default=2)
    gex.add_argument("--use-concolic", action="store_true")
    gex.add_argument("--allow-socd", action="store_true")
    gex.add_argument("--ram-x", default=None)
    gex.add_argument("--ram-y", default=None)
    gex.add_argument("--room-addrs", default=None)
    gex.add_argument("--verify", type=int, default=10)
    gex.add_argument("--out", type=Path, default=None)

    args = parser.parse_args()
    if args.cmd == "mcp":
        run_mcp_server()
        return
    if args.cmd == "doctor":
        _cmd_doctor(args)
        return
    if args.cmd == "scenario":
        res = run_scenario(ScenarioConfig.from_json(args.config), args.out, overwrite=args.overwrite)
        print(json.dumps(res.report, indent=2))
        return
    if args.cmd == "disasm":
        _cmd_disasm(args)
        return
    if args.cmd == "scan":
        _cmd_scan(args)
        return
    if args.cmd == "reach":
        _cmd_reach(args)
        return
    if args.cmd == "fuzz":
        _cmd_fuzz(args)
        return
    if args.cmd == "hunt":
        _cmd_hunt(args)
        return
    if args.cmd == "concolic":
        _cmd_concolic(args)
        return
    if args.cmd == "go-explore":
        _cmd_go_explore(args)
        return
    if args.cmd == "audit":
        _cmd_audit(args)
        return


if __name__ == "__main__":
    main()
