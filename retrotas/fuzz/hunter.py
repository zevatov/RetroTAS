"""Autonomous v3 flaw-hunting orchestrator: StaticFlaw + Seam Frontier -> Navigate -> Checkpoint -> Targeted Fuzz -> Taint Amplify -> DiscoveryReport."""

from __future__ import annotations

from dataclasses import dataclass
import random
import time
from typing import Any

from retrotas.adapters.base import ProbeWatch
from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter
from retrotas.analysis.coverage import CoverageTracker
from retrotas.analysis.disasm6502 import AllBankDisassembly, disassemble_all_banks
from retrotas.analysis.ram_tracker import RamProfile, diff_bytes, pack_u32_watches, profile_ram_timeline, unpack_u32_watches
from retrotas.analysis.seam_frontier import find_nes_seam_targets
from retrotas.analysis.static_flaws import StaticFlaw, scan_static_flaws
from retrotas.probes.detectors import DetectorConfig, DetectorSuite
from retrotas.probes.oracles import (
    DiscoveryReport,
    WrOracleReport,
    build_discovery_report,
    evaluate_ace_nes,
    evaluate_wr_nes,
    unexpected_progress_probe,
)
from retrotas.verify.verifier import verify_chimera_cold

from .amplifier import amplify_nes_finding
from .findings import FindingGraph
from .mutators import targeted_hunt_mutations
from .navigator import NesNavConfig, reach_nes_target


@dataclass
class HuntConfig:
    flaw_id: str | None = None
    auto_top_k: int = 2
    ram_x_addr: int | None = None
    ram_x_hi_addr: int | None = None
    ram_y_addr: int | None = None
    oam_tile_ids: tuple[int, ...] = ()
    goal_ram_addr: int | None = None
    goal_ram_val: int = 1
    baseline_finish_frame: int | None = None
    death_addrs: tuple[int, ...] = ()
    progress_addrs: tuple[int, ...] = ()
    lead_frames: int = 8
    nav_stage_frames: int = 32
    nav_chunk_frames: int = 8
    nav_max_stages: int = 2
    nav_beam_width: int = 6
    fuzz_trials: int = 40
    amplify_gens: int = 2
    amplify_trials: int = 24
    workers: int = 4
    seed: int = 1337
    allowed_buttons: int = 0xFF
    verify_runs: int = 10


def _pick_flaws(all_banks: AllBankDisassembly, cfg: HuntConfig) -> list[StaticFlaw]:
    all_flaws = scan_static_flaws(all_banks, oracle_filter="all", filter_noise=True, use_z3=True, max_findings=100)
    if cfg.flaw_id:
        match = [f for f in all_flaws if f.flaw_id == cfg.flaw_id]
        if not match:
            raise ValueError(f"flaw_id not found: {cfg.flaw_id}")
        return match
    return all_flaws[: max(1, cfg.auto_top_k)]


def hunt_nes_flaws(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    *,
    all_banks: AllBankDisassembly | None = None,
    ram_profile: RamProfile | None = None,
    baseline_final_ram: bytes | None = None,
    coverage: CoverageTracker | None = None,
    baseline_entries: list[str] | None = None,
    cfg: HuntConfig | None = None,
) -> dict[str, Any]:
    """Run closed-loop v3 autonomous discovery on NES starting from static flaws + Seam Frontier."""
    t0 = time.perf_counter()
    hcfg = cfg or HuntConfig()
    base_seq = list(baseline_entries) if baseline_entries else ["|........|"] * 24

    if ram_profile is None:
        ram_tl = adapter.capture_full_ram_timeline(checkpoint, base_seq)
        ram_profile = profile_ram_timeline(ram_tl)

    if baseline_final_ram is None or coverage is None:
        b_ram, b_trace, _ = adapter.inspect_sequence(checkpoint, base_seq, trace_frames=min(len(base_seq), 60))
        if baseline_final_ram is None:
            baseline_final_ram = b_ram
        if coverage is None:
            coverage = CoverageTracker()
            coverage.ingest_baseline(b_trace)

    if all_banks is None:
        all_banks = disassemble_all_banks(
            checkpoint.prg_rom,
            mapper_id=checkpoint.mapper_id,
            ines_header=checkpoint.ines_header or None,
        )

    selected_flaws = _pick_flaws(all_banks, hcfg)
    doms, _, _ = adapter.read_domains_at(checkpoint, None, domains=("OAM", "CIRAM (nametables)"))
    px = checkpoint.ram[hcfg.ram_x_addr] if hcfg.ram_x_addr is not None else None
    py = checkpoint.ram[hcfg.ram_y_addr] if hcfg.ram_y_addr is not None else None
    seam_targets = find_nes_seam_targets(
        doms.get("CIRAM (nametables)", b""),
        doms.get("OAM", b""),
        player_x=px,
        player_y=py,
        max_targets=12,
    )

    rng = random.Random(hcfg.seed)
    suite = DetectorSuite(config=DetectorConfig())
    reports: list[DiscoveryReport] = []
    flaw_runs: list[dict[str, Any]] = []

    for f_idx, flaw in enumerate(selected_flaws):
        # 1. Navigate toward target PC / flaw RAM / seam target
        seam = seam_targets[f_idx % len(seam_targets)] if seam_targets else None
        nav_prefix: list[str] = []
        nav_detail = "skipped_navigation"
        seed_local_seq = list(base_seq)

        nav_x = hcfg.ram_x_addr if hcfg.ram_x_addr is not None else flaw.target_ram
        if hcfg.oam_tile_ids or nav_x is not None or flaw.confidence == "cfg":
            if hcfg.oam_tile_ids:
                goal_kind = "oam_tile"
            elif hcfg.ram_x_addr is not None and (f_idx > 0 or (seam is not None and seam.kind in ("two_object_overlap", "screen_edge_seam"))):
                goal_kind = "ram_coord"
            elif flaw.confidence == "cfg":
                goal_kind = "target_pc"
            else:
                goal_kind = "ram_coord"
            nav_res = reach_nes_target(
                adapter,
                checkpoint,
                NesNavConfig(
                    goal_kind=goal_kind,
                    ram_x_addr=nav_x,
                    ram_x_hi_addr=hcfg.ram_x_hi_addr,
                    ram_y_addr=hcfg.ram_y_addr,
                    goal_ram_addr=hcfg.goal_ram_addr,
                    goal_ram_val=hcfg.goal_ram_val,
                    oam_tile_ids=hcfg.oam_tile_ids,
                    target_x=int(seam.x) if seam else 200,
                    target_y=int(seam.y) if seam else 120,
                    target_pc=flaw.pc if goal_kind == "target_pc" else None,
                    tolerance=10,
                    stage_frames=hcfg.nav_stage_frames,
                    chunk_frames=hcfg.nav_chunk_frames,
                    max_stages=hcfg.nav_max_stages,
                    beam_width=hcfg.nav_beam_width,
                    workers=hcfg.workers,
                    allowed_buttons=hcfg.allowed_buttons & 0xF3,
                ),
            )
            nav_detail = nav_res.detail
            if nav_res.inputs:
                if len(nav_res.inputs) > hcfg.lead_frames + 4:
                    cut = len(nav_res.inputs) - hcfg.lead_frames
                    nav_prefix = nav_res.inputs[:cut]
                    seed_local_seq = nav_res.inputs[cut:]
                else:
                    seed_local_seq = nav_res.inputs

        # 2. Materialize incremental checkpoint right before branch (5-15f lead window)
        work_ckpt = adapter.advance_checkpoint(checkpoint, nav_prefix) if nav_prefix else checkpoint
        try:
            local_ram_tl = adapter.capture_full_ram_timeline(work_ckpt, seed_local_seq)
            local_prof = profile_ram_timeline(local_ram_tl)
            local_base_ram, local_base_trace, _ = adapter.inspect_sequence(
                work_ckpt, seed_local_seq, trace_frames=min(len(seed_local_seq), 60)
            )
            local_cov = CoverageTracker()
            local_cov.ingest_baseline(local_base_trace)

            taint_addrs = [
                a
                for a in (flaw.target_ram, flaw.target_ram + 1 if flaw.target_ram is not None else None, *hcfg.progress_addrs, hcfg.goal_ram_addr)
                if a is not None and (a < 0x2000 or 0x6000 <= a < 0x8000)
            ]
            ipc_watches, decode_plan = pack_u32_watches(local_prof, extra_addresses=taint_addrs, max_words=32)

            trials: list[tuple[int, str, list[str]]] = [(0, "baseline", list(seed_local_seq))]
            for tid in range(1, hcfg.fuzz_trials + 1):
                strat, seq = targeted_hunt_mutations(seed_local_seq, rng, allowed_buttons=hcfg.allowed_buttons)
                trials.append((tid, strat, seq))

            with adapter.spawn_pool(work_ckpt, workers=hcfg.workers) as pool:
                outcomes = pool.run_batch([(tid, seq) for tid, _, seq in trials], ipc_watches, each_frame=False)

            base_vals = unpack_u32_watches(outcomes[0].watches_final, decode_plan)
            seen_sigs: set[tuple[int, ...]] = set()
            ranked_cands: list[tuple[int, list[str], str]] = []
            # Include trial 0 (nav_res seed) if it already satisfies goal_ram_addr!
            seed_goal_hit = (
                hcfg.goal_ram_addr is not None
                and base_vals.get(f"ram_{hcfg.goal_ram_addr:04x}") == hcfg.goal_ram_val
            )
            if seed_goal_hit:
                ranked_cands.append((1000, list(seed_local_seq), "navigator_seed"))
            for out, (_, strat, seq) in zip(outcomes[1:], trials[1:], strict=True):
                vals = unpack_u32_watches(out.watches_final, decode_plan)
                sig = tuple(vals.values())
                if sig in seen_sigs:
                    continue
                seen_sigs.add(sig)
                goal_hit = (
                    hcfg.goal_ram_addr is not None
                    and vals.get(f"ram_{hcfg.goal_ram_addr:04x}") == hcfg.goal_ram_val
                )
                taint_delta = sum(1 for a in taint_addrs if vals.get(f"ram_{a:04x}", 0) != base_vals.get(f"ram_{a:04x}", 0))
                total_delta = sum(1 for k, v in vals.items() if v != base_vals.get(k, v))
                if goal_hit or total_delta > 0 or taint_delta > 0:
                    score = (1000 if goal_hit else 0) + taint_delta * 10 + total_delta
                    ranked_cands.append((score, seq, strat))

            ranked_cands.sort(key=lambda item: item[0], reverse=True)
            best_local_seq = ranked_cands[0][1] if ranked_cands else list(seed_local_seq)
            best_strat = ranked_cands[0][2] if ranked_cands else "none"

            # 3. Taint-directed amplification on best candidate (skip overwriting already-solved WR goal)
            graph = FindingGraph()
            target_watch = ProbeWatch("taint_target", "RAM", taint_addrs[0], 1) if taint_addrs else None
            forbid_map = {a: int(local_base_ram[a]) for a in hcfg.death_addrs if a < len(local_base_ram)}
            best_already_goal = bool(ranked_cands and ranked_cands[0][0] >= 1000)
            if ranked_cands and hcfg.amplify_gens > 0 and not best_already_goal:
                amp = amplify_nes_finding(
                    adapter,
                    work_ckpt,
                    best_local_seq,
                    seed_local_seq,
                    local_prof,
                    local_cov,
                    graph,
                    target_watch=target_watch,
                    taint_targets=taint_addrs,
                    forbid_ram_changes=forbid_map or None,
                    generations=hcfg.amplify_gens,
                    trials_per_gen=hcfg.amplify_trials,
                    workers=hcfg.workers,
                    seed=hcfg.seed + f_idx,
                    allowed_buttons=hcfg.allowed_buttons,
                )
                best_node = graph.nodes[amp.best_node_id]
                best_local_seq = list(best_node.suffix_entries)
        finally:
            if work_ckpt is not checkpoint:
                work_ckpt.close()

        # 4. Full evaluation relative to session checkpoint (nav_prefix + best_local_seq) + 10/10 cold replay
        full_cand_seq = nav_prefix + best_local_seq
        cand_ram, cand_trace, cand_regs = adapter.inspect_sequence(
            checkpoint, full_cand_seq, trace_frames=min(len(full_cand_seq), 120)
        )
        cand_cov = coverage.evaluate_candidate(cand_trace)
        cand_events = suite.evaluate_full_candidate(
            ram_profile=ram_profile,
            baseline_ram=baseline_final_ram,
            candidate_ram=cand_ram,
            coverage=cand_cov,
            registers=cand_regs,
            trial_id=f_idx + 1,
        )
        prog_res = unexpected_progress_probe(
            ram_profile=ram_profile,
            baseline_ram=baseline_final_ram,
            candidate_ram=cand_ram,
            coverage=cand_cov,
            events=cand_events,
            death_addrs=hcfg.death_addrs,
            progress_addrs=hcfg.progress_addrs,
        )
        ace_rep = evaluate_ace_nes(
            adapter,
            checkpoint,
            baseline_final_ram=baseline_final_ram,
            ram_profile=ram_profile,
            coverage=coverage,
            all_banks=all_banks,
            candidate_entries=full_cand_seq,
            verify_runs=0,
        )
        wr_rep: WrOracleReport | None = None
        if hcfg.goal_ram_addr is not None and hcfg.baseline_finish_frame is not None:
            wr_rep = evaluate_wr_nes(
                adapter,
                checkpoint,
                candidate_entries=full_cand_seq,
                goal_ram_addr=hcfg.goal_ram_addr,
                goal_ram_value=hcfg.goal_ram_val,
                baseline_finish_frame=hcfg.baseline_finish_frame,
                verify_runs=0,
            )

        cold_ok = False
        cold_detail = "not_verified"
        if hcfg.verify_runs > 0:
            ver = verify_chimera_cold(
                adapter,
                checkpoint.movie_prefix + full_cand_seq,
                expected_ram=cand_ram,
                runs=hcfg.verify_runs,
                trace_tail_frames=min(len(full_cand_seq), 30),
            )
            cold_ok = ver.passed
            cold_detail = ver.detail

        ram_diffs_txt = [f"${d.address:04X}:{d.before}->{d.after}" for d in diff_bytes(baseline_final_ram, cand_ram)[:8]]
        disc = build_discovery_report(
            flaw=flaw,
            candidate_entries=full_cand_seq,
            ace_report=ace_rep,
            wr_report=wr_rep,
            progress_res=prog_res,
            cold_verified=cold_ok,
            cold_detail=cold_detail,
            ram_diffs_sample=ram_diffs_txt,
        )
        reports.append(disc)
        flaw_runs.append(
            {
                "flaw_id": flaw.flaw_id,
                "kind": flaw.kind,
                "pc": f"0x{flaw.pc:04X}",
                "nav_detail": nav_detail,
                "best_mutation": best_strat,
                "discovery_tier": disc.tier,
                "cold_verified": disc.cold_verified,
            }
        )

    tier_prio = {
        "TIER-1 NEW_WR_SKIP": 0,
        "TIER-3 CONTROLLED_ACE": 1,
        "TIER-2 NEW_TECH_OR_CLIP": 2,
        "FILTERED_NOISE": 3,
    }
    reports.sort(key=lambda r: tier_prio.get(r.tier, 9))
    confirmed = [r.to_dict() for r in reports if r.tier != "FILTERED_NOISE"]
    return {
        "elapsed_sec": round(time.perf_counter() - t0, 3),
        "flaws_hunted": len(selected_flaws),
        "seam_targets_found": len(seam_targets),
        "seam_targets_sample": [s.to_dict() for s in seam_targets[:6]],
        "confirmed_discoveries_count": len(confirmed),
        "discoveries": [r.to_dict() for r in reports],
        "flaw_runs": flaw_runs,
    }
