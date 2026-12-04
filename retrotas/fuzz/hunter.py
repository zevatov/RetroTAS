"""Autonomous v3 flaw-hunting orchestrator: StaticFlaw + Seam Frontier -> Navigate -> Checkpoint -> Targeted Fuzz -> Taint Amplify -> DiscoveryReport."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
import random
import re
import time
from typing import Any, Callable, Sequence

from retrotas.adapters.base import ProbeWatch
from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter, ChimeraPipeClient, normalize_nes_watch
from retrotas.adapters.quickernes_native import pc_bitmap_has
from retrotas.analysis.coverage import CoverageTracker
from retrotas.analysis.disasm6502 import AllBankDisassembly, disassemble_all_banks
from retrotas.analysis.ram_tracker import (
    NesRamMap,
    RamProfile,
    RoomSegment,
    WaypointSegment,
    auto_discover_nes_ram,
    auto_reach_gameplay,
    auto_reach_gameplay_with_status,
    diff_bytes,
    pack_u32_watches,
    profile_ram_timeline,
    segment_nes_movie_rooms,
    segment_nes_movie_waypoints,
    unpack_u32_watches,
)
from retrotas.analysis.seam_frontier import find_nes_seam_targets
from retrotas.analysis.concolic_z3 import solve_concolic_branch_flip, solve_concolic_inputs
from retrotas.analysis.static_flaws import StaticFlaw, TaintFlow, analyze_taint_flows, scan_static_flaws
from retrotas.probes.detectors import (
    ClipOrZipEvent,
    DetectorConfig,
    DetectorSuite,
    WallBarrier,
    _is_respawn_freeze,
    detect_lag_frame_trigger,
    detect_nes_physics_clip_or_skip,
    detect_subpixel_zip,
)
from retrotas.probes.oracles import (
    DiscoveryReport,
    WrOracleReport,
    build_discovery_report,
    evaluate_ace_nes,
    evaluate_wr_nes,
    evaluate_wr_nes_room,
    evaluate_wr_nes_waypoint,
    unexpected_progress_probe,
)
from retrotas.verify.verifier import verify_chimera_cold

from .amplifier import amplify_nes_finding
from .findings import FindingGraph
from .mutators import (
    PHASE4C_EXPLOIT_STRATEGIES,
    WALL_CLIP_STRATEGIES,
    has_socd_conflict,
    make_nes_line,
    parse_nes_line,
    targeted_hunt_mutations,
)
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
    room_addrs: tuple[int, ...] = ()
    auto_discover_ram: bool = False
    allow_socd: bool = False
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
    detect_room_breaks: bool = True


_Z3_MEM_KEY_RE = re.compile(r"^M_([0-9A-Fa-f]{4})$")
_HEX_ADDR_RE = re.compile(r"(?:0x|\$)([0-9A-Fa-f]{4})")


def _extract_flaw_z3_and_taint_targets(
    flaw: StaticFlaw,
    taint_flows: list[TaintFlow],
) -> tuple[list[int], dict[int, int]]:
    """Collect writable taint-chain RAM addresses and Z3 witness preconditions for a StaticFlaw."""
    addrs: list[int] = []
    seen: set[int] = set()

    def _add(a: int | None) -> None:
        if a is not None and (a < 0x2000 or 0x6000 <= a < 0x8000) and a not in seen:
            seen.add(a)
            addrs.append(a)

    _add(flaw.target_ram)
    if flaw.target_ram is not None:
        _add(flaw.target_ram + 1)
    for tf in taint_flows:
        if tf.sink_pc == flaw.pc or (flaw.target_ram is not None and tf.sink_ram == flaw.target_ram):
            _add(tf.sink_ram)
            for m in _HEX_ADDR_RE.finditer(tf.path_summary):
                val = int(m.group(1), 16)
                if val < 0x2000:
                    _add(val)

    z3_goals: dict[int, int] = {}
    if flaw.z3_witness:
        for k, v in flaw.z3_witness.items():
            km = _Z3_MEM_KEY_RE.match(k)
            if km:
                a = int(km.group(1), 16)
                _add(a)
                z3_goals[a] = int(v) & 0xFF
    return addrs, z3_goals


def _ram_map_to_known_vars(ram_map: NesRamMap | None) -> dict[int, str]:
    """Export discovered RAM addresses as `known_vars` for static flaw taint/coordinate/controller scoring."""
    if ram_map is None:
        return {}
    known: dict[int, str] = {}
    if ram_map.controller_addr is not None:
        known[ram_map.controller_addr] = "controller"
    if ram_map.player_x_addr is not None:
        known[ram_map.player_x_addr] = "player_x"
    if ram_map.player_x_hi_addr is not None:
        known[ram_map.player_x_hi_addr] = "player_x_hi"
    if ram_map.player_y_addr is not None:
        known[ram_map.player_y_addr] = "player_y"
    if ram_map.player_y_hi_addr is not None:
        known[ram_map.player_y_hi_addr] = "player_y_hi"
    if ram_map.x_vel_addr is not None:
        known[ram_map.x_vel_addr] = "x_vel"
    if ram_map.y_vel_addr is not None:
        known[ram_map.y_vel_addr] = "y_vel"
    if ram_map.x_subpixel_addr is not None:
        known[ram_map.x_subpixel_addr] = "x_subpixel"
    if ram_map.y_subpixel_addr is not None:
        known[ram_map.y_subpixel_addr] = "y_subpixel"
    for idx, ra in enumerate(ram_map.room_addrs):
        known.setdefault(ra, f"room_id_{idx}")
    return known


def _pick_flaws(
    all_banks: AllBankDisassembly,
    cfg: HuntConfig,
    *,
    known_vars: dict[int, str] | None = None,
    visited_pc_bitmap: bytes | None = None,
) -> list[StaticFlaw]:
    all_flaws = scan_static_flaws(
        all_banks,
        oracle_filter="all",
        filter_noise=True,
        use_z3=True,
        max_findings=100,
        known_vars=known_vars,
        visited_pc_bitmap=visited_pc_bitmap,
    )
    if cfg.flaw_id:
        match = [f for f in all_flaws if f.flaw_id == cfg.flaw_id]
        if not match:
            expanded = scan_static_flaws(
                all_banks,
                oracle_filter="all",
                filter_noise=True,
                use_z3=False,
                max_findings=5000,
                known_vars=known_vars,
                visited_pc_bitmap=visited_pc_bitmap,
            )
            match = [f for f in expanded if f.flaw_id == cfg.flaw_id]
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
    ram_map: NesRamMap | None = None,
    precomputed_flaws: Sequence[StaticFlaw] | None = None,
) -> dict[str, Any]:
    """Run closed-loop v3 autonomous discovery on NES starting from static flaws + Seam Frontier."""
    t0 = time.perf_counter()
    hcfg = cfg or HuntConfig()
    base_seq = list(baseline_entries) if baseline_entries else ["|........|"] * 24

    if ram_map is None and hcfg.auto_discover_ram and hcfg.ram_x_addr is None:
        ram_map = auto_discover_nes_ram(adapter, checkpoint, movie_entries=base_seq if baseline_entries else None)

    effective_x = hcfg.ram_x_addr if hcfg.ram_x_addr is not None else (ram_map.player_x_addr if ram_map else None)
    effective_x_hi = hcfg.ram_x_hi_addr if hcfg.ram_x_hi_addr is not None else (ram_map.player_x_hi_addr if ram_map else None)
    effective_y = hcfg.ram_y_addr if hcfg.ram_y_addr is not None else (ram_map.player_y_addr if ram_map else None)
    effective_rooms = (
        ()
        if not hcfg.detect_room_breaks
        else (hcfg.room_addrs or (ram_map.room_addrs if ram_map else ()))
    )
    effective_prog = hcfg.progress_addrs
    max_dx = ram_map.normal_max_dx if ram_map else 8
    max_dy = ram_map.normal_max_dy if ram_map else 10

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

    if ram_map and ram_map.ppu_stack_pcs:
        coverage.known_ppu_stack_pcs.update(ram_map.ppu_stack_pcs)

    if all_banks is None:
        all_banks = disassemble_all_banks(
            checkpoint.prg_rom,
            mapper_id=checkpoint.mapper_id,
            ines_header=checkpoint.ines_header or None,
        )

    if precomputed_flaws is not None:
        if hcfg.flaw_id:
            selected_flaws = [f for f in precomputed_flaws if f.flaw_id == hcfg.flaw_id] or list(precomputed_flaws[: max(1, hcfg.auto_top_k)])
        else:
            selected_flaws = list(precomputed_flaws[: max(1, hcfg.auto_top_k)])
    else:
        base_pc_bmap, _, _, _ = adapter.run_pc_probe(checkpoint, base_seq[: min(len(base_seq), 60)])
        selected_flaws = _pick_flaws(
            all_banks,
            hcfg,
            known_vars=_ram_map_to_known_vars(ram_map),
            visited_pc_bitmap=base_pc_bmap,
        )
    taint_flows = analyze_taint_flows(all_banks, known_vars=_ram_map_to_known_vars(ram_map), max_flows=40)
    doms, _, _ = adapter.read_domains_at(checkpoint, None, domains=("OAM", "CIRAM (nametables)"))
    px = checkpoint.ram[effective_x] if (effective_x is not None and effective_x < len(checkpoint.ram)) else None
    py = checkpoint.ram[effective_y] if (effective_y is not None and effective_y < len(checkpoint.ram)) else None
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
    aligned_base_cache: dict[int, tuple[bytes, RamProfile, CoverageTracker, set[tuple[int, ...]]]] = {}

    def _aligned_baseline(horizon: int) -> tuple[bytes, RamProfile, CoverageTracker, set[tuple[int, ...]]]:
        if horizon in aligned_base_cache:
            return aligned_base_cache[horizon]
        if horizon == len(base_seq) and ram_profile is not None and baseline_final_ram is not None and coverage is not None:
            room_set: set[tuple[int, ...]] = set()
            if effective_rooms:
                tl = adapter.capture_full_ram_timeline(checkpoint, base_seq)
                room_set = {tuple(buf[ra] for ra in effective_rooms) for buf in tl}
            res = (baseline_final_ram, ram_profile, coverage, room_set)
            aligned_base_cache[horizon] = res
            return res
        seq_h = base_seq[:horizon] if len(base_seq) >= horizon else (base_seq + ["|........|"] * (horizon - len(base_seq)))
        tl_h = adapter.capture_full_ram_timeline(checkpoint, seq_h)
        prof_h = profile_ram_timeline(tl_h)
        ram_h, tr_h, _ = adapter.inspect_sequence(checkpoint, seq_h, trace_frames=min(horizon, 60))
        cov_h = CoverageTracker()
        cov_h.ingest_baseline(tr_h)
        if coverage is not None:
            cov_h.known_ppu_stack_pcs.update(coverage.known_ppu_stack_pcs)
        room_set = {tuple(buf[ra] for ra in effective_rooms) for buf in tl_h} if effective_rooms else set()
        res = (ram_h, prof_h, cov_h, room_set)
        aligned_base_cache[horizon] = res
        return res

    for f_idx, flaw in enumerate(selected_flaws):
        # 1. Navigate toward target PC / flaw RAM / seam target
        seam = seam_targets[f_idx % len(seam_targets)] if seam_targets else None
        nav_prefix: list[str] = []
        nav_detail = "skipped_navigation"
        seed_local_seq = list(base_seq)

        nav_x = effective_x if effective_x is not None else flaw.target_ram
        if hcfg.oam_tile_ids or nav_x is not None or flaw.confidence == "cfg":
            if hcfg.oam_tile_ids:
                goal_kind = "oam_tile"
            elif effective_x is not None and (f_idx > 0 or (seam is not None and seam.kind in ("two_object_overlap", "screen_edge_seam"))):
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
                    ram_y_addr=effective_y,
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
            if coverage is not None:
                local_cov.known_ppu_stack_pcs.update(coverage.known_ppu_stack_pcs)

            flaw_taint, z3_goals = _extract_flaw_z3_and_taint_targets(flaw, taint_flows)
            taint_addrs = [
                a
                for a in (*flaw_taint, *effective_prog, hcfg.goal_ram_addr)
                if a is not None and (a < 0x2000 or 0x6000 <= a < 0x8000)
            ]
            # Deduplicate preserving priority order
            taint_addrs = list(dict.fromkeys(taint_addrs))
            wram_size = 0
            if any(0x6000 <= a < 0x8000 for a in taint_addrs):
                _, _, dom_meta_w = adapter.read_domains_at(work_ckpt, None, domains=())
                wram_size = next((d.size for d in dom_meta_w if d.name == "WRAM"), 0)
            wram_watches: list[ProbeWatch] = []
            if wram_size > 0:
                for a in taint_addrs:
                    if 0x6000 <= a < 0x8000 and len(wram_watches) < 4:
                        nw = normalize_nes_watch(a, name=f"wram_{a:04x}", wram_size=wram_size)
                        if nw is not None:
                            wram_watches.append(nw)
            ram_extra = [a & 0x07FF for a in taint_addrs if 0 <= a < 0x2000]
            ipc_watches, decode_plan = pack_u32_watches(
                local_prof,
                extra_addresses=ram_extra,
                max_words=max(1, 32 - len(wram_watches)),
            )
            batch_watches = [*ipc_watches, *wram_watches][:32]

            trials: list[tuple[int, str, list[str]]] = [(0, "baseline", list(seed_local_seq))]
            next_tid = 1
            # Concolic Z3 v2 escalation toward target flaw PC or goal RAM witness
            try:
                c_ctrl = ram_map.controller_addr if ram_map else None
                flip_res = solve_concolic_branch_flip(
                    adapter,
                    work_ckpt,
                    seed_entries=seed_local_seq[: max(2, min(4, len(seed_local_seq)))],
                    target_pc=flaw.pc,
                    controller_addr=c_ctrl,
                    allowed_buttons=hcfg.allowed_buttons,
                    allow_socd=hcfg.allow_socd,
                    verify_runs=0,
                    max_candidates=4,
                    max_frames=4,
                    unroll_schedule=(2, 4),
                )
                if flip_res.solved and flip_res.candidate_entries:
                    ce = list(flip_res.candidate_entries)
                    if len(ce) < len(seed_local_seq):
                        ce.extend(seed_local_seq[len(ce) :])
                    trials.append((next_tid, "concolic_branch_flip", ce[: len(seed_local_seq)]))
                    next_tid += 1
                con_target_ram: int | None = (
                    hcfg.goal_ram_addr
                    if hcfg.goal_ram_addr is not None
                    else (next(iter(z3_goals)) if z3_goals else None)
                )
                con_target_val = hcfg.goal_ram_val if hcfg.goal_ram_addr is not None else (z3_goals.get(con_target_ram, 1) if con_target_ram is not None else 1)
                if con_target_ram is not None and len(seed_local_seq) >= 4:
                    c_res = solve_concolic_inputs(
                        adapter,
                        work_ckpt,
                        target_ram_addr=con_target_ram,
                        target_val=con_target_val,
                        controller_addr=c_ctrl,
                        min_frames=2,
                        max_frames=min(10, len(seed_local_seq)),
                        allowed_buttons=hcfg.allowed_buttons,
                        allow_socd=hcfg.allow_socd,
                        verify_runs=0,
                        seed_entries=seed_local_seq[:4],
                    )
                    if c_res.solved and c_res.candidate_entries:
                        ce2 = list(c_res.candidate_entries)
                        if len(ce2) < len(seed_local_seq):
                            ce2.extend(seed_local_seq[len(ce2) :])
                        trials.append((next_tid, "concolic_z3_goal", ce2[: len(seed_local_seq)]))
                        next_tid += 1
            except Exception:
                pass

            flaw_strat_bias: str | None = None
            if flaw.kind == "dpcm_controller_glitch":
                flaw_strat_bias = "dpcm_parity"
            elif flaw.kind == "subpixel_zipping_candidate":
                flaw_strat_bias = "subpixel_zip_osc"
            elif flaw.kind == "lag_pause_window":
                flaw_strat_bias = "lag_pause_buffer"

            for i_mut in range(hcfg.fuzz_trials):
                tid = next_tid + i_mut
                chosen_strat: str | None = None
                if flaw_strat_bias is not None and i_mut % 2 == 0:
                    chosen_strat = flaw_strat_bias
                elif i_mut % 5 == 0 and PHASE4C_EXPLOIT_STRATEGIES:
                    chosen_strat = rng.choice(PHASE4C_EXPLOIT_STRATEGIES)
                strat, seq = targeted_hunt_mutations(
                    seed_local_seq,
                    rng,
                    allowed_buttons=hcfg.allowed_buttons,
                    strategy=chosen_strat,
                    allow_socd=hcfg.allow_socd,
                )
                trials.append((tid, strat, seq))

            with adapter.spawn_pool(work_ckpt, workers=hcfg.workers, expected_trials=len(trials)) as pool:
                outcomes = pool.run_batch([(tid, seq) for tid, _, seq in trials], batch_watches, each_frame=False)

            def _decode_vals(raw_w: dict[str, int]) -> dict[str, int]:
                dec = unpack_u32_watches(raw_w, decode_plan)
                for k, v in raw_w.items():
                    if k.startswith("wram_"):
                        dec[k] = v
                return dec

            def _taint_key(a: int) -> str:
                if 0 <= a < 0x2000:
                    return f"ram_{a & 0x07FF:04x}"
                return f"wram_{a:04x}"

            base_vals = _decode_vals(outcomes[0].watches_final)
            seen_sigs: set[tuple[int, ...]] = set()
            ranked_cands: list[tuple[int, list[str], str]] = []
            # Include trial 0 (nav_res seed) if it already satisfies goal_ram_addr!
            seed_goal_hit = (
                hcfg.goal_ram_addr is not None
                and base_vals.get(_taint_key(hcfg.goal_ram_addr)) == hcfg.goal_ram_val
            )
            if seed_goal_hit:
                ranked_cands.append((1000, list(seed_local_seq), "navigator_seed"))
            for out, (_, strat, seq) in zip(outcomes[1:], trials[1:], strict=True):
                vals = _decode_vals(out.watches_final)
                sig = tuple(vals.values())
                if sig in seen_sigs:
                    continue
                seen_sigs.add(sig)
                goal_hit = (
                    hcfg.goal_ram_addr is not None
                    and vals.get(_taint_key(hcfg.goal_ram_addr)) == hcfg.goal_ram_val
                )
                taint_delta = sum(1 for a in taint_addrs if vals.get(_taint_key(a), 0) != base_vals.get(_taint_key(a), 0))
                z3_bonus = 0
                for za, zv in z3_goals.items():
                    key = _taint_key(za)
                    if key in vals:
                        cur_v = vals[key]
                        if cur_v == zv:
                            z3_bonus += 25
                        elif abs(cur_v - zv) < abs(base_vals.get(key, cur_v) - zv):
                            z3_bonus += max(2, 12 - abs(cur_v - zv))
                total_delta = sum(1 for k, v in vals.items() if v != base_vals.get(k, v))
                if goal_hit or total_delta > 0 or taint_delta > 0 or z3_bonus > 0:
                    score = (1000 if goal_hit else 0) + z3_bonus + taint_delta * 10 + total_delta
                    ranked_cands.append((score, seq, strat))

            ranked_cands.sort(key=lambda item: item[0], reverse=True)
            best_local_seq = ranked_cands[0][1] if ranked_cands else list(seed_local_seq)
            best_strat = ranked_cands[0][2] if ranked_cands else "none"

            # 3. Taint-directed amplification on best candidate (skip overwriting already-solved WR goal)
            graph = FindingGraph()
            target_watch = normalize_nes_watch(taint_addrs[0], name="taint_target", wram_size=wram_size) if taint_addrs else None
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
                    allow_socd=hcfg.allow_socd,
                )
                best_node = graph.nodes[amp.best_node_id]
                best_local_seq = list(best_node.suffix_entries)
        finally:
            if work_ckpt is not checkpoint:
                work_ckpt.close()

        # 4. Horizon-aligned evaluation relative to session checkpoint + per-frame clip/zip detection + cold replay
        full_cand_seq = nav_prefix + best_local_seq
        eval_base_ram, eval_prof, eval_cov, eval_rooms = _aligned_baseline(len(full_cand_seq))
        cand_ram, cand_trace, cand_regs = adapter.inspect_sequence(
            checkpoint, full_cand_seq, trace_frames=min(len(full_cand_seq), 120)
        )
        cand_cov = eval_cov.evaluate_candidate(cand_trace)

        clip_events: list[ClipOrZipEvent] = []
        if effective_x is not None or effective_y is not None or effective_rooms:
            clip_watches: list[ProbeWatch] = []
            xk = f"clip_x_{effective_x:04x}" if effective_x is not None else None
            x_hi_k = f"clip_xhi_{effective_x_hi:04x}" if effective_x_hi is not None else None
            yk = f"clip_y_{effective_y:04x}" if effective_y is not None else None
            if effective_x is not None and xk is not None:
                clip_watches.append(ProbeWatch(xk, "RAM", effective_x, 1))
            if effective_x_hi is not None and x_hi_k is not None:
                clip_watches.append(ProbeWatch(x_hi_k, "RAM", effective_x_hi, 1))
            if effective_y is not None and yk is not None:
                clip_watches.append(ProbeWatch(yk, "RAM", effective_y, 1))
            sub_keys_list: list[str] = []
            x_sub_a = getattr(ram_map, "x_subpixel_addr", None) if ram_map else None
            y_sub_a = getattr(ram_map, "y_subpixel_addr", None) if ram_map else None
            if x_sub_a is not None:
                sk_x = f"clip_xsub_{x_sub_a:04x}"
                clip_watches.append(ProbeWatch(sk_x, "RAM", x_sub_a, 1))
                sub_keys_list.append(sk_x)
            if y_sub_a is not None:
                sk_y = f"clip_ysub_{y_sub_a:04x}"
                clip_watches.append(ProbeWatch(sk_y, "RAM", y_sub_a, 1))
                sub_keys_list.append(sk_y)
            rkeys = tuple(f"clip_r_{ra:04x}" for ra in effective_rooms)
            for rk, ra in zip(rkeys, effective_rooms, strict=True):
                clip_watches.append(ProbeWatch(rk, "RAM", ra, 1))
            horizon_n = len(full_cand_seq)
            aligned_base_seq = base_seq[:horizon_n] if len(base_seq) >= horizon_n else (base_seq + ["|........|"] * (horizon_n - len(base_seq)))
            with adapter.spawn_pool(checkpoint, workers=2, expected_trials=2) as pool:
                clip_outs = pool.run_batch([(0, aligned_base_seq), (1, full_cand_seq)], clip_watches, each_frame=True)
            clip_events = detect_nes_physics_clip_or_skip(
                clip_outs[1].watches_per_frame,
                x_key=xk,
                x_hi_key=x_hi_k,
                y_key=yk,
                subpixel_keys=tuple(sub_keys_list),
                room_keys=rkeys,
                normal_max_dx=max_dx,
                normal_max_dy=max_dy,
                baseline_rooms=eval_rooms or None,
                ciram_bytes=doms.get("CIRAM (nametables)", b""),
                baseline_timeline=clip_outs[0].watches_per_frame,
            )

        cand_events = suite.evaluate_full_candidate(
            ram_profile=eval_prof,
            baseline_ram=eval_base_ram,
            candidate_ram=cand_ram,
            coverage=cand_cov,
            registers=cand_regs,
            trial_id=f_idx + 1,
        )
        prog_res = unexpected_progress_probe(
            ram_profile=eval_prof,
            baseline_ram=eval_base_ram,
            candidate_ram=cand_ram,
            coverage=cand_cov,
            events=cand_events,
            clip_events=clip_events,
            death_addrs=hcfg.death_addrs,
            progress_addrs=effective_prog,
            x_addr=effective_x,
            x_hi_addr=effective_x_hi,
            y_addr=effective_y,
            room_addrs=hcfg.room_addrs or (ram_map.room_addrs if ram_map else ()),
        )
        ace_rep = evaluate_ace_nes(
            adapter,
            checkpoint,
            baseline_final_ram=eval_base_ram,
            ram_profile=eval_prof,
            coverage=eval_cov,
            all_banks=all_banks,
            candidate_entries=full_cand_seq,
            verify_runs=0,
            precomputed=(cand_ram, cand_trace, cand_regs),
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

        ram_diffs_txt = [f"${d.address:04X}:{d.before}->{d.after}" for d in diff_bytes(eval_base_ram, cand_ram)[:8]]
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
        disc.evidence["socd_used"] = any(has_socd_conflict(line) for line in full_cand_seq)
        disc.evidence["requires_cycle_accurate_emu"] = bool(
            flaw.kind == "dpcm_controller_glitch" or best_strat == "dpcm_parity"
        )
        disc.evidence["clip_events"] = [
            {"kind": c.kind, "frame": c.frame, "desc": c.description} for c in clip_events
        ]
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
        "ram_map": ram_map.to_dict() if ram_map else None,
        "flaws_hunted": len(selected_flaws),
        "seam_targets_found": len(seam_targets),
        "seam_targets_sample": [s.to_dict() for s in seam_targets[:6]],
        "confirmed_discoveries_count": len(confirmed),
        "discoveries": [r.to_dict() for r in reports],
        "flaw_runs": flaw_runs,
    }


@dataclass
class PlaythroughHuntConfig:
    start_frame: int = 0
    max_segments: int = 12
    allow_socd: bool = False
    route_variants: int = 48
    clip_trials: int = 48
    flaw_trials: int = 36
    top_flaws_per_segment: int = 2
    workers: int = 4
    seed: int = 1337
    allowed_buttons: int = 0xF3  # AB + UDLR (add 0x0C for pause/select fuzzing)
    verify_runs: int = 10
    ram_x_addr: int | None = None
    ram_y_addr: int | None = None
    room_addrs: tuple[int, ...] = ()
    autoresearch: bool = False
    min_timesave: int = 1
    min_rta_width: int = 3
    controller_code: str | None = None
    export_fm2_path: Path | None = None


def _probe_solid_and_passable_tiles(
    adapter: ChimeraAdapter,
    ckpt: Checkpoint,
    ciram_bytes: bytes,
    *,
    x_addr: int | None,
    y_addr: int | None,
    baseline_timeline: list[dict[str, int]] | None = None,
    x_key: str | None = None,
    y_key: str | None = None,
) -> tuple[set[int], set[int]]:
    """Probe short cardinal movement pushes + baseline trajectory to separate passable tiles from blocking walls."""
    from collections import Counter

    if len(ciram_bytes) < 960 or x_addr is None or y_addr is None:
        return set(), set()
    nt0 = ciram_bytes[:960]
    bg_tile = Counter(nt0).most_common(1)[0][0]
    passable: set[int] = {bg_tile}
    solid: set[int] = set()

    if baseline_timeline and x_key and y_key:
        for row in baseline_timeline:
            bx = row.get(x_key, 0)
            by = row.get(y_key, 0)
            if bx == 0 and by == 0:
                continue
            tx = max(0, min(31, (bx + 4) // 8))
            ty = max(0, min(29, (by + 4) // 8))
            passable.add(nt0[ty * 32 + tx])

    probes: list[tuple[int, str, int, int]] = [
        (1, "|.......R|", 1, 0),
        (2, "|......L.|", -1, 0),
        (3, "|....U...|", 0, -1),
        (4, "|.....D..|", 0, 1),
    ]
    watches = [ProbeWatch("px", "RAM", x_addr, 1), ProbeWatch("py", "RAM", y_addr, 1)]
    batch = [(tid, [line] * 24) for tid, line, _, _ in probes]
    with adapter.spawn_pool(ckpt, workers=2, expected_trials=len(batch)) as pool:
        outcomes = pool.run_batch(batch, watches, each_frame=True)

    probe_map = {tid: (dx_s, dy_s) for tid, _, dx_s, dy_s in probes}
    for out in outcomes:
        dx_s, dy_s = probe_map[out.trial_id]
        pts = [(r.get("px", 0), r.get("py", 0)) for r in out.watches_per_frame]
        for px, py in pts:
            if px == 0 and py == 0:
                continue
            tx = max(0, min(31, (px + 4) // 8))
            ty = max(0, min(29, (py + 4) // 8))
            passable.add(nt0[ty * 32 + tx])
        tail = [p for p in pts[-6:] if p != (0, 0)]
        axis_stalled = len(tail) >= 4 and (
            (dx_s != 0 and max(p[0] for p in tail) - min(p[0] for p in tail) <= 1)
            or (dy_s != 0 and max(p[1] for p in tail) - min(p[1] for p in tail) <= 1)
        )
        if axis_stalled:
            lx, ly = tail[-1]
            for step_px in (8, 12):
                fx = max(0, min(31, (lx + 4 + dx_s * step_px) // 8))
                fy = max(0, min(29, (ly + 4 + dy_s * step_px) // 8))
                ftile = nt0[fy * 32 + fx]
                if ftile != bg_tile:
                    solid.add(ftile)
    solid -= passable
    return passable, solid


def _clean_socd_seq(seq: list[str], allow_socd: bool) -> list[str]:
    if allow_socd:
        return seq
    from .mutators import sanitize_socd_bits

    return [make_nes_line(sanitize_socd_bits(parse_nes_line(line))) for line in seq]


def _generate_route_opt_variants(
    seg_movie: list[str],
    *,
    allow_socd: bool,
    allowed_buttons: int,
    rng: random.Random,
    max_variants: int,
    skip_tags: set[str] | None = None,
    extra_macros: Sequence[Sequence[str]] = (),
) -> list[tuple[str, list[str]]]:
    """Build speedrun-specific timing trims, idle deletions, hold shifts, injected Z3/GE macros, and probes."""
    if not seg_movie:
        return []
    n = len(seg_movie)
    variants: list[tuple[str, list[str]]] = []
    seen: set[tuple[str, ...]] = {tuple(seg_movie)}

    def add(tag: str, seq: list[str]) -> None:
        if len(variants) >= max_variants or (skip_tags is not None and tag in skip_tags):
            return
        padded = seq[:n] if len(seq) >= n else (seq + [seq[-1] if seq else "|........|"] * (n - len(seq)))
        clean = _clean_socd_seq(padded, allow_socd)
        key = tuple(clean)
        if key not in seen:
            seen.add(key)
            variants.append((tag, clean))

    # 0. Injected external discoveries (Concolic Z3 flips, Go-Explore shortcuts) as prefix & splice seeds
    for mi, m_seq in enumerate(extra_macros[:8]):
        m_list = [l for l in m_seq if l.startswith("|")]
        if not m_list:
            continue
        add(f"injected_head_{mi}", m_list + seg_movie)
        if len(m_list) < n - 4:
            add(f"injected_replace_{mi}", m_list + seg_movie[len(m_list) :])

    # 1. Trim early idle hesitation or shift action boundaries earlier by 1..12 frames
    idle_line = make_nes_line(0)
    first_active = next((i for i, row in enumerate(seg_movie) if row != idle_line), 0)
    for cut in (1, 2, 4, 6, 8, 12, first_active):
        if 0 < cut < n - 4:
            add(f"trim_head_{cut}f", seg_movie[cut:])

    # 2. Detect input transition pivots across the WHOLE room and try shifting each pivot earlier/later
    pivots = [i for i in range(1, n) if seg_movie[i] != seg_movie[i - 1]]
    stride = max(1, len(pivots) // 16)
    for piv in pivots[::stride][:16]:
        for delta in (-4, -3, -2, -1, 1, 2):
            if delta < 0 and piv + delta >= 0:
                add(f"shift_p{piv}_{delta}f", seg_movie[: piv + delta] + seg_movie[piv:])
            elif delta > 0 and piv > 0:
                add(f"shift_p{piv}_+{delta}f", seg_movie[:piv] + [seg_movie[piv - 1]] * delta + seg_movie[piv:])

    # 3. Strip micro idle stalls or 1-3f button releases inside active movement
    for i in range(1, n - 4):
        if seg_movie[i] == idle_line and seg_movie[i - 1] != idle_line:
            add(f"cut_idle_{i}", seg_movie[:i] + seg_movie[i + 2 :])

    # 4. Aggressive cardinal holds & jump-dash combinations (catches pure straight-line shortcuts)
    for btn_str in ("R", "L", "RA", "LA", "RB", "LB", "UA", "DA", "A"):
        mask = 0
        for ch in btn_str:
            mask |= 1 << "ABsSUDLR".index(ch)
        mask &= allowed_buttons
        if mask:
            add(f"hold_{btn_str}", [make_nes_line(mask)] * n)

    # 5. Controlled timing mutations over the tail/second half of the room segment
    while len(variants) < max_variants:
        strat, mut = targeted_hunt_mutations(
            seg_movie,
            rng,
            allowed_buttons=allowed_buttons,
            allow_socd=allow_socd,
        )
        add(f"route_{strat}", mut)
    return variants


def _optimize_room_route(
    adapter: ChimeraAdapter,
    seg_ckpt: Checkpoint,
    seg: RoomSegment,
    seg_movie: list[str],
    ram_map: NesRamMap,
    later_rooms: set[tuple[int, ...]],
    earlier_rooms: set[tuple[int, ...]],
    cfg: PlaythroughHuntConfig,
    rng: random.Random,
    skip_tags: set[str] | None = None,
    extra_macros: Sequence[Sequence[str]] = (),
) -> tuple[DiscoveryReport | None, dict[str, Any]]:
    """Vector A: hunt for faster room exits or multi-room skips with RTA window + 10/10 cold check."""
    if not ram_map.room_addrs or seg.next_room_tuple is None:
        return None, {"status": "no_next_room"}

    # Only treat unvisited forward rooms as sequence-break targets (prevent false "skip" via backtracking!).
    forward_later = set(later_rooms) - set(earlier_rooms) - {seg.room_tuple}
    target_rooms: set[tuple[int, ...]] = {seg.next_room_tuple} | forward_later

    # Also check if baseline collected a persistent flag (non-coord ZP change kept at exit) when revisiting an earlier room.
    is_backtrack_return = seg.next_room_tuple in earlier_rooms
    watches = [ProbeWatch(f"rm_{i}", "RAM", ra, 1) for i, ra in enumerate(ram_map.room_addrs)]
    if ram_map.player_x_addr is not None:
        watches.append(ProbeWatch("px", "RAM", ram_map.player_x_addr, 1))
    if ram_map.player_y_addr is not None and ram_map.player_y_addr != ram_map.player_x_addr:
        watches.append(ProbeWatch("py", "RAM", ram_map.player_y_addr, 1))

    # Exact baseline exit frame inside `seg_movie`, ignoring transition bounce during frames 1..4.
    def _find_exit(per_frame: list[dict[str, int]]) -> tuple[int | None, tuple[int, ...] | None]:
        settled = False
        for idx, row in enumerate(per_frame, start=1):
            cur = tuple(row.get(f"rm_{i}", -1) for i in range(len(ram_map.room_addrs)))
            if cur == seg.room_tuple:
                settled = True
                continue
            if (settled or idx > 6) and cur in target_rooms:
                return idx, cur
        return None, None

    variants = _generate_route_opt_variants(
        seg_movie,
        allow_socd=cfg.allow_socd,
        allowed_buttons=cfg.allowed_buttons & 0xF3,
        rng=rng,
        max_variants=cfg.route_variants,
        skip_tags=skip_tags,
        extra_macros=extra_macros,
    )
    all_batch = [(0, seg_movie)] + [(tid + 1, seq) for tid, (_, seq) in enumerate(variants)]
    with adapter.spawn_pool(seg_ckpt, workers=cfg.workers, expected_trials=len(all_batch)) as pool:
        outcomes = pool.run_batch(all_batch, watches, each_frame=True)

    base_out = outcomes[0]
    base_finish, base_room_hit = _find_exit(base_out.watches_per_frame)
    if base_finish is None or base_finish <= 4:
        return None, {"status": "baseline_did_not_exit_in_slice"}

    # If this segment returns to a previous room (e.g. pickup cavern), require preserving key state flags on exit.
    req_ram_eq: dict[int, int] = {}
    if is_backtrack_return:
        exit_ram, _, _ = adapter.inspect_sequence(seg_ckpt, seg_movie[:base_finish], trace_frames=-1)
        excl = {a for a in (ram_map.controller_addr, ram_map.player_x_addr, ram_map.player_y_addr, *ram_map.room_addrs) if a is not None}
        for addr in range(0x100):
            if addr not in excl and exit_ram[addr] != seg_ckpt.ram[addr] and exit_ram[addr] in (1, 2, 3, 4, 5, 0xFF):
                req_ram_eq[addr] = exit_ram[addr]

    exit_row = base_out.watches_per_frame[max(0, min(len(base_out.watches_per_frame) - 1, base_finish - 2))]
    exit_x = exit_row.get("px", 200)
    exit_y = exit_row.get("py", 120)

    best_cand: tuple[int, str, list[str], tuple[int, ...]] | None = None
    for out, (tag, seq) in zip(outcomes[1:], variants, strict=True):
        cand_f, hit_r = _find_exit(out.watches_per_frame)
        if cand_f is not None and hit_r is not None:
            is_skip = hit_r != seg.next_room_tuple and hit_r in forward_later
            if cand_f < base_finish or is_skip:
                if best_cand is None or (is_skip and best_cand[3] == seg.next_room_tuple) or cand_f < best_cand[0]:
                    best_cand = (cand_f, tag, seq, hit_r)

    # Compact 1-stage beam-search fallback only if variants did not beat baseline.
    if best_cand is None and ram_map.player_x_addr is not None and len(seg_movie) <= 160 and not is_backtrack_return:
        nav_res = reach_nes_target(
            adapter,
            seg_ckpt,
            NesNavConfig(
                goal_kind="ram_coord",
                ram_x_addr=ram_map.player_x_addr,
                ram_y_addr=ram_map.player_y_addr,
                target_x=exit_x,
                target_y=exit_y,
                tolerance=14,
                stage_frames=min(48, len(seg_movie)),
                chunk_frames=12,
                max_stages=1,
                beam_width=4,
                workers=cfg.workers,
                allowed_buttons=cfg.allowed_buttons & 0xF3,
            ),
        )
        if nav_res.inputs:
            seq_nav = nav_res.inputs[: len(seg_movie)]
            if len(seq_nav) < len(seg_movie):
                seq_nav = seq_nav + [seq_nav[-1]] * (len(seg_movie) - len(seq_nav))
            clean_nav = _clean_socd_seq(seq_nav, cfg.allow_socd)
            with adapter.spawn_pool(seg_ckpt, workers=1) as pool:
                nout = pool.run_trial(0, clean_nav, watches, each_frame=True)
            nf, nhit = _find_exit(nout.watches_per_frame)
            if nf is not None and nhit is not None and (nf < base_finish or (nhit != seg.next_room_tuple and nhit in forward_later)):
                best_cand = (nf, "navigator_exit", clean_nav, nhit)

    if best_cand is None:
        return None, {"status": "no_faster_exit", "baseline_finish": base_finish, "tested": len(variants)}

    best_f, best_tag, best_seq, hit_room = best_cand
    if req_ram_eq:
        cand_exit_ram, _, _ = adapter.inspect_sequence(seg_ckpt, best_seq[:best_f], trace_frames=-1)
        if any(cand_exit_ram[a] != expected_v for a, expected_v in req_ram_eq.items()):
            return None, {"status": "rejected_missing_flag_on_backtrack", "baseline_finish": base_finish, "strategy": best_tag}
    if best_f >= base_finish and hit_room == seg.next_room_tuple:
        return None, {"status": "no_faster_exit", "baseline_finish": base_finish, "tested": len(variants)}
    wr = evaluate_wr_nes_room(
        adapter,
        seg_ckpt,
        candidate_entries=best_seq,
        room_addrs=ram_map.room_addrs,
        target_rooms=target_rooms,
        baseline_finish_frame=base_finish,
        rta_radius=6,
        verify_runs=cfg.verify_runs,
    )
    is_room_skip = hit_room != seg.next_room_tuple and hit_room in later_rooms
    cold_ok = bool(wr.cold_verified)
    disc = build_discovery_report(
        flaw=None,
        candidate_entries=best_seq[: best_f + 2],
        ace_report=None,
        wr_report=wr,
        progress_res=None,
        cold_verified=cold_ok,
        cold_detail=wr.cold_detail,
        ram_diffs_sample=[f"room {seg.room_tuple} -> {hit_room} (base f{base_finish} vs cand f{best_f})"],
    )
    if is_room_skip:
        disc.title = f"SEQUENCE BREAK Room Skip (+{wr.net_timesave_frames}f, RTA {wr.rta_window})"
    disc.evidence["strategy"] = best_tag
    disc.evidence["segment_index"] = seg.segment_index
    disc.evidence["start_frame"] = seg.start_frame
    disc.evidence["socd_used"] = any(has_socd_conflict(line) for line in best_seq[:best_f])
    return (disc if disc.tier != "FILTERED_NOISE" else None), {
        "status": "found_timesave",
        "baseline_finish": base_finish,
        "candidate_finish": best_f,
        "timesave": base_finish - best_f,
        "strategy": best_tag,
        "rta_tier": wr.rta_tier,
        "rta_window": wr.rta_window,
        "rta_width": wr.rta_window_width,
        "cold_verified": cold_ok,
        "candidate_entries": best_seq[:best_f],
    }


def _optimize_waypoint_route(
    adapter: ChimeraAdapter,
    seg_ckpt: Checkpoint,
    wp: WaypointSegment,
    seg_movie: list[str],
    ram_map: NesRamMap,
    cfg: PlaythroughHuntConfig,
    rng: random.Random,
    skip_tags: set[str] | None = None,
    extra_macros: Sequence[Sequence[str]] = (),
) -> tuple[DiscoveryReport | None, dict[str, Any]]:
    """Optimize reaching a spatial progress milestone cleanly with RTA window + 10/10 cold check."""
    from retrotas.adapters.chimera_client import read_nes_address_safe

    watches: list[ProbeWatch] = []
    if ram_map.player_x_addr is not None and (wx_w := normalize_nes_watch(ram_map.player_x_addr, name="px_lo")) is not None:
        watches.append(wx_w)
    if ram_map.player_x_hi_addr is not None and (wh_w := normalize_nes_watch(ram_map.player_x_hi_addr, name="px_hi")) is not None:
        watches.append(wh_w)
    if ram_map.player_y_addr is not None and ram_map.player_y_addr != ram_map.player_x_addr:
        if (wy_w := normalize_nes_watch(ram_map.player_y_addr, name="py")) is not None:
            watches.append(wy_w)
    if not watches:
        return None, {"status": "no_spatial_watches"}

    axis = "y" if wp.target_kind == "y_progress" else "x"
    need_wram = any((a is not None and a >= 0x2000) for a in (ram_map.player_x_addr, ram_map.player_x_hi_addr, ram_map.player_y_addr))
    wram = adapter.read_domains_at(seg_ckpt, None, domains=("WRAM",))[0].get("WRAM", b"") if need_wram else b""
    start_lo = read_nes_address_safe(seg_ckpt.ram, ram_map.player_x_addr, wram=wram) or 0 if ram_map.player_x_addr is not None else 0
    start_hi = read_nes_address_safe(seg_ckpt.ram, ram_map.player_x_hi_addr, wram=wram) or 0 if ram_map.player_x_hi_addr is not None else 0
    start_wx = (start_hi << 8) | start_lo
    start_py = read_nes_address_safe(seg_ckpt.ram, ram_map.player_y_addr, wram=wram) or 0 if ram_map.player_y_addr is not None else 0

    def _find_wp_hit(per_frame: list[dict[str, int]]) -> int | None:
        cum_x = 0
        prev_x = start_wx
        for idx, row in enumerate(per_frame, start=1):
            lo = row.get("px_lo", 0)
            hi = row.get("px_hi", 0) if ram_map.player_x_hi_addr is not None else 0
            cur_x = (hi << 8) | lo
            if ram_map.player_x_hi_addr is not None:
                cum_x += cur_x - prev_x
            else:
                cum_x += ((cur_x - prev_x + 128) & 0xFF) - 128
            prev_x = cur_x
            cur_y = row.get("py", start_py)
            if axis == "x" and ram_map.player_x_addr is not None:
                dist = cum_x * wp.direction if wp.direction in (-1, 1) else abs(cum_x)
            else:
                dist = (cur_y - start_py) * wp.direction if wp.direction in (-1, 1) else abs(cur_y - start_py)
            if dist >= wp.target_span:
                return idx
        return None

    variants = _generate_route_opt_variants(
        seg_movie,
        allow_socd=cfg.allow_socd,
        allowed_buttons=cfg.allowed_buttons & 0xF3,
        rng=rng,
        max_variants=cfg.route_variants,
        skip_tags=skip_tags,
        extra_macros=extra_macros,
    )
    all_batch = [(0, seg_movie)] + [(tid + 1, seq) for tid, (_, seq) in enumerate(variants)]
    with adapter.spawn_pool(seg_ckpt, workers=cfg.workers, expected_trials=len(all_batch)) as pool:
        outcomes = pool.run_batch(all_batch, watches, each_frame=True)

    base_finish = _find_wp_hit(outcomes[0].watches_per_frame)
    if base_finish is None or base_finish <= 4:
        return None, {"status": "baseline_did_not_reach_waypoint"}

    best_cand: tuple[int, str, list[str]] | None = None
    for out, (tag, seq) in zip(outcomes[1:], variants, strict=True):
        cf = _find_wp_hit(out.watches_per_frame)
        if cf is not None and cf < base_finish:
            if best_cand is None or cf < best_cand[0]:
                best_cand = (cf, tag, seq)

    if best_cand is None:
        return None, {"status": "no_faster_waypoint", "baseline_finish": base_finish, "tested": len(variants)}

    best_f, best_tag, best_seq = best_cand
    wr = evaluate_wr_nes_waypoint(
        adapter,
        seg_ckpt,
        candidate_entries=best_seq[: best_f + 4],
        x_addr=ram_map.player_x_addr,
        x_hi_addr=ram_map.player_x_hi_addr,
        y_addr=ram_map.player_y_addr,
        target_span=wp.target_span,
        axis=axis,
        direction=wp.direction,
        baseline_finish_frame=base_finish,
        rta_radius=6,
        verify_runs=cfg.verify_runs,
    )
    cold_ok = bool(wr.cold_verified)
    disc = build_discovery_report(
        flaw=None,
        candidate_entries=best_seq[: best_f + 2],
        ace_report=None,
        wr_report=wr,
        progress_res=None,
        cold_verified=cold_ok,
        cold_detail=wr.cold_detail,
        ram_diffs_sample=[f"waypoint {wp.segment_index} ({wp.target_kind} span={wp.target_span}px): f{base_finish} -> f{best_f}"],
    )
    disc.evidence["strategy"] = best_tag
    disc.evidence["waypoint_index"] = wp.segment_index
    disc.evidence["start_frame"] = wp.start_frame
    disc.evidence["socd_used"] = any(has_socd_conflict(line) for line in best_seq[:best_f])
    return (disc if disc.tier != "FILTERED_NOISE" else None), {
        "status": "found_timesave",
        "baseline_finish": base_finish,
        "candidate_finish": best_f,
        "timesave": base_finish - best_f,
        "strategy": best_tag,
        "rta_tier": wr.rta_tier,
        "rta_window": wr.rta_window,
        "rta_width": wr.rta_window_width,
        "cold_verified": cold_ok,
        "candidate_entries": best_seq[:best_f],
    }


def _hunt_room_seams_and_clips(
    adapter: ChimeraAdapter,
    seg_ckpt: Checkpoint,
    seg: RoomSegment,
    seg_movie: list[str],
    ram_map: NesRamMap,
    all_banks: AllBankDisassembly,
    later_rooms: set[tuple[int, ...]],
    earlier_rooms: set[tuple[int, ...]],
    cfg: PlaythroughHuntConfig,
    rng: random.Random,
) -> tuple[list[DiscoveryReport], dict[str, Any]]:
    """Vector B: aim at CIRAM wall corners, pipes, screen seams, and object overlaps to hunt real clips/zips."""
    doms, _, _ = adapter.read_domains_at(seg_ckpt, None, domains=("CIRAM (nametables)", "OAM"))
    ciram = doms.get("CIRAM (nametables)", b"")
    oam = doms.get("OAM", b"")
    px0 = seg_ckpt.ram[ram_map.player_x_addr] if ram_map.player_x_addr is not None else None
    py0 = seg_ckpt.ram[ram_map.player_y_addr] if ram_map.player_y_addr is not None else None
    seams = find_nes_seam_targets(ciram, oam, player_x=px0, player_y=py0, max_targets=6)

    # Establish aligned room set across the baseline segment so expected exits are NOT flagged as warps.
    tl_seg = adapter.capture_full_ram_timeline(seg_ckpt, seg_movie)
    baseline_rooms: set[tuple[int, ...]] = (
        {tuple(buf[ra] for ra in ram_map.room_addrs) for buf in tl_seg} if ram_map.room_addrs else set()
    )
    baseline_rooms.add(seg.room_tuple)
    if seg.next_room_tuple is not None:
        baseline_rooms.add(seg.next_room_tuple)

    watches: list[ProbeWatch] = []
    xk = f"clip_x_{ram_map.player_x_addr:04x}" if ram_map.player_x_addr is not None else None
    yk = f"clip_y_{ram_map.player_y_addr:04x}" if ram_map.player_y_addr is not None else None
    if ram_map.player_x_addr is not None and xk is not None:
        watches.append(ProbeWatch(xk, "RAM", ram_map.player_x_addr, 1))
    if ram_map.player_y_addr is not None and yk is not None:
        watches.append(ProbeWatch(yk, "RAM", ram_map.player_y_addr, 1))
    rkeys = tuple(f"clip_r_{ra:04x}" for ra in ram_map.room_addrs)
    for rk, ra in zip(rkeys, ram_map.room_addrs, strict=True):
        watches.append(ProbeWatch(rk, "RAM", ra, 1))

    base_rows_clip = [
        {
            **( {xk: buf[ram_map.player_x_addr]} if (xk and ram_map.player_x_addr is not None) else {} ),
            **( {yk: buf[ram_map.player_y_addr]} if (yk and ram_map.player_y_addr is not None) else {} ),
        }
        for buf in tl_seg
    ]
    passable, solid = _probe_solid_and_passable_tiles(
        adapter,
        seg_ckpt,
        ciram,
        x_addr=ram_map.player_x_addr,
        y_addr=ram_map.player_y_addr,
        baseline_timeline=base_rows_clip,
        x_key=xk,
        y_key=yk,
    )

    anchors: list[tuple[str, list[str], bytes]] = []
    # Anchor 1: active midpoint right inside the room from the real playthrough movie
    mid = max(4, min(len(seg_movie) - 16, len(seg_movie) // 2))
    if len(seg_movie) >= 24:
        anchors.append((f"mid_{mid}f", seg_movie[:mid], ciram))
    # Anchor 2: near room exit / boundary contact (3/4 of segment)
    late = max(8, min(len(seg_movie) - 14, (3 * len(seg_movie)) // 4))
    if late > mid + 8 and len(seg_movie) >= 32:
        anchors.append((f"late_{late}f", seg_movie[:late], ciram))
    # Anchor 3: fast 1-stage seam navigator (when segment is short or player might miss seam)
    if ram_map.player_x_addr is not None and seams:
        sm = seams[0]
        nav = reach_nes_target(
            adapter,
            seg_ckpt,
            NesNavConfig(
                goal_kind="ram_coord",
                ram_x_addr=ram_map.player_x_addr,
                ram_y_addr=ram_map.player_y_addr,
                target_x=int(sm.x),
                target_y=int(sm.y),
                tolerance=14,
                stage_frames=24,
                chunk_frames=12,
                max_stages=1,
                beam_width=4,
                workers=cfg.workers,
                allowed_buttons=cfg.allowed_buttons & 0xF3,
            ),
        )
        if nav.inputs:
            anchors.append((f"seam_0_{sm.kind}", nav.inputs, ciram))

    found: list[DiscoveryReport] = []
    seen_clip_keys: set[tuple[str, int]] = set()
    base_cache: dict[int, tuple[bytes, RamProfile, CoverageTracker]] = {}

    for anc_name, anc_prefix, anc_ciram in anchors:
        work_ckpt = adapter.advance_checkpoint(seg_ckpt, anc_prefix) if anc_prefix else seg_ckpt
        try:
            horizon = 24
            seed_local = seg_movie[len(anc_prefix) : len(anc_prefix) + horizon] if anc_name.startswith("mid_") else ["|........|"] * horizon
            if len(seed_local) < horizon:
                seed_local = seed_local + ["|........|"] * (horizon - len(seed_local))
            trials: list[tuple[int, str, list[str]]] = []
            for tid in range(cfg.clip_trials):
                strat, seq = targeted_hunt_mutations(
                    seed_local,
                    rng,
                    allowed_buttons=cfg.allowed_buttons,
                    allow_socd=cfg.allow_socd,
                )
                # Append 6 trailing neutral frames so post-jump respawn/freeze detectors can see animation locks.
                trials.append((tid + 1, strat, seq + ["|........|"] * 6))
            with adapter.spawn_pool(work_ckpt, workers=cfg.workers, expected_trials=len(trials)) as pool:
                outcomes = pool.run_batch([(t, s) for t, _, s in trials], watches, each_frame=True)
            for out, (_, strat, seq) in zip(outcomes, trials, strict=True):
                cevs = detect_nes_physics_clip_or_skip(
                    out.watches_per_frame,
                    x_key=xk,
                    y_key=yk,
                    room_keys=rkeys,
                    normal_max_dx=ram_map.normal_max_dx,
                    normal_max_dy=ram_map.normal_max_dy,
                    baseline_rooms=baseline_rooms,
                    earlier_rooms=earlier_rooms,
                    forward_later_rooms=later_rooms,
                    ciram_bytes=anc_ciram,
                    passable_tiles=passable or None,
                    solid_tiles=solid or None,
                )
                if not cevs:
                    continue
                ev0 = cevs[0]
                ckey = (ev0.kind, ev0.frame // 4)
                if ckey in seen_clip_keys:
                    continue
                seen_clip_keys.add(ckey)

                full_seq = anc_prefix + seq
                seq_len = len(full_seq)
                if seq_len not in base_cache:
                    base_h = seg_movie[:seq_len]
                    if len(base_h) < seq_len:
                        base_h = base_h + ["|........|"] * (seq_len - len(base_h))
                    tl_h = adapter.capture_full_ram_timeline(seg_ckpt, base_h)
                    prof_h = profile_ram_timeline(tl_h)
                    b_ram_h, b_tr_h, _ = adapter.inspect_sequence(seg_ckpt, base_h, trace_frames=min(seq_len, 40))
                    cov_h = CoverageTracker()
                    cov_h.ingest_baseline(b_tr_h)
                    cov_h.known_ppu_stack_pcs.update(ram_map.ppu_stack_pcs)
                    base_cache[seq_len] = (b_ram_h, prof_h, cov_h)
                b_ram_h, prof_h, cov_h = base_cache[seq_len]

                cand_ram, cand_tr, cand_regs = adapter.inspect_sequence(seg_ckpt, full_seq, trace_frames=min(seq_len, 40))
                cand_cov = cov_h.evaluate_candidate(cand_tr)
                suite = DetectorSuite(config=DetectorConfig())
                c_events = suite.evaluate_full_candidate(
                    ram_profile=prof_h,
                    baseline_ram=b_ram_h,
                    candidate_ram=cand_ram,
                    coverage=cand_cov,
                    registers=cand_regs,
                    trial_id=out.trial_id,
                )
                prog = unexpected_progress_probe(
                    ram_profile=prof_h,
                    baseline_ram=b_ram_h,
                    candidate_ram=cand_ram,
                    coverage=cand_cov,
                    events=c_events,
                    clip_events=cevs,
                    progress_addrs=(),
                    x_addr=ram_map.player_x_addr,
                    x_hi_addr=ram_map.player_x_hi_addr,
                    y_addr=ram_map.player_y_addr,
                    room_addrs=ram_map.room_addrs,
                )
                ace_rep = evaluate_ace_nes(
                    adapter,
                    seg_ckpt,
                    baseline_final_ram=b_ram_h,
                    ram_profile=prof_h,
                    coverage=cov_h,
                    all_banks=all_banks,
                    candidate_entries=full_seq,
                    verify_runs=0,
                    precomputed=(cand_ram, cand_tr, cand_regs),
                )
                ram_diffs_txt = [f"${d.address:04X}:{d.before}->{d.after}" for d in diff_bytes(b_ram_h, cand_ram)[:8]]
                pre_disc = build_discovery_report(
                    flaw=None,
                    candidate_entries=full_seq,
                    ace_report=ace_rep,
                    wr_report=None,
                    progress_res=prog,
                    cold_verified=True,
                    cold_detail="precheck",
                    ram_diffs_sample=ram_diffs_txt,
                )
                if pre_disc.tier == "FILTERED_NOISE":
                    continue
                cold_ok = True
                cold_detail = "not_verified"
                if cfg.verify_runs > 0:
                    ver = verify_chimera_cold(
                        adapter,
                        seg_ckpt.movie_prefix + full_seq,
                        expected_ram=cand_ram,
                        runs=cfg.verify_runs,
                    )
                    cold_ok = ver.passed
                    cold_detail = ver.detail
                disc = build_discovery_report(
                    flaw=None,
                    candidate_entries=full_seq,
                    ace_report=ace_rep,
                    wr_report=None,
                    progress_res=prog,
                    cold_verified=cold_ok,
                    cold_detail=cold_detail,
                    ram_diffs_sample=ram_diffs_txt,
                )
                disc.evidence["anchor"] = anc_name
                disc.evidence["strategy"] = strat
                disc.evidence["segment_index"] = seg.segment_index
                disc.evidence["start_frame"] = seg.start_frame
                disc.evidence["clip_events"] = [{"kind": c.kind, "frame": c.frame, "desc": c.description} for c in cevs]
                disc.evidence["socd_used"] = any(has_socd_conflict(line) for line in full_seq)
                if disc.tier != "FILTERED_NOISE":
                    found.append(disc)
                if len(found) >= 3:
                    break
        finally:
            if work_ckpt is not seg_ckpt:
                work_ckpt.close()
        if len(found) >= 3:
            break

    return found, {
        "seam_count": len(seams),
        "passable_tiles": len(passable),
        "solid_tiles": sorted(solid),
        "clips_found": len(found),
    }


def _build_active_pc_probe_sequence(frames: int, allowed_buttons: int = 0xFF) -> list[str]:
    """Synthesize a hardware-legal (`allow_socd=False`) active gameplay sequence to trigger physics/jump/turn/door PCs."""
    total = max(8, frames)
    script_masks = (
        (0x01, 10),          # R
        (0x81, 8),           # A + R (jump right)
        (0x41, 8),           # B + R (run/attack right)
        (0x02, 8),           # L (turnaround left)
        (0x82, 6),           # A + L (jump left)
        (0x04, 4),           # D (crouch / enter pipe)
        (0x08, 4),           # U (enter door / climb)
        (0x10, 1),           # S (1f pause check if allowed)
        (0x00, 2),           # release
        (0x10, 1),           # S unpause if paused
        (0x01, 8),           # R resume
    )
    out: list[str] = []
    while len(out) < total:
        for raw_mask, count in script_masks:
            eff_mask = raw_mask & allowed_buttons
            # Ensure zero SOCD conflicts (never L+R or U+D simultaneously)
            if (eff_mask & 0x03) == 0x03:
                eff_mask &= ~0x02
            if (eff_mask & 0x0C) == 0x0C:
                eff_mask &= ~0x04
            line = make_nes_line(eff_mask)
            take = min(count, total - len(out))
            out.extend([line] * take)
            if len(out) >= total:
                break
    return out


def _find_reachable_flaws_in_window(
    adapter: ChimeraAdapter,
    ckpt: Checkpoint,
    flaws: list[StaticFlaw],
    window_frames: int,
    *,
    ppu_stack_pcs: tuple[int, ...] = (),
    max_to_check: int = 18,
    limit: int = 4,
    window_entries: list[str] | None = None,
    allowed_buttons: int = 0xFF,
) -> list[StaticFlaw]:
    """Use lossless 64 KB `run_pc_probe` over active gameplay inputs to find non-PPU static flaws executed in-window."""
    if not flaws:
        return []
    ppu_set = set(ppu_stack_pcs)
    priority_kinds = (
        "unbounded_indirect_jmp",
        "jmp_indirect_page_wrap",
        "ram_exec_target",
        "zp_index_wrap_risk",
        "dpcm_controller_glitch",
        "gate_flag_bypass",
        "slot_use_after_despawn",
        "subpixel_zipping_candidate",
        "lag_pause_window",
        "signed_unsigned_branch_confusion",
        "unbounded_indexed_write",
        "subpixel_collision_asymmetry",
        "unclamped_coord_or_speed_math",
        "oam_or_stack_risk",
    )
    filtered = [
        f
        for f in flaws
        if not (
            f.kind == "oam_or_stack_risk"
            and (f.pc in ppu_set or any(abs(f.pc - kp) <= 0x40 for kp in ppu_set))
        )
    ]
    ordered = sorted(
        filtered,
        key=lambda f: (priority_kinds.index(f.kind) if f.kind in priority_kinds else 99, f.bank_index, f.pc),
    )
    probe_n = max(8, min(window_frames, 72))
    probe_seq = (
        list(window_entries[:probe_n])
        if window_entries
        else _build_active_pc_probe_sequence(probe_n, allowed_buttons=allowed_buttons)
    )
    bmap, _, _, _ = adapter.run_pc_probe(ckpt, probe_seq)
    hits: list[StaticFlaw] = []
    check_cap = max(len(ordered), max_to_check)
    for flaw in ordered[:check_cap]:
        if pc_bitmap_has(bmap, flaw.pc):
            flaw.dynamic_pc_hit = True
            hits.append(flaw)
            if len(hits) >= limit:
                break
    return hits


def hunt_playthrough_nes(
    adapter: ChimeraAdapter,
    movie_lines: list[str],
    *,
    cfg: PlaythroughHuntConfig | None = None,
    progress_cb: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Full-game NES speedrunner hunter: Auto-RAM -> Segment Rooms -> Route/WR Skips + CIRAM Clips + Reachable ACE."""
    t0 = time.perf_counter()
    hcfg = cfg or PlaythroughHuntConfig()
    if hcfg.autoresearch:
        from retrotas.fuzz.autopilot import AutoresearchConfig, run_autoresearch_segments

        return run_autoresearch_segments(
            adapter,
            movie_lines,
            cfg=AutoresearchConfig(
                start_frame=hcfg.start_frame,
                max_segments=hcfg.max_segments,
                min_timesave=hcfg.min_timesave,
                min_rta_width=hcfg.min_rta_width,
                allow_socd=hcfg.allow_socd,
                route_variants=hcfg.route_variants,
                flaw_trials=hcfg.flaw_trials,
                workers=hcfg.workers,
                seed=hcfg.seed,
                allowed_buttons=hcfg.allowed_buttons,
                verify_runs=hcfg.verify_runs,
                ram_x_addr=hcfg.ram_x_addr,
                ram_y_addr=hcfg.ram_y_addr,
                room_addrs=hcfg.room_addrs,
                controller_code=hcfg.controller_code,
                export_fm2_path=hcfg.export_fm2_path,
            ),
        )
    rows = [l for l in movie_lines if l.startswith("|")]
    if len(rows) < 24:
        raise ValueError("playthrough movie must have at least 24 input frames")

    start_f = max(0, min(hcfg.start_frame, len(rows) - 16))
    ckpt0 = adapter.create_checkpoint(movie_lines, start_f)
    try:
        timeline = adapter.capture_full_ram_timeline(ckpt0, rows[start_f:])
        ram_map = auto_discover_nes_ram(
            adapter,
            ckpt0,
            movie_entries=rows[start_f:],
            ram_timeline=timeline,
        )
        if hcfg.ram_x_addr is not None or hcfg.ram_y_addr is not None or hcfg.room_addrs:
            ram_map = replace(
                ram_map,
                player_x_addr=hcfg.ram_x_addr if hcfg.ram_x_addr is not None else ram_map.player_x_addr,
                player_y_addr=hcfg.ram_y_addr if hcfg.ram_y_addr is not None else ram_map.player_y_addr,
                room_addrs=hcfg.room_addrs or ram_map.room_addrs,
            )

        _, tr0, _ = adapter.inspect_sequence(ckpt0, rows[start_f : start_f + 40], trace_frames=40)
        bmap0, _, _, _ = adapter.run_pc_probe(ckpt0, rows[start_f : start_f + min(120, len(rows) - start_f)])
        all_banks = disassemble_all_banks(
            ckpt0.prg_rom,
            visited_steps=tr0,
            mapper_id=ckpt0.mapper_id,
            ines_header=ckpt0.ines_header or None,
        )
        all_flaws = scan_static_flaws(
            all_banks,
            oracle_filter="all",
            filter_noise=True,
            use_z3=True,
            max_findings=80,
            known_vars=_ram_map_to_known_vars(ram_map),
            visited_pc_bitmap=bmap0,
        )
        segments = segment_nes_movie_rooms(timeline, ram_map.room_addrs, offset_frame=start_f, min_duration=16)
        if not segments:
            segments = [
                RoomSegment(
                    segment_index=0,
                    room_tuple=(),
                    next_room_tuple=None,
                    start_frame=start_f,
                    exit_frame=len(rows) - 1,
                    duration_frames=max(1, len(rows) - 1 - start_f),
                )
            ]

        chosen_segments = segments[: max(1, hcfg.max_segments)]
        rng = random.Random(hcfg.seed)
        all_discoveries: list[DiscoveryReport] = []
        segment_summaries: list[dict[str, Any]] = []
        hunted_flaw_ids: set[str] = set()

        # Build incremental checkpoints along the movie cleanly instead of replaying from frame 0 each time.
        prev_ckpt = ckpt0
        prev_frame = start_f
        temp_ckpts: list[Checkpoint] = []
        try:
            for seg in chosen_segments:
                advance_seq = rows[prev_frame : seg.start_frame]
                seg_ckpt = adapter.advance_checkpoint(prev_ckpt, advance_seq) if advance_seq else prev_ckpt
                if seg_ckpt is not prev_ckpt:
                    temp_ckpts.append(seg_ckpt)
                prev_ckpt = seg_ckpt
                prev_frame = seg.start_frame

                horizon = min(len(rows) - seg.start_frame, seg.duration_frames + 12)
                seg_movie = rows[seg.start_frame : seg.start_frame + horizon]
                later_rooms = {s.room_tuple for s in segments if s.segment_index > seg.segment_index}
                earlier_rooms = {s.room_tuple for s in segments if s.segment_index <= seg.segment_index}

                # Vector A: Route / room-exit / sequence-break timesave hunt
                route_disc, route_meta = _optimize_room_route(
                    adapter,
                    seg_ckpt,
                    seg,
                    seg_movie,
                    ram_map,
                    later_rooms,
                    earlier_rooms,
                    hcfg,
                    rng,
                )
                if route_disc is not None:
                    all_discoveries.append(route_disc)

                # Vector B: CIRAM wall clips, corner seams, sprite overlaps & 1f zips
                forward_later = later_rooms - earlier_rooms - {seg.room_tuple}
                clip_discs, clip_meta = _hunt_room_seams_and_clips(
                    adapter,
                    seg_ckpt,
                    seg,
                    seg_movie,
                    ram_map,
                    all_banks,
                    forward_later,
                    earlier_rooms,
                    hcfg,
                    rng,
                )
                all_discoveries.extend(clip_discs)

                # Vector C: Actually-executed unhunted StaticFlaw ACE/corruption hunt inside this segment
                unhunted = [f for f in all_flaws if f.flaw_id not in hunted_flaw_ids]
                reach_flaws = _find_reachable_flaws_in_window(
                    adapter,
                    seg_ckpt,
                    unhunted,
                    min(horizon, 72),
                    ppu_stack_pcs=ram_map.ppu_stack_pcs,
                    max_to_check=12,
                    limit=hcfg.top_flaws_per_segment,
                    window_entries=seg_movie[: min(horizon, 72)],
                    allowed_buttons=hcfg.allowed_buttons,
                )
                for rf in reach_flaws:
                    hunted_flaw_ids.add(rf.flaw_id)
                flaw_hits_n = 0
                if reach_flaws:
                    flaw_slice = seg_movie[: min(40, len(seg_movie))]
                    for rf in reach_flaws:
                        sub = hunt_nes_flaws(
                            adapter,
                            seg_ckpt,
                            all_banks=all_banks,
                            baseline_entries=flaw_slice,
                            ram_map=ram_map,
                            cfg=HuntConfig(
                                flaw_id=rf.flaw_id,
                                auto_top_k=1,
                                ram_x_addr=ram_map.player_x_addr,
                                ram_x_hi_addr=ram_map.player_x_hi_addr,
                                ram_y_addr=ram_map.player_y_addr,
                                room_addrs=ram_map.room_addrs,
                                progress_addrs=(),
                                allow_socd=hcfg.allow_socd,
                                nav_max_stages=1,
                                nav_stage_frames=24,
                                nav_chunk_frames=12,
                                nav_beam_width=4,
                                fuzz_trials=hcfg.flaw_trials,
                                amplify_gens=1,
                                amplify_trials=16,
                                workers=hcfg.workers,
                                seed=hcfg.seed + seg.segment_index,
                                allowed_buttons=hcfg.allowed_buttons,
                                verify_runs=hcfg.verify_runs,
                            ),
                        )
                        for d_raw in sub.get("discoveries", []):
                            if d_raw.get("tier") != "FILTERED_NOISE":
                                flaw_hits_n += 1
                                d_raw_ev = d_raw.get("evidence", {})
                                all_discoveries.append(
                                    DiscoveryReport(
                                        tier=str(d_raw["tier"]),
                                        title=str(d_raw["title"]),
                                        mechanism_explanation=str(d_raw["mechanism_explanation"]),
                                        bank_index=d_raw.get("bank_index"),
                                        pc=d_raw.get("pc"),
                                        flaw_kind=d_raw.get("flaw_kind"),
                                        target_ram=d_raw.get("target_ram"),
                                        net_timesave_frames=d_raw.get("net_timesave_frames"),
                                        rta_window=list(d_raw.get("rta_window", [])),
                                        ace_tier=str(d_raw.get("ace_tier", "none")),
                                        cold_verified=bool(d_raw.get("cold_verified", False)),
                                        cold_detail=str(d_raw.get("cold_detail", "")),
                                        trigger_inputs=list(d_raw.get("trigger_inputs", [])),
                                        evidence={**d_raw_ev, "segment_index": seg.segment_index, "start_frame": seg.start_frame},
                                    )
                                )

                seg_info = {
                    "segment": seg.to_dict(),
                    "route": route_meta,
                    "seams": clip_meta,
                    "reachable_flaws": [f"{f.flaw_id}(0x{f.pc:04X})" for f in reach_flaws],
                    "flaw_discoveries": flaw_hits_n,
                }
                segment_summaries.append(seg_info)
                if progress_cb is not None:
                    progress_cb(seg_info)
        finally:
            for tc in temp_ckpts:
                tc.close()

        tier_prio = {
            "TIER-1 NEW_WR_SKIP": 0,
            "TIER-3 CONTROLLED_ACE": 1,
            "TIER-2 NEW_TECH_OR_CLIP": 2,
            "FILTERED_NOISE": 3,
        }
        all_discoveries.sort(key=lambda r: (tier_prio.get(r.tier, 9), -(r.net_timesave_frames or 0)))
        return {
            "elapsed_sec": round(time.perf_counter() - t0, 3),
            "ram_map": ram_map.to_dict(),
            "segments_total": len(segments),
            "segments_hunted": len(chosen_segments),
            "segment_summaries": segment_summaries,
            "confirmed_discoveries_count": len(all_discoveries),
            "discoveries": [d.to_dict() for d in all_discoveries],
        }
    finally:
        ckpt0.close()
        adapter.close()


@dataclass
class AutonomousHuntConfig:
    """Configuration for movie-free zero-prior NES exploration & glitch hunting."""

    max_intro_frames: int = 1500
    frontier_waves: int = 6
    wave_frames: int = 24
    frontier_beam_width: int = 3
    wall_clip_trials: int = 48
    seam_clip_trials: int = 36
    flaw_trials: int = 32
    top_flaws_per_wave: int = 1
    allow_socd: bool = False
    allowed_buttons: int = 0xF3
    workers: int = 4
    seed: int = 1337
    verify_runs: int = 10


def probe_wall_barriers(
    adapter: ChimeraAdapter,
    ckpt: Checkpoint,
    *,
    x_addr: int | None,
    x_hi_addr: int | None,
    y_addr: int | None,
    allowed_buttons: int = 0xFB,
    horizon: int = 36,
) -> list[tuple[WallBarrier, list[str]]]:
    """Probe forward/backward runs to locate blocking wall X positions + minimal approach prefixes."""
    if x_addr is None:
        return []
    watches = [ProbeWatch("px", "RAM", x_addr, 1)]
    x_hi_k = "px_hi" if x_hi_addr is not None else None
    if x_hi_addr is not None and x_hi_k is not None:
        watches.append(ProbeWatch(x_hi_k, "RAM", x_hi_addr, 1))
    yk = "py" if y_addr is not None else None
    if y_addr is not None and yk is not None:
        watches.append(ProbeWatch(yk, "RAM", y_addr, 1))

    probes: list[tuple[int, str, str, bool]] = [
        (1, "R", "|.......R|", False),
        (2, "R", "|.B.....R|" if (allowed_buttons & 0x02) else "|.......R|", False),
        (3, "R", "|A......R|" if (allowed_buttons & 0x01) else "|.......R|", True),
        (4, "R", "|AB.....R|" if (allowed_buttons & 0x03) == 0x03 else "|.......R|", True),
        (5, "L", "|......L.|", False),
        (6, "L", "|.B....L.|" if (allowed_buttons & 0x02) else "|......L.|", False),
        (7, "L", "|A.....L.|" if (allowed_buttons & 0x01) else "|......L.|", True),
        (8, "L", "|AB....L.|" if (allowed_buttons & 0x03) == 0x03 else "|......L.|", True),
    ]
    batch = [(tid, [line] * horizon) for tid, _d, line, _j in probes]
    with adapter.spawn_pool(ckpt, workers=2, expected_trials=len(batch)) as pool:
        outcomes = pool.run_batch(batch, watches, each_frame=True)

    barriers: list[tuple[WallBarrier, list[str]]] = []
    seen_walls: set[tuple[str, int]] = set()

    def _wx(row: dict[str, int]) -> int:
        lo = row.get("px", 0)
        return ((row.get("px_hi", 0) << 8) | lo) if x_hi_addr is not None else lo

    # Track the farthest valid non-respawn coordinate reached cleanly by normal run/jump holds.
    jump_reach_r: list[int] = []
    jump_reach_l: list[int] = []
    for out, (_tid, direction, _line, _is_jump) in zip(outcomes, probes, strict=True):
        pf = out.watches_per_frame
        if len(pf) >= 6:
            xs_p = [_wx(r) for r in pf]
            if direction == "R" and max(xs_p) > xs_p[0] + 4:
                jump_reach_r.append(max(xs_p))
            elif direction == "L" and min(xs_p) < xs_p[0] - 4:
                jump_reach_l.append(min(xs_p))

    for out, (_tid, direction, line, is_jump) in zip(outcomes, probes, strict=True):
        if is_jump:
            continue
        pf = out.watches_per_frame
        if len(pf) < 10:
            continue
        xs = [_wx(r) for r in pf]
        ys = [r.get("py", 120) for r in pf]
        # Skip if player didn't move horizontally at all or wrapped/respawned.
        start_x = xs[0]
        moved = max(abs(x - start_x) for x in xs)
        if moved < 4:
            continue
        # Detect stalling at obstacle for >= 6 consecutive frames after moving forward.
        stall_start: int | None = None
        for i in range(3, len(xs) - 5):
            seg_x = xs[i : i + 6]
            if max(seg_x) - min(seg_x) <= 1 and abs(xs[i] - start_x) >= 4:
                stall_start = i
                break
        if stall_start is None:
            continue
        wall_x = xs[stall_start]
        # Ignore small curbs/ledges that normal run+jump clears smoothly.
        if direction == "R" and any(rx >= wall_x + 8 for rx in jump_reach_r):
            continue
        if direction == "L" and any(lx <= wall_x - 8 for lx in jump_reach_l):
            continue
        if (direction, wall_x // 4) in seen_walls:
            continue
        # Check the stall wasn't a death/respawn snap back toward start_x.
        if (direction == "R" and wall_x < start_x) or (direction == "L" and wall_x > start_x):
            continue
        seen_walls.add((direction, wall_x // 4))
        band_ys = ys[max(0, stall_start - 2) : stall_start + 6]
        contact_prefix_len = max(2, stall_start - 5)
        barriers.append(
            (
                WallBarrier(
                    direction=direction,
                    wall_x=wall_x,
                    y_min=min(band_ys),
                    y_max=max(band_ys),
                    detail=f"Stalled moving {direction} from {start_x} -> {wall_x} at frame {stall_start}",
                ),
                [line] * contact_prefix_len,
            )
        )
    return barriers


def _evaluate_clip_discovery(
    adapter: ChimeraAdapter,
    base_ckpt: Checkpoint,
    full_seq: list[str],
    baseline_seq: list[str],
    ram_map: NesRamMap,
    all_banks: AllBankDisassembly,
    cevs: list[ClipOrZipEvent],
    *,
    meta: dict[str, Any],
    verify_runs: int,
) -> DiscoveryReport | None:
    """Inspect a triggered physics/clip/warp candidate, run ACE & progress oracles, and cold-verify 10/10."""
    tl_b = adapter.capture_full_ram_timeline(base_ckpt, baseline_seq)
    prof_b = profile_ram_timeline(tl_b)
    b_ram, b_tr, _ = adapter.inspect_sequence(base_ckpt, baseline_seq, trace_frames=min(len(baseline_seq), 40))
    cov_b = CoverageTracker()
    cov_b.ingest_baseline(b_tr)
    cov_b.known_ppu_stack_pcs.update(ram_map.ppu_stack_pcs)

    cand_ram, cand_tr, cand_regs = adapter.inspect_sequence(base_ckpt, full_seq, trace_frames=min(len(full_seq), 40))
    cand_cov = cov_b.evaluate_candidate(cand_tr)
    suite = DetectorSuite(config=DetectorConfig())
    c_events = suite.evaluate_full_candidate(
        ram_profile=prof_b,
        baseline_ram=b_ram,
        candidate_ram=cand_ram,
        coverage=cand_cov,
        registers=cand_regs,
        trial_id=1,
    )
    prog = unexpected_progress_probe(
        ram_profile=prof_b,
        baseline_ram=b_ram,
        candidate_ram=cand_ram,
        coverage=cand_cov,
        events=c_events,
        clip_events=cevs,
        progress_addrs=(),
        x_addr=ram_map.player_x_addr,
        x_hi_addr=ram_map.player_x_hi_addr,
        y_addr=ram_map.player_y_addr,
        room_addrs=ram_map.room_addrs,
    )
    ace_rep = evaluate_ace_nes(
        adapter,
        base_ckpt,
        baseline_final_ram=b_ram,
        ram_profile=prof_b,
        coverage=cov_b,
        all_banks=all_banks,
        candidate_entries=full_seq,
        verify_runs=0,
        precomputed=(cand_ram, cand_tr, cand_regs),
    )
    ram_diffs_txt = [f"${d.address:04X}:{d.before}->{d.after}" for d in diff_bytes(b_ram, cand_ram)[:8]]
    pre = build_discovery_report(
        flaw=None,
        candidate_entries=full_seq,
        ace_report=ace_rep,
        wr_report=None,
        progress_res=prog,
        cold_verified=True,
        cold_detail="precheck",
        ram_diffs_sample=ram_diffs_txt,
    )
    if pre.tier == "FILTERED_NOISE":
        return None
    cold_ok = True
    cold_detail = "not_verified"
    if verify_runs > 0:
        ver = verify_chimera_cold(
            adapter,
            base_ckpt.movie_prefix + full_seq,
            expected_ram=cand_ram,
            runs=verify_runs,
        )
        cold_ok = ver.passed
        cold_detail = ver.detail
    disc = build_discovery_report(
        flaw=None,
        candidate_entries=full_seq,
        ace_report=ace_rep,
        wr_report=None,
        progress_res=prog,
        cold_verified=cold_ok,
        cold_detail=cold_detail,
        ram_diffs_sample=ram_diffs_txt,
    )
    disc.evidence.update(meta)
    disc.evidence["clip_events"] = [{"kind": c.kind, "frame": c.frame, "desc": c.description, "details": c.details} for c in cevs]
    disc.evidence["socd_used"] = any(has_socd_conflict(line) for line in full_seq)
    return disc if disc.tier != "FILTERED_NOISE" else None


def _assault_wall_barriers(
    adapter: ChimeraAdapter,
    anchor_ckpt: Checkpoint,
    barriers: list[tuple[WallBarrier, list[str]]],
    ram_map: NesRamMap,
    all_banks: AllBankDisassembly,
    ciram_bytes: bytes,
    baseline_rooms: set[tuple[int, ...]],
    earlier_rooms: set[tuple[int, ...]],
    cfg: AutonomousHuntConfig,
    rng: random.Random,
    *,
    target_pcs: Sequence[int] = (),
    enable_concolic: bool = True,
) -> list[DiscoveryReport]:
    """Attack physically proven blocking walls using speedrunner clip/zip/turnaround/crouch maneuvers."""
    if not barriers or ram_map.player_x_addr is None:
        return []
    watches = [ProbeWatch("cx", "RAM", ram_map.player_x_addr, 1)]
    x_hi_k = "cx_hi" if ram_map.player_x_hi_addr is not None else None
    if ram_map.player_x_hi_addr is not None and x_hi_k is not None:
        watches.append(ProbeWatch(x_hi_k, "RAM", ram_map.player_x_hi_addr, 1))
    yk = "cy" if ram_map.player_y_addr is not None else None
    if ram_map.player_y_addr is not None and yk is not None:
        watches.append(ProbeWatch(yk, "RAM", ram_map.player_y_addr, 1))
    w_sub_list: list[str] = []
    if getattr(ram_map, "x_subpixel_addr", None) is not None and ram_map.x_subpixel_addr is not None:
        watches.append(ProbeWatch("cx_sub", "RAM", ram_map.x_subpixel_addr, 1))
        w_sub_list.append("cx_sub")
    if getattr(ram_map, "y_subpixel_addr", None) is not None and ram_map.y_subpixel_addr is not None:
        watches.append(ProbeWatch("cy_sub", "RAM", ram_map.y_subpixel_addr, 1))
        w_sub_list.append("cy_sub")
    w_sub_keys = tuple(w_sub_list)
    rkeys = tuple(f"cr_{ra:04x}" for ra in ram_map.room_addrs)
    for rk, ra in zip(rkeys, ram_map.room_addrs, strict=True):
        watches.append(ProbeWatch(rk, "RAM", ra, 1))

    clip_strats = [
        "turnaround_clip",
        "crouch_uncrouch_clip",
        "dash_release_burst",
        "corner_push",
        "1f_tap",
        "pause_buffer",
        "subpixel_wiggle",
        "subpixel_zip_osc",
        "lag_pause_buffer",
    ]
    if cfg.allow_socd:
        clip_strats.append("opposite_dir_cancel")

    found: list[DiscoveryReport] = []
    seen_kinds: set[tuple[str, int]] = set()
    for b_idx, (wb, prefix) in enumerate(barriers[:2]):
        wckpt = adapter.advance_checkpoint(anchor_ckpt, prefix) if prefix else anchor_ckpt
        hold_dir = "|.......R|" if wb.direction == "R" else "|......L.|"
        try:
            seed_win = [prefix[-1] if prefix else hold_dir] * 22
            trials: list[tuple[int, str, list[str]]] = []
            # Try Concolic Z3 v2.5 multi-frame branch flip on the primary wall-contact checkpoint
            if enable_concolic and b_idx == 0:
                try:
                    wflip = solve_concolic_branch_flip(
                        adapter,
                        wckpt,
                        seed_entries=[hold_dir] * 4,
                        target_pcs=target_pcs,
                        controller_addr=ram_map.controller_addr,
                        allowed_buttons=cfg.allowed_buttons,
                        allow_socd=cfg.allow_socd,
                        verify_runs=0,
                        max_candidates=3,
                        max_frames=4,
                        unroll_schedule=(2, 4),
                    )
                    if wflip.solved and wflip.candidate_entries:
                        pad_tail = [hold_dir] * max(8, 30 - len(wflip.candidate_entries))
                        trials.append((len(trials) + 1, "concolic_wall_flip", wflip.candidate_entries + pad_tail))
                except Exception:
                    pass
            base_tid = len(trials) + 1
            for tid in range(cfg.wall_clip_trials):
                st = clip_strats[tid % len(clip_strats)] if tid < len(clip_strats) * 2 else rng.choice(clip_strats)
                strat, seq = targeted_hunt_mutations(
                    seed_win,
                    rng,
                    allowed_buttons=cfg.allowed_buttons,
                    strategy=st,
                    allow_socd=cfg.allow_socd,
                )
                trials.append((base_tid + tid, strat, seq + [hold_dir] * 8))
            base_len = len(trials[0][2]) if trials else 30
            batch_wall = [(0, [hold_dir] * base_len)] + [(t, s) for t, _, s in trials]
            with adapter.spawn_pool(wckpt, workers=cfg.workers, expected_trials=len(batch_wall)) as pool:
                outcomes = pool.run_batch(batch_wall, watches, each_frame=True)
            base_wall_pf = outcomes[0].watches_per_frame
            for out, (_, strat, seq) in zip(outcomes[1:], trials, strict=True):
                cevs = detect_nes_physics_clip_or_skip(
                    out.watches_per_frame,
                    x_key="cx",
                    x_hi_key=x_hi_k,
                    y_key=yk,
                    subpixel_keys=w_sub_keys,
                    room_keys=rkeys,
                    normal_max_dx=ram_map.normal_max_dx,
                    normal_max_dy=ram_map.normal_max_dy,
                    baseline_rooms=None,
                    earlier_rooms=earlier_rooms,
                    ciram_bytes=ciram_bytes,
                    wall_barriers=(wb,),
                    baseline_timeline=base_wall_pf,
                )
                if not cevs:
                    continue
                ev0 = cevs[0]
                k_id = (ev0.kind, wb.wall_x // 8)
                if k_id in seen_kinds:
                    continue
                seen_kinds.add(k_id)
                full_seq = prefix + seq
                hold_dir = "|.......R|" if wb.direction == "R" else "|......L.|"
                baseline_seq = [hold_dir] * len(full_seq)
                disc = _evaluate_clip_discovery(
                    adapter,
                    anchor_ckpt,
                    full_seq,
                    baseline_seq,
                    ram_map,
                    all_banks,
                    cevs,
                    meta={"strategy": strat, "wall_barrier": wb.detail, "anchor_frame": anchor_ckpt.frame},
                    verify_runs=cfg.verify_runs,
                )
                if disc is not None:
                    found.append(disc)
        finally:
            if wckpt is not anchor_ckpt:
                wckpt.close()
    return found


def hunt_autonomous_nes(
    adapter: ChimeraAdapter,
    *,
    cfg: AutonomousHuntConfig | None = None,
    progress_cb: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Zero-movie NES autonomous explorer & speedrunner glitch hunter (Title Skip -> 16-bit Auto-RAM -> Frontier Clips & ACE)."""
    t0 = time.perf_counter()
    acfg = cfg or AutonomousHuntConfig()
    rng = random.Random(acfg.seed)

    # 1. Skip title screen / intro without any user movie
    intro_res = auto_reach_gameplay_with_status(adapter, max_intro_frames=acfg.max_intro_frames)
    intro_frame, intro_lines = intro_res.frame, intro_res.movie_lines
    ckpt0 = adapter.create_checkpoint(intro_lines, intro_frame)
    try:
        # 2. Short autonomous rollout to calibrate 16-bit scroll X, Y, room IDs, speed limits, and PPU stack PCs
        rollout = (["|.......R|"] * 24) + (["|A......R|"] * 8) + (["|.B.....R|"] * 24) + (["|A......R|"] * 8)
        roll_tl = adapter.capture_full_ram_timeline(ckpt0, rollout)
        ram_map = auto_discover_nes_ram(adapter, ckpt0, movie_entries=rollout, ram_timeline=roll_tl)
        if intro_res.used_fallback or (
            intro_res.tier <= 1 and ram_map.player_x_addr is None and ram_map.player_oam_slot is None
        ):
            return {
                "elapsed_sec": round(time.perf_counter() - t0, 3),
                "intro_frames_skipped": intro_frame,
                "intro_fallback": True,
                "intro_pattern": intro_res.pattern_name,
                "scene_transitions": list(intro_res.scene_transitions),
                "gameplay_reached": False,
                "ram_map": ram_map.to_dict(),
                "waves_completed": 0,
                "wave_summaries": [],
                "confirmed_discoveries_count": 0,
                "discoveries": [],
            }
        _, tr0, _ = adapter.inspect_sequence(ckpt0, rollout[:40], trace_frames=40)
        bmap0, _, _, _ = adapter.run_pc_probe(ckpt0, rollout)
        all_banks = disassemble_all_banks(
            ckpt0.prg_rom,
            visited_steps=tr0,
            mapper_id=ckpt0.mapper_id,
            ines_header=ckpt0.ines_header or None,
        )
        all_flaws = scan_static_flaws(
            all_banks,
            oracle_filter="all",
            filter_noise=True,
            use_z3=True,
            max_findings=80,
            known_vars=_ram_map_to_known_vars(ram_map),
            visited_pc_bitmap=bmap0,
        )

        # 3. Expand progressive exploration waves using macro chunks across the game
        macro_defs = ("R", "RA", "BR", "BRA", "L", "LA", "D", "U", "DR", "UR")
        macro_seqs: list[tuple[str, list[str]]] = []
        for m in macro_defs:
            mask = 0
            for ch in m:
                mask |= 1 << "ABsSUDLR".index(ch)
            mask &= acfg.allowed_buttons & 0xF3
            macro_seqs.append((m, [make_nes_line(mask)] * acfg.wave_frames))

        watches: list[ProbeWatch] = []
        xk = f"fx_{ram_map.player_x_addr:04x}" if ram_map.player_x_addr is not None else None
        x_hi_k = f"fxhi_{ram_map.player_x_hi_addr:04x}" if ram_map.player_x_hi_addr is not None else None
        yk = f"fy_{ram_map.player_y_addr:04x}" if ram_map.player_y_addr is not None else None
        if ram_map.player_x_addr is not None and xk is not None:
            watches.append(ProbeWatch(xk, "RAM", ram_map.player_x_addr, 1))
        if ram_map.player_x_hi_addr is not None and x_hi_k is not None:
            watches.append(ProbeWatch(x_hi_k, "RAM", ram_map.player_x_hi_addr, 1))
        if ram_map.player_y_addr is not None and yk is not None:
            watches.append(ProbeWatch(yk, "RAM", ram_map.player_y_addr, 1))
        f_sub_list: list[str] = []
        if getattr(ram_map, "x_subpixel_addr", None) is not None and ram_map.x_subpixel_addr is not None:
            watches.append(ProbeWatch("fx_sub", "RAM", ram_map.x_subpixel_addr, 1))
            f_sub_list.append("fx_sub")
        if getattr(ram_map, "y_subpixel_addr", None) is not None and ram_map.y_subpixel_addr is not None:
            watches.append(ProbeWatch("fy_sub", "RAM", ram_map.y_subpixel_addr, 1))
            f_sub_list.append("fy_sub")
        f_sub_keys = tuple(f_sub_list)
        rkeys = tuple(f"fr_{ra:04x}" for ra in ram_map.room_addrs)
        for rk, ra in zip(rkeys, ram_map.room_addrs, strict=True):
            watches.append(ProbeWatch(rk, "RAM", ra, 1))

        def _wx(row: dict[str, int]) -> int:
            lo = row.get(xk, 0) if xk else 0
            return ((row.get(x_hi_k, 0) << 8) | lo) if x_hi_k else lo

        def _room(row: dict[str, int]) -> tuple[int, ...]:
            return tuple(row.get(rk, 0) for rk in rkeys)

        all_discoveries: list[DiscoveryReport] = []
        wave_summaries: list[dict[str, Any]] = []
        seen_rooms: set[tuple[int, ...]] = {tuple(ckpt0.ram[ra] for ra in ram_map.room_addrs)} if ram_map.room_addrs else set()
        tested_walls: set[tuple[str, int]] = set()
        hunted_flaws: set[str] = set()
        frontier: list[tuple[Checkpoint, tuple[int, ...], int]] = [(ckpt0, tuple(ckpt0.ram[ra] for ra in ram_map.room_addrs), 0)]
        temp_ckpts: list[Checkpoint] = []

        try:
            for wave_idx in range(acfg.frontier_waves):
                next_candidates: list[tuple[float, Checkpoint, list[str], tuple[int, ...], int]] = []
                for anc_ckpt, anc_room, anc_wx in frontier:
                    doms, _, _ = adapter.read_domains_at(anc_ckpt, None, domains=("CIRAM (nametables)", "OAM"))
                    ciram = doms.get("CIRAM (nametables)", b"")
                    oam = doms.get("OAM", b"")

                    # A) Probe physical walls & attack newly discovered barriers with clip/turnaround/crouch techniques
                    barriers = probe_wall_barriers(
                        adapter,
                        anc_ckpt,
                        x_addr=ram_map.player_x_addr,
                        x_hi_addr=ram_map.player_x_hi_addr,
                        y_addr=ram_map.player_y_addr,
                        allowed_buttons=acfg.allowed_buttons,
                    )
                    new_barriers = [
                        (wb, pfx)
                        for wb, pfx in barriers
                        if (wb.direction, wb.wall_x // 8) not in tested_walls
                    ]
                    for wb, _ in new_barriers:
                        tested_walls.add((wb.direction, wb.wall_x // 8))
                    wall_target_pcs = tuple(
                        fl.pc
                        for fl in all_flaws
                        if fl.kind
                        in (
                            "subpixel_zipping_candidate",
                            "unclamped_coord_or_speed_math",
                            "gate_flag_bypass",
                            "signed_unsigned_branch_confusion",
                        )
                    )[:12]
                    wall_discs = _assault_wall_barriers(
                        adapter,
                        anc_ckpt,
                        new_barriers,
                        ram_map,
                        all_banks,
                        ciram,
                        seen_rooms or {anc_room},
                        seen_rooms,
                        acfg,
                        rng,
                        target_pcs=wall_target_pcs,
                        enable_concolic=(wave_idx == 0),
                    )
                    all_discoveries.extend(wall_discs)
                    # Feed successful wall-bypass trajectories back into frontier so later waves explore past broken walls.
                    for wd in wall_discs:
                        clip_tail = wd.trigger_inputs[anc_ckpt.frame :] if len(wd.trigger_inputs) > anc_ckpt.frame else []
                        cevs_raw = wd.evidence.get("clip_events", [])
                        after_x = max(
                            (int(ev.get("details", {}).get("after_x", anc_wx)) for ev in cevs_raw if isinstance(ev, dict)),
                            default=anc_wx + 16,
                        )
                        if clip_tail:
                            next_candidates.append((350.0 + float(after_x), anc_ckpt, clip_tail, anc_room, after_x))

                    # B) Expand frontier macros across open ground + detect unexpected room warps / physics skips
                    batch = [(0, ["|........|"] * acfg.wave_frames)] + [
                        (i + 1, seq) for i, (_m, seq) in enumerate(macro_seqs)
                    ]
                    with adapter.spawn_pool(anc_ckpt, workers=acfg.workers, expected_trials=len(batch)) as pool:
                        outs = pool.run_batch(batch, watches, each_frame=True)
                    base_pf = outs[0].watches_per_frame
                    for out, (mtag, seq) in zip(outs[1:], macro_seqs, strict=True):
                        pf = out.watches_per_frame
                        if not pf:
                            continue
                        end_row = pf[-1]
                        end_wx = _wx(end_row)
                        end_room = _room(end_row)
                        froze = len(pf) >= 6 and _is_respawn_freeze(pf, max(0, len(pf) - 6), xk, yk)
                        cevs = (
                            []
                            if froze
                            else detect_nes_physics_clip_or_skip(
                                pf,
                                x_key=xk,
                                x_hi_key=x_hi_k,
                                y_key=yk,
                                subpixel_keys=f_sub_keys,
                                room_keys=rkeys,
                                normal_max_dx=ram_map.normal_max_dx,
                                normal_max_dy=ram_map.normal_max_dy,
                                baseline_rooms=None,
                                earlier_rooms=seen_rooms,
                                ciram_bytes=ciram,
                                baseline_timeline=base_pf,
                            )
                        )
                        if cevs:
                            disc = _evaluate_clip_discovery(
                                adapter,
                                anc_ckpt,
                                seq,
                                ["|........|"] * len(seq),
                                ram_map,
                                all_banks,
                                cevs,
                                meta={"wave": wave_idx, "macro": mtag, "anchor_frame": anc_ckpt.frame},
                                verify_runs=acfg.verify_runs,
                            )
                            if disc is not None:
                                all_discoveries.append(disc)
                        novel_r = 250.0 if (ram_map.room_addrs and end_room not in seen_rooms) else 0.0
                        score = novel_r + float(end_wx - anc_wx) + (40.0 if "R" in mtag else 0.0)
                        next_candidates.append((score, anc_ckpt, seq, end_room, end_wx))

                    # C) Test unhunted high-leverage Z3/taint reachable StaticFlaws (skip generic nmi_main_desync unless Z3-witnessed)
                    unhunted = [
                        f
                        for f in all_flaws
                        if f.flaw_id not in hunted_flaws and (f.kind != "nmi_main_desync" or f.z3_witness is not None)
                    ]
                    reach_flaws = _find_reachable_flaws_in_window(
                        adapter,
                        anc_ckpt,
                        unhunted,
                        48,
                        ppu_stack_pcs=ram_map.ppu_stack_pcs,
                        max_to_check=24,
                        limit=acfg.top_flaws_per_wave,
                        allowed_buttons=acfg.allowed_buttons,
                    )
                    for rf in reach_flaws:
                        hunted_flaws.add(rf.flaw_id)
                        sub = hunt_nes_flaws(
                            adapter,
                            anc_ckpt,
                            all_banks=all_banks,
                            baseline_entries=["|.......R|"] * 24,
                            ram_map=ram_map,
                            precomputed_flaws=[rf],
                            cfg=HuntConfig(
                                flaw_id=rf.flaw_id,
                                auto_top_k=1,
                                ram_x_addr=ram_map.player_x_addr,
                                ram_x_hi_addr=ram_map.player_x_hi_addr,
                                ram_y_addr=ram_map.player_y_addr,
                                room_addrs=ram_map.room_addrs,
                                allow_socd=acfg.allow_socd,
                                nav_max_stages=1,
                                nav_stage_frames=18,
                                nav_chunk_frames=9,
                                nav_beam_width=3,
                                fuzz_trials=min(acfg.flaw_trials, 16),
                                amplify_gens=1,
                                amplify_trials=10,
                                workers=acfg.workers,
                                seed=acfg.seed + wave_idx,
                                allowed_buttons=acfg.allowed_buttons,
                                verify_runs=acfg.verify_runs,
                                detect_room_breaks=False,
                            ),
                        )
                        for d_raw in sub.get("discoveries", []):
                            if d_raw.get("tier") != "FILTERED_NOISE":
                                all_discoveries.append(
                                    DiscoveryReport(
                                        tier=str(d_raw["tier"]),
                                        title=str(d_raw["title"]),
                                        mechanism_explanation=str(d_raw["mechanism_explanation"]),
                                        bank_index=d_raw.get("bank_index"),
                                        pc=d_raw.get("pc"),
                                        flaw_kind=d_raw.get("flaw_kind"),
                                        target_ram=d_raw.get("target_ram"),
                                        net_timesave_frames=d_raw.get("net_timesave_frames"),
                                        rta_window=list(d_raw.get("rta_window", [])),
                                        ace_tier=str(d_raw.get("ace_tier", "none")),
                                        cold_verified=bool(d_raw.get("cold_verified", False)),
                                        cold_detail=str(d_raw.get("cold_detail", "")),
                                        trigger_inputs=list(d_raw.get("trigger_inputs", [])),
                                        evidence={**d_raw.get("evidence", {}), "wave": wave_idx, "anchor_frame": anc_ckpt.frame},
                                    )
                                )

                if not next_candidates:
                    break
                next_candidates.sort(key=lambda item: item[0], reverse=True)
                new_frontier: list[tuple[Checkpoint, tuple[int, ...], int]] = []
                seen_pos: set[tuple[tuple[int, ...], int]] = set()
                for _sc, anc_c, seq, eroom, ewx in next_candidates:
                    pk = (eroom, ewx // 16)
                    if pk in seen_pos:
                        continue
                    seen_pos.add(pk)
                    seen_rooms.add(eroom)
                    adv = adapter.advance_checkpoint(anc_c, seq)
                    temp_ckpts.append(adv)
                    new_frontier.append((adv, eroom, ewx))
                    if len(new_frontier) >= acfg.frontier_beam_width:
                        break
                frontier = new_frontier
                w_info = {
                    "wave": wave_idx,
                    "frontier_frames": [c[0].frame for c in frontier],
                    "frontier_rooms": [list(c[1]) for c in frontier],
                    "frontier_world_x": [c[2] for c in frontier],
                    "discoveries_so_far": len(all_discoveries),
                }
                wave_summaries.append(w_info)
                if progress_cb is not None:
                    progress_cb(w_info)
        finally:
            for tc in temp_ckpts:
                tc.close()

        tier_prio = {
            "TIER-1 NEW_WR_SKIP": 0,
            "TIER-3 CONTROLLED_ACE": 1,
            "TIER-2 NEW_TECH_OR_CLIP": 2,
            "FILTERED_NOISE": 3,
        }
        all_discoveries.sort(key=lambda r: (tier_prio.get(r.tier, 9), -(r.net_timesave_frames or 0)))
        return {
            "elapsed_sec": round(time.perf_counter() - t0, 3),
            "intro_frames_skipped": intro_frame,
            "intro_fallback": False,
            "intro_pattern": intro_res.pattern_name,
            "scene_transitions": list(intro_res.scene_transitions),
            "gameplay_reached": True,
            "ram_map": ram_map.to_dict(),
            "waves_completed": len(wave_summaries),
            "wave_summaries": wave_summaries,
            "confirmed_discoveries_count": len(all_discoveries),
            "discoveries": [d.to_dict() for d in all_discoveries],
        }
    finally:
        ckpt0.close()
        adapter.close()
