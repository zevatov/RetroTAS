"""Amplification engine: escalate an anomaly into stronger memory/state/PC control."""

from __future__ import annotations

from dataclasses import dataclass, field
import random
from typing import Any

from retrotas.adapters.base import ProbeWatch
from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter, normalize_nes_watch, read_nes_address_safe
from retrotas.analysis.coverage import CoverageTracker
from retrotas.analysis.ram_tracker import RamProfile, diff_bytes
from retrotas.probes.detectors import DetectorConfig, DetectorSuite

from .findings import FindingGraph, FindingNode
from .mutators import mutate_nes_entries


@dataclass
class AmplificationResult:
    root_node_id: str
    best_node_id: str
    chain_depth: int
    escalated_to_ace: bool
    nodes_added: int
    trials_executed: int
    summary: dict[str, Any] = field(default_factory=dict)


def _score_escalation(
    *,
    non_rom_pcs: list[int],
    new_prg_pcs: list[int],
    ram_diffs_count: int,
    target_val: int | None,
    taint_hits: int,
    stack_anomalies: int,
    critical_events: int,
) -> tuple[int, int, int, int, int, int, int]:
    return (
        1 if non_rom_pcs else 0,
        1 if stack_anomalies > 0 else 0,
        taint_hits,
        critical_events,
        target_val if target_val is not None else 0,
        len(new_prg_pcs),
        ram_diffs_count,
    )


def amplify_nes_finding(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    seed_entries: list[str],
    baseline_entries: list[str],
    ram_profile: RamProfile,
    coverage_tracker: CoverageTracker,
    graph: FindingGraph,
    *,
    target_watch: ProbeWatch | None = None,
    taint_targets: list[int] | None = None,
    forbid_ram_changes: dict[int, int] | None = None,
    generations: int = 3,
    trials_per_gen: int = 40,
    workers: int = 4,
    seed: int = 101,
    allowed_buttons: int = 0xFF,
    allow_socd: bool = False,
) -> AmplificationResult:
    """Iteratively mutate and extend a seed anomaly, optionally steered by taint sink addresses."""
    rng = random.Random(seed)
    base_ram, _, _ = adapter.inspect_sequence(
        checkpoint, baseline_entries, trace_frames=min(len(baseline_entries), 60)
    )
    seed_ram, seed_trace, seed_regs = adapter.inspect_sequence(
        checkpoint, seed_entries, trace_frames=min(len(seed_entries), 80)
    )
    seed_cov = coverage_tracker.evaluate_candidate(seed_trace)
    seed_diffs = diff_bytes(base_ram, seed_ram)

    taint_addr_set = set(taint_targets or [])
    needs_wram = any(0x6000 <= a < 0x8000 for a in taint_addr_set) or (
        target_watch is not None and (target_watch.domain == "WRAM" or 0x6000 <= target_watch.address < 0x8000)
    )
    seed_wram = b""
    wram_size = 0
    if needs_wram:
        doms_w, _, dom_meta_w = adapter.read_domains_at(checkpoint, seed_entries, domains=("WRAM",))
        seed_wram = doms_w.get("WRAM", b"")
        wram_size = max(len(seed_wram), next((d.size for d in dom_meta_w if d.name == "WRAM"), 0))

    norm_extra: list[int] = []
    for a in (*(taint_targets or []), *(d.address for d in seed_diffs[:12])):
        if 0 <= a < 0x2000:
            phys = a & 0x07FF
            if phys not in norm_extra:
                norm_extra.append(phys)
    watches = ram_profile.suggest_watches(31, extra_addresses=norm_extra)
    wram_taint_watches: list[ProbeWatch] = []
    if wram_size > 0:
        for a in sorted(taint_addr_set):
            if 0x6000 <= a < 0x8000 and len(wram_taint_watches) < 4:
                nw = normalize_nes_watch(a, name=f"wram_{a:04x}", wram_size=wram_size)
                if nw is not None:
                    wram_taint_watches.append(nw)
    pool_target_watch = (
        normalize_nes_watch(target_watch, wram_size=wram_size)
        if target_watch is not None
        else None
    )
    if pool_target_watch is not None:
        watches = [
            pool_target_watch,
            *wram_taint_watches,
            *[
                w
                for w in watches
                if not (w.domain == pool_target_watch.domain and w.address == pool_target_watch.address)
            ],
        ][:32]
    elif wram_taint_watches:
        watches = [*wram_taint_watches, *watches][:32]

    suite = DetectorSuite(config=DetectorConfig())
    const_addr_set = set(ram_profile.constant_addresses)
    const_watch_names = {w.name for w in watches if w.domain == "RAM" and w.address in const_addr_set}
    norm_taint_watch_keys = {
        (nw.domain, nw.address)
        for a in taint_addr_set
        if (nw := normalize_nes_watch(a, wram_size=wram_size)) is not None
    }
    taint_watch_names = {w.name for w in watches if (w.domain, w.address) in norm_taint_watch_keys}
    seed_events = suite.evaluate_full_candidate(
        ram_profile=ram_profile,
        baseline_ram=base_ram,
        candidate_ram=seed_ram,
        coverage=seed_cov,
        registers=seed_regs,
        trial_id=0,
    )
    root_fp = graph.fingerprint_ram(seed_ram, extra=str(seed_cov.non_rom_pcs))
    root_node = FindingNode(
        node_id=f"n_{root_fp[:8]}",
        title="Initial Anomaly",
        kind="ace" if seed_cov.non_rom_pcs else ("primitive" if seed_events else "anomaly"),
        state_fingerprint=root_fp,
        controlled_primitives=[f"${d.address:04X}:{d.before}->{d.after}" for d in seed_diffs[:10]],
        checkpoint_frame=checkpoint.frame,
        suffix_entries=list(seed_entries),
        evidence={
            "events": [e.description for e in seed_events],
            "non_rom_pcs": [f"0x{pc:04X}" for pc in seed_cov.non_rom_pcs],
            "new_prg_pcs": len(seed_cov.new_prg_pcs),
            "taint_targets": [f"0x{a:04X}" for a in sorted(taint_addr_set)],
        },
    )
    root_node, root_added = graph.add_node(root_node)
    nodes_added = 1 if root_added else 0

    def _read_target_val(ram_buf: bytes, watch: ProbeWatch | None, *, wvals: dict[str, int] | None = None, wram_buf: bytes = b"") -> int | None:
        if watch is None:
            return None
        if wvals is not None and watch.name in wvals:
            return wvals[watch.name]
        if watch.domain == "WRAM":
            cpu_addr = watch.address if watch.address >= 0x6000 else (0x6000 + watch.address)
            return read_nes_address_safe(ram_buf, cpu_addr, wram=wram_buf)
        if watch.domain == "RAM":
            return read_nes_address_safe(ram_buf, watch.address, wram=wram_buf)
        return None

    seed_taint_hits = sum(1 for d in seed_diffs if d.address in taint_addr_set or (d.address | 0x0800) in taint_addr_set)
    best_node = root_node
    best_score = _score_escalation(
        non_rom_pcs=seed_cov.non_rom_pcs,
        new_prg_pcs=seed_cov.new_prg_pcs,
        ram_diffs_count=len(seed_diffs),
        target_val=_read_target_val(seed_ram, target_watch, wram_buf=seed_wram),
        taint_hits=seed_taint_hits,
        stack_anomalies=len(seed_cov.stack_pointer_anomalies),
        critical_events=sum(1 for e in seed_events if e.severity == "critical"),
    )

    frontier: list[tuple[FindingNode, list[str]]] = [(root_node, list(seed_entries))]
    total_trials = 0
    escalated_to_ace = bool(seed_cov.non_rom_pcs)

    with adapter.spawn_pool(checkpoint, workers=workers) as pool:
        base_out = pool.run_trial(0, baseline_entries, watches, each_frame=False)
        base_watch_vals = base_out.watches_final
        for gen in range(1, generations + 1):
            next_frontier: list[tuple[FindingNode, list[str]]] = []
            batch: list[tuple[int, list[str], FindingNode]] = []
            for t in range(trials_per_gen):
                parent_node, parent_seq = rng.choice(frontier)
                # Try both extending sequence and amplifying repeated action pulses.
                if t % 3 == 0 and len(parent_seq) < 240:
                    extended = parent_seq + mutate_nes_entries(
                        parent_seq[-min(16, len(parent_seq)) :],
                        rng,
                        allowed_buttons=allowed_buttons,
                        allow_socd=allow_socd,
                    )
                else:
                    extended = mutate_nes_entries(
                        parent_seq,
                        rng,
                        allowed_buttons=allowed_buttons,
                        allow_socd=allow_socd,
                    )
                total_trials += 1
                batch.append((total_trials, extended, parent_node))

            outcomes = pool.run_batch([(tid, seq) for tid, seq, _ in batch], watches, each_frame=False)
            seen_watch_sigs: set[tuple[tuple[str, int], ...]] = set()
            candidates_to_inspect: list[tuple[int, list[str], FindingNode, dict[str, int]]] = []

            for out, (_, seq, parent_node) in zip(outcomes, batch, strict=True):
                sig = tuple(sorted(out.watches_final.items()))
                if sig in seen_watch_sigs:
                    continue
                seen_watch_sigs.add(sig)
                candidates_to_inspect.append((out.trial_id, seq, parent_node, out.watches_final))

            # Inspect most promising unique watch states: target watch > taint targets > corrupted constants > distinct diffs.
            sort_target_name = pool_target_watch.name if pool_target_watch is not None else (target_watch.name if target_watch else "")
            candidates_to_inspect.sort(
                key=lambda item: (
                    item[3].get(sort_target_name, 0) if sort_target_name else 0,
                    sum(1 for k, v in item[3].items() if k in taint_watch_names and v != base_watch_vals.get(k, v)),
                    sum(1 for k, v in item[3].items() if k in const_watch_names and v != base_watch_vals.get(k, v)),
                    sum(1 for k, v in item[3].items() if v != base_watch_vals.get(k, v)),
                    sum(abs(v) for v in item[3].values()),
                ),
                reverse=True,
            )

            for tid, seq, parent_node, wvals in candidates_to_inspect[:8]:
                cand_ram, cand_trace, cand_regs = adapter.inspect_sequence(
                    checkpoint, seq, trace_frames=min(len(seq), 120)
                )
                if forbid_ram_changes and any(
                    (rv := read_nes_address_safe(cand_ram, a)) is not None and rv != expected
                    for a, expected in forbid_ram_changes.items()
                ):
                    continue
                cand_cov = coverage_tracker.evaluate_candidate(cand_trace)
                cand_diffs = diff_bytes(base_ram, cand_ram)
                cand_events = suite.evaluate_full_candidate(
                    ram_profile=ram_profile,
                    baseline_ram=base_ram,
                    candidate_ram=cand_ram,
                    coverage=cand_cov,
                    registers=cand_regs,
                    trial_id=tid,
                )
                taint_hits = sum(1 for d in cand_diffs if d.address in taint_addr_set)
                cand_target_val = _read_target_val(
                    cand_ram,
                    pool_target_watch or target_watch,
                    wvals=wvals,
                )
                score = _score_escalation(
                    non_rom_pcs=cand_cov.non_rom_pcs,
                    new_prg_pcs=cand_cov.new_prg_pcs,
                    ram_diffs_count=len(cand_diffs),
                    target_val=cand_target_val,
                    taint_hits=taint_hits,
                    stack_anomalies=len(cand_cov.stack_pointer_anomalies),
                    critical_events=sum(1 for e in cand_events if e.severity == "critical"),
                )
                if score > best_score or cand_cov.non_rom_pcs:
                    fp = graph.fingerprint_ram(cand_ram, extra=str(cand_cov.non_rom_pcs))
                    kind = "ace" if cand_cov.non_rom_pcs else "exploit"
                    node = FindingNode(
                        node_id=f"n_{fp[:8]}",
                        title=f"Gen {gen} Escalation" + (" (RAM/ACE Exec)" if cand_cov.non_rom_pcs else ""),
                        kind=kind,
                        state_fingerprint=fp,
                        controlled_primitives=[f"${d.address:04X}:{d.before}->{d.after}" for d in cand_diffs[:10]],
                        checkpoint_frame=checkpoint.frame,
                        suffix_entries=list(seq),
                        evidence={
                            "events": [e.description for e in cand_events],
                            "non_rom_pcs": [f"0x{pc:04X}" for pc in cand_cov.non_rom_pcs],
                            "new_prg_pcs": len(cand_cov.new_prg_pcs),
                            "watches": wvals,
                        },
                    )
                    stored, is_new = graph.add_node(node)
                    if is_new:
                        nodes_added += 1
                    if stored.node_id != parent_node.node_id:
                        graph.add_edge(
                            parent_node.node_id,
                            stored.node_id,
                            f"gen{gen}_amplify({len(seq)}f)",
                        )
                    next_frontier.append((stored, list(seq)))
                    if score > best_score:
                        best_score = score
                        best_node = stored
                    if cand_cov.non_rom_pcs:
                        escalated_to_ace = True
            if next_frontier:
                frontier = next_frontier[:4]

    return AmplificationResult(
        root_node_id=root_node.node_id,
        best_node_id=best_node.node_id,
        chain_depth=graph.max_chain_depth(),
        escalated_to_ace=escalated_to_ace,
        nodes_added=nodes_added,
        trials_executed=total_trials,
        summary={
            "root_kind": root_node.kind,
            "best_kind": best_node.kind,
            "best_evidence": best_node.evidence,
        },
    )
