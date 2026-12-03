"""Savestate-backed fuzzers for Chimera (NES) and ccleste (Celeste Classic)."""

from __future__ import annotations

from dataclasses import dataclass, field
import random
import time
from typing import Callable

from retrotas.adapters.base import ByteDiff, CpuStep, ProbeWatch, TrialOutcome
from retrotas.adapters.ccleste_adapter import CelesteAdapter, CelesteState
from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter
from retrotas.analysis.coverage import CoverageReport, CoverageTracker
from retrotas.analysis.ram_tracker import RamProfile, diff_bytes, pack_u32_watches, unpack_u32_watches
from retrotas.probes.detectors import AnomalyEvent, DetectorSuite

from .mutators import mutate_celeste_inputs, mutate_nes_entries


@dataclass
class ChimeraFuzzConfig:
    trials: int = 120
    workers: int = 4
    seed: int = 42
    allowed_buttons: int = 0xFF
    allow_socd: bool = False
    batch_size: int = 24
    inspect_top_hits: int = 12


@dataclass
class ChimeraFuzzHit:
    trial_id: int
    entries: list[str]
    watches_final: dict[str, int]
    watches_per_frame: list[dict[str, int]]
    final_ram: bytes | None = None
    ram_diffs_vs_baseline: list[ByteDiff] = field(default_factory=list)
    coverage: CoverageReport | None = None
    anomalies: list[AnomalyEvent] = field(default_factory=list)
    registers: dict[str, int] = field(default_factory=dict)
    cpu_trace: list[CpuStep] = field(default_factory=list)


class ChimeraFuzzer:
    """Runs high-throughput parallel savestate fuzzing on a Chimera checkpoint."""

    def __init__(
        self,
        adapter: ChimeraAdapter,
        checkpoint: Checkpoint,
        baseline_entries: list[str],
        ram_profile: RamProfile,
        *,
        watches: list[ProbeWatch] | None = None,
        detector_suite: DetectorSuite | None = None,
        coverage_tracker: CoverageTracker | None = None,
    ) -> None:
        self.adapter = adapter
        self.checkpoint = checkpoint
        self.baseline_entries = list(baseline_entries)
        self.ram_profile = ram_profile
        self.watches = watches if watches is not None else ram_profile.suggest_watches(32)
        self.detectors = detector_suite
        self.coverage = coverage_tracker

    def run(self, cfg: ChimeraFuzzConfig) -> tuple[list[ChimeraFuzzHit], dict[str, object]]:
        rng = random.Random(cfg.seed)
        t0 = time.perf_counter()

        # Always collect baseline outcome at trial 0 for comparison.
        seen_signatures: set[tuple[tuple[str, int], ...]] = set()
        corpus: list[list[str]] = [list(self.baseline_entries)]
        raw_hits: list[TrialOutcome] = []
        baseline_final_ram: bytes | None = None

        # Track per-watch extremes across timelines so intermediate state builders (charges/counters) stay in corpus.
        watch_max: dict[str, int] = {}
        watch_min: dict[str, int] = {}
        elite_corpus: list[list[str]] = [list(self.baseline_entries)]

        # Pack up to 32 aligned u32 watches (128 bytes) when watching 1-byte RAM addresses for 4x visibility.
        alias_by_addr: dict[int, list[str]] = {}
        can_pack = all(w.domain == "RAM" and w.width == 1 and not w.signed for w in self.watches)
        if can_pack:
            for w in self.watches:
                alias_by_addr.setdefault(w.address, []).append(w.name)
            ipc_watches, decode_plan = pack_u32_watches(
                self.ram_profile,
                extra_addresses=[w.address for w in self.watches],
                max_words=32,
            )
        else:
            ipc_watches = list(self.watches)
            decode_plan = []

        def decode_outcome(out: TrialOutcome) -> None:
            if not decode_plan:
                return
            def expand(raw: dict[str, int]) -> dict[str, int]:
                dec = unpack_u32_watches(raw, decode_plan)
                for addr, names in alias_by_addr.items():
                    k = f"ram_{addr:04x}"
                    if k in dec:
                        for nm in names:
                            dec[nm] = dec[k]
                return dec
            out.watches_final = expand(out.watches_final)
            if out.watches_per_frame:
                out.watches_per_frame = [expand(r) for r in out.watches_per_frame]

        def record_extremes(out: TrialOutcome) -> bool:
            improved = False
            for row in out.watches_per_frame or [out.watches_final]:
                for k, v in row.items():
                    if k not in watch_max or v > watch_max[k]:
                        watch_max[k] = v
                        improved = True
                    if k not in watch_min or v < watch_min[k]:
                        watch_min[k] = v
                        improved = True
            return improved

        with self.adapter.spawn_pool(self.checkpoint, workers=cfg.workers) as pool:
            base_out = pool.run_trial(0, self.baseline_entries, ipc_watches, each_frame=True)
            decode_outcome(base_out)
            base_sig = tuple(sorted(base_out.watches_final.items()))
            seen_signatures.add(base_sig)
            record_extremes(base_out)
            if self.detectors is not None:
                base_events = self.detectors.evaluate_watch_timeline(
                    base_out.watches_per_frame, self.ram_profile, trial_id=0
                )
                if base_events:
                    raw_hits.append(base_out)

            next_id = 1
            while next_id <= cfg.trials:
                batch_n = min(cfg.batch_size, cfg.trials - next_id + 1)
                batch: list[tuple[int, list[str]]] = []
                for _ in range(batch_n):
                    parent = rng.choice(elite_corpus if (elite_corpus and rng.random() < 0.65) else corpus)
                    mutated = mutate_nes_entries(
                        parent,
                        rng,
                        allowed_buttons=cfg.allowed_buttons,
                        allow_socd=cfg.allow_socd,
                    )
                    batch.append((next_id, mutated))
                    next_id += 1

                outcomes = pool.run_batch(batch, ipc_watches, each_frame=True)
                for out in outcomes:
                    decode_outcome(out)
                    sig = tuple(sorted(out.watches_final.items()))
                    novel = sig not in seen_signatures
                    extreme = record_extremes(out)
                    events: list[AnomalyEvent] = []
                    if self.detectors is not None:
                        events = self.detectors.evaluate_watch_timeline(
                            out.watches_per_frame, self.ram_profile, trial_id=out.trial_id
                        )
                    if extreme and len(elite_corpus) < 32:
                        elite_corpus.append(out.inputs)
                    if novel or events or out.core_stopped:
                        seen_signatures.add(sig)
                        if len(corpus) < 64:
                            corpus.append(out.inputs)
                        out.metadata["events_count"] = len(events)
                        out.metadata["critical_count"] = sum(1 for e in events if e.severity == "critical")
                        out.metadata["extreme"] = 1 if extreme else 0
                        raw_hits.append(out)

        # Deep-inspect baseline + highest-signal / latest-evolved candidates with full 2KB RAM + CPU trace.
        raw_hits.sort(
            key=lambda o: (
                int(o.metadata.get("critical_count", 0)),
                int(o.metadata.get("events_count", 0)),
                int(o.metadata.get("extreme", 0)),
                o.trial_id,
            ),
            reverse=True,
        )
        baseline_final_ram, _, _ = self.adapter.inspect_sequence(
            self.checkpoint, self.baseline_entries, trace_frames=min(len(self.baseline_entries), 60)
        )
        inspected_hits: list[ChimeraFuzzHit] = []
        for out in raw_hits[: cfg.inspect_top_hits]:
            final_ram, trace, regs = self.adapter.inspect_sequence(
                self.checkpoint, out.inputs, trace_frames=min(len(out.inputs), 60)
            )
            diffs = diff_bytes(baseline_final_ram, final_ram)
            cov_report = self.coverage.evaluate_candidate(trace) if self.coverage is not None else None
            events = (
                self.detectors.evaluate_full_candidate(
                    ram_profile=self.ram_profile,
                    baseline_ram=baseline_final_ram,
                    candidate_ram=final_ram,
                    watches_timeline=out.watches_per_frame,
                    coverage=cov_report,
                    registers=regs,
                    trial_id=out.trial_id,
                )
                if self.detectors is not None
                else []
            )
            inspected_hits.append(
                ChimeraFuzzHit(
                    trial_id=out.trial_id,
                    entries=out.inputs,
                    watches_final=out.watches_final,
                    watches_per_frame=out.watches_per_frame,
                    final_ram=final_ram,
                    ram_diffs_vs_baseline=diffs,
                    coverage=cov_report,
                    anomalies=events,
                    registers=regs,
                    cpu_trace=trace,
                )
            )

        elapsed = time.perf_counter() - t0
        # Prioritize hits with concrete anomalies or non-ROM PC execution.
        inspected_hits.sort(
            key=lambda h: (
                len([a for a in h.anomalies if a.severity == "critical"]),
                len(h.anomalies),
                len(h.coverage.non_rom_pcs) if h.coverage else 0,
                len(h.coverage.new_prg_pcs) if h.coverage else 0,
                len(h.ram_diffs_vs_baseline),
            ),
            reverse=True,
        )
        stats: dict[str, object] = {
            "trials": cfg.trials + 1,
            "workers": cfg.workers,
            "elapsed_sec": round(elapsed, 3),
            "trials_per_sec": round((cfg.trials + 1) / max(elapsed, 1e-6), 1),
            "frames_per_sec": round(((cfg.trials + 1) * len(self.baseline_entries)) / max(elapsed, 1e-6), 1),
            "novel_candidates": len(raw_hits),
            "inspected_candidates": len(inspected_hits),
            "unique_signatures": len(seen_signatures),
        }
        return inspected_hits, stats


@dataclass
class CelesteFuzzHit:
    trial_id: int
    suffix_inputs: list[int]
    final_state: CelesteState
    anomaly_reasons: list[str]
    trace: list[CelesteState]
    triggers: dict[str, dict[str, float | int]] = field(default_factory=dict)


class CelesteFuzzer:
    """In-memory savestate fuzzer for ccleste at 100k+ frames/sec."""

    def __init__(self, adapter: CelesteAdapter, checkpoint_state: bytes, baseline_suffix: list[int]) -> None:
        self.adapter = adapter
        self.checkpoint_state = checkpoint_state
        self.baseline_suffix = list(baseline_suffix)

    def run(
        self,
        *,
        trials: int = 2000,
        seed: int = 7,
        allowed_mask: int = 0x3F,
        predicate: Callable[[list[CelesteState]], list[str]] | None = None,
    ) -> tuple[list[CelesteFuzzHit], dict[str, object]]:
        rng = random.Random(seed)
        t0 = time.perf_counter()
        base_trace = self.adapter.run_from_state(self.checkpoint_state, self.baseline_suffix)
        base_deaths = base_trace[0].deaths
        base_room = base_trace[0].level_index
        room_has_key = self.adapter.room_has_key_or_chest()

        corpus: list[list[int]] = [list(self.baseline_suffix)]
        seen_digests: set[str] = {base_trace[-1].digest()}
        hits: list[CelesteFuzzHit] = []

        def _snap(idx: int, st: CelesteState) -> dict[str, float | int]:
            return {
                "frame": idx,
                "x": round(st.x, 3),
                "y": round(st.y, 3),
                "vx": round(st.vx, 3),
                "vy": round(st.vy, 3),
                "level_index": st.level_index,
                "dash_time": st.dash_time,
                "grace": st.grace,
            }

        for tid in range(1, trials + 1):
            parent = rng.choice(corpus)
            mut = mutate_celeste_inputs(parent, rng, allowed_mask=allowed_mask)
            trace = self.adapter.run_from_state(self.checkpoint_state, mut)
            final = trace[-1]
            triggers: dict[str, dict[str, float | int]] = {}
            reasons = predicate(trace) if predicate is not None else []
            if not reasons:
                # Universal Layer 1 physics & speedrun anomaly checks for Celeste Classic:
                for idx, s in enumerate(trace):
                    survived_ahead = trace[min(idx + 2, len(trace) - 1)].deaths == base_deaths
                    if s.spike_overlap and s.deaths == base_deaths and survived_ahead and "spike_overlap_without_death" not in triggers:
                        triggers["spike_overlap_without_death"] = _snap(idx, s)
                    if s.solid_overlap and s.deaths == base_deaths and survived_ahead and "solid_tile_clip" not in triggers:
                        triggers["solid_tile_clip"] = _snap(idx, s)
                    if (
                        (s.x < -1.5 or s.x > 121.5 or (s.y > 128.5 and s.visible and final.deaths == base_deaths))
                        and s.level_index == base_room
                        and s.deaths == base_deaths
                        and "oob_escape" not in triggers
                    ):
                        triggers["oob_escape"] = _snap(idx, s)
                    if s.level_index > base_room and s.deaths == base_deaths:
                        ever_key = any(k.has_key for k in trace[: idx + 1])
                        if room_has_key and not ever_key and "key_or_chest_skip" not in triggers:
                            triggers["key_or_chest_skip"] = _snap(idx, s)
                        if "room_advance_no_death" not in triggers:
                            triggers["room_advance_no_death"] = _snap(idx, s)

                for idx, (prev, cur) in enumerate(zip(trace, trace[1:]), start=1):
                    if cur.deaths != base_deaths:
                        continue
                    if (
                        not prev.grounded
                        and prev.grace > 0
                        and prev.dash_time == 0
                        and cur.dash_time == 0
                        and abs(cur.vy + 2.0) < 0.05
                        and "coyote_air_jump" not in triggers
                    ):
                        triggers["coyote_air_jump"] = _snap(idx, cur)
                    if (
                        prev.grace > 0
                        and prev.dash_time == 0
                        and cur.dash_time == 0
                        and abs(cur.vy + 2.0) < 0.05
                        and abs(cur.vx) >= 1.75
                        and "hyper_or_super_jump" not in triggers
                    ):
                        triggers["hyper_or_super_jump"] = _snap(idx, cur)
                    if (
                        abs(cur.vx) > 5.05
                        or (abs(cur.vx) > 2.05 and cur.dash_time == 0)
                    ) and "speed_burst" not in triggers:
                        triggers["speed_burst"] = _snap(idx, cur)
                    if (
                        not prev.grounded
                        and not cur.grounded
                        and prev.dash_time == 0
                        and cur.dash_time == 0
                        and prev.grace == 0
                        and abs(cur.vy + 2.0) < 0.05
                        and abs(abs(cur.vx) - 2.0) < 0.05
                        and prev.vy > -1.0
                        and "wallboost_gain" not in triggers
                    ):
                        triggers["wallboost_gain"] = _snap(idx, cur)

                reasons = list(triggers.keys())

            dig = final.digest()
            if reasons or dig not in seen_digests:
                seen_digests.add(dig)
                if len(corpus) < 128:
                    corpus.append(mut)
                if reasons:
                    hits.append(
                        CelesteFuzzHit(
                            trial_id=tid,
                            suffix_inputs=mut,
                            final_state=final,
                            anomaly_reasons=reasons,
                            trace=trace,
                            triggers=triggers,
                        )
                    )

        elapsed = time.perf_counter() - t0
        stats: dict[str, object] = {
            "trials": trials,
            "elapsed_sec": round(elapsed, 3),
            "trials_per_sec": round(trials / max(elapsed, 1e-6), 1),
            "frames_per_sec": round((trials * len(self.baseline_suffix)) / max(elapsed, 1e-6), 1),
            "unique_states": len(seen_digests),
            "anomaly_hits": len(hits),
        }
        return hits, stats
