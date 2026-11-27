"""Layer 1 universal anomaly detectors: RAM invariants, outliers, unexpected writes, and code coverage."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from retrotas.analysis.coverage import CoverageReport
from retrotas.analysis.ram_tracker import RamAddressStats, RamProfile, diff_bytes


@dataclass(frozen=True)
class AnomalyEvent:
    kind: str
    severity: str  # "info", "warning", "critical"
    trial_id: int
    frame: int | None
    address: int | None
    description: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class InvariantRule:
    """Declarative invariant over named watches or RAM addresses."""

    name: str
    watch: str
    op: str  # "le", "ge", "eq", "ne", "in_range", "max_delta", "changed"
    value: int = 0
    upper: int = 0
    severity: str = "warning"

    def check(self, val: int, prev: int | None = None) -> bool:
        """Return True if the invariant is VIOLATED."""
        if self.op == "le":
            return not (val <= self.value)
        if self.op == "ge":
            return not (val >= self.value)
        if self.op == "eq":
            return not (val == self.value)
        if self.op == "ne":
            return not (val != self.value)
        if self.op == "in_range":
            return not (self.value <= val <= self.upper)
        if self.op == "max_delta":
            if prev is None:
                return False
            return abs(val - prev) > self.value
        if self.op == "changed":
            return val != self.value
        raise ValueError(f"unsupported invariant op: {self.op}")


@dataclass
class DetectorConfig:
    delta_multiplier: float = 2.0
    min_outlier_margin: int = 4
    ignore_stack_page: bool = True
    flag_new_coverage: bool = True
    flag_unexpected_writes: bool = True
    flag_outliers: bool = True
    flag_non_rom_pc: bool = True


class DetectorSuite:
    """Runs Layer 1 detectors across watch timelines, full RAM diffs, and CPU coverage."""

    def __init__(
        self,
        *,
        config: DetectorConfig | None = None,
        invariants: list[InvariantRule] | None = None,
    ) -> None:
        self.config = config or DetectorConfig()
        self.invariants = list(invariants or [])

    def evaluate_watch_timeline(
        self,
        timeline: list[dict[str, int]],
        profile: RamProfile,
        *,
        trial_id: int,
    ) -> list[AnomalyEvent]:
        events: list[AnomalyEvent] = []
        if not timeline:
            return events

        stats_by_addr = {s.address: s for s in profile.stats}
        prev_row: dict[str, int] | None = None

        for frame_idx, row in enumerate(timeline, start=1):
            for name, val in row.items():
                addr = _parse_watch_addr(name)
                if addr is not None and addr in stats_by_addr:
                    st = stats_by_addr[addr]
                    if self.config.ignore_stack_page and 0x0100 <= addr <= 0x01FF:
                        continue
                    if self.config.flag_unexpected_writes and st.role == "constant" and val != st.initial:
                        events.append(
                            AnomalyEvent(
                                kind="unexpected_ram_write",
                                severity="warning",
                                trial_id=trial_id,
                                frame=frame_idx,
                                address=addr,
                                description=f"constant RAM ${addr:04X} changed {st.initial} -> {val}",
                                details={"before": st.initial, "after": val},
                            )
                        )
                    if self.config.flag_outliers and st.role == "dynamic":
                        events.extend(_check_dynamic_outlier(st, val, prev_row.get(name) if prev_row else None, trial_id, frame_idx, self.config))

                for inv in self.invariants:
                    if inv.watch == name or (addr is not None and inv.watch == f"0x{addr:04X}"):
                        prev_val = prev_row.get(name) if prev_row is not None else None
                        if inv.check(val, prev_val):
                            events.append(
                                AnomalyEvent(
                                    kind="invariant_violation",
                                    severity=inv.severity,
                                    trial_id=trial_id,
                                    frame=frame_idx,
                                    address=addr,
                                    description=f"invariant '{inv.name}' failed: {name}={val} (prev={prev_val})",
                                    details={"rule": inv.name, "value": val, "prev": prev_val},
                                )
                            )
            prev_row = row

        # Deduplicate repeated per-frame events of the same (kind, address) keeping earliest frame.
        return _dedupe_events(events)

    def evaluate_full_candidate(
        self,
        *,
        ram_profile: RamProfile,
        baseline_ram: bytes,
        candidate_ram: bytes,
        watches_timeline: list[dict[str, int]] | None = None,
        coverage: CoverageReport | None = None,
        registers: dict[str, int] | None = None,
        trial_id: int = 0,
    ) -> list[AnomalyEvent]:
        events: list[AnomalyEvent] = []
        if watches_timeline:
            events.extend(self.evaluate_watch_timeline(watches_timeline, ram_profile, trial_id=trial_id))

        stats_by_addr = {s.address: s for s in ram_profile.stats}
        for d in diff_bytes(baseline_ram, candidate_ram):
            if self.config.ignore_stack_page and 0x0100 <= d.address <= 0x01FF:
                continue
            st = stats_by_addr.get(d.address)
            if st is None:
                continue
            if self.config.flag_unexpected_writes and st.role == "constant" and d.after != st.initial:
                events.append(
                    AnomalyEvent(
                        kind="unexpected_ram_write",
                        severity="warning",
                        trial_id=trial_id,
                        frame=None,
                        address=d.address,
                        description=f"untouched RAM ${d.address:04X} written: {st.initial} -> {d.after}",
                        details={"baseline": d.before, "candidate": d.after},
                    )
                )
            elif self.config.flag_outliers and st.role == "dynamic":
                if d.after > st.max_val + self.config.min_outlier_margin or d.after < st.min_val - self.config.min_outlier_margin:
                    events.append(
                        AnomalyEvent(
                            kind="range_outlier",
                            severity="warning",
                            trial_id=trial_id,
                            frame=None,
                            address=d.address,
                            description=(
                                f"RAM ${d.address:04X}={d.after} outside normal [{st.min_val}, {st.max_val}]"
                            ),
                            details={"min": st.min_val, "max": st.max_val, "value": d.after},
                        )
                    )

        # Check object-table stride corruption: trailing table members suddenly touched.
        for stride, base, members in ram_profile.object_table_strides:
            tail = base + members * stride
            if tail < len(candidate_ram) and tail < len(baseline_ram):
                if candidate_ram[tail] != baseline_ram[tail]:
                    events.append(
                        AnomalyEvent(
                            kind="object_slot_overflow",
                            severity="critical",
                            trial_id=trial_id,
                            frame=None,
                            address=tail,
                            description=f"byte ${tail:04X} right past {members}-entry stride-{stride} table changed ({baseline_ram[tail]} -> {candidate_ram[tail]})",
                            details={"base": base, "stride": stride, "members": members},
                        )
                    )

        if coverage is not None:
            if self.config.flag_non_rom_pc and coverage.non_rom_pcs:
                events.append(
                    AnomalyEvent(
                        kind="non_rom_execution",
                        severity="critical",
                        trial_id=trial_id,
                        frame=None,
                        address=coverage.non_rom_pcs[0],
                        description=f"6502 executed outside PRG ROM at {[f'${pc:04X}' for pc in coverage.non_rom_pcs[:8]]}",
                        details={"pcs": coverage.non_rom_pcs},
                    )
                )
            if self.config.flag_new_coverage and coverage.new_prg_pcs:
                events.append(
                    AnomalyEvent(
                        kind="new_code_coverage",
                        severity="info",
                        trial_id=trial_id,
                        frame=None,
                        address=coverage.new_prg_pcs[0],
                        description=f"{len(coverage.new_prg_pcs)} new PRG PCs reached (first ${coverage.new_prg_pcs[0]:04X})",
                        details={"new_pcs": coverage.new_prg_pcs[:32], "count": len(coverage.new_prg_pcs)},
                    )
                )
            if coverage.stack_pointer_anomalies:
                fr, sp = coverage.stack_pointer_anomalies[0]
                events.append(
                    AnomalyEvent(
                        kind="stack_anomaly",
                        severity="warning",
                        trial_id=trial_id,
                        frame=fr,
                        address=0x0100 + sp,
                        description=f"abnormal 6502 stack pointer SP=${sp:02X} on frame {fr}",
                        details={"samples": coverage.stack_pointer_anomalies},
                    )
                )

        if registers and registers.get("PC", 0x8000) < 0x8000:
            pc = registers["PC"]
            events.append(
                AnomalyEvent(
                    kind="non_rom_execution",
                    severity="critical",
                    trial_id=trial_id,
                    frame=None,
                    address=pc,
                    description=f"final PC=${pc:04X} is in RAM/bus space",
                    details={"registers": registers},
                )
            )

        return _dedupe_events(events)


def _check_dynamic_outlier(
    st: RamAddressStats,
    val: int,
    prev: int | None,
    trial_id: int,
    frame: int,
    cfg: DetectorConfig,
) -> list[AnomalyEvent]:
    out: list[AnomalyEvent] = []
    if val > st.max_val + cfg.min_outlier_margin or val < st.min_val - cfg.min_outlier_margin:
        out.append(
            AnomalyEvent(
                kind="range_outlier",
                severity="warning",
                trial_id=trial_id,
                frame=frame,
                address=st.address,
                description=f"RAM ${st.address:04X}={val} outside normal [{st.min_val}, {st.max_val}]",
                details={"min": st.min_val, "max": st.max_val, "value": val},
            )
        )
    if prev is not None:
        delta = abs(val - prev)
        limit = max(int(st.max_abs_delta * cfg.delta_multiplier), st.max_abs_delta + cfg.min_outlier_margin)
        if delta > limit:
            if delta < 200:
                out.append(
                    AnomalyEvent(
                        kind="velocity_or_coord_jump",
                        severity="warning",
                        trial_id=trial_id,
                        frame=frame,
                        address=st.address,
                        description=f"RAM ${st.address:04X} jumped by {delta} ({prev} -> {val}, normal max delta {st.max_abs_delta})",
                        details={"prev": prev, "value": val, "delta": delta, "normal_max_delta": st.max_abs_delta},
                    )
                )
            elif st.min_val > 8 and st.max_val < 248:
                out.append(
                    AnomalyEvent(
                        kind="coord_wrap_or_teleport",
                        severity="warning",
                        trial_id=trial_id,
                        frame=frame,
                        address=st.address,
                        description=f"RAM ${st.address:04X} wrapped/teleported {prev} -> {val} (normal [{st.min_val}, {st.max_val}])",
                        details={"prev": prev, "value": val, "min": st.min_val, "max": st.max_val},
                    )
                )
    return out


def _parse_watch_addr(name: str) -> int | None:
    if name.startswith("ram_"):
        try:
            return int(name[4:], 16)
        except ValueError:
            return None
    return None


def _dedupe_events(events: list[AnomalyEvent]) -> list[AnomalyEvent]:
    seen: set[tuple[str, int | None, str]] = set()
    out: list[AnomalyEvent] = []
    for ev in events:
        key = (ev.kind, ev.address, ev.description if ev.kind == "invariant_violation" else "")
        if key not in seen:
            seen.add(key)
            out.append(ev)
    return out
