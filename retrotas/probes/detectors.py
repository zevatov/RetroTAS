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
        # Ignore tables confined strictly to NES stack ($0100-$01FF), OAM ($0200-$02FF),
        # or C/BSS object/audio pools ($0300-$07FF) unless overflowing across region boundaries.
        const_changed = sum(
            1
            for a in ram_profile.constant_addresses
            if a < len(candidate_ram) and a < len(baseline_ram) and candidate_ram[a] != baseline_ram[a]
        )
        for stride, base, members in ram_profile.object_table_strides:
            tail = base + members * stride
            if 0x0100 <= base <= 0x07FF and 0x0100 <= tail <= 0x07FF:
                continue
            if 0x0000 <= base <= 0x00FF and 0x0000 <= tail <= 0x00FF and const_changed > 8:
                continue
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


@dataclass(frozen=True)
class WallBarrier:
    """Physically proven horizontal obstacle blocking forward progress inside a Y band."""

    direction: str  # "R" or "L"
    wall_x: int
    y_min: int
    y_max: int
    detail: str = ""


@dataclass(frozen=True)
class ClipOrZipEvent:
    """Verified per-frame physics jump, solid-tile clip, wall bypass, or unexpected room/sequence break."""

    kind: str  # "velocity_or_coord_jump", "coord_wrap_or_teleport", "ciram_wall_clip", "wall_bypass_clip", "sequence_break_room"
    frame: int
    description: str
    details: dict[str, Any] = field(default_factory=dict)


def _is_respawn_freeze(
    cand_timeline: list[dict[str, int]],
    jump_pos: int,
    x_key: str | None,
    y_key: str | None,
) -> bool:
    """Return True if coordinates freeze/stutter right after a jump (death/respawn lock rather than a clip/zip)."""
    # Need at least 4 post-jump frames to verify the player keeps moving freely after the jump.
    if len(cand_timeline) - jump_pos <= 4:
        return True
    post_win = cand_timeline[jump_pos : jump_pos + 12]
    post = [(r.get(x_key, 0) if x_key else None, r.get(y_key, 0) if y_key else None) for r in post_win]
    pre_win = cand_timeline[max(0, jump_pos - 6) : jump_pos]
    pre = [(r.get(x_key, 0) if x_key else None, r.get(y_key, 0) if y_key else None) for r in pre_win]
    pre_streak = 1
    for i in range(len(pre) - 2, -1, -1):
        if pre[i] == pre[-1]:
            pre_streak += 1
        else:
            break
    # Detect >=4 consecutive identical stationary coordinates after the jump (or >=3 after >=2 pre-jump frozen frames).
    streak = 1
    for i in range(1, len(post)):
        if post[i] == post[i - 1]:
            streak += 1
            if streak >= 4 or (pre_streak >= 2 and streak >= 3):
                return True
        else:
            streak = 1
    if len(post) >= 6 and len(set(post)) <= 2:
        return True
    return False


def hud_masked_ciram_sig(ciram: bytes) -> int:
    """Compute FNV-1a signature over NES CIRAM playfield rows [2..27], masking HUD and attributes."""
    limit = min(len(ciram), 4096)
    nt_count = limit // 1024
    if nt_count <= 0:
        return 0
    h = 2166136261
    for nt_idx in range(nt_count):
        base = nt_idx * 1024
        for row in range(0, 26, 2):
            off = base + 64 + (row * 32) + (((row >> 1) * 4) & 28)
            word = int.from_bytes(ciram[off : off + 4], "little")
            h = ((h ^ word) * 16777619) & 0xFFFFFFFF
    return h


def hud_masked_ciram_diff(ciram_a: bytes, ciram_b: bytes) -> int:
    """Count differing NES CIRAM playfield bytes outside top/bottom 2 HUD tile rows and attributes."""
    limit = min(len(ciram_a), len(ciram_b), 4096)
    nt_count = limit // 1024
    if nt_count <= 0:
        return 0
    diff = 0
    for nt_idx in range(nt_count):
        base = nt_idx * 1024
        start = base + 64
        end = base + 896
        if ciram_a[start:end] != ciram_b[start:end]:
            diff += sum(1 for a, b in zip(ciram_a[start:end], ciram_b[start:end]) if a != b)
    return diff


def detect_nes_physics_clip_or_skip(
    cand_timeline: list[dict[str, int]],
    *,
    x_key: str | None,
    y_key: str | None,
    x_hi_key: str | None = None,
    subpixel_keys: tuple[str, ...] = (),
    room_keys: tuple[str, ...] = (),
    normal_max_dx: int = 6,
    normal_max_dy: int = 8,
    baseline_rooms: set[tuple[int, ...]] | None = None,
    earlier_rooms: set[tuple[int, ...]] | None = None,
    forward_later_rooms: set[tuple[int, ...]] | None = None,
    ciram_bytes: bytes = b"",
    end_ciram_bytes: bytes = b"",
    ciram_sigs: list[int] | tuple[int, ...] | None = None,
    passable_tiles: set[int] | None = None,
    solid_tiles: set[int] | None = None,
    wall_barriers: tuple[WallBarrier, ...] = (),
    baseline_timeline: list[dict[str, int]] | None = None,
) -> list[ClipOrZipEvent]:
    """Detect real speedrunner anomalies (non-respawn 1f zips, wall bypasses, solid-tile clips, or mid-screen warps)."""
    if not cand_timeline:
        return []
    events: list[ClipOrZipEvent] = []
    seen_kinds: set[str] = set()

    def _room(row: dict[str, int]) -> tuple[int, ...]:
        return tuple(row.get(rk, 0) for rk in room_keys)

    def _world_x(row: dict[str, int]) -> int | None:
        if x_key is None:
            return None
        lo = row.get(x_key, 0)
        if x_hi_key is None:
            return lo
        return (row.get(x_hi_key, 0) << 8) | (lo & 0xFF)

    nt0 = ciram_bytes[:960] if len(ciram_bytes) >= 960 else b""
    ciram_diff_end: int | None = (
        hud_masked_ciram_diff(ciram_bytes, end_ciram_bytes)
        if (ciram_bytes and end_ciram_bytes)
        else None
    )
    solid_enter_frames: list[tuple[int, int, int, int]] = []

    dx_limit = max(
        normal_max_dx + 6,
        int(normal_max_dx * 3.8) if normal_max_dx >= 8 else int(normal_max_dx * 1.6),
    )
    dy_limit = max(normal_max_dy + 8, int(normal_max_dy * 1.8), 12)

    def _is_transient_zero_glitch(p: int, axis_k: str | None, tol: int) -> bool:
        if axis_k is None or not (1 <= p < len(cand_timeline)):
            return False
        cur_v = cand_timeline[p].get(axis_k, 0)
        prev_v = cand_timeline[p - 1].get(axis_k, 0)
        if cur_v == 0 and prev_v > 8 and p + 1 < len(cand_timeline):
            nxt_v = cand_timeline[p + 1].get(axis_k, 0)
            if nxt_v > 8 and min(abs(nxt_v - prev_v), 256 - abs(nxt_v - prev_v)) <= max(10, tol):
                return True
        if prev_v == 0 and p >= 2 and cur_v > 8:
            pre2 = cand_timeline[p - 2].get(axis_k, 0)
            if pre2 > 8 and min(abs(cur_v - pre2), 256 - abs(cur_v - pre2)) <= max(10, tol):
                return True
        return False

    def _room_changed_near(p: int) -> bool:
        if not room_keys:
            return False
        has_lag = any(
            cand_timeline[k].get("lag_frame", 0)
            for k in range(max(0, p - 4), min(len(cand_timeline), p + 5))
        )
        span = 4 if has_lag else 2
        lo = max(1, p - span)
        hi = min(len(cand_timeline) - 1, p + span)
        return any(_room(cand_timeline[k]) != _room(cand_timeline[k - 1]) for k in range(lo, hi + 1))

    def _ciram_transition_near(p: int) -> bool:
        if ciram_diff_end is not None and ciram_diff_end >= 48:
            if ciram_sigs is None:
                return True
            lo_m = max(1, p - 12)
            hi_m = min(len(ciram_sigs) - 1, p + 4)
            if any(ciram_sigs[k] != ciram_sigs[k - 1] for k in range(lo_m, hi_m + 1)):
                return True
        if room_keys:
            return False
        if ciram_sigs is None:
            return ciram_diff_end is not None and ciram_diff_end >= 24
        if not (1 <= p < len(ciram_sigs)):
            return False
        lo = max(1, p - 2)
        hi = min(len(ciram_sigs) - 1, p + 2)
        if not any(ciram_sigs[k] != ciram_sigs[k - 1] for k in range(lo, hi + 1)):
            return False
        if ciram_diff_end is not None:
            return ciram_diff_end >= 24
        return ciram_sigs[p] != ciram_sigs[p - 1]

    def _is_transient_revert_glitch(
        p: int,
        axis_k: str | None,
        tol: int,
        *,
        use_world_x: bool = False,
    ) -> bool:
        if (axis_k is None and not use_world_x) or not (1 <= p < len(cand_timeline) - 1):
            return False
        if use_world_x:
            pre_v = _world_x(cand_timeline[p - 1])
            cur_v = _world_x(cand_timeline[p])
            end_v = _world_x(cand_timeline[-1])
        else:
            assert axis_k is not None
            pre_v = cand_timeline[p - 1].get(axis_k, 0)
            cur_v = cand_timeline[p].get(axis_k, 0)
            end_v = cand_timeline[-1].get(axis_k, 0)
        if pre_v is None or cur_v is None or end_v is None:
            return False
        base_room = _room(cand_timeline[p - 1])

        def _dist(a: int, b: int) -> int:
            raw = abs(a - b)
            return raw if (use_world_x and x_hi_key is not None) else min(raw, 256 - raw)

        norm_tol = max(8, (normal_max_dx if use_world_x else normal_max_dy) + 4)
        # Backward check: if frame p is merely snapping back after a short <=9f excursion
        # away from a pre-excursion baseline (e.g. 25392 -> 25024 -> 25344), suppress the return jump.
        for q in range(max(0, p - 9), max(0, p - 1)):
            if room_keys and _room(cand_timeline[q]) != base_room:
                continue
            qv = _world_x(cand_timeline[q]) if use_world_x else cand_timeline[q].get(axis_k or "", 0)
            if qv is not None:
                exc_mag = _dist(pre_v, qv)
                ret_tol = min(tol, max(norm_tol, exc_mag // 3))
                if exc_mag > tol and _dist(cur_v, qv) <= ret_tol:
                    return True

        reverted_at: int | None = None
        jump_mag = _dist(cur_v, pre_v)
        fwd_tol = min(tol, max(norm_tol, jump_mag // 3))
        for k in range(p + 1, min(len(cand_timeline), p + 10)):
            if room_keys and _room(cand_timeline[k]) != base_room:
                break
            fk = _world_x(cand_timeline[k]) if use_world_x else cand_timeline[k].get(axis_k or "", 0)
            if fk is not None and _dist(fk, pre_v) <= fwd_tol:
                reverted_at = k
                break
        if reverted_at is None:
            return False
        same_end_room = (not room_keys) or (_room(cand_timeline[-1]) == base_room)
        if same_end_room and _dist(end_v, pre_v) <= max(tol, norm_tol):
            return True
        # Also filter rapid alternating OAM/entity flicker (e.g. 104 <-> 120 <-> 104)
        for k2 in range(reverted_at + 1, min(len(cand_timeline), reverted_at + 4)):
            fk2 = _world_x(cand_timeline[k2]) if use_world_x else cand_timeline[k2].get(axis_k or "", 0)
            if fk2 is not None and _dist(fk2, cur_v) <= 4:
                return True
        return False

    def _is_screen_edge(
        px_v: int | None,
        ppx_v: int | None,
        py_v: int | None,
        ppy_v: int | None,
        prev_row: dict[str, int],
        cur_row: dict[str, int],
        *,
        ciram_unchanged_v: bool,
    ) -> bool:
        if ciram_unchanged_v:
            return False
        ex = False
        if px_v is not None and ppx_v is not None:
            if x_hi_key is None:
                ex = ppx_v <= 16 or ppx_v >= 240 or px_v <= 16 or px_v >= 240
            else:
                p_hi = prev_row.get(x_hi_key, 0)
                c_hi = cur_row.get(x_hi_key, 0)
                if p_hi != c_hi:
                    ex = ppx_v <= 16 or ppx_v >= 240 or px_v <= 16 or px_v >= 240
                else:
                    # Same room AND same 16-bit screen page -> only suppress world-leftmost clamp (<= 2)
                    ex = p_hi == 0 and (ppx_v <= 2 or px_v <= 2)
        ey = py_v is not None and ppy_v is not None and (ppy_v <= 16 or ppy_v >= 224 or py_v <= 16 or py_v >= 224)
        return ex or ey

    prev = cand_timeline[0]
    prev_room = _room(prev)
    for pos, row in enumerate(cand_timeline[1:], start=1):
        f_idx = pos + 1
        cur_room = _room(row)
        same_room = (not room_keys) or (cur_room == prev_room)
        near_room_transition = _room_changed_near(pos)

        px = row.get(x_key, 0) if x_key else None
        wx = _world_x(row)
        py = row.get(y_key, 0) if y_key else None
        ppx = prev.get(x_key, 0) if x_key else None
        pwx = _world_x(prev)
        ppy = prev.get(y_key, 0) if y_key else None

        # 1. Sequence break: entered an unvisited forward/new room mid-screen (ignore normal doors & backtracking).
        if (
            room_keys
            and baseline_rooms
            and cur_room != prev_room
            and cur_room not in baseline_rooms
            and (earlier_rooms is None or cur_room not in earlier_rooms)
            and "sequence_break_room" not in seen_kinds
        ):
            skipped_ahead = bool(forward_later_rooms and cur_room in forward_later_rooms)
            mid_screen = (
                ppx is not None
                and ppy is not None
                and 20 <= ppx <= 236
                and 24 <= ppy <= 216
            )
            if skipped_ahead or mid_screen or (ppx is None or ppy is None):
                seen_kinds.add("sequence_break_room")
                events.append(
                    ClipOrZipEvent(
                        kind="sequence_break_room",
                        frame=f_idx,
                        description=f"Entered unexpected room {cur_room} (mid_screen={mid_screen}, skip_ahead={skipped_ahead})",
                        details={"room": list(cur_room), "prev_room": list(prev_room), "mid_screen": mid_screen, "skip_ahead": skipped_ahead},
                    )
                )

        not_hidden = (px is None or py is None) or not ((px == 0 and py == 0) or (ppx == 0 and ppy == 0))
        respawn_freeze = _is_respawn_freeze(cand_timeline, pos, x_key, y_key) if not_hidden else True
        pit_respawn = (
            px is not None
            and ppx is not None
            and py is not None
            and ppy is not None
            and ppy >= 144
            and py <= ppy - 48
            and (abs((wx or 0) - (pwx or 0)) >= 32)
        )
        ciram_unchanged = (
            ciram_sigs is not None
            and pos < len(ciram_sigs)
            and ciram_sigs[pos] == ciram_sigs[pos - 1]
        )
        ciram_transition = _ciram_transition_near(pos)
        at_screen_edge = _is_screen_edge(
            px,
            ppx,
            py,
            ppy,
            prev,
            row,
            ciram_unchanged_v=ciram_unchanged,
        )

        if same_room and not near_room_transition and not ciram_transition and not_hidden and not respawn_freeze and not pit_respawn and not at_screen_edge:
            if wx is not None and pwx is not None and px is not None and ppx is not None:
                raw_dx = abs(wx - pwx)
                dx = raw_dx if x_hi_key is not None else min(raw_dx, 256 - raw_dx)
                if (
                    dx > dx_limit
                    and not _is_transient_zero_glitch(pos, x_key, dx_limit)
                    and not _is_transient_revert_glitch(pos, x_key, dx_limit, use_world_x=True)
                ):
                    ev_kind = "coord_wrap_or_teleport" if (x_hi_key is None and raw_dx >= 128) or (x_hi_key is not None and dx >= 48) else "velocity_or_coord_jump"
                    if ev_kind not in seen_kinds:
                        seen_kinds.add(ev_kind)
                        events.append(
                            ClipOrZipEvent(
                                kind=ev_kind,
                                frame=f_idx,
                                description=f"Same-room X jumped {pwx}->{wx} (delta={dx} > limit={dx_limit})",
                                details={"axis": "x", "prev": pwx, "after": wx, "delta": dx, "limit": dx_limit},
                            )
                        )
            if py is not None and ppy is not None:
                raw_dy = abs(py - ppy)
                dy = min(raw_dy, 256 - raw_dy)
                is_y_seam_wrap = (
                    raw_dy >= 128
                    and dy <= max(dy_limit + 6, 20)
                    and (ppy <= 8 or py <= 8 or ppy >= 232 or py >= 232)
                )
                if (
                    dy > dy_limit
                    and not is_y_seam_wrap
                    and not _is_transient_zero_glitch(pos, y_key, dy_limit)
                    and not _is_transient_revert_glitch(pos, y_key, dy_limit, use_world_x=False)
                ):
                    ev_kind = "coord_wrap_or_teleport" if raw_dy >= 128 else "velocity_or_coord_jump"
                    if ev_kind not in seen_kinds:
                        seen_kinds.add(ev_kind)
                        events.append(
                            ClipOrZipEvent(
                                kind=ev_kind,
                                frame=f_idx,
                                description=f"Same-room Y jumped {ppy}->{py} (delta={dy} > limit={dy_limit})",
                                details={"axis": "y", "prev": ppy, "after": py, "delta": dy, "limit": dy_limit},
                            )
                        )

        # 2. Physical wall-barrier bypass check (clipped straight through wall_x without jumping over y_min).
        if not_hidden and not respawn_freeze and wx is not None and wall_barriers and "wall_bypass_clip" not in seen_kinds:
            for wb in wall_barriers:
                crossed = (
                    (wb.direction == "R" and pwx is not None and pwx <= wb.wall_x + 4 and wx >= wb.wall_x + 6)
                    or (wb.direction == "L" and pwx is not None and pwx >= wb.wall_x - 4 and wx <= wb.wall_x - 6)
                )
                if not crossed:
                    continue
                in_wall_band = py is None or (wb.y_min - 8 <= py <= wb.y_max + 8)
                # Check earlier frames around wall crossing didn't simply hop over the obstacle.
                recent_ys = [
                    cand_timeline[k].get(y_key, wb.y_min)
                    for k in range(max(0, pos - 6), min(len(cand_timeline), pos + 3))
                    if y_key is not None
                ]
                stayed_inside_band = not recent_ys or all(ry >= wb.y_min - 8 for ry in recent_ys)
                if in_wall_band and stayed_inside_band:
                    seen_kinds.add("wall_bypass_clip")
                    events.append(
                        ClipOrZipEvent(
                            kind="wall_bypass_clip",
                            frame=f_idx,
                            description=f"Bypassed proven {wb.direction} wall barrier at X={wb.wall_x} -> {wx} inside Y=[{wb.y_min},{wb.y_max}]",
                            details={"wall_x": wb.wall_x, "after_x": wx, "y": py, "direction": wb.direction},
                        )
                    )
                    break

        # 2. Proven solid-tile CIRAM penetration (only when blocking solid tiles were explicitly proven).
        if nt0 and solid_tiles and px is not None and py is not None and (px != 0 or py != 0) and cur_room == _room(cand_timeline[0]):
            tx = max(0, min(31, (px + 4) // 8))
            ty = max(0, min(29, (py + 4) // 8))
            tile = nt0[ty * 32 + tx]
            if tile in solid_tiles and (passable_tiles is None or tile not in passable_tiles):
                solid_enter_frames.append((f_idx, px, py, tile))

        prev = row
        prev_room = cur_room

    if len(solid_enter_frames) >= 4:
        xs = [s[1] for s in solid_enter_frames]
        ys = [s[2] for s in solid_enter_frames]
        span = max(xs) - min(xs) + max(ys) - min(ys)
        if span >= 6:
            f0, x0, y0, t0 = solid_enter_frames[0]
            events.append(
                ClipOrZipEvent(
                    kind="ciram_wall_clip",
                    frame=f0,
                    description=f"Entered proven solid CIRAM tile 0x{t0:02X} at ({x0},{y0}) and moved {span}px inside",
                    details={"tile": t0, "span_px": span, "samples": solid_enter_frames[:6]},
                )
            )

    if subpixel_keys and "subpixel_zip_anomaly" not in seen_kinds:
        sub_evs = detect_subpixel_zip(
            cand_timeline,
            x_key=x_key,
            y_key=y_key,
            subpixel_keys=subpixel_keys,
            room_keys=room_keys,
            baseline_timeline=baseline_timeline,
            max_safe_speed=max(dx_limit, dy_limit, 8),
        )
        for sev in sub_evs:
            if not sev.details.get("subpixel_wrap"):
                p_st = int(sev.details.get("prev_step", 0))
                c_st = int(sev.details.get("step", 0))
                if p_st * c_st >= 0:
                    continue
            s_pos = max(
                1,
                min(
                    len(cand_timeline) - 1,
                    int(sev.details.get("list_index", (sev.frame or 1) - 1)),
                ),
            )
            s_axis_k = x_key if sev.details.get("axis") == "x" else y_key
            s_tol = dx_limit if sev.details.get("axis") == "x" else dy_limit
            if _is_transient_zero_glitch(s_pos, s_axis_k, s_tol):
                continue
            if _is_transient_revert_glitch(s_pos, s_axis_k, s_tol, use_world_x=(s_axis_k == x_key)):
                continue
            if _room_changed_near(s_pos):
                continue
            if _is_respawn_freeze(cand_timeline, s_pos, x_key, y_key):
                continue
            s_row = cand_timeline[s_pos]
            s_prev = cand_timeline[s_pos - 1]
            s_px = s_row.get(x_key, 0) if x_key else None
            s_ppx = s_prev.get(x_key, 0) if x_key else None
            s_py = s_row.get(y_key, 0) if y_key else None
            s_ppy = s_prev.get(y_key, 0) if y_key else None
            if (s_px == 0 and s_py == 0) or (s_ppx == 0 and s_ppy == 0):
                continue
            s_wx = _world_x(s_row)
            s_pwx = _world_x(s_prev)
            if (
                s_py is not None
                and s_ppy is not None
                and s_ppy >= 144
                and s_py <= s_ppy - 48
                and abs((s_wx or 0) - (s_pwx or 0)) >= 32
            ):
                continue
            if _ciram_transition_near(s_pos):
                continue
            s_ciram_same = (
                ciram_sigs is not None
                and s_pos < len(ciram_sigs)
                and ciram_sigs[s_pos] == ciram_sigs[s_pos - 1]
            )
            if _is_screen_edge(
                s_px,
                s_ppx,
                s_py,
                s_ppy,
                s_prev,
                s_row,
                ciram_unchanged_v=s_ciram_same,
            ):
                continue
            seen_kinds.add("subpixel_zip_anomaly")
            events.append(
                ClipOrZipEvent(
                    kind="subpixel_zip_anomaly",
                    frame=sev.frame or 1,
                    description=sev.description,
                    details=dict(sev.details),
                )
            )
            break

    if baseline_timeline and events:
        base_events = detect_nes_physics_clip_or_skip(
            baseline_timeline,
            x_key=x_key,
            y_key=y_key,
            x_hi_key=x_hi_key,
            subpixel_keys=subpixel_keys,
            room_keys=room_keys,
            normal_max_dx=normal_max_dx,
            normal_max_dy=normal_max_dy,
            baseline_rooms=baseline_rooms,
            earlier_rooms=earlier_rooms,
            forward_later_rooms=forward_later_rooms,
            ciram_bytes=ciram_bytes,
            end_ciram_bytes=end_ciram_bytes,
            ciram_sigs=None,
            passable_tiles=passable_tiles,
            solid_tiles=solid_tiles,
            wall_barriers=wall_barriers,
            baseline_timeline=None,
        )
        # Also extract raw baseline coordinate jumps (even if the idle baseline stood still afterward
        # and got flagged as _is_respawn_freeze, whereas a walking candidate moved right after respawning).
        raw_base_jumps: list[tuple[str, int, int]] = []
        for bpos in range(1, len(baseline_timeline)):
            bprev = baseline_timeline[bpos - 1]
            brow = baseline_timeline[bpos]
            if room_keys and _room(bprev) != _room(brow):
                continue
            bwx, bpwx = _world_x(brow), _world_x(bprev)
            if bwx is not None and bpwx is not None:
                bdx = abs(bwx - bpwx) if x_hi_key is not None else min(abs(bwx - bpwx), 256 - abs(bwx - bpwx))
                if bdx > dx_limit:
                    raw_base_jumps.append(("x", bpos + 1, bwx))
            if y_key is not None:
                bpy, bcy = bprev.get(y_key, 0), brow.get(y_key, 0)
                bdy = min(abs(bcy - bpy), 256 - abs(bcy - bpy))
                if bdy > dy_limit:
                    raw_base_jumps.append(("y", bpos + 1, bcy))

        if base_events or raw_base_jumps:
            # If idle baseline itself repeatedly jumps on an axis (>= 3 jumps > limit),
            # that axis is multi-entity/multiplexed noise (e.g. Alter Ego OAM-shared Y).
            noisy_base_axes = {
                ax
                for ax in ("x", "y")
                if sum(1 for b_axis, _b_frame, _b_after in raw_base_jumps if b_axis == ax) >= 3
            }

            def _matches_baseline(ev: ClipOrZipEvent) -> bool:
                if ev.kind in ("velocity_or_coord_jump", "coord_wrap_or_teleport", "subpixel_zip_anomaly"):
                    if ev.details.get("axis") in noisy_base_axes:
                        return True
                for bev in base_events:
                    if ev.kind in ("velocity_or_coord_jump", "coord_wrap_or_teleport") and bev.kind in (
                        "velocity_or_coord_jump",
                        "coord_wrap_or_teleport",
                    ):
                        if ev.details.get("axis") == bev.details.get("axis"):
                            e_after = int(ev.details.get("after", -999))
                            b_after = int(bev.details.get("after", -1999))
                            if abs(e_after - b_after) <= 8 or abs(ev.frame - bev.frame) <= 4:
                                return True
                    elif ev.kind == "sequence_break_room" and bev.kind == "sequence_break_room":
                        if ev.details.get("room") == bev.details.get("room"):
                            return True
                    elif ev.kind == bev.kind:
                        return True
                if ev.kind in ("velocity_or_coord_jump", "coord_wrap_or_teleport"):
                    e_axis = ev.details.get("axis")
                    e_after = int(ev.details.get("after", -999))
                    for b_axis, b_frame, b_after in raw_base_jumps:
                        if e_axis == b_axis and (abs(e_after - b_after) <= 8 and abs(ev.frame - b_frame) <= 4):
                            return True
                elif ev.kind == "subpixel_zip_anomaly":
                    e_axis = ev.details.get("axis")
                    for b_axis, b_frame, _b_after in raw_base_jumps:
                        if e_axis == b_axis and abs(ev.frame - b_frame) <= 4:
                            return True
                return False

            events = [ev for ev in events if not _matches_baseline(ev)]
    return events


def detect_dpcm_ghost_input(
    frame_observations: list[dict[str, Any]],
    *,
    joypad_key: str = "joypad",
    expected_mask_key: str = "expected_mask",
    dmc_active_key: str = "dmc_active",
    trial_id: int = 0,
) -> list[AnomalyEvent]:
    """Detect DPCM/$4016 DMA clock-glitch ghost inputs (e.g. phantom Right or bit-slip mismatch).

    Supports both hardware poll trace records (`dmc_reads`/`controller_polls`) and RAM-level
    per-frame joypad shadow comparisons (`expected_mask` vs `joypad` while DMC is active).
    """
    events: list[AnomalyEvent] = []
    seen_frames: set[int] = set()
    for pos, row in enumerate(frame_observations):
        f_idx = int(row.get("frame", pos))
        if f_idx in seen_frames:
            continue
        dmc_on = bool(row.get(dmc_active_key, False))
        # Path 1: direct observed joypad RAM byte mismatch against expected controller byte while DMC is active.
        if dmc_on and expected_mask_key in row and joypad_key in row:
            exp_val = int(row[expected_mask_key]) & 0xFF
            obs_val = int(row[joypad_key]) & 0xFF
            ghost_bits = (obs_val ^ exp_val) & 0xFF
            if ghost_bits != 0:
                seen_frames.add(f_idx)
                events.append(
                    AnomalyEvent(
                        kind="dpcm_ghost_input",
                        severity="critical",
                        trial_id=trial_id,
                        frame=f_idx,
                        address=0x4016,
                        description=(
                            f"DPCM/$4016 bit corruption on f{f_idx}: "
                            f"expected=0x{exp_val:02X}, observed=0x{obs_val:02X}, xor=0x{ghost_bits:02X}"
                        ),
                        details={
                            "expected_mask": exp_val,
                            "observed_mask": obs_val,
                            "ghost_bits": ghost_bits,
                            "parity": f_idx & 1,
                        },
                    )
                )
                continue
        # Path 2: trace poll mismatch ($4016 read stream corrupted during active $4015 DMC channel).
        poll_mismatch = bool(row.get("poll_mismatch", False))
        if dmc_on and poll_mismatch:
            seen_frames.add(f_idx)
            events.append(
                AnomalyEvent(
                    kind="dpcm_ghost_input",
                    severity="high",
                    trial_id=trial_id,
                    frame=f_idx,
                    address=0x4016,
                    description=f"DPCM DMA bit-slip detected on $4016 read at f{f_idx}",
                    details={"parity": f_idx & 1, "dmc_active": True},
                )
            )
    return events


def detect_lag_frame_trigger(
    timeline: list[dict[str, int]],
    *,
    frame_counter_key: str | None = None,
    lag_flag_key: str = "lag_frame",
    pause_mask_key: str | None = None,
    min_streak: int = 1,
    trial_id: int = 0,
) -> list[AnomalyEvent]:
    """Detect universal NES lag frames (explicit lag flag or NMI frame-counter stall)."""
    if len(timeline) < 2:
        return []
    events: list[AnomalyEvent] = []
    streak_start: int | None = None
    streak_len = 0

    def _flush(end_frame: int) -> None:
        nonlocal streak_start, streak_len
        if streak_start is not None and streak_len >= max(1, min_streak):
            events.append(
                AnomalyEvent(
                    kind="lag_frame_trigger",
                    severity="warning" if streak_len == 1 else "high",
                    trial_id=trial_id,
                    frame=streak_start,
                    address=None,
                    description=f"Lag window detected at f{streak_start}..f{end_frame} (len={streak_len})",
                    details={"start_frame": streak_start, "end_frame": end_frame, "lag_frames": streak_len},
                )
            )
        streak_start = None
        streak_len = 0

    prev = timeline[0]
    for pos in range(1, len(timeline)):
        row = timeline[pos]
        f_idx = int(row.get("frame", pos))
        is_paused = bool(pause_mask_key and row.get(pause_mask_key, 0))
        is_lag = False
        if not is_paused:
            if row.get(lag_flag_key, 0):
                is_lag = True
            elif frame_counter_key and frame_counter_key in row and frame_counter_key in prev:
                if row[frame_counter_key] == prev[frame_counter_key]:
                    is_lag = True
        if is_lag:
            if streak_start is None:
                streak_start = f_idx
            streak_len += 1
        else:
            _flush(f_idx - 1)
        prev = row

    last_frame = int(timeline[-1].get("frame", len(timeline) - 1))
    _flush(last_frame)
    return events


def detect_subpixel_zip(
    timeline: list[dict[str, int]],
    *,
    x_key: str | None = None,
    y_key: str | None = None,
    subpixel_keys: tuple[str, ...] = (),
    room_keys: tuple[str, ...] = (),
    baseline_timeline: list[dict[str, int]] | None = None,
    max_safe_speed: int = 6,
    trial_id: int = 0,
) -> list[AnomalyEvent]:
    """Detect subpixel accumulation overflow / oscillation-induced coordinate zipping."""
    if len(timeline) < 3 or (x_key is None and y_key is None):
        return []

    def _same_room(a: dict[str, int], b: dict[str, int]) -> bool:
        if not room_keys:
            return True
        return all(a.get(k) == b.get(k) for k in room_keys)

    def _signed_step(cur: int, nxt: int) -> int:
        d = (nxt - cur) & 0xFF
        return d - 256 if d >= 128 else d

    speed_cap = max_safe_speed
    if baseline_timeline and len(baseline_timeline) >= 2:
        base_max = 0
        for idx in range(1, len(baseline_timeline)):
            b0, b1 = baseline_timeline[idx - 1], baseline_timeline[idx]
            if not _same_room(b0, b1):
                continue
            if x_key and x_key in b0 and x_key in b1:
                base_max = max(base_max, abs(_signed_step(b0[x_key], b1[x_key])))
            if y_key and y_key in b0 and y_key in b1:
                base_max = max(base_max, abs(_signed_step(b0[y_key], b1[y_key])))
        if base_max > 0:
            speed_cap = max(speed_cap, base_max * 2)

    events: list[AnomalyEvent] = []
    seen_axes: set[str] = set()
    for idx in range(2, len(timeline)):
        r0, r1, r2 = timeline[idx - 2], timeline[idx - 1], timeline[idx]
        if not (_same_room(r0, r1) and _same_room(r1, r2)):
            continue
        f_idx = int(r2.get("frame", idx))
        for axis_name, key in (("x", x_key), ("y", y_key)):
            if not key or axis_name in seen_axes or key not in r1 or key not in r2:
                continue
            step_prev = _signed_step(r0[key], r1[key]) if key in r0 else 0
            step_cur = _signed_step(r1[key], r2[key])
            abs_cur = abs(step_cur)
            sub_wrapped = any(
                sk in r1 and sk in r2 and abs(r2[sk] - r1[sk]) >= 128 for sk in subpixel_keys
            )
            oscillated_or_boosted = (step_prev * step_cur < 0 and abs_cur >= speed_cap) or (
                sub_wrapped and abs_cur > max(2, speed_cap // 2)
            )
            if abs_cur > speed_cap or oscillated_or_boosted:
                seen_axes.add(axis_name)
                events.append(
                    AnomalyEvent(
                        kind="subpixel_zip_anomaly",
                        severity="high" if abs_cur > speed_cap else "warning",
                        trial_id=trial_id,
                        frame=f_idx,
                        address=None,
                        description=(
                            f"Subpixel/speed zip on {axis_name.upper()} at f{f_idx}: "
                            f"step={step_prev:+d} -> {step_cur:+d} (cap={speed_cap}, sub_wrap={sub_wrapped})"
                        ),
                        details={
                            "axis": axis_name,
                            "list_index": idx,
                            "prev_step": step_prev,
                            "step": step_cur,
                            "speed_cap": speed_cap,
                            "subpixel_wrap": sub_wrapped,
                        },
                    )
                )
    return events
