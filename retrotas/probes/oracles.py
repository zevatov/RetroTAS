"""Dual target oracles for RetroTAS v2: WR (Net Timesave + RTA viability) and ACE (Exploit tier & verification)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from retrotas.adapters.ccleste_adapter import CelesteAdapter
from retrotas.adapters.base import CpuStep
from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter, decode_oam, read_nes_address_safe
from retrotas.adapters.quickernes_native import QuickerNesHandle, entries_to_pad_bytes, quickernes_native_available
from retrotas.analysis.coverage import CoverageReport, CoverageTracker
from retrotas.analysis.disasm6502 import AllBankDisassembly
from retrotas.analysis.ram_tracker import RamProfile, diff_bytes
from retrotas.analysis.static_flaws import StaticFlaw, scan_static_flaws
from retrotas.probes.detectors import AnomalyEvent, ClipOrZipEvent, DetectorConfig, DetectorSuite, hud_masked_ciram_diff
from retrotas.verify.verifier import verify_celeste_cold, verify_chimera_cold

if TYPE_CHECKING:
    from retrotas.analysis.ram_tracker import NesRamMap


@dataclass
class WrOracleReport:
    target_kind: str
    goal_reached: bool
    baseline_finish_frame: int
    candidate_finish_frame: int | None
    net_timesave_frames: int | None
    rta_window: list[int]
    rta_window_width: int
    rta_tier: str  # "RTA-friendly", "RTA-tight", "TAS-only (1f)", "unreached"
    passing_offsets: list[int]
    cold_verified: bool | None = None
    cold_detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AceOracleReport:
    ace_tier: str  # "full_ace", "control_flow_hijack_primitive", "memory_corruption_primitive", "none"
    non_rom_pcs: list[str]
    new_prg_pcs_count: int
    stack_anomalies: list[tuple[int, int]]
    oam_diffs_count: int
    constant_ram_corruptions: list[str]
    matched_static_flaws: list[dict[str, Any]]
    anomalies: list[dict[str, Any]]
    cold_verified: bool | None = None
    cold_detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _longest_contiguous_zero_window(offsets: list[int]) -> list[int]:
    if 0 not in offsets:
        return []
    s = set(offsets)
    lo = hi = 0
    while (lo - 1) in s:
        lo -= 1
    while (hi + 1) in s:
        hi += 1
    return [lo, hi]


def _classify_rta_width(width: int) -> str:
    if width <= 0:
        return "unreached"
    if width == 1:
        return "TAS-only (1f)"
    if width <= 4:
        return "RTA-tight"
    return "RTA-friendly"


def evaluate_wr_celeste(
    adapter: CelesteAdapter,
    checkpoint_state: bytes,
    *,
    prefix_inputs: list[int],
    candidate_inputs: list[int],
    baseline_finish_frame: int,
    start_level: int | None = None,
    trigger_frame_idx: int | None = None,
    rta_radius: int = 8,
    verify_runs: int = 0,
) -> WrOracleReport:
    """Measure Net Timesave and RTA timing window for a Celeste speedrun candidate."""
    adapter.load_state(checkpoint_state)
    start_st = adapter.observe()
    base_deaths = start_st.deaths
    base_room = start_st.level_index

    def finish_frame_for(seq: list[int]) -> int | None:
        trace = adapter.run_from_state(checkpoint_state, seq)
        for idx, st in enumerate(trace):
            if st.deaths > base_deaths:
                return None
            if st.level_index > base_room:
                return idx
        return None

    cand_finish = finish_frame_for(candidate_inputs)
    if cand_finish is None:
        return WrOracleReport(
            target_kind="celeste_room_clear",
            goal_reached=False,
            baseline_finish_frame=baseline_finish_frame,
            candidate_finish_frame=None,
            net_timesave_frames=None,
            rta_window=[],
            rta_window_width=0,
            rta_tier="unreached",
            passing_offsets=[],
        )

    # Shift the critical action window [pivot..end] earlier/later by [-rta_radius..+rta_radius]
    # to measure human RTA forgiveness without altering earlier setup.
    pivot = trigger_frame_idx if trigger_frame_idx is not None else max(0, cand_finish - min(18, max(4, cand_finish // 3)))
    pivot = max(0, min(pivot, max(0, len(candidate_inputs) - 1)))
    passing: list[int] = []
    for delta in range(-rta_radius, rta_radius + 1):
        if delta == 0:
            shifted = list(candidate_inputs)
        elif delta < 0:
            cut = -delta
            head = candidate_inputs[: max(0, pivot - cut)]
            shifted = head + candidate_inputs[pivot:] + [0] * cut
        else:
            fill = candidate_inputs[pivot - 1] if pivot > 0 else 0
            shifted = candidate_inputs[:pivot] + [fill] * delta + candidate_inputs[pivot:]
        if finish_frame_for(shifted) is not None:
            passing.append(delta)

    win = _longest_contiguous_zero_window(passing)
    width = (win[1] - win[0] + 1) if win else 0
    cold_ok: bool | None = None
    cold_detail = ""
    if verify_runs > 0:
        full = list(candidate_inputs) if start_level is not None else (list(prefix_inputs) + list(candidate_inputs))
        ok, _st, digests = verify_celeste_cold(adapter, full, runs=verify_runs, start_level=start_level)
        cold_ok = ok
        cold_detail = f"{verify_runs}/{verify_runs} identical ({digests[0]})" if ok else f"mismatch: {digests}"

    return WrOracleReport(
        target_kind="celeste_room_clear",
        goal_reached=True,
        baseline_finish_frame=baseline_finish_frame,
        candidate_finish_frame=cand_finish,
        net_timesave_frames=baseline_finish_frame - cand_finish,
        rta_window=win,
        rta_window_width=width,
        rta_tier=_classify_rta_width(width),
        passing_offsets=passing,
        cold_verified=cold_ok,
        cold_detail=cold_detail,
    )


def _sweep_rta_window_nes(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    *,
    candidate_entries: list[str],
    watches: list[Any],
    hit_frame_fn: Callable[[list[dict[str, int]]], int | None],
    target_kind: str,
    baseline_finish_frame: int,
    trigger_frame_idx: int | None = None,
    rta_radius: int = 8,
    verify_runs: int = 0,
) -> WrOracleReport:
    """Shared deterministic WR & RTA-window sweep evaluator over NES checkpoint watches."""
    with adapter.spawn_pool(checkpoint, workers=1) as pool:
        base_out = pool.run_trial(0, candidate_entries, watches, each_frame=True)
    cand_finish = hit_frame_fn(base_out.watches_per_frame)
    if cand_finish is None:
        return WrOracleReport(
            target_kind=target_kind,
            goal_reached=False,
            baseline_finish_frame=baseline_finish_frame,
            candidate_finish_frame=None,
            net_timesave_frames=None,
            rta_window=[],
            rta_window_width=0,
            rta_tier="unreached",
            passing_offsets=[],
        )

    pivot = trigger_frame_idx if trigger_frame_idx is not None else max(0, cand_finish - min(12, max(2, cand_finish // 3)))
    pivot = max(0, min(pivot, max(0, len(candidate_entries) - 1)))

    variants: list[tuple[int, list[str]]] = []
    for delta in range(-rta_radius, rta_radius + 1):
        if delta == 0:
            shifted = list(candidate_entries)
        elif delta < 0:
            cut = -delta
            shifted = candidate_entries[: max(0, pivot - cut)] + candidate_entries[pivot:] + ["|........|"] * cut
        else:
            fill = candidate_entries[pivot - 1] if pivot > 0 else "|........|"
            shifted = candidate_entries[:pivot] + [fill] * delta + candidate_entries[pivot:]
        variants.append((delta, shifted))

    passing: list[int] = []
    with adapter.spawn_pool(checkpoint, workers=4, expected_trials=len(variants)) as pool:
        outcomes = pool.run_batch(variants, watches, each_frame=True)
    for out in outcomes:
        if hit_frame_fn(out.watches_per_frame) is not None:
            passing.append(out.trial_id)
    passing.sort()

    win = _longest_contiguous_zero_window(passing)
    width = (win[1] - win[0] + 1) if win else 0
    cold_ok: bool | None = None
    cold_detail = ""
    if verify_runs > 0:
        ver = verify_chimera_cold(adapter, checkpoint.movie_prefix + candidate_entries, runs=verify_runs)
        cold_ok = ver.passed
        cold_detail = ver.detail

    return WrOracleReport(
        target_kind=target_kind,
        goal_reached=True,
        baseline_finish_frame=baseline_finish_frame,
        candidate_finish_frame=cand_finish,
        net_timesave_frames=baseline_finish_frame - cand_finish,
        rta_window=win,
        rta_window_width=width,
        rta_tier=_classify_rta_width(width),
        passing_offsets=passing,
        cold_verified=cold_ok,
        cold_detail=cold_detail,
    )


def evaluate_wr_nes(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    *,
    candidate_entries: list[str],
    goal_ram_addr: int,
    goal_ram_value: int,
    baseline_finish_frame: int,
    trigger_frame_idx: int | None = None,
    rta_radius: int = 8,
    verify_runs: int = 0,
) -> WrOracleReport:
    """Measure Net Timesave and RTA timing window for a NES WR/speedrun candidate."""
    from retrotas.adapters.base import ProbeWatch

    watch = [ProbeWatch(name="goal", domain="RAM", address=goal_ram_addr, width=1)]

    def _hit(per_frame: list[dict[str, int]]) -> int | None:
        for idx, row in enumerate(per_frame, start=1):
            if row.get("goal") == goal_ram_value:
                return idx
        return None

    return _sweep_rta_window_nes(
        adapter,
        checkpoint,
        candidate_entries=candidate_entries,
        watches=watch,
        hit_frame_fn=_hit,
        target_kind="nes_ram_goal",
        baseline_finish_frame=baseline_finish_frame,
        trigger_frame_idx=trigger_frame_idx,
        rta_radius=rta_radius,
        verify_runs=verify_runs,
    )


def evaluate_wr_nes_room(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    *,
    candidate_entries: list[str],
    room_addrs: tuple[int, ...],
    target_rooms: set[tuple[int, ...]],
    baseline_finish_frame: int,
    trigger_frame_idx: int | None = None,
    rta_radius: int = 8,
    verify_runs: int = 0,
) -> WrOracleReport:
    """Measure Net Timesave and RTA forgiveness window for reaching a target NES room tuple."""
    from retrotas.adapters.base import ProbeWatch

    if not room_addrs or not target_rooms:
        raise ValueError("room_addrs and target_rooms must not be empty")
    watches = [ProbeWatch(name=f"rm_{i}", domain="RAM", address=a, width=1) for i, a in enumerate(room_addrs)]

    def _hit_frame(per_frame: list[dict[str, int]]) -> int | None:
        for idx, row in enumerate(per_frame, start=1):
            cur = tuple(row.get(f"rm_{i}", -1) for i in range(len(room_addrs)))
            if cur in target_rooms:
                return idx
        return None

    return _sweep_rta_window_nes(
        adapter,
        checkpoint,
        candidate_entries=candidate_entries,
        watches=watches,
        hit_frame_fn=_hit_frame,
        target_kind="nes_room_goal",
        baseline_finish_frame=baseline_finish_frame,
        trigger_frame_idx=trigger_frame_idx,
        rta_radius=rta_radius,
        verify_runs=verify_runs,
    )


def evaluate_wr_nes_waypoint(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    *,
    candidate_entries: list[str],
    x_addr: int | None,
    x_hi_addr: int | None,
    y_addr: int | None,
    target_span: int,
    axis: str = "x",
    direction: int = 0,
    baseline_finish_frame: int,
    trigger_frame_idx: int | None = None,
    rta_radius: int = 8,
    verify_runs: int = 0,
) -> WrOracleReport:
    """Measure Net Timesave and RTA forgiveness window for reaching a spatial milestone (`target_span` px)."""
    from retrotas.adapters.chimera_client import normalize_nes_watch, read_nes_address_safe

    watches: list[Any] = []
    if x_addr is not None and (wx_w := normalize_nes_watch(x_addr, name="px_lo")) is not None:
        watches.append(wx_w)
    if x_hi_addr is not None and (wh_w := normalize_nes_watch(x_hi_addr, name="px_hi")) is not None:
        watches.append(wh_w)
    if y_addr is not None and y_addr != x_addr and (wy_w := normalize_nes_watch(y_addr, name="py")) is not None:
        watches.append(wy_w)
    if not watches:
        raise ValueError("At least one spatial coordinate watch is required for waypoint evaluation")

    need_wram = any((a is not None and a >= 0x2000) for a in (x_addr, x_hi_addr, y_addr))
    wram = adapter.read_domains_at(checkpoint, None, domains=("WRAM",))[0].get("WRAM", b"") if need_wram else b""
    start_lo = read_nes_address_safe(checkpoint.ram, x_addr, wram=wram) or 0 if x_addr is not None else 0
    start_hi = read_nes_address_safe(checkpoint.ram, x_hi_addr, wram=wram) or 0 if x_hi_addr is not None else 0
    start_wx = (start_hi << 8) | start_lo
    start_py = read_nes_address_safe(checkpoint.ram, y_addr, wram=wram) or 0 if y_addr is not None else 0

    def _hit_wp(per_frame: list[dict[str, int]]) -> int | None:
        cum_x = 0
        prev_x = start_wx
        for idx, row in enumerate(per_frame, start=1):
            lo = row.get("px_lo", 0)
            hi = row.get("px_hi", 0) if x_hi_addr is not None else 0
            cur_x = (hi << 8) | lo
            if x_hi_addr is not None:
                cum_x += cur_x - prev_x
            else:
                cum_x += ((cur_x - prev_x + 128) & 0xFF) - 128
            prev_x = cur_x
            cur_y = row.get("py", start_py)
            if axis == "x" and x_addr is not None:
                dist = (cum_x * direction) if direction in (-1, 1) else abs(cum_x)
            else:
                dy = cur_y - start_py
                dist = (dy * direction) if direction in (-1, 1) else abs(dy)
            if dist >= target_span:
                return idx
        return None

    return _sweep_rta_window_nes(
        adapter,
        checkpoint,
        candidate_entries=candidate_entries,
        watches=watches,
        hit_frame_fn=_hit_wp,
        target_kind="nes_waypoint_goal",
        baseline_finish_frame=baseline_finish_frame,
        trigger_frame_idx=trigger_frame_idx,
        rta_radius=rta_radius,
        verify_runs=verify_runs,
    )


def evaluate_ace_nes(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    *,
    baseline_final_ram: bytes,
    ram_profile: RamProfile,
    coverage: CoverageTracker,
    all_banks: AllBankDisassembly,
    candidate_entries: list[str],
    verify_runs: int = 0,
    precomputed: tuple[bytes, list[CpuStep], dict[str, int]] | None = None,
    precomputed_oam: tuple[bytes, bytes] | None = None,
) -> AceOracleReport:
    """Evaluate NES candidate against ACE predicates: PC<0x8000, pointer tamper, stack hijack, OAM corruption."""
    if precomputed is not None:
        cand_ram, trace, regs = precomputed
    else:
        cand_ram, trace, regs = adapter.inspect_sequence(checkpoint, candidate_entries, trace_frames=len(candidate_entries))
    cov = coverage.evaluate_candidate(trace)
    suite = DetectorSuite(config=DetectorConfig())
    events = suite.evaluate_full_candidate(
        ram_profile=ram_profile,
        baseline_ram=baseline_final_ram,
        candidate_ram=cand_ram,
        coverage=cov,
        registers=regs,
        trial_id=0,
    )

    # Check OAM domain diffs as well
    if precomputed_oam is not None:
        base_oam, cand_oam = precomputed_oam
        oam_diffs = diff_bytes(base_oam, cand_oam) if (base_oam and cand_oam) else []
    else:
        dom_base, _, _ = adapter.read_domains_at(checkpoint, None, domains=("OAM",))
        dom_cand, _, _ = adapter.read_domains_at(checkpoint, candidate_entries, domains=("OAM",))
        oam_diffs = diff_bytes(dom_base.get("OAM", b""), dom_cand.get("OAM", b"")) if ("OAM" in dom_base and "OAM" in dom_cand) else []

    diffs = diff_bytes(baseline_final_ram, cand_ram)
    diff_addrs = {d.address for d in diffs}
    const_set = set(ram_profile.constant_addresses)
    const_corrupt = [f"${d.address:04X}:{d.before}->{d.after}" for d in diffs if d.address in const_set][:24]

    # Cross-link against static ACE flaws. Require either:
    # - 16-bit indirect jump target pointing into writable RAM/WRAM (< $8000), OR
    # - both bytes of pointer >= $0010 (outside $0100-$02FF) in confirmed `const_set` and altered vs baseline;
    # so normal dynamic ROM table dispatchers (e.g. JMP ($0086) -> $Cxxx) never trigger false TIER-3.
    static_flaws: list[StaticFlaw] = scan_static_flaws(all_banks, oracle_filter="ACE", max_findings=120)
    exec_pcs = {s.pc for s in trace}
    matched_flaws: list[dict[str, Any]] = []
    ptr_tamper = False
    for f in static_flaws:
        raw_ptr = f.target_ram
        ptr = (raw_ptr & 0x07FF) if (raw_ptr is not None and raw_ptr < 0x2000) else raw_ptr
        touched_ram = ptr is not None and (ptr in diff_addrs or raw_ptr in diff_addrs)
        touched_pc = f.pc in exec_pcs
        real_ptr_addr = ptr is not None and ptr >= 0x0010 and not (0x0100 <= ptr <= 0x02FF)
        if touched_ram or touched_pc:
            is_hijack = False
            cand_target: int | None = None
            if f.kind == "unbounded_indirect_jmp" and ptr is not None and ptr + 1 < len(cand_ram) and ptr + 1 < len(baseline_final_ram):
                cand_target = cand_ram[ptr] | (cand_ram[ptr + 1] << 8)
                base_target = baseline_final_ram[ptr] | (baseline_final_ram[ptr + 1] << 8)
                both_const = (ptr in const_set) and ((ptr + 1) in const_set)
                target_in_ram = cand_target < 0x8000 and (cand_target < 0x2000 or 0x6000 <= cand_target < 0x8000)
                executed_ram_target = target_in_ram and (
                    cand_target in cov.non_rom_pcs or regs.get("PC", 0x8000) == cand_target
                )
                # If JMP (ptr) actually ran in the candidate trace (`touched_pc=True`), require real RAM execution.
                # Never let `both_const` promote a PRG ROM vector (>= $8000) or stale scratch when `non_rom_pcs=[]`.
                # On an unexecuted site (`touched_pc=False`), only flag if a confirmed constant ROM vector
                # (`both_const` and `base_target >= 0x8000`) was hijacked into writable RAM (< $8000).
                latent_const_hijack = (
                    not touched_pc
                    and both_const
                    and target_in_ram
                    and base_target >= 0x8000
                )
                if touched_ram and real_ptr_addr and cand_target != base_target and (executed_ram_target or latent_const_hijack):
                    is_hijack = True
            elif f.kind == "ram_exec_target" and raw_ptr is not None:
                cand_target = raw_ptr
                executed_ram_target = raw_ptr in cov.non_rom_pcs or regs.get("PC", 0x8000) == raw_ptr
                if executed_ram_target:
                    is_hijack = True
            if is_hijack:
                ptr_tamper = True
            matched_flaws.append(
                {
                    "flaw_id": f.flaw_id,
                    "kind": f.kind,
                    "pc": f"0x{f.pc:04X}",
                    "bank": f.bank_index,
                    "target_ram": f"0x{f.target_ram:04X}" if f.target_ram is not None else None,
                    "jmp_target": f"0x{cand_target:04X}" if cand_target is not None else None,
                    "touched_ram": touched_ram,
                    "touched_pc": touched_pc,
                    "hijack_verified": is_hijack,
                }
            )

    non_rom = [f"0x{pc:04X}" for pc in cov.non_rom_pcs]
    if regs.get("PC", 0x8000) < 0x8000 and f"0x{regs['PC']:04X}" not in non_rom:
        non_rom.append(f"0x{regs['PC']:04X}")

    if non_rom:
        tier = "full_ace"
    elif ptr_tamper or cov.stack_pointer_anomalies:
        tier = "control_flow_hijack_primitive"
    elif const_corrupt or any(e.kind == "object_slot_overflow" for e in events) or len(oam_diffs) > 0:
        tier = "memory_corruption_primitive"
    else:
        tier = "none"

    cold_ok: bool | None = None
    cold_detail = ""
    if verify_runs > 0:
        ver = verify_chimera_cold(
            adapter,
            checkpoint.movie_prefix + candidate_entries,
            expected_ram=cand_ram,
            runs=verify_runs,
            trace_tail_frames=min(len(candidate_entries), 30),
        )
        cold_ok = ver.passed
        cold_detail = ver.detail

    return AceOracleReport(
        ace_tier=tier,
        non_rom_pcs=non_rom,
        new_prg_pcs_count=len(cov.new_prg_pcs),
        stack_anomalies=cov.stack_pointer_anomalies,
        oam_diffs_count=len(oam_diffs),
        constant_ram_corruptions=const_corrupt,
        matched_static_flaws=matched_flaws[:15],
        anomalies=[{"kind": e.kind, "severity": e.severity, "desc": e.description} for e in events[:15]],
        cold_verified=cold_ok,
        cold_detail=cold_detail,
    )


@dataclass
class UnexpectedProgressResult:
    triggered: bool
    reasons: list[str]
    progress_addrs: list[str]
    likely_death_or_softlock: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def unexpected_progress_probe(
    *,
    ram_profile: RamProfile,
    baseline_ram: bytes,
    candidate_ram: bytes,
    coverage: CoverageReport,
    events: list[AnomalyEvent],
    clip_events: list[ClipOrZipEvent] | None = None,
    oam_diffs_count: int = 0,
    death_addrs: tuple[int, ...] = (),
    progress_addrs: tuple[int, ...] = (),
    x_addr: int | None = None,
    x_hi_addr: int | None = None,
    y_addr: int | None = None,
    room_addrs: tuple[int, ...] = (),
) -> UnexpectedProgressResult:
    """Detect real speedrun progress, physics clips, zips, or slot/ACE anomalies without walking false positives."""
    diffs = diff_bytes(baseline_ram, candidate_ram)
    const_set = set(ram_profile.constant_addresses)
    const_diffs = [d for d in diffs if d.address in const_set and not (0x0100 <= d.address <= 0x01FF)]

    # Softlock / death heuristics:
    # - explicit death counter incremented
    # - candidate executed 0 new PRG PCs and only 1-2 static RAM diffs (frozen loop)
    death_hit = any(candidate_ram[a] > baseline_ram[a] for a in death_addrs if a < len(candidate_ram))
    softlock_hit = (
        coverage.candidate_pcs > 0
        and coverage.candidate_pcs <= 6
        and len(coverage.new_prg_pcs) == 0
        and not coverage.non_rom_pcs
        and len(diffs) <= 2
    )
    likely_bad = death_hit or softlock_hit

    # Distinguish legitimate screen-edge transitions & room changes from mid-screen physics/slot anomalies.
    stats_by_addr = {s.address: s for s in ram_profile.stats}
    room_changed = bool(
        room_addrs
        and any(
            (a < len(baseline_ram) and a < len(candidate_ram) and baseline_ram[a] != candidate_ram[a])
            or (a in stats_by_addr and stats_by_addr[a].changes > 0)
            for a in room_addrs
        )
    )
    edge_transition = False
    if x_addr is not None and x_addr < len(baseline_ram) and x_addr < len(candidate_ram):
        bx, cx = baseline_ram[x_addr], candidate_ram[x_addr]
        xst = stats_by_addr.get(x_addr)
        if x_hi_addr is not None and x_hi_addr < len(baseline_ram) and x_hi_addr < len(candidate_ram):
            bhi, chi = baseline_ram[x_hi_addr], candidate_ram[x_hi_addr]
            if bhi != chi or (bhi == 0 and bx <= 16) or (chi == 0 and cx <= 16):
                edge_transition = True
        else:
            if bx <= 16 or bx >= 240 or cx <= 16 or cx >= 240:
                edge_transition = True
            elif xst is not None and (xst.min_val <= 16 or xst.max_val >= 240):
                edge_transition = True
    if y_addr is not None and y_addr < len(baseline_ram) and y_addr < len(candidate_ram):
        by, cy = baseline_ram[y_addr], candidate_ram[y_addr]
        yst = stats_by_addr.get(y_addr)
        if by <= 16 or by >= 224 or cy <= 16 or cy >= 224:
            edge_transition = True
        elif yst is not None and (yst.min_val <= 16 or yst.max_val >= 224):
            edge_transition = True

    reasons: list[str] = []
    prog_hits: list[str] = []
    for d in diffs:
        if d.address in progress_addrs:
            prog_hits.append(f"${d.address:04X}:{d.before}->{d.after}")
    if prog_hits and not likely_bad:
        reasons.append(f"monitored progress variable changed: {', '.join(prog_hits[:4])}")
    for ce in clip_events or ():
        if not likely_bad:
            reasons.append(f"{ce.kind} (f{ce.frame}): {ce.description}")
    has_invariant_jump = any(
        e.kind in ("coord_wrap_or_teleport", "velocity_or_coord_jump", "object_slot_overflow", "velocity_or_coord_outlier")
        for e in events
    )
    if has_invariant_jump and not likely_bad and not (edge_transition or room_changed):
        reasons.append("physics/slot invariant jump survived without death/softlock")
    if coverage.stack_pointer_anomalies and not likely_bad:
        reasons.append(f"non-PPU stack anomaly SP=${coverage.stack_pointer_anomalies[0][1]:02X} on f{coverage.stack_pointer_anomalies[0][0]}")
    if coverage.non_rom_pcs:
        reasons.append(f"non-ROM execution reached: {[f'0x{pc:04X}' for pc in coverage.non_rom_pcs[:4]]}")

    return UnexpectedProgressResult(
        triggered=bool(reasons) and not likely_bad,
        reasons=reasons,
        progress_addrs=prog_hits or [f"${d.address:04X}" for d in const_diffs[:8]],
        likely_death_or_softlock=likely_bad,
    )


@dataclass
class DiscoveryReport:
    tier: str  # "TIER-1 NEW_WR_SKIP", "TIER-2 NEW_TECH_OR_CLIP", "TIER-3 CONTROLLED_ACE", "FILTERED_NOISE"
    title: str
    mechanism_explanation: str
    bank_index: int | None
    pc: str | None
    flaw_kind: str | None
    target_ram: str | None
    net_timesave_frames: int | None
    rta_window: list[int]
    ace_tier: str
    cold_verified: bool
    cold_detail: str
    trigger_inputs: list[str]
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_discovery_report(
    *,
    flaw: StaticFlaw | None,
    candidate_entries: list[str],
    ace_report: AceOracleReport | None,
    wr_report: WrOracleReport | None,
    progress_res: UnexpectedProgressResult | None,
    cold_verified: bool,
    cold_detail: str,
    ram_diffs_sample: list[str] | None = None,
) -> DiscoveryReport:
    """Rank a cold-verified discovery into TIER-1..3, suppress softlocks/noise, and explain the mechanism."""
    is_bad = progress_res.likely_death_or_softlock if progress_res else False
    ace_tier = ace_report.ace_tier if ace_report else "none"
    net_ts = wr_report.net_timesave_frames if (wr_report and wr_report.goal_reached) else None
    rta_win = wr_report.rta_window if wr_report else []

    has_pointer_hijack = bool(
        ace_report is not None
        and any(
            m.get("kind") in ("unbounded_indirect_jmp", "ram_exec_target")
            and (
                bool(m["hijack_verified"])
                if "hijack_verified" in m
                else (
                    bool(m.get("touched_ram"))
                    and isinstance(m.get("target_ram"), str)
                    and int(str(m["target_ram"]), 16) >= 0x0010
                    and not (0x0100 <= int(str(m["target_ram"]), 16) <= 0x02FF)
                )
            )
            for m in ace_report.matched_static_flaws
        )
    )

    if is_bad and ace_tier != "full_ace":
        tier = "FILTERED_NOISE"
        title = "Filtered death/softlock state"
    elif wr_report is not None and wr_report.goal_reached and (net_ts or 0) > 0 and cold_verified:
        tier = "TIER-1 NEW_WR_SKIP"
        title = f"Verified WR Skip (+{net_ts}f, RTA {rta_win})"
    elif (
        ace_tier == "full_ace"
        or (
            ace_report is not None
            and ace_tier == "control_flow_hijack_primitive"
            and has_pointer_hijack
            and len(ace_report.constant_ram_corruptions) >= 2
        )
    ) and cold_verified:
        tier = "TIER-3 CONTROLLED_ACE"
        title = f"Controlled ACE / Hijack ({ace_tier})"
    elif (
        (progress_res is not None and progress_res.triggered)
        or (
            ace_report is not None
            and ace_tier == "control_flow_hijack_primitive"
            and (has_pointer_hijack or bool(ace_report.stack_anomalies))
        )
    ) and cold_verified:
        tier = "TIER-2 NEW_TECH_OR_CLIP"
        detail_hint = progress_res.reasons[0] if (progress_res and progress_res.reasons) else ace_tier
        title = f"Verified Tech / Clip / Sequence Anomaly ({detail_hint})"
    else:
        tier = "FILTERED_NOISE"
        title = "Unconfirmed or cosmetic state change"

    bank_idx = flaw.bank_index if flaw else None
    pc_str = f"0x{flaw.pc:04X}" if flaw else (ace_report.non_rom_pcs[0] if (ace_report and ace_report.non_rom_pcs) else None)
    flaw_kind = flaw.kind if flaw else None
    tram_str = f"0x{flaw.target_ram:04X}" if (flaw and flaw.target_ram is not None) else None
    diffs_txt = ", ".join((ram_diffs_sample or [])[:4]) or "no direct RAM diff sample"
    if flaw is not None:
        mech = (
            f"In bank {flaw.bank_index} at ${flaw.pc:04X} ({flaw.kind}): {flaw.rationale} "
            f"Controller sequence ({len(candidate_entries)}f) produced RAM changes [{diffs_txt}] -> {tier} ({cold_detail})."
        )
    else:
        mech = (
            f"Controller sequence ({len(candidate_entries)}f) triggered {ace_tier} "
            f"with RAM changes [{diffs_txt}] -> {tier} ({cold_detail})."
        )

    return DiscoveryReport(
        tier=tier,
        title=title,
        mechanism_explanation=mech,
        bank_index=bank_idx,
        pc=pc_str,
        flaw_kind=flaw_kind,
        target_ram=tram_str,
        net_timesave_frames=net_ts,
        rta_window=rta_win,
        ace_tier=ace_tier,
        cold_verified=cold_verified,
        cold_detail=cold_detail,
        trigger_inputs=list(candidate_entries),
        evidence={
            "progress": progress_res.to_dict() if progress_res else None,
            "ace": ace_report.to_dict() if ace_report else None,
            "wr": wr_report.to_dict() if wr_report else None,
        },
    )


@dataclass(frozen=True)
class LevelClearDetection:
    """Universal end-of-level / stage-clear / boss-kill oracle report for NES runs."""

    level_clear_detected: bool
    clear_frame: int | None
    reason: str  # "none", "cutscene_oam_lock", "stage_transition_clear", "boss_hp_zero", "baseline_finish"
    ciram_transition_frame: int | None = None
    pad_oam_lock_frames: int = 0
    level_id_before: int | None = None
    level_id_after: int | None = None
    boss_hp_addr: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _visible_oam_positions(oam: bytes) -> tuple[tuple[int, int], ...]:
    return tuple((oam[i * 4], oam[i * 4 + 3]) for i in range(min(64, len(oam) // 4)))


def _probe_pad_oam_responsive(
    h: QuickerNesHandle,
    state_bytes: bytes,
    *,
    x_addr: int | None = None,
    y_addr: int | None = None,
) -> bool:
    """Return True if D-pad / A inputs produce any OAM sprite or player-coord divergence within 10 frames."""
    probes = (
        bytes([0x00] * 10),  # idle
        bytes([0x80] * 10),  # Right
        bytes([0x40] * 10),  # Left
        bytes([0x01] * 10),  # A
    )
    h.load_state(state_bytes)
    h.step_many(probes[0], render=False)
    oam_idle = _visible_oam_positions(h.read_domain("OAM"))
    ram_idle = h.ram_bytes()
    xy_idle = (
        ram_idle[x_addr] if (x_addr is not None and x_addr < len(ram_idle)) else None,
        ram_idle[y_addr] if (y_addr is not None and y_addr < len(ram_idle)) else None,
    )
    for seq in probes[1:]:
        h.load_state(state_bytes)
        h.step_many(seq, render=False)
        oam_p = _visible_oam_positions(h.read_domain("OAM"))
        if oam_p != oam_idle:
            return True
        ram_p = h.ram_bytes()
        xy_p = (
            ram_p[x_addr] if (x_addr is not None and x_addr < len(ram_p)) else None,
            ram_p[y_addr] if (y_addr is not None and y_addr < len(ram_p)) else None,
        )
        if xy_p != xy_idle:
            return True
    return False


def detect_level_clear_from_timeline(
    frames_ram: Sequence[bytes],
    *,
    ciram_diffs: Sequence[int] = (),
    palram_diffs: Sequence[int] = (),
    pad_responsive_by_frame: Sequence[tuple[int, bool]] = (),
    ram_map: NesRamMap | None = None,
    frames_wram: Sequence[bytes] = (),
) -> LevelClearDetection:
    """Detect stage-clear cutscene lock, monotonic level-ID advance, or boss-HP zeroing from captured traces."""
    n = len(frames_ram)
    if n < 24:
        return LevelClearDetection(False, None, "none", detail="trace_too_short")

    x_addr = ram_map.player_x_addr if ram_map is not None else None
    y_addr = ram_map.player_y_addr if ram_map is not None else None
    x_hi = getattr(ram_map, "player_x_hi_addr", None) if ram_map is not None else None
    y_hi = getattr(ram_map, "player_y_hi_addr", None) if ram_map is not None else None
    ctrl_addr = ram_map.controller_addr if ram_map is not None else None
    room_addrs = tuple(ram_map.room_addrs) if ram_map is not None else ()
    excl = {a for a in (x_addr, y_addr, x_hi, y_hi, ctrl_addr) if a is not None}

    # 1. Cutscene / victory lock & stage_transition_clear anchored to CIRAM/PALRAM bursts
    if pad_responsive_by_frame:
        resp_map = dict(pad_responsive_by_frame)
        # Group consecutive non-responsive samples paired with an immediately preceding screen transition
        tr_frames = [
            idx + 1
            for idx, (cd, pd) in enumerate(zip(ciram_diffs, palram_diffs))
            if cd >= 40 or pd >= 8
        ]
        # Cluster transitions within 16f
        clusters: list[tuple[int, int]] = []
        for tf in tr_frames:
            if not clusters or tf - clusters[-1][1] > 16:
                clusters.append((tf, tf))
            else:
                clusters[-1] = (clusters[-1][0], tf)
        for lo, hi in clusters:
            locked = sorted(f for f, r in resp_map.items() if (lo - 2 <= f <= hi + 64) and not r)
            if len(locked) >= 2 and (locked[-1] - locked[0]) >= 20:
                lvl_before: int | None = None
                lvl_after: int | None = None
                revisited_old = False
                if room_addrs:
                    ra = room_addrs[0]
                    pre_i = max(0, lo - 4)
                    post_i = min(n - 1, locked[-1])
                    wr_pre = frames_wram[pre_i] if pre_i < len(frames_wram) else b""
                    wr_post = frames_wram[post_i] if post_i < len(frames_wram) else b""
                    lvl_before = read_nes_address_safe(frames_ram[pre_i], ra, wram=wr_pre)
                    lvl_after = read_nes_address_safe(frames_ram[post_i], ra, wram=wr_post)
                    if lvl_before is not None and post_i < n - 1:
                        for tail_i in range(post_i + 1, n):
                            wr_t = frames_wram[tail_i] if tail_i < len(frames_wram) else b""
                            if read_nes_address_safe(frames_ram[tail_i], ra, wram=wr_t) == lvl_before:
                                revisited_old = True
                                break
                lock_span = locked[-1] - lo
                if lock_span >= 45:
                    return LevelClearDetection(
                        level_clear_detected=True,
                        clear_frame=lo,
                        reason="cutscene_oam_lock",
                        ciram_transition_frame=lo,
                        pad_oam_lock_frames=lock_span,
                        level_id_before=lvl_before,
                        level_id_after=lvl_after,
                        detail=f"sustained screen transition @{lo}f + {lock_span}f pad->OAM control lock",
                    )
                if lvl_before is not None and lvl_after is not None and lvl_after != lvl_before and not revisited_old and lock_span >= 24:
                    return LevelClearDetection(
                        level_clear_detected=True,
                        clear_frame=lo,
                        reason="stage_transition_clear",
                        ciram_transition_frame=lo,
                        pad_oam_lock_frames=lock_span,
                        level_id_before=lvl_before,
                        level_id_after=lvl_after,
                        detail=f"stage clear @{lo}f: room/level {lvl_before}->{lvl_after} + {lock_span}f fanfare lock",
                    )

    # 2. Universal boss_hp / target-entity HP zeroing (plateau >=2 -> >=2 spaced decrements -> 0 sustained >=30f)
    if len(frames_ram[0]) >= 0x100:
        end_ram_check = frames_ram[-1]
        best_hp: tuple[int, int, int, int] | None = None  # (score, addr, z_frame, init_hp)
        scan_lim = min(len(frames_ram[0]), 0x0800)
        for addr in range(scan_lim):
            if addr in excl or 0x0100 <= addr <= 0x02FF or addr in room_addrs:
                continue
            vals = [f[addr] for f in frames_ram]
            init_v = vals[0]
            if not (2 <= init_v <= 100) or end_ram_check[addr] != 0:
                continue
            # Initial plateau >= 12 frames at init_v
            if not all(v == init_v for v in vals[: min(12, n)]):
                continue
            # Monotonic non-increasing to first zero frame, then strictly 0 for >= 30 frames
            z_idx = next((i for i in range(n) if vals[i] == 0), None)
            if z_idx is None or z_idx < 15 or (n - z_idx) < 30:
                continue
            if not all(v == 0 for v in vals[z_idx:]):
                continue
            if any(vals[i] > vals[i - 1] for i in range(1, z_idx + 1)):
                continue
            dec_frames = [i for i in range(1, z_idx + 1) if vals[i] < vals[i - 1]]
            if len(dec_frames) < 2:
                continue
            # Reject 1-frame-per-tick countdown timers: require median hit spacing >= 4f
            gaps = [dec_frames[k] - dec_frames[k - 1] for k in range(1, len(dec_frames))]
            if min(gaps) < 3:
                continue
            near_scene = any(
                abs(z_idx - (idx + 1)) <= 30 and (cd >= 24 or pd >= 6)
                for idx, (cd, pd) in enumerate(zip(ciram_diffs, palram_diffs))
            )
            near_lock = any(abs(z_idx - f) <= 30 and not r for f, r in pad_responsive_by_frame)
            if near_scene or near_lock or len(dec_frames) >= 3:
                score = len(dec_frames) * 10 + (15 if near_scene else 0) + (15 if near_lock else 0)
                if best_hp is None or score > best_hp[0]:
                    best_hp = (score, addr, z_idx, init_v)
        if best_hp is not None:
            _, hp_addr, zf, hp0 = best_hp
            return LevelClearDetection(
                level_clear_detected=True,
                clear_frame=zf,
                reason="boss_hp_zero",
                level_id_before=hp0,
                level_id_after=0,
                boss_hp_addr=f"0x{hp_addr:04X}",
                detail=f"target HP 0x{hp_addr:04X} depleted {hp0}->0 @{zf}f and stayed 0 for {n - zf}f",
            )

    return LevelClearDetection(False, None, "none", detail="no_level_clear_signature")


def detect_level_clear(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    movie_entries: Sequence[str],
    *,
    ram_map: NesRamMap | None = None,
) -> LevelClearDetection:
    """Run fast native pass + pad->OAM responsiveness probes around screen transitions to detect level clear."""
    seq = [l for l in movie_entries if l.startswith("|")]
    if len(seq) < 24 or not quickernes_native_available():
        return LevelClearDetection(False, None, "none", detail="too_short_or_native_unavailable")

    rom_bytes = adapter.game.read_bytes()
    base_prefix = [l for l in checkpoint.movie_prefix if l.startswith("|")]
    rams: list[bytes] = []
    wrams: list[bytes] = []
    c_diffs: list[int] = []
    p_diffs: list[int] = []
    cand_clusters: list[int] = []

    with QuickerNesHandle(rom_bytes) as h:
        if checkpoint.native_state is not None:
            h.load_state(checkpoint.native_state)
        else:
            h.step_many(base_prefix, render=False)
        st_start = h.save_state()
        x_addr = ram_map.player_x_addr if ram_map is not None else None
        y_addr = ram_map.player_y_addr if ram_map is not None else None
        start_resp = _probe_pad_oam_responsive(h, st_start, x_addr=x_addr, y_addr=y_addr)

        h.load_state(st_start)
        rams.append(h.ram_bytes())
        wr0 = h.read_domain("WRAM")
        has_wram = bool(ram_map and any(a >= 0x6000 for a in ram_map.room_addrs) and wr0)
        if has_wram:
            wrams.append(wr0)
        prev_c = h.read_domain("CIRAM (nametables)")
        prev_p = h.read_domain("PALRAM")

        # Keep rolling checkpoints every 16 frames + exact frames after transition triggers
        saved_states: dict[int, bytes] = {0: st_start}
        need_probe_frames: set[int] = set()
        for f_idx, pb in enumerate(entries_to_pad_bytes(seq), start=1):
            h.step(pb, render=False)
            rams.append(h.ram_bytes())
            if has_wram:
                wrams.append(h.read_domain("WRAM"))
            cur_c = h.read_domain("CIRAM (nametables)")
            cur_p = h.read_domain("PALRAM")
            cd = hud_masked_ciram_diff(prev_c, cur_c)
            pd = sum(1 for a, b in zip(prev_p, cur_p) if a != b) if len(cur_p) == len(prev_p) else 0
            c_diffs.append(cd)
            p_diffs.append(pd)
            if cd >= 40 or pd >= 8:
                cand_clusters.append(f_idx)
                for off in (12, 24, 36, 48, 56):
                    need_probe_frames.add(f_idx + off)
            if f_idx in need_probe_frames or f_idx % 24 == 0:
                saved_states[f_idx] = h.save_state()
            prev_c = cur_c
            prev_p = cur_p

        pad_resp_samples: list[tuple[int, bool]] = [(0, start_resp)]
        if start_resp and need_probe_frames:
            init_ram = rams[0]
            for pf in sorted(need_probe_frames):
                if pf in saved_states and pf < len(rams):
                    # Check not trivially reverted back to initial gameplay state (death/full-reset)
                    if rams[pf] == init_ram:
                        continue
                    is_resp = _probe_pad_oam_responsive(h, saved_states[pf], x_addr=x_addr, y_addr=y_addr)
                    pad_resp_samples.append((pf, is_resp))

    return detect_level_clear_from_timeline(
        rams,
        ciram_diffs=c_diffs,
        palram_diffs=p_diffs,
        pad_responsive_by_frame=pad_resp_samples if start_resp else (),
        ram_map=ram_map,
        frames_wram=wrams,
    )
