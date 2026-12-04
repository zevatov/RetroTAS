"""RAM diffing, automatic variable classification, and object-table stride detection."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
import struct
from typing import TYPE_CHECKING, Any

from retrotas.adapters.base import ByteDiff, ProbeWatch

if TYPE_CHECKING:
    from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter


@dataclass(frozen=True)
class RamAddressStats:
    address: int
    initial: int
    final: int
    min_val: int
    max_val: int
    changes: int
    max_abs_delta: int
    monotonic_nondecreasing: bool
    role: str  # "constant", "counter", "dynamic", "volatile"


@dataclass
class RamProfile:
    size: int
    frames_sampled: int
    stats: list[RamAddressStats]
    constant_addresses: list[int]
    counter_addresses: list[int]
    dynamic_addresses: list[int]
    object_table_strides: list[tuple[int, int, int]] = field(default_factory=list)  # (stride, base_addr, count)

    def suggest_watches(self, limit: int = 32, *, extra_addresses: list[int] | None = None) -> list[ProbeWatch]:
        """Select up to `limit` high-signal RAM watches (dynamic vars + counters + canary zero-page/stack)."""
        selected: list[int] = []
        seen: set[int] = set()

        def add(addr: int) -> None:
            phys = (addr & 0x07FF) if (0 <= addr < 0x2000) else addr
            if 0 <= phys < self.size and phys not in seen and len(selected) < limit:
                seen.add(phys)
                selected.append(phys)

        for addr in extra_addresses or []:
            add(addr)
        # Prioritize dynamic gameplay variables (highest variance, not just monotonic frame ticks).
        dyn = sorted(
            (s for s in self.stats if s.role == "dynamic"),
            key=lambda s: (s.changes, s.max_val - s.min_val),
            reverse=True,
        )
        for s in dyn[: max(8, limit // 2)]:
            add(s.address)
        for s in self.stats:
            if s.role == "counter":
                add(s.address)
        # Add canary constant zero-page / RAM bytes to catch unexpected OOB writes.
        zp_const = [a for a in self.constant_addresses if a < 0x100]
        ram_const = [a for a in self.constant_addresses if a >= 0x200]
        for group in (zp_const, ram_const):
            if group and len(selected) < limit:
                step = max(1, len(group) // 4)
                for a in group[::step][:4]:
                    add(a)
        for s in dyn:
            add(s.address)
        return [
            ProbeWatch(name=f"ram_{addr:04x}", domain="RAM", address=addr, width=1, signed=False)
            for addr in selected
        ]

    def summary_dict(self) -> dict[str, object]:
        return {
            "size": self.size,
            "frames_sampled": self.frames_sampled,
            "constant_count": len(self.constant_addresses),
            "counter_count": len(self.counter_addresses),
            "dynamic_count": len(self.dynamic_addresses),
            "dynamic_addresses": [
                {
                    "addr": f"0x{s.address:04X}",
                    "min": s.min_val,
                    "max": s.max_val,
                    "changes": s.changes,
                    "max_abs_delta": s.max_abs_delta,
                }
                for s in self.stats
                if s.role == "dynamic"
            ][:40],
            "object_table_strides": [
                {"stride": stride, "base": f"0x{base:04X}", "members": cnt}
                for stride, base, cnt in self.object_table_strides
            ],
        }


def diff_bytes(before: bytes, after: bytes) -> list[ByteDiff]:
    if len(before) != len(after):
        raise ValueError(f"RAM buffer size mismatch: {len(before)} vs {len(after)}")
    return [
        ByteDiff(address=i, before=b, after=a)
        for i, (b, a) in enumerate(zip(before, after, strict=True))
        if b != a
    ]


def _detect_strides(dynamic_addrs: list[int]) -> list[tuple[int, int, int]]:
    if len(dynamic_addrs) < 4:
        return []
    addrs = sorted(dynamic_addrs)
    diffs = Counter(b - a for a, b in zip(addrs, addrs[1:]) if 1 < (b - a) <= 32)
    out: list[tuple[int, int, int]] = []
    for stride, count in diffs.most_common(4):
        if count < 2:
            continue
        # Find earliest base belonging to a chain with this stride.
        addr_set = set(addrs)
        best_base = addrs[0]
        best_len = 0
        for start in addrs:
            cur = start
            run = 1
            while (cur + stride) in addr_set:
                cur += stride
                run += 1
            if run > best_len:
                best_len = run
                best_base = start
        if best_len >= 3:
            out.append((stride, best_base, best_len))
    return out


def profile_ram_timeline(frames_ram: list[bytes]) -> RamProfile:
    """Analyze a sequence of RAM snapshots from normal gameplay."""
    if not frames_ram:
        raise ValueError("frames_ram must not be empty")
    size = len(frames_ram[0])
    stats: list[RamAddressStats] = []
    constant_addrs: list[int] = []
    counter_addrs: list[int] = []
    dynamic_addrs: list[int] = []

    for addr in range(size):
        # Skip 6502 hardware stack page 0x0100..0x01FF unless constant,
        # or still track stats accurately so stack corruption is visible.
        vals = [buf[addr] for buf in frames_ram]
        initial, final = vals[0], vals[-1]
        min_v, max_v = min(vals), max(vals)
        deltas = [b - a for a, b in zip(vals, vals[1:])]
        changes = sum(1 for d in deltas if d != 0)
        max_abs = max((abs(d) for d in deltas), default=0)
        mono = all(d >= 0 for d in deltas) and changes > 0

        if changes == 0:
            role = "constant"
            constant_addrs.append(addr)
        elif mono and all(d in (0, 1) for d in deltas):
            role = "counter"
            counter_addrs.append(addr)
        else:
            role = "dynamic"
            dynamic_addrs.append(addr)

        stats.append(
            RamAddressStats(
                address=addr,
                initial=initial,
                final=final,
                min_val=min_v,
                max_val=max_v,
                changes=changes,
                max_abs_delta=max_abs,
                monotonic_nondecreasing=mono,
                role=role,
            )
        )

    # Exclude 6502 hardware stack ($0100..$01FF), NES OAM shadow DMA ($0200..$02FF),
    # and C/BSS object/audio pools ($0300..$07FF) from automatic stride inference.
    strides = _detect_strides([a for a in dynamic_addrs if not 0x0100 <= a <= 0x07FF])
    return RamProfile(
        size=size,
        frames_sampled=len(frames_ram),
        stats=stats,
        constant_addresses=constant_addrs,
        counter_addresses=counter_addrs,
        dynamic_addresses=dynamic_addrs,
        object_table_strides=strides,
    )


def pack_u32_watches(
    profile: RamProfile,
    *,
    extra_addresses: list[int] | None = None,
    max_words: int = 32,
) -> tuple[list[ProbeWatch], list[tuple[str, int, tuple[int, ...]]]]:
    """Pack up to 32 aligned 4-byte u32 watches covering 128 RAM addresses in 1 Chimera RPC."""
    priority: list[int] = list(extra_addresses or [])
    dyn = sorted(
        (s.address for s in profile.stats if s.role == "dynamic" and not 0x0100 <= s.address <= 0x01FF),
        key=lambda a: (0 if a < 0x100 else 1, a),
    )
    priority.extend(dyn)
    for stride, base, members in profile.object_table_strides:
        for idx in range(members + 1):
            priority.append(base + idx * stride)
    for s in profile.stats:
        if s.role == "counter":
            priority.append(s.address)
    # Include canary Zero-Page / high RAM constant words so OOB writes anywhere light up immediately.
    for a in profile.constant_addresses:
        if a < 0x100 or a >= 0x200:
            priority.append(a)

    chosen_blocks: list[int] = []
    seen_blocks: set[int] = set()
    for raw_addr in priority:
        addr = (raw_addr & 0x07FF) if (0 <= raw_addr < 0x2000) else raw_addr
        if not 0 <= addr < profile.size:
            continue
        blk = addr & ~0x3
        if blk + 4 > profile.size or blk in seen_blocks:
            continue
        seen_blocks.add(blk)
        chosen_blocks.append(blk)
        if len(chosen_blocks) >= max_words:
            break

    watches: list[ProbeWatch] = []
    decode_plan: list[tuple[str, int, tuple[int, ...]]] = []
    for blk in chosen_blocks:
        wname = f"blk_{blk:04x}"
        watches.append(ProbeWatch(name=wname, domain="RAM", address=blk, width=4, signed=False))
        decode_plan.append((wname, blk, (blk, blk + 1, blk + 2, blk + 3)))
    return watches, decode_plan


def unpack_u32_watches(
    raw_values: dict[str, int],
    decode_plan: list[tuple[str, int, tuple[int, ...]]],
) -> dict[str, int]:
    """Unpack a packed u32 watch dict back into individual ram_XXXX byte entries."""
    out: dict[str, int] = {}
    for wname, _blk, addrs in decode_plan:
        if wname not in raw_values:
            continue
        val = raw_values[wname] & 0xFFFFFFFF
        out[f"ram_{addrs[0]:04x}"] = val & 0xFF
        out[f"ram_{addrs[1]:04x}"] = (val >> 8) & 0xFF
        out[f"ram_{addrs[2]:04x}"] = (val >> 16) & 0xFF
        out[f"ram_{addrs[3]:04x}"] = (val >> 24) & 0xFF
    return out


def _signed_byte_delta(a: int, b: int) -> int:
    d = (b - a) & 0xFF
    return d - 256 if d >= 128 else d


def _wrapped_byte_dist(a: int, b: int) -> int:
    d = abs(a - b)
    return min(d, 256 - d)


@dataclass(frozen=True)
class NesRamMap:
    """Automatically discovered NES game-state RAM addresses and physics baselines."""

    controller_addr: int | None
    player_oam_slot: int | None
    player_x_addr: int | None
    player_y_addr: int | None
    x_vel_addr: int | None
    y_vel_addr: int | None
    room_addrs: tuple[int, ...]
    normal_max_dx: int
    normal_max_dy: int
    player_x_hi_addr: int | None = None
    player_y_hi_addr: int | None = None
    x_subpixel_addr: int | None = None
    y_subpixel_addr: int | None = None
    ppu_stack_pcs: tuple[int, ...] = ()
    x_candidates: tuple[int, ...] = ()
    y_candidates: tuple[int, ...] = ()
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        raw = asdict(self)
        raw["controller_hex"] = f"0x{self.controller_addr:04X}" if self.controller_addr is not None else None
        raw["player_x_hex"] = f"0x{self.player_x_addr:04X}" if self.player_x_addr is not None else None
        raw["player_x_hi_hex"] = f"0x{self.player_x_hi_addr:04X}" if self.player_x_hi_addr is not None else None
        raw["player_y_hex"] = f"0x{self.player_y_addr:04X}" if self.player_y_addr is not None else None
        raw["player_y_hi_hex"] = f"0x{self.player_y_hi_addr:04X}" if self.player_y_hi_addr is not None else None
        raw["x_subpixel_hex"] = f"0x{self.x_subpixel_addr:04X}" if self.x_subpixel_addr is not None else None
        raw["y_subpixel_hex"] = f"0x{self.y_subpixel_addr:04X}" if self.y_subpixel_addr is not None else None
        raw["room_addrs_hex"] = [f"0x{a:04X}" for a in self.room_addrs]
        raw["ppu_stack_pcs_count"] = len(self.ppu_stack_pcs)
        return raw


@dataclass(frozen=True)
class RoomSegment:
    """A contiguous gameplay room/screen slice inside a NES movie timeline."""

    segment_index: int
    room_tuple: tuple[int, ...]
    next_room_tuple: tuple[int, ...] | None
    start_frame: int  # relative to movie timeline start
    exit_frame: int  # frame where room changes to next_room_tuple (or len-1)
    duration_frames: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def segment_nes_movie_rooms(
    frames_ram: list[bytes],
    room_addrs: tuple[int, ...],
    *,
    offset_frame: int = 0,
    min_duration: int = 12,
) -> list[RoomSegment]:
    """Slice a full RAM timeline into distinct room/screen segments using `room_addrs`."""
    if not frames_ram or not room_addrs:
        return []
    raw_runs: list[tuple[tuple[int, ...], int, int]] = []
    cur_room = tuple(frames_ram[0][a] for a in room_addrs)
    run_start = 0
    for idx in range(1, len(frames_ram)):
        rt = tuple(frames_ram[idx][a] for a in room_addrs)
        if rt != cur_room:
            raw_runs.append((cur_room, run_start, idx))
            cur_room = rt
            run_start = idx
    raw_runs.append((cur_room, run_start, len(frames_ram) - 1))

    # Merge micro-glitches (< min_duration frames) into adjacent segments unless they are real exits.
    filtered = [r for r in raw_runs if (r[2] - r[1]) >= min_duration]
    if not filtered:
        filtered = raw_runs
    segments: list[RoomSegment] = []
    for i, (rt, st, ex) in enumerate(filtered):
        next_rt = filtered[i + 1][0] if i + 1 < len(filtered) else None
        segments.append(
            RoomSegment(
                segment_index=i,
                room_tuple=rt,
                next_room_tuple=next_rt,
                start_frame=offset_frame + st,
                exit_frame=offset_frame + ex,
                duration_frames=max(1, ex - st),
            )
        )
    return segments


@dataclass(frozen=True)
class WaypointSegment:
    """Spatial / scene progress slice for scrolling or single-room NES trajectories."""

    segment_index: int
    start_frame: int
    exit_frame: int
    duration_frames: int
    target_kind: str  # "scene_transition" | "x_progress" | "y_progress"
    start_x: int
    start_y: int
    target_x: int
    target_y: int
    target_span: int
    direction: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def segment_nes_movie_waypoints(
    frames_ram: list[bytes],
    ram_map: NesRamMap,
    *,
    scene_transitions: set[int] | None = None,
    offset_frame: int = 0,
    min_duration: int = 16,
    step_px: int = 96,
    min_progress_px: int = 32,
) -> list[WaypointSegment]:
    """Slice a continuous/scrolling NES trajectory into spatial or scene-transition milestones."""
    n = len(frames_ram)
    if n < max(2, min_duration):
        return []
    x_addr = ram_map.player_x_addr
    x_hi_addr = ram_map.player_x_hi_addr
    y_addr = ram_map.player_y_addr
    if x_addr is None and y_addr is None and not scene_transitions:
        return []

    def _wx_at(idx: int) -> int:
        buf = frames_ram[idx]
        if x_addr is None or not (0 <= x_addr < len(buf)):
            return 0
        lo = int(buf[x_addr])
        hi = int(buf[x_hi_addr]) if (x_hi_addr is not None and 0 <= x_hi_addr < len(buf)) else 0
        return (hi << 8) | lo

    def _py_at(idx: int) -> int:
        buf = frames_ram[idx]
        if y_addr is None or not (0 <= y_addr < len(buf)):
            return 0
        return int(buf[y_addr])

    def _step_dx(a: int, b: int) -> int:
        if x_hi_addr is not None:
            return b - a
        return ((b - a + 128) & 0xFF) - 128

    trans_set = {f for f in (scene_transitions or ()) if min_duration <= f < n}
    cuts: list[tuple[int, str, int, int, int, int, int]] = []
    seg_start = 0
    sx, sy = _wx_at(0), _py_at(0)
    cum_dx = 0
    prev_wx = sx
    best_span = 0
    for idx in range(1, n):
        cur_wx = _wx_at(idx)
        cur_py = _py_at(idx)
        cum_dx += _step_dx(prev_wx, cur_wx)
        prev_wx = cur_wx
        dy = cur_py - sy
        span = abs(cum_dx) if x_addr is not None else abs(dy)
        best_span = max(best_span, span)
        elapsed = idx - seg_start
        if elapsed < min_duration:
            continue
        is_scene = idx in trans_set
        is_x_milestone = x_addr is not None and abs(cum_dx) >= step_px
        is_y_milestone = x_addr is None and y_addr is not None and abs(dy) >= max(48, step_px // 2)
        if is_scene or is_x_milestone or is_y_milestone:
            kind = "scene_transition" if is_scene else ("x_progress" if is_x_milestone else "y_progress")
            if span >= min_progress_px or is_scene:
                cuts.append((seg_start, kind, sx, sy, cur_wx, cur_py, max(min_progress_px, span)))
                seg_start = idx
                sx, sy = cur_wx, cur_py
                cum_dx = 0
                best_span = 0

    if n - 1 - seg_start >= min_duration and best_span >= min_progress_px:
        # Find frame achieving peak progress inside tail
        ex_idx = n - 1
        cum_tail = 0
        best_idx = seg_start
        best_v = 0
        pw = _wx_at(seg_start)
        y0 = _py_at(seg_start)
        for k in range(seg_start + 1, n):
            cw = _wx_at(k)
            cum_tail += _step_dx(pw, cw)
            pw = cw
            v = abs(cum_tail) if x_addr is not None else abs(_py_at(k) - y0)
            if v > best_v:
                best_v = v
                best_idx = k
        if best_idx - seg_start >= min_duration and best_v >= min_progress_px:
            kind = "x_progress" if x_addr is not None else "y_progress"
            cuts.append((seg_start, kind, sx, sy, _wx_at(best_idx), _py_at(best_idx), best_v))
            ex_idx = best_idx

    segments: list[WaypointSegment] = []
    for i, (st, kind, x0, y0, tx, ty, tspan) in enumerate(cuts):
        ex = cuts[i + 1][0] if i + 1 < len(cuts) else (
            n - 1 if i < len(cuts) - 1 else min(n - 1, st + max(min_duration, n - 1 - st))
        )
        # Estimate true arrival frame inside slice
        arr = st + 1
        cum_s = 0
        pw = _wx_at(st)
        for k in range(st + 1, n):
            cw = _wx_at(k)
            cum_s += _step_dx(pw, cw)
            pw = cw
            v = abs(cum_s) if x_addr is not None else abs(_py_at(k) - y0)
            if v >= tspan:
                arr = k
                break
        if arr - st < 6:
            arr = ex
        dir_val = 1
        if x_addr is not None and kind != "y_progress":
            dir_val = 1 if (cum_s >= 0) else -1
        elif y_addr is not None:
            dir_val = 1 if (_py_at(min(arr, n - 1)) >= y0) else -1
        segments.append(
            WaypointSegment(
                segment_index=i,
                start_frame=offset_frame + st,
                exit_frame=offset_frame + arr,
                duration_frames=max(1, arr - st),
                target_kind=kind,
                start_x=x0,
                start_y=y0,
                target_x=tx,
                target_y=ty,
                target_span=tspan,
                direction=dir_val,
            )
        )
    return segments


def _infer_hi_addr(
    frames_ram: list[bytes],
    lo_addr: int,
    *,
    exclude: set[int],
) -> int | None:
    """Detect the 16-bit high-byte / screen-page coordinate across $0000-$07FF incremented on 8-bit wrap (255->0)."""
    if len(frames_ram) < 8 or lo_addr >= len(frames_ram[0]):
        return None
    carry_up: list[int] = []
    carry_dn: list[int] = []
    for i in range(1, len(frames_ram)):
        x0, x1 = frames_ram[i - 1][lo_addr], frames_ram[i][lo_addr]
        if x0 >= 192 and x1 <= 64:
            carry_up.append(i)
        elif x0 <= 64 and x1 >= 192:
            carry_dn.append(i)
    if not carry_up and not carry_dn:
        return None
    ram_limit = min(0x0800, len(frames_ram[0]))
    best: tuple[float, int] = (0.0, -1)
    for addr in range(ram_limit):
        if addr in exclude or addr == lo_addr or 0x0100 <= addr <= 0x02FF:
            continue
        hits = sum(1 for i in carry_up if frames_ram[i][addr] == ((frames_ram[i - 1][addr] + 1) & 0xFF))
        hits += sum(1 for i in carry_dn if frames_ram[i][addr] == ((frames_ram[i - 1][addr] - 1) & 0xFF))
        if hits <= 0:
            continue
        total_changes = sum(1 for i in range(1, len(frames_ram)) if frames_ram[i][addr] != frames_ram[i - 1][addr])
        if total_changes <= len(carry_up) + len(carry_dn) + 2:
            zp_bonus = 4.0 if addr < 0x100 else 0.0
            adj_bonus = 6.0 if abs(addr - lo_addr) == 1 else (3.0 if abs(addr - lo_addr) <= 4 else 0.0)
            score = float(hits * 12 - total_changes * 2) + zp_bonus + adj_bonus
            if score > best[0]:
                best = (score, addr)
    return best[1] if best[1] >= 0 else None


def _infer_x_hi_addr(
    frames_ram: list[bytes],
    x_lo_addr: int,
    *,
    exclude: set[int],
) -> int | None:
    """Detect the high-byte / screen-page coordinate incremented on 8-bit X wraparound (255->0)."""
    return _infer_hi_addr(frames_ram, x_lo_addr, exclude=exclude)


def _infer_subpixel_addr(
    frames_ram: list[bytes],
    pixel_addr: int,
    *,
    exclude: set[int],
) -> int | None:
    """Identify an 8-bit fractional subpixel byte paired with `pixel_addr` across $0000-$07FF."""
    n = len(frames_ram)
    if n < 16 or pixel_addr >= len(frames_ram[0]):
        return None
    moving_frames = [i for i in range(1, n) if frames_ram[i][pixel_addr] != frames_ram[i - 1][pixel_addr]]
    still_frames = [i for i in range(1, n) if frames_ram[i][pixel_addr] == frames_ram[i - 1][pixel_addr]]
    if len(moving_frames) < 6:
        return None
    ram_limit = min(0x0800, len(frames_ram[0]))
    best: tuple[float, int] = (0.0, -1)
    for addr in range(ram_limit):
        if addr in exclude or addr == pixel_addr or 0x0100 <= addr <= 0x02FF:
            continue
        if abs(addr - pixel_addr) > 16 and addr >= 0x100:
            continue
        vals = [buf[addr] for buf in frames_ram]
        span = max(vals) - min(vals)
        if span < 96 or len(set(vals)) < 6:
            continue
        mov_changes = sum(1 for i in moving_frames if vals[i] != vals[i - 1])
        mov_ratio = mov_changes / max(1, len(moving_frames))
        if mov_ratio < 0.45:
            continue
        wraps = sum(1 for i in moving_frames if abs(vals[i] - vals[i - 1]) >= 64)
        if wraps < 2:
            continue
        still_changes = sum(1 for i in still_frames if vals[i] != vals[i - 1])
        still_ratio = still_changes / max(1, len(still_frames)) if len(still_frames) >= 3 else 0.0
        if still_ratio > 0.35:
            continue
        adj_bonus = 28.0 if abs(addr - pixel_addr) == 1 else (16.0 if abs(addr - pixel_addr) <= 3 else 0.0)
        zp_bonus = 10.0 if addr < 0x100 else 0.0
        score = mov_ratio * 30.0 + min(wraps, 16) * 2.5 - still_ratio * 25.0 + adj_bonus + zp_bonus
        if score > best[0] and score >= 28.0:
            best = (score, addr)
    return best[1] if best[1] >= 0 else None


@dataclass(frozen=True)
class IntroReachResult:
    """Outcome of autonomous NES intro / title / cutscene navigation."""

    frame: int
    movie_lines: list[str]
    used_fallback: bool
    tier: int
    pattern_name: str
    scene_transitions: tuple[int, ...] = ()


def auto_reach_gameplay_with_status(
    adapter: ChimeraAdapter,
    *,
    max_intro_frames: int = 1500,
    step_frames: int = 24,
) -> IntroReachResult:
    """Autonomously navigate short or long NES intros (>360f up to 1200-1800f) via CIRAM/PALRAM scene-change detection."""
    import struct
    from retrotas.adapters.chimera_client import decode_oam

    header = "LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"
    eff_max = max(2, min(max_intro_frames, 3500))
    short_cap = min(eff_max, 360)

    stage_a_patterns: list[tuple[str, list[str]]] = [
        ("immediate", []),
        ("idle_only", ["|........|"] * short_cap),
        ("single_start", [("|...S....|" if i in (16, 17, 112, 113) else "|........|") for i in range(short_cap)]),
        (
            "periodic_start_a",
            [
                ("|...S....|" if (i % 48) in (12, 13) else ("|A.......|" if (i % 48) in (28, 29) else "|........|"))
                for i in range(min(eff_max, 480))
            ],
        ),
        (
            "start_then_a",
            [
                (
                    "|...S....|"
                    if i in (16, 17, 112, 113)
                    else ("|A.......|" if (i >= 44 and (i - 44) % 32 in (0, 1)) else "|........|")
                )
                for i in range(min(eff_max, 480))
            ],
        ),
        (
            "delayed_start",
            [("|...S....|" if i in (48, 49, 96, 97, 160, 161, 224, 225, 288, 289) else "|........|") for i in range(short_cap)],
        ),
    ]
    stage_b_patterns: list[tuple[str, list[str]]] = []
    if eff_max > 360:
        stage_b_patterns.extend(
            [
                (
                    "adaptive_dwell_burst_a",
                    [
                        (
                            "|........|"
                            if i < 120
                            else (
                                "|...S....|"
                                if (i <= 620 and (i - 120) % 120 in (0, 1, 2))
                                else ("|A.......|" if (i > 620 and (i % 60) in (0, 1, 2)) else "|........|")
                            )
                        )
                        for i in range(eff_max)
                    ],
                ),
                (
                    "adaptive_dwell_start_a",
                    [
                        (
                            "|........|"
                            if i < 96
                            else (
                                "|...S....|"
                                if ((i - 96) % 160) in (0, 1, 2, 3)
                                else ("|A.......|" if ((i - 96) % 160) in (80, 81, 82) else "|........|")
                            )
                        )
                        for i in range(eff_max)
                    ],
                ),
                (
                    "adaptive_start_a_b",
                    [
                        (
                            "|...S....|"
                            if (i % 96) in (12, 13, 14, 15)
                            else (
                                "|A.......|"
                                if (i % 96) in (44, 45, 46, 47)
                                else ("|.B......|" if (i % 96) in (76, 77, 78, 79) else "|........|")
                            )
                        )
                        for i in range(eff_max)
                    ],
                ),
                (
                    "adaptive_start_hold",
                    [
                        (
                            "|...S....|"
                            if (i % 64) in (16, 17, 18, 19)
                            else ("|A.......|" if (i % 64) in (44, 45, 46, 47) else "|........|")
                        )
                        for i in range(eff_max)
                    ],
                ),
                (
                    "adaptive_cursor_confirm",
                    [
                        (
                            "|.....D..|"
                            if (i % 120) in (12, 13, 14)
                            else (
                                "|A.......|"
                                if (i % 120) in (36, 37, 38)
                                else (
                                    "|...S....|"
                                    if (i % 120) in (68, 69, 70)
                                    else ("|.B......|" if (i % 120) in (96, 97, 98) else "|........|")
                                )
                            )
                        )
                        for i in range(eff_max)
                    ],
                ),
            ]
        )

    # Prepend 2 neutral release frames before holding directional/action buttons so edge-triggered jumps fire.
    probe_r = ["|........|", "|........|"] + ["|.......R|"] * 14
    probe_l = ["|........|", "|........|"] + ["|......L.|"] * 14
    probe_i = ["|........|"] * 16
    probe_a = ["|........|", "|........|"] + ["|A.......|"] * 14
    probe_u = ["|........|", "|........|"] + ["|....U...|"] * 14
    probe_d = ["|........|", "|........|"] + ["|.....D..|"] * 14

    oam_watches_lo = [ProbeWatch(f"o{s}", "OAM", s * 4, 4, signed=False) for s in range(32)]
    oam_watches_hi = [ProbeWatch(f"o{s}", "OAM", s * 4, 4, signed=False) for s in range(32, 64)]
    zp_watches = [ProbeWatch(f"z{a}", "RAM", a, 4, signed=False) for a in range(0, 128, 4)]
    zp_watches_hi = [ProbeWatch(f"z{a}", "RAM", a, 4, signed=False) for a in range(128, 256, 4)]
    scene_watches = (
        [ProbeWatch(f"c{i}", "CIRAM (nametables)", i * 60, 4, signed=False) for i in range(16)]
        + [ProbeWatch(f"c{16 + i}", "CIRAM (nametables)", 1024 + i * 120, 4, signed=False) for i in range(8)]
        + [ProbeWatch(f"p{i}", "PALRAM", i * 4, 4, signed=False) for i in range(8)]
    )

    ck_zero = adapter.create_checkpoint([header] + ["|........|"] * 16, 0, diskless=True)
    all_transitions: list[int] = []
    from retrotas.adapters.quickernes_native import (
        QuickerNesHandle as _QHandle,
        entries_to_pad_bytes as _to_pads,
        quickernes_native_available as _qn_avail,
    )

    h_probe: _QHandle | None = _QHandle(adapter.game.read_bytes()) if _qn_avail() else None
    try:
        base_state0 = h_probe.save_state() if h_probe is not None else b""
        state_cache: dict[bytes, bytes] = {b"": base_state0}
        state_order: list[bytes] = []
        snap_cache: dict[bytes, tuple[bytes, bytes]] = {}
        snap_order: list[bytes] = []

        def _exec_cached(seq: list[str]) -> tuple[bytes, bytes]:
            assert h_probe is not None
            pb = _to_pads(seq)
            hit = snap_cache.get(pb)
            if hit is not None:
                return hit
            if pb in state_cache:
                h_probe.load_state(state_cache[pb])
                res_pair = (h_probe.ram_bytes(), h_probe.read_domain("OAM"))
            else:
                best_pfx = b""
                for cand_pfx in state_cache:
                    if len(cand_pfx) > len(best_pfx) and pb.startswith(cand_pfx):
                        best_pfx = cand_pfx
                h_probe.load_state(state_cache[best_pfx])
                rem = pb[len(best_pfx) :]
                if rem:
                    h_probe.step_many(rem, render=False)
                is_probe_tail = any(len(pb) > k and pb[:-k] in state_cache for k in (12, 16, 24, 32))
                if not is_probe_tail and len(pb) > 0:
                    state_cache[pb] = h_probe.save_state()
                    state_order.append(pb)
                    if len(state_order) > 80:
                        ev = state_order.pop(0)
                        if ev != b"":
                            state_cache.pop(ev, None)
                res_pair = (h_probe.ram_bytes(), h_probe.read_domain("OAM"))
            snap_cache[pb] = res_pair
            snap_order.append(pb)
            if len(snap_order) > 192:
                snap_cache.pop(snap_order.pop(0), None)
            return res_pair

        with adapter.open_client(ck_zero, frames=0, allow_changes=True) as client:

            def _read_oam(seq: list[str]) -> dict[int, dict[str, Any]]:
                if h_probe is not None:
                    _, raw_oam = _exec_cached(seq)
                    return {int(s["slot"]): s for s in decode_oam(raw_oam, only_visible=True)}
                if not seq:
                    raw_oam = client.read_memory("OAM", 0, 256)
                else:
                    buf = bytearray(256)
                    for ws in (oam_watches_lo, oam_watches_hi):
                        res = client.try_input(seq, ws, each_frame=False)
                        for item in res.get("values", []):
                            if "value" in item:
                                sl = int(item["name"][1:])
                                buf[sl * 4 : sl * 4 + 4] = struct.pack("<I", int(item["value"]) & 0xFFFFFFFF)
                    raw_oam = bytes(buf)
                return {int(s["slot"]): s for s in decode_oam(raw_oam, only_visible=True)}

            def _read_zp(seq: list[str]) -> bytes:
                if h_probe is not None:
                    return _exec_cached(seq)[0][:256]
                if not seq:
                    return client.read_memory("RAM", 0, 256)
                buf = bytearray(256)
                for ws in (zp_watches, zp_watches_hi):
                    res = client.try_input(seq, ws, each_frame=False)
                    for item in res.get("values", []):
                        if "value" in item:
                            a = int(item["name"][1:])
                            buf[a : a + 4] = struct.pack("<I", int(item["value"]) & 0xFFFFFFFF)
                return bytes(buf)

            def _read_ram_2kb(seq: list[str]) -> bytes:
                if h_probe is not None:
                    return _exec_cached(seq)[0]
                if not seq:
                    return client.read_ram(2048)
                if len(seq) > 120:
                    return adapter.inspect_sequence(ck_zero, seq, trace_frames=-1)[0]
                buf = bytearray(2048)
                for base in range(0, 2048, 128):
                    ws = [ProbeWatch(f"w{a}", "RAM", a, 4, signed=False) for a in range(base, base + 128, 4)]
                    res = client.try_input(seq, ws, each_frame=False)
                    for item in res.get("values", []):
                        if "value" in item:
                            a = int(item["name"][1:])
                            buf[a : a + 4] = struct.pack("<I", int(item["value"]) & 0xFFFFFFFF)
                return bytes(buf)

            def _detect_scene_candidates(body: list[str]) -> tuple[list[int], list[int]]:
                """Run one fast each_frame CIRAM+PALRAM scan to find stabilized screen-transition checkpoints."""
                n = len(body)
                if n <= 360:
                    base_grid = list(range(step_frames, n + 1, step_frames))
                else:
                    # For long Stage B intros (>360f), focus candidates after dwell and right BEFORE button bursts
                    # so mid-air jump frames never mask controllable Stage 1 entry!
                    base_grid = [120, 240, 360]
                    for f_i in range(384, n + 1, 48):
                        base_grid.append(f_i)
                    for idx_b in range(180, n):
                        if body[idx_b] != "|........|" and body[idx_b - 1] == "|........|":
                            base_grid.append(idx_b)
                    if n not in base_grid:
                        base_grid.append(n)
                res = client.try_input(body, scene_watches, each_frame=True)
                ef = res.get("each_frame", [])
                if len(ef) < 4:
                    return sorted(set(base_grid)), []
                transitions: list[int] = []
                cand_frames: set[int] = set(base_grid)
                prev_vals = {it["name"]: int(it.get("value", 0)) for it in ef[0].get("values", [])}
                in_transition = False
                stable_run = 0
                last_change_f = 0
                for idx, row in enumerate(ef[1:], start=2):
                    cur_vals = {it["name"]: int(it.get("value", 0)) for it in row.get("values", [])}
                    cd = sum(1 for i in range(24) if cur_vals.get(f"c{i}") != prev_vals.get(f"c{i}"))
                    pd = sum(1 for i in range(8) if cur_vals.get(f"p{i}") != prev_vals.get(f"p{i}"))
                    if cd >= 3 or pd >= 2:
                        in_transition = True
                        stable_run = 0
                        last_change_f = idx
                    elif in_transition:
                        if cd <= 1 and pd == 0:
                            stable_run += 1
                            if stable_run >= 3:
                                stab_f = min(n, idx + 2)
                                transitions.append(last_change_f)
                                cand_frames.add(stab_f)
                                if stab_f + 24 <= n:
                                    cand_frames.add(stab_f + 24)
                                in_transition = False
                                stable_run = 0
                        else:
                            stable_run = 0
                    prev_vals = cur_vals
                return sorted(f for f in cand_frames if 1 <= f <= n), transitions

            def _classify_seq_gameplay(prefix: list[str]) -> int:
                """Return 3=verified level gameplay, 2=4-way fallback, 1=1D L/R cursor only, 0=non-gameplay/menu."""
                o0 = _read_oam(prefix)
                if not o0:
                    return 0

                or_map = _read_oam(prefix + probe_r)
                ol_map = _read_oam(prefix + probe_l)
                if not or_map and not ol_map:
                    return 0

                has_oam_lr = any(
                    sl in ol_map and 2 <= _signed_byte_delta(int(ol_map[sl]["x"]), int(or_map[sl]["x"])) <= 112
                    for sl in or_map
                )
                zp_r = _read_zp(prefix + probe_r)
                zp_l = _read_zp(prefix + probe_l)
                has_zp_lr = any(2 <= _signed_byte_delta(zp_l[a], zp_r[a]) <= 112 for a in range(0x100))
                if not has_oam_lr and not has_zp_lr:
                    return 0

                oi = _read_oam(prefix + probe_i)
                if not oi:
                    return 0
                zp_i = _read_zp(prefix + probe_i)
                lr_slots: list[int] = []
                one_side_x_slots: list[int] = []
                oam_turn_slots: list[int] = []
                for sl in oi:
                    if sl in or_map and sl in ol_map:
                        dxr = _signed_byte_delta(int(oi[sl]["x"]), int(or_map[sl]["x"]))
                        dxl = _signed_byte_delta(int(oi[sl]["x"]), int(ol_map[sl]["x"]))
                        if 2 <= dxr <= 56 and -56 <= dxl <= -2 and max(dxr, -dxl) <= 4 * min(dxr, -dxl):
                            lr_slots.append(sl)
                        elif (4 <= dxr <= 56 and abs(dxl) <= 1) or (-56 <= dxl <= -4 and abs(dxr) <= 1):
                            one_side_x_slots.append(sl)
                        if or_map[sl]["tile"] != oi[sl]["tile"] or ol_map[sl]["tile"] != oi[sl]["tile"]:
                            oam_turn_slots.append(sl)

                zp_lr = [
                    a
                    for a in range(0x100)
                    if 2 <= _signed_byte_delta(zp_i[a], zp_r[a]) <= 56
                    and -56 <= _signed_byte_delta(zp_i[a], zp_l[a]) <= -2
                    and max(_signed_byte_delta(zp_i[a], zp_r[a]), -_signed_byte_delta(zp_i[a], zp_l[a]))
                    <= 4 * min(_signed_byte_delta(zp_i[a], zp_r[a]), -_signed_byte_delta(zp_i[a], zp_l[a]))
                ]
                zp_scroll_lr = [
                    a
                    for a in range(0x100)
                    if zp_r[a] != zp_l[a]
                    and (
                        2 <= abs(_signed_byte_delta(zp_i[a], zp_r[a])) <= 56
                        or 2 <= abs(_signed_byte_delta(zp_i[a], zp_l[a])) <= 56
                    )
                ]
                has_4way_hint = len(oi) >= 4 and (bool(oam_turn_slots) or len(zp_scroll_lr) >= 2)
                if not lr_slots and not one_side_x_slots and not (zp_lr and len(oi) >= 2) and not has_4way_hint:
                    return 0

                ri = _read_ram_2kb(prefix + probe_i)
                rr = _read_ram_2kb(prefix + probe_r)
                rl = _read_ram_2kb(prefix + probe_l)
                if rr == rl:
                    return 0
                ra = _read_ram_2kb(prefix + probe_a)
                oa = _read_oam(prefix + probe_a)

                diff_a = sum(1 for a, b in zip(ri, ra) if a != b)
                diff_r = sum(1 for a, b in zip(ri, rr) if a != b)
                diff_l = sum(1 for a, b in zip(ri, rl) if a != b)
                if diff_a >= 96 or (diff_r >= 96 and diff_l >= 96):
                    return 0
                if not lr_slots and (diff_r >= 96 or diff_l >= 96):
                    return 0
                if len(oi) >= 4 and (len(oa) <= len(oi) // 3 or len(oa) >= len(oi) * 2 + 4):
                    return 0
                if not lr_slots and not one_side_x_slots and not has_4way_hint and diff_r >= 64:
                    return 0

                jump_lr_slots = [
                    sl
                    for sl in lr_slots
                    if sl in oa and 2 <= abs(_signed_byte_delta(int(oi[sl]["y"]), int(oa[sl]["y"]))) <= 64
                ]
                if jump_lr_slots:
                    return 3
                jump_one_side_slots = [
                    sl
                    for sl in one_side_x_slots
                    if sl in oa and 4 <= abs(_signed_byte_delta(int(oi[sl]["y"]), int(oa[sl]["y"]))) <= 64
                ]
                if jump_one_side_slots and len(oi) >= 3:
                    return 3

                ru = _read_ram_2kb(prefix + probe_u)
                rd = _read_ram_2kb(prefix + probe_d)
                diff_u = sum(1 for a, b in zip(ri, ru) if a != b)
                diff_d = sum(1 for a, b in zip(ri, rd) if a != b)
                if diff_u >= 96 or diff_d >= 96:
                    return 0
                ou = _read_oam(prefix + probe_u)
                od = _read_oam(prefix + probe_d)

                ud_slots: list[int] = []
                ud_all_slots: list[int] = []
                for sl in oi:
                    if sl in ou and sl in od:
                        dyu = _signed_byte_delta(int(oi[sl]["y"]), int(ou[sl]["y"]))
                        dyd = _signed_byte_delta(int(oi[sl]["y"]), int(od[sl]["y"]))
                        sym_ud = -56 <= dyu <= -2 and 2 <= dyd <= 56 and max(-dyu, dyd) <= 4 * min(-dyu, dyd)
                        one_ud = (-56 <= dyu <= -4 and abs(dyd) <= 1) or (4 <= dyd <= 56 and abs(dyu) <= 1)
                        if sym_ud:
                            ud_slots.append(sl)
                        if sym_ud or one_ud:
                            ud_all_slots.append(sl)
                zp_ud = [
                    a
                    for a in range(0x100)
                    if -56 <= _signed_byte_delta(ri[a], ru[a]) <= -2
                    and 2 <= _signed_byte_delta(ri[a], rd[a]) <= 56
                    and max(-_signed_byte_delta(ri[a], ru[a]), _signed_byte_delta(ri[a], rd[a]))
                    <= 4 * min(-_signed_byte_delta(ri[a], ru[a]), _signed_byte_delta(ri[a], rd[a]))
                ]
                if (lr_slots and any(sl in ud_slots for sl in lr_slots)) or (zp_lr and zp_ud and len(oi) >= 2):
                    return 3 if (len(oi) >= 3 or diff_a >= 2) else 2
                if one_side_x_slots and any(sl in ud_all_slots for sl in one_side_x_slots) and len(oi) >= 3:
                    return 3
                if ud_all_slots and has_4way_hint and len(oi) >= 4:
                    return 3
                if lr_slots and (len(oa) > len(oi) or 2 <= diff_a < 64):
                    return 2
                return 1 if lr_slots else 0

            def _has_immediate_oam_control(prefix: list[str], probe_n: int = 12) -> bool:
                """Verify player sprite is already visible and controllable immediately (not mid-fade-in)."""
                oi = _read_oam(prefix + ["|........|"] * probe_n)
                orr = _read_oam(prefix + ["|.......R|"] * probe_n)
                ol = _read_oam(prefix + ["|......L.|"] * probe_n)
                ou = _read_oam(prefix + ["|....U...|"] * probe_n)
                od = _read_oam(prefix + ["|.....D..|"] * probe_n)
                for sl, s0 in oi.items():
                    if sl in orr and sl in ol:
                        dxr = _signed_byte_delta(int(s0["x"]), int(orr[sl]["x"]))
                        dxl = _signed_byte_delta(int(s0["x"]), int(ol[sl]["x"]))
                        if (2 <= dxr <= 48 and -48 <= dxl <= -2) or (
                            sl in ou and sl in od
                            and -48 <= _signed_byte_delta(int(s0["y"]), int(ou[sl]["y"])) <= -2
                            and 2 <= _signed_byte_delta(int(s0["y"]), int(od[sl]["y"])) <= 48
                        ):
                            return True
                        if (4 <= dxr <= 48 and abs(dxl) <= 1) or (-48 <= dxl <= -4 and abs(dxr) <= 1):
                            oa = _read_oam(prefix + ["|A.......|"] * probe_n)
                            if sl in oa and abs(_signed_byte_delta(int(s0["y"]), int(oa[sl]["y"]))) >= 3:
                                return True
                return False

            best_fallback: IntroReachResult | None = None

            def _scan_pattern_list(plist: list[tuple[str, list[str]]]) -> IntroReachResult | None:
                nonlocal best_fallback
                for pname, body in plist:
                    if not body:
                        tier0 = _classify_seq_gameplay(["|........|", "|........|"])
                        if tier0 >= 3:
                            return IntroReachResult(
                                frame=2,
                                movie_lines=[header, "|........|", "|........|"],
                                used_fallback=False,
                                tier=tier0,
                                pattern_name=pname,
                            )
                        if tier0 > 0 and (best_fallback is None or tier0 > best_fallback.tier):
                            best_fallback = IntroReachResult(
                                frame=2,
                                movie_lines=[header, "|........|", "|........|"],
                                used_fallback=False,
                                tier=tier0,
                                pattern_name=pname,
                            )
                        continue

                    if step_frames > len(body):
                        continue
                    cand_frames, transitions = _detect_scene_candidates(body)
                    if len(cand_frames) > 36:
                        idxs = sorted({round(i * (len(cand_frames) - 1) / 35) for i in range(36)})
                        cand_frames = [cand_frames[i] for i in idxs]
                    all_transitions.extend(transitions)
                    prev_failed_f = 0
                    for cur_f in cand_frames:
                        tier = _classify_seq_gameplay(body[:cur_f])
                        if tier >= 3:
                            best_f = cur_f
                            best_prefix = list(body[:cur_f])
                            # Dense rollback search in (prev_failed_f, cur_f) to enter Stage 1 at earliest frame!
                            if cur_f - prev_failed_f >= 48:
                                for rb_f in range(prev_failed_f + 24, cur_f, 24):
                                    # Strip trailing button presses in last 24f if level already loaded so player isn't mid-jump
                                    rb_clean = list(body[:rb_f])
                                    if len(rb_clean) >= 24 and any(ln != "|........|" for ln in rb_clean[-20:]):
                                        rb_neutral = rb_clean[:-20] + ["|........|"] * 20
                                    else:
                                        rb_neutral = rb_clean
                                    for cand_rb in (rb_clean, rb_neutral):
                                        if _classify_seq_gameplay(cand_rb) >= 3 and _has_immediate_oam_control(cand_rb):
                                            best_f = len(cand_rb)
                                            best_prefix = cand_rb
                                            break
                                    if best_f < cur_f:
                                        break

                            final_body = best_prefix
                            final_f = best_f
                            # If screen/level intro is still fading in (sprites not yet active in 12f), settle until OAM responds.
                            if not _has_immediate_oam_control(final_body):
                                for settle_f in (16, 24, 32):
                                    settled = final_body + ["|........|"] * settle_f
                                    if _has_immediate_oam_control(settled) and _classify_seq_gameplay(settled) >= 3:
                                        final_body = settled
                                        final_f = best_f + settle_f
                                        break
                            return IntroReachResult(
                                frame=final_f,
                                movie_lines=[header] + final_body,
                                used_fallback=False,
                                tier=tier,
                                pattern_name=pname,
                                scene_transitions=tuple(transitions),
                            )
                        prev_failed_f = cur_f
                        if tier > 0 and (best_fallback is None or tier > best_fallback.tier):
                            best_fallback = IntroReachResult(
                                frame=cur_f,
                                movie_lines=[header] + body[:cur_f],
                                used_fallback=False,
                                tier=tier,
                                pattern_name=pname,
                                scene_transitions=tuple(transitions),
                            )
                return None

            hit_a = _scan_pattern_list(stage_a_patterns)
            if hit_a is not None:
                return hit_a
            if best_fallback is not None:
                return best_fallback
            if stage_b_patterns:
                hit_b = _scan_pattern_list(stage_b_patterns)
                if hit_b is not None:
                    return hit_b
                if best_fallback is not None:
                    return best_fallback
    finally:
        if h_probe is not None:
            h_probe.close()
        ck_zero.close()

    fallback_body = [("|...S....|" if i in (8, 9) else "|........|") for i in range(40)]
    return IntroReachResult(
        frame=40,
        movie_lines=[header] + fallback_body,
        used_fallback=True,
        tier=0,
        pattern_name="intro_fallback",
        scene_transitions=tuple(sorted(set(all_transitions))),
    )


def auto_reach_gameplay(
    adapter: ChimeraAdapter,
    *,
    max_intro_frames: int = 1500,
    step_frames: int = 24,
) -> tuple[int, list[str]]:
    """Autonomously navigate NES title screens, menus & world maps until real gameplay physics respond."""
    res = auto_reach_gameplay_with_status(
        adapter,
        max_intro_frames=max_intro_frames,
        step_frames=step_frames,
    )
    return res.frame, res.movie_lines


def _is_oam_shadow_page(frames_ram: list[bytes], page_base: int) -> bool:
    """Detect whether `$0300-$0700` page acts as a live 64-sprite OAM shadow buffer."""
    if not frames_ram or page_base + 256 > len(frames_ram[0]):
        return False
    sample = frames_ram[len(frames_ram) // 2]
    hidden = sum(1 for s in range(64) if sample[page_base + s * 4] >= 0xEF)
    if hidden < 16:
        return False
    # Guard against uninitialized quickerNES power-on 0xFF pages masquerading as hidden OAM sprites.
    active_slots = sum(1 for s in range(64) if 0x08 <= sample[page_base + s * 4] < 0xEF)
    all_ff_slots = sum(
        1
        for s in range(64)
        if sample[page_base + s * 4 : page_base + s * 4 + 4] == b"\xff\xff\xff\xff"
    )
    return active_slots >= 2 and all_ff_slots < 56


def capture_timeline_and_ciram_transitions(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    movie_entries: Sequence[str],
) -> tuple[list[bytes], list[bytes], list[tuple[int, int]]]:
    """Capture per-frame RAM, WRAM, and HUD-masked CIRAM/PALRAM room transition windows."""
    from retrotas.adapters.quickernes_native import QuickerNesHandle, entries_to_pad_bytes, quickernes_native_available
    from retrotas.probes.detectors import hud_masked_ciram_diff

    seq = [line for line in movie_entries if line.startswith("|")]
    if not seq or not quickernes_native_available():
        rams_fb = adapter.capture_full_ram_timeline(checkpoint, list(movie_entries))
        return rams_fb, [], []

    rom_bytes = adapter.game.read_bytes()
    base_prefix = [line for line in checkpoint.movie_prefix if line.startswith("|")]
    rams: list[bytes] = []
    wrams: list[bytes] = []
    peaks: list[int] = []
    c_diffs: list[int] = []
    p_diffs: list[int] = []
    cirams: list[bytes] = []

    with QuickerNesHandle(rom_bytes) as h:
        if checkpoint.native_state is not None:
            h.load_state(checkpoint.native_state)
        else:
            h.step_many(base_prefix, render=False)
        rams.append(h.ram_bytes())
        wr0 = h.read_domain("WRAM")
        has_wram = len(wr0) > 0
        if has_wram:
            wrams.append(wr0)
        prev_c = h.read_domain("CIRAM (nametables)")
        cirams.append(prev_c)
        prev_p = h.read_domain("PALRAM")
        for idx, pb in enumerate(entries_to_pad_bytes(seq), start=1):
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
            cirams.append(cur_c)
            if cd >= 24 or pd >= 6:
                peaks.append(idx)
            prev_c = cur_c
            prev_p = cur_p

    clusters: list[list[int]] = []
    for f in peaks:
        if not clusters or f - clusters[-1][-1] > 14:
            clusters.append([f])
        else:
            clusters[-1].append(f)

    windows: list[tuple[int, int]] = []
    for cl in clusters:
        lo = max(0, cl[0] - 2)
        hi = min(len(cirams) - 1, cl[-1] + 2)
        cum_cd = hud_masked_ciram_diff(cirams[lo], cirams[hi])
        max_cd = max((c_diffs[k - 1] for k in cl), default=0)
        max_pd = max((p_diffs[k - 1] for k in cl), default=0)
        span = cl[-1] - cl[0]
        # Accept discrete screen loads (peak >= 40 or palram fade >= 8 or >= 110 cumulative tile swaps with 28+/f)
        # while ignoring continuous 1-column horizontal scrolling (24..26 tiles/f, 0 palram).
        if max_cd >= 40 or max_pd >= 8 or (span <= 40 and max_cd >= 28 and cum_cd >= 110):
            windows.append((lo, hi))
    return rams, wrams, windows


def _infer_room_addrs(
    frames_ram: list[bytes],
    *,
    exclude: set[int],
    x_addr: int | None,
    y_addr: int | None,
    x_hi_addr: int | None = None,
    scene_transitions: set[int] | None = None,
    transition_windows: list[tuple[int, int]] | None = None,
    frames_wram: list[bytes] | None = None,
) -> tuple[int, ...]:
    """Identify plateau variables (room/screen/level IDs) across ZP, non-OAM RAM ($0300-$07FF), and WRAM ($6000-$7FFF)."""
    n = len(frames_ram)
    if n < 30:
        return ()

    # 1. Collect true screen/room transition windows (ignoring 1-2f transient zero/lag glitches):
    coord_wrap_frames: set[int] = set()
    for i in range(1, n):
        if x_addr is not None and x_addr < len(frames_ram[i]):
            if x_hi_addr is not None and x_hi_addr < len(frames_ram[i]):
                x_prev = (frames_ram[i - 1][x_hi_addr] << 8) | frames_ram[i - 1][x_addr]
                x_cur = (frames_ram[i][x_hi_addr] << 8) | frames_ram[i][x_addr]
                if abs(x_cur - x_prev) >= 72:
                    snapped_back = any(
                        abs(((frames_ram[k][x_hi_addr] << 8) | frames_ram[k][x_addr]) - x_prev) <= 24
                        for k in range(i + 1, min(n, i + 3))
                    )
                    if not snapped_back:
                        coord_wrap_frames.add(i)
            else:
                dx_raw = abs(frames_ram[i][x_addr] - frames_ram[i - 1][x_addr])
                if min(dx_raw, 256 - dx_raw) >= 72:
                    snapped_back = any(
                        _wrapped_byte_dist(frames_ram[i - 1][x_addr], frames_ram[k][x_addr]) <= 24
                        for k in range(i + 1, min(n, i + 3))
                    )
                    if not snapped_back:
                        coord_wrap_frames.add(i)
        if y_addr is not None and y_addr < len(frames_ram[i]):
            dy_raw = abs(frames_ram[i][y_addr] - frames_ram[i - 1][y_addr])
            if min(dy_raw, 256 - dy_raw) >= 96:
                snapped_back_y = any(
                    _wrapped_byte_dist(frames_ram[i - 1][y_addr], frames_ram[k][y_addr]) <= 24
                    for k in range(i + 1, min(n, i + 3))
                )
                if not snapped_back_y:
                    coord_wrap_frames.add(i)

    tr_windows: list[tuple[int, int]] = []
    if transition_windows:
        tr_windows.extend(transition_windows)
    raw_points: set[int] = set()
    if scene_transitions is not None:
        raw_points |= {f for f in scene_transitions if 1 <= f < n}
        # Only consult raw coord wraps when explicit CIRAM/scene transitions were actually seen,
        # or when native CIRAM transition checking wasn't provided (`transition_windows is None and scene_transitions is None`).
        if transition_windows is None and raw_points:
            raw_points |= coord_wrap_frames
    else:
        raw_points |= coord_wrap_frames
        if not tr_windows:
            has_full_ram = len(frames_ram[0]) >= 0x800
            if has_full_ram:
                non_oam_pages = [
                    p for p in range(0x300, 0x800, 0x100) if not _is_oam_shadow_page(frames_ram, p)
                ]
                if non_oam_pages:
                    wram_bursts: list[int] = []
                    for i in range(1, n):
                        cnt = sum(
                            1
                            for p in non_oam_pages
                            for a in range(p, p + 0x100)
                            if frames_ram[i][a] != frames_ram[i - 1][a]
                        )
                        wram_bursts.append(cnt)
                    sorted_b = sorted(wram_bursts)
                    p90_wram = sorted_b[min(len(sorted_b) - 1, int(len(sorted_b) * 0.90))]
                    burst_thresh = max(48, int(p90_wram * 2.5) + 32)
                    for idx, cnt in enumerate(wram_bursts, start=1):
                        if cnt >= burst_thresh:
                            raw_points.add(idx)

    for pf in sorted(raw_points):
        if not any(lo - 4 <= pf <= hi + 4 for lo, hi in tr_windows):
            tr_windows.append((pf, pf))

    # Hard Gate: if NO screen/room transition occurred across `frames_ram`, never invent room IDs from timers!
    if not tr_windows:
        return ()

    sync_pad = 3 if transition_windows else 6
    min_plat_req = min(60, max(12, n // 20))
    max_changes = max(6, min(n // 20, len(tr_windows) * 3 + 3))

    # Detect frames where bulk BSS/RAM arrays (>= 6 adjacent bytes) are zeroed simultaneously (HUD/screen clears).
    zero_wipe_addrs: set[int] = set()
    if len(frames_ram[0]) >= 0x800:
        for i in range(1, n):
            zeros_here = [
                a
                for a in range(0x300, 0x800)
                if frames_ram[i][a] == 0 and frames_ram[i - 1][a] != 0
            ]
            if len(zeros_here) >= 6:
                zero_wipe_addrs.update(zeros_here)

    candidate_sources: list[tuple[int, list[bytes], int]] = []
    candidate_sources.append((0, frames_ram, 0x100))
    if len(frames_ram[0]) >= 0x800:
        for page_base in range(0x300, 0x800, 0x100):
            if not _is_oam_shadow_page(frames_ram, page_base):
                candidate_sources.append((page_base, frames_ram, page_base + 0x100))
    has_wram = bool(frames_wram and len(frames_wram) == n and len(frames_wram[0]) > 0)
    if has_wram and frames_wram is not None:
        wram_end = min(len(frames_wram[0]), 0x2000)
        candidate_sources.append((0x6000, frames_wram, 0x6000 + wram_end))

    scored: list[tuple[float, int, int]] = []
    for base_addr, bufs, end_addr in candidate_sources:
        off_shift = 0 if base_addr < 0x6000 else 0x6000
        for gaddr in range(base_addr, end_addr):
            if gaddr in exclude or 0x0100 <= gaddr <= 0x02FF or gaddr in zero_wipe_addrs:
                continue
            buf_idx = gaddr - off_shift
            vals = [b[buf_idx] for b in bufs]
            changes = [i for i in range(1, n) if vals[i] != vals[i - 1]]
            if not (1 <= len(changes) <= max_changes):
                continue
            deltas = [vals[i] - vals[i - 1] for i in changes]
            plateau_lengths = [changes[0]] + [changes[k] - changes[k - 1] for k in range(1, len(changes))] + [n - 1 - changes[-1]]
            median_plateau = sorted(plateau_lengths)[len(plateau_lengths) // 2]
            if median_plateau < min_plat_req:
                continue
            uniq_vals = len(set(vals))
            if uniq_vals < 2:
                continue

            sync_hits = sum(1 for c in changes if any(lo - sync_pad <= c <= hi + sync_pad for lo, hi in tr_windows))
            sync_ratio = sync_hits / max(1, len(changes))
            if sync_hits == 0 or sync_ratio < 0.50:
                continue

            # Persistent shift across cluster boundaries: rejects fade-out A -> 0 -> A and velocity 0 -> 250 -> 0!
            cluster_shifts = sum(
                1
                for lo, hi in tr_windows
                if vals[max(0, lo - sync_pad)] != vals[min(n - 1, hi + sync_pad)]
            )
            if cluster_shifts == 0:
                continue
            # Reject continuous multi-step scroll fades/timers (>=3 steps per shifted room transition).
            if len(changes) > max(2, cluster_shifts * 2 + 2) and (len(changes) / cluster_shifts) > 3.0:
                continue

            seen_runs: set[int] = {vals[0]}
            revisit_runs = 0
            unsynced_revisits = 0
            for c in changes:
                v = vals[c]
                if v in seen_runs:
                    revisit_runs += 1
                    if not any(lo - sync_pad <= c <= hi + sync_pad for lo, hi in tr_windows):
                        unsynced_revisits += 1
                seen_runs.add(v)
            if unsynced_revisits > 0 or (n <= 180 and revisit_runs > 0 and len(tr_windows) <= 1):
                continue

            state_variety_ratio = (uniq_vals - 1) / max(1, len(changes))
            unit_step_ratio = sum(1 for d in deltas if 1 <= abs(d) <= 6) / max(1, len(deltas))
            small_step_ratio = sum(1 for d in deltas if 1 <= abs(d) <= 16) / max(1, len(deltas))
            unsynced = len(changes) - sync_hits

            two_val_penalty = -35.0 if uniq_vals <= 2 and len(changes) >= 4 else 0.0
            early_settle_penalty = -45.0 if (n >= 40 and len(changes) == 1 and changes[0] <= 15 and sync_hits == 0) else 0.0
            revisit_penalty = -32.0 * revisit_runs - 12.0 * unsynced
            pixel_grid_penalty = -30.0 if (uniq_vals >= 2 and all((v & 0x07) == 0 for v in vals)) else 0.0
            no_flicker_bonus = 18.0 if len(changes) == cluster_shifts else 0.0
            multi_room_bonus = 16.0 if (uniq_vals >= 3 and revisit_runs == 0) else 0.0
            zp_bonus = 8.0 if gaddr < 0x100 else (0.0 if gaddr < 0x800 else -6.0)
            score = (
                cluster_shifts * 28.0
                + sync_ratio * 32.0
                + sync_hits * 16.0
                + unit_step_ratio * 20.0
                + small_step_ratio * 8.0
                + state_variety_ratio * 20.0
                + min(uniq_vals, 12) * 3.0
                + min(median_plateau, 300) * 0.05
                + no_flicker_bonus
                + multi_room_bonus
                + zp_bonus
                + two_val_penalty
                + early_settle_penalty
                + revisit_penalty
                + pixel_grid_penalty
            )
            if score >= 35.0:
                scored.append((score, cluster_shifts, gaddr))

    scored.sort(key=lambda item: (-item[0], -item[1], item[2]))
    if not scored:
        return ()
    # If there are >= 2 real room transitions and at least one address tracks >= 2 transitions cleanly,
    # exclude 1-shot area/tutorial flags (cluster_shifts == 1) so init wipes don't ride alongside room IDs.
    max_shifts = max(cs for _, cs, _ in scored)
    if len(tr_windows) >= 2 and max_shifts >= 2:
        filtered = [(sc, cs, a) for sc, cs, a in scored if cs >= 2]
        if filtered:
            scored = filtered
    top_score = scored[0][0]
    kept = [addr for sc, _, addr in scored[:3] if sc >= top_score * 0.65]
    return tuple(kept)


def _count_off_transition_spikes(
    frames_ram: list[bytes],
    addr: int,
    *,
    scene_transitions: set[int] | None,
) -> tuple[int, int]:
    """Count transient scratch-register spikes (>=12px revert within 3f) and unique byte values."""
    vals = [f[addr] for f in frames_ram]
    uniq = len(set(vals))
    tr = scene_transitions or set()
    spikes = 0
    for i in range(1, len(vals) - 1):
        if any(abs(i - t) <= 3 for t in tr):
            continue
        if _wrapped_byte_dist(vals[i - 1], vals[i]) >= 12:
            if any(_wrapped_byte_dist(vals[i - 1], vals[k]) <= 8 for k in range(i + 1, min(len(vals), i + 4))):
                spikes += 1
    return spikes, uniq


def refine_ram_map_from_timeline(
    ram_map: NesRamMap,
    frames_ram: list[bytes],
    *,
    scene_transitions: set[int] | None = None,
    transition_windows: list[tuple[int, int]] | None = None,
    frames_wram: list[bytes] | None = None,
) -> NesRamMap:
    """Refine `player_x/y` against scratch spikes, plus `x_hi`, `y_hi`, subpixels, and `room_addrs`."""
    if len(frames_ram) < 16:
        return ram_map

    player_x = ram_map.player_x_addr
    player_y = ram_map.player_y_addr
    coord_changed = False
    if player_x is not None and len(ram_map.x_candidates) >= 2:
        cur_spikes, cur_uniq = _count_off_transition_spikes(frames_ram, player_x, scene_transitions=scene_transitions)
        if cur_spikes >= 2:
            best_x = player_x
            best_score = cur_spikes
            for cand in ram_map.x_candidates[1:]:
                if cand == player_y or cand >= 0x200:
                    continue
                c_spikes, c_uniq = _count_off_transition_spikes(frames_ram, cand, scene_transitions=scene_transitions)
                if c_uniq >= max(6, cur_uniq // 3) and c_spikes <= cur_spikes // 3 and c_spikes < best_score:
                    best_x = cand
                    best_score = c_spikes
                    break
            if best_x != player_x:
                player_x = best_x
                coord_changed = True
                if player_y is not None and ram_map.y_candidates:
                    cur_ys, _ = _count_off_transition_spikes(frames_ram, player_y, scene_transitions=scene_transitions)
                    for ycand in ram_map.y_candidates:
                        if ycand == player_x or ycand >= 0x200:
                            continue
                        ys, yu = _count_off_transition_spikes(frames_ram, ycand, scene_transitions=scene_transitions)
                        if (abs(ycand - player_x) <= 2 and ys <= cur_ys) or (cur_ys >= 2 and ys < cur_ys and yu >= 4):
                            player_y = ycand
                            break

    excl_base = {
        a
        for a in (
            ram_map.controller_addr,
            player_x,
            player_y,
            ram_map.x_vel_addr,
            ram_map.y_vel_addr,
        )
        if a is not None
    }
    x_hi = None if coord_changed else ram_map.player_x_hi_addr
    if x_hi is None and player_x is not None:
        x_hi = _infer_hi_addr(frames_ram, player_x, exclude=excl_base - {player_x})
    if x_hi is not None:
        excl_base.add(x_hi)

    y_hi = None if coord_changed else ram_map.player_y_hi_addr
    if y_hi is None and player_y is not None:
        y_hi = _infer_hi_addr(frames_ram, player_y, exclude=excl_base - {player_y})
    if y_hi is not None:
        excl_base.add(y_hi)

    x_sub = None if coord_changed else ram_map.x_subpixel_addr
    if x_sub is None and player_x is not None:
        x_sub = _infer_subpixel_addr(frames_ram, player_x, exclude=excl_base)
    if x_sub is not None:
        excl_base.add(x_sub)

    y_sub = None if coord_changed else ram_map.y_subpixel_addr
    if y_sub is None and player_y is not None:
        y_sub = _infer_subpixel_addr(frames_ram, player_y, exclude=excl_base)
    if y_sub is not None:
        excl_base.add(y_sub)

    cleaned_list: list[int] = [
        r for r in ram_map.room_addrs if r not in {player_x, player_y, x_hi, y_hi, x_sub, y_sub}
    ]
    if cleaned_list and len(frames_ram) >= 60:
        max_r_chg = max(6, len(frames_ram) // 30, (len(transition_windows or ()) * 3 + 3))
        pruned_rooms: list[int] = []
        for ra in cleaned_list:
            if ra >= 0x6000 and frames_wram and len(frames_wram) == len(frames_ram) and (ra - 0x6000) < len(frames_wram[0]):
                r_vals = [f[ra - 0x6000] for f in frames_wram]
            elif ra < len(frames_ram[0]):
                r_vals = [f[ra] for f in frames_ram]
            else:
                continue
            r_chg = sum(1 for i in range(1, len(r_vals)) if r_vals[i] != r_vals[i - 1])
            if r_chg <= max_r_chg:
                pruned_rooms.append(ra)
        cleaned_list = pruned_rooms

    if len(frames_ram) >= 30 and (not cleaned_list or transition_windows):
        r_excl = set(excl_base) | set(ram_map.x_candidates[:3]) | set(ram_map.y_candidates[:3])
        inferred_rooms = _infer_room_addrs(
            frames_ram,
            exclude=r_excl,
            x_addr=player_x,
            y_addr=player_y,
            x_hi_addr=x_hi,
            scene_transitions=scene_transitions,
            transition_windows=transition_windows,
            frames_wram=frames_wram,
        )
        if not cleaned_list:
            cleaned_list = list(inferred_rooms)
        elif inferred_rooms:
            merged = list(cleaned_list)
            for ir in inferred_rooms:
                if ir not in merged:
                    merged.append(ir)
            cleaned_list = merged[:3]
    cleaned_rooms = tuple(cleaned_list)

    if (
        player_x == ram_map.player_x_addr
        and player_y == ram_map.player_y_addr
        and x_hi == ram_map.player_x_hi_addr
        and y_hi == ram_map.player_y_hi_addr
        and x_sub == ram_map.x_subpixel_addr
        and y_sub == ram_map.y_subpixel_addr
        and cleaned_rooms == ram_map.room_addrs
    ):
        return ram_map

    return NesRamMap(
        controller_addr=ram_map.controller_addr,
        player_oam_slot=ram_map.player_oam_slot,
        player_x_addr=player_x,
        player_y_addr=player_y,
        x_vel_addr=ram_map.x_vel_addr,
        y_vel_addr=ram_map.y_vel_addr,
        room_addrs=cleaned_rooms,
        normal_max_dx=ram_map.normal_max_dx,
        normal_max_dy=ram_map.normal_max_dy,
        player_x_hi_addr=x_hi,
        player_y_hi_addr=y_hi,
        x_subpixel_addr=x_sub,
        y_subpixel_addr=y_sub,
        ppu_stack_pcs=ram_map.ppu_stack_pcs,
        x_candidates=ram_map.x_candidates,
        y_candidates=ram_map.y_candidates,
        detail=dict(ram_map.detail),
    )


def auto_discover_nes_ram(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    *,
    movie_entries: list[str] | None = None,
    probe_frames: int = 8,
    ram_timeline: list[bytes] | None = None,
) -> NesRamMap:
    """Automatically locate controller mirror, player X/Y, room IDs, velocity bounds, and NMI PPU stack PCs."""
    from retrotas.adapters.chimera_client import decode_oam

    ram_slices = [
        [ProbeWatch(f"r{a}", "RAM", a, 4, signed=False) for a in range(base, base + 128, 4)]
        for base in range(0, 2048, 128)
    ]
    oam_slices = [
        [ProbeWatch(f"o{a}", "OAM", a, 4, signed=False) for a in range(base, base + 128, 4)]
        for base in range(0, 256, 128)
    ]

    def _run_probe_suite(n_frames: int, *, neutral_lead: int = 0) -> tuple[dict[str, bytes], dict[str, dict[int, dict[str, Any]]]]:
        lead = ["|........|"] * neutral_lead
        act = max(1, n_frames - neutral_lead)
        p_defs: dict[str, list[str]] = {
            "idle": ["|........|"] * (neutral_lead + act),
            "R": lead + ["|.......R|"] * act,
            "L": lead + ["|......L.|"] * act,
            "A": lead + ["|A.......|"] * act,
            "U": lead + ["|....U...|"] * act,
            "D": lead + ["|.....D..|"] * act,
            "stop": lead + ["|.......R|"] * 14 + ["|........|"] * 24,
        }
        r_out: dict[str, bytes] = {}
        o_out: dict[str, dict[int, dict[str, Any]]] = {}
        all_slices = ram_slices + oam_slices
        with adapter.spawn_pool(checkpoint, workers=4) as pool:
            for pname, seq in p_defs.items():
                outs = pool.run_watch_slices(seq, all_slices, each_frame=False)
                rbuf = bytearray(2048)
                obuf = bytearray(256)
                for out in outs:
                    for name, val in out.watches_final.items():
                        packed = struct.pack("<I", val & 0xFFFFFFFF)
                        if name.startswith("r"):
                            a = int(name[1:])
                            rbuf[a : a + 4] = packed
                        elif name.startswith("o"):
                            a = int(name[1:])
                            obuf[a : a + 4] = packed
                r_out[pname] = bytes(rbuf)
                o_out[pname] = {int(s["slot"]): s for s in decode_oam(bytes(obuf), only_visible=True)}
        _, tr, _ = adapter.inspect_sequence(checkpoint, p_defs["idle"], trace_frames=2)
        for step in tr:
            if 0 < step.sp < 0x40 and step.pc >= 0x8000:
                ppu_stack_pcs.add(step.pc)
        return r_out, o_out

    def _find_player_slot(o_map: dict[str, dict[int, dict[str, Any]]]) -> tuple[int | None, int, int, int]:
        slot: int | None = None
        best_sc = -1.0
        dr_best, dl_best, da_best = 0, 0, 0
        for sl, s0 in o_map["idle"].items():
            if sl in o_map["R"] and sl in o_map["L"]:
                dxr = _signed_byte_delta(int(s0["x"]), int(o_map["R"][sl]["x"]))
                dxl = _signed_byte_delta(int(s0["x"]), int(o_map["L"][sl]["x"]))
                if 2 <= dxr <= 48 and -48 <= dxl <= -2:
                    dya = _signed_byte_delta(int(s0["y"]), int(o_map["A"][sl]["y"])) if sl in o_map["A"] else 0
                    sc = float(dxr - dxl) + abs(dya) * 0.5
                    if sc > best_sc:
                        best_sc = sc
                        slot = sl
                        dr_best, dl_best, da_best = dxr, dxl, dya
        if slot is not None:
            return slot, dr_best, dl_best, da_best
        # Fallback for wall-adjacent or top-down corner spawns (one-sided L/R + jump/U/D, or U/D motion)
        for sl, s0 in o_map["idle"].items():
            dxr = _signed_byte_delta(int(s0["x"]), int(o_map["R"][sl]["x"])) if sl in o_map["R"] else 0
            dxl = _signed_byte_delta(int(s0["x"]), int(o_map["L"][sl]["x"])) if sl in o_map["L"] else 0
            dya = _signed_byte_delta(int(s0["y"]), int(o_map["A"][sl]["y"])) if sl in o_map["A"] else 0
            dyu = _signed_byte_delta(int(s0["y"]), int(o_map["U"][sl]["y"])) if sl in o_map["U"] else 0
            dyd = _signed_byte_delta(int(s0["y"]), int(o_map["D"][sl]["y"])) if sl in o_map["D"] else 0
            one_x = (4 <= dxr <= 48 and abs(dxl) <= 1) or (-48 <= dxl <= -4 and abs(dxr) <= 1)
            vert_any = max(abs(dya), abs(dyu), abs(dyd))
            if (one_x and vert_any >= 4) or ((-48 <= dyu <= -2 and 2 <= dyd <= 48) or vert_any >= 6):
                sc = float(abs(dxr - dxl) + vert_any)
                if sc > best_sc:
                    best_sc = sc
                    slot = sl
                    dr_best, dl_best, da_best = dxr, dxl, (dya if abs(dya) >= 2 else (dyd - dyu))
        return slot, dr_best, dl_best, da_best

    ppu_stack_pcs: set[int] = set()
    eff_probe_frames = probe_frames
    rams, oams = _run_probe_suite(probe_frames, neutral_lead=0)

    # 1. Controller mirror ZP finder via 1-frame isolated button holds.
    pad_a, _, _ = adapter.inspect_sequence(checkpoint, ["|A.......|"], trace_frames=-1)
    pad_b, _, _ = adapter.inspect_sequence(checkpoint, ["|.B......|"], trace_frames=-1)
    pad_l, _, _ = adapter.inspect_sequence(checkpoint, ["|......L.|"], trace_frames=-1)
    pad_r, _, _ = adapter.inspect_sequence(checkpoint, ["|.......R|"], trace_frames=-1)
    controller_addr: int | None = None
    for addr in range(0x200):
        if 0x0100 <= addr <= 0x01FF:
            continue
        vals = (pad_a[addr], pad_b[addr], pad_l[addr], pad_r[addr])
        if len(set(vals)) == 4 and all(v in (1, 2, 4, 8, 16, 32, 64, 128) for v in vals):
            controller_addr = addr
            break

    # 2. Identify active player OAM slot via horizontal opposition (R moves right, L moves left).
    # Retry with 16f / 28f settled windows when inertia, landing, or fade-in hides bidirectional L/R motion in 8 frames.
    player_slot, oam_dr, oam_dl, oam_da = _find_player_slot(oams)
    has_bidir_x = player_slot is not None and 2 <= oam_dr <= 48 and -48 <= oam_dl <= -2
    if not has_bidir_x and probe_frames < 16:
        rams_16, oams_16 = _run_probe_suite(16, neutral_lead=2)
        slot_16, dr_16, dl_16, da_16 = _find_player_slot(oams_16)
        bidir_16 = slot_16 is not None and 2 <= dr_16 <= 48 and -48 <= dl_16 <= -2
        has_more_motion = slot_16 is not None and (
            player_slot is None or bidir_16 or (abs(dr_16 - dl_16) > abs(oam_dr - oam_dl))
        )
        if has_more_motion or (player_slot is None and any(rams_16["U"][a] != rams_16["D"][a] for a in range(0x100))):
            rams, oams = rams_16, oams_16
            player_slot, oam_dr, oam_dl, oam_da = slot_16, dr_16, dl_16, da_16
            eff_probe_frames = 14
    if player_slot is None and probe_frames < 24:
        rams_28, oams_28 = _run_probe_suite(28, neutral_lead=12)
        slot_28, dr_28, dl_28, da_28 = _find_player_slot(oams_28)
        if slot_28 is not None:
            rams, oams = rams_28, oams_28
            player_slot, oam_dr, oam_dl, oam_da = slot_28, dr_28, dl_28, da_28
            eff_probe_frames = 16

    # 3. Locate player_x_addr (prefer Zero Page < $100 and reject velocities that revert to ~idle on `stop`).
    idle_ram = rams["idle"]
    stop_ram = rams.get("stop", idle_ram)
    ram_size = len(idle_ram)

    def _is_velocity_like_stop(addr: int, dr: int, dl: int) -> bool:
        """Velocity deviates from idle under R/L, rests near 0 on idle, and reverts to ~idle after releasing R (`stop`)."""
        if addr == controller_addr:
            return False
        idle_s = _signed_byte_delta(0, idle_ram[addr])
        peak_move = max(abs(dr), abs(dl))
        stop_disp = _wrapped_byte_dist(idle_ram[addr], stop_ram[addr])
        return abs(idle_s) <= 2 and peak_move >= 4 and stop_disp <= 2

    x_scored: list[tuple[float, int]] = []
    for addr in range(ram_size):
        if 0x0100 <= addr <= 0x01FF or addr == controller_addr:
            continue
        dr = _signed_byte_delta(idle_ram[addr], rams["R"][addr])
        dl = _signed_byte_delta(idle_ram[addr], rams["L"][addr])
        da = abs(_signed_byte_delta(idle_ram[addr], rams["A"][addr]))
        if dr >= 2 and dl <= -2 and 4 <= (dr - dl) <= 96 and da <= 4:
            if _is_velocity_like_stop(addr, dr, dl):
                continue
            zp_bonus = 100.0 if addr < 0x100 else (-80.0 if 0x0200 <= addr <= 0x02FF else 0.0)
            oam_fit = -(abs(dr - oam_dr) + abs(dl - oam_dl)) if (player_slot is not None and (oam_dr or oam_dl)) else 0.0
            stop_persist = 18.0 if _wrapped_byte_dist(idle_ram[addr], stop_ram[addr]) >= max(4, abs(dr) // 2) else 0.0
            x_scored.append((zp_bonus + oam_fit + stop_persist - da * 2.0, addr))
    if not x_scored:
        # One-sided wall-spawn or camera-scrolling X fallback
        for addr in range(ram_size):
            if 0x0100 <= addr <= 0x01FF or addr == controller_addr:
                continue
            dr = _signed_byte_delta(idle_ram[addr], rams["R"][addr])
            dl = _signed_byte_delta(idle_ram[addr], rams["L"][addr])
            da = abs(_signed_byte_delta(idle_ram[addr], rams["A"][addr]))
            one_side = (dr >= 4 and abs(dl) <= 2) or (dl <= -4 and abs(dr) <= 2)
            if one_side and abs(dr - dl) >= 4 and da <= 4 and not _is_velocity_like_stop(addr, dr, dl):
                zp_bonus = 100.0 if addr < 0x100 else (-80.0 if 0x0200 <= addr <= 0x02FF else 0.0)
                oam_fit = -(abs(dr - oam_dr) + abs(dl - oam_dl)) if (player_slot is not None and (oam_dr or oam_dl)) else 0.0
                x_scored.append((zp_bonus + oam_fit + abs(dr - dl) * 0.2 - da * 2.0, addr))
    x_scored.sort(key=lambda item: (-item[0], item[1]))
    x_cands = tuple(addr for _, addr in x_scored[:8])
    player_x_addr = x_cands[0] if x_cands else None

    # 4. Locate player_y_addr using A/U/D deltas + spatial pairing with player_x_addr.
    y_scored: list[tuple[float, int]] = []
    for addr in range(ram_size):
        if 0x0100 <= addr <= 0x01FF or addr == controller_addr or addr in x_cands[:4]:
            continue
        da = _signed_byte_delta(idle_ram[addr], rams["A"][addr])
        du = _signed_byte_delta(idle_ram[addr], rams["U"][addr])
        dd = _signed_byte_delta(idle_ram[addr], rams["D"][addr])
        dr = abs(_signed_byte_delta(idle_ram[addr], rams["R"][addr]))
        dl = abs(_signed_byte_delta(idle_ram[addr], rams["L"][addr]))
        vert_mag = max(abs(da), abs(du - dd))
        is_x_neighbor = player_x_addr is not None and abs(addr - player_x_addr) == 1 and addr < 0x100
        if (vert_mag >= 1 if is_x_neighbor else vert_mag >= 2) and vert_mag <= 64 and dr <= 8 and dl <= 8:
            zp_bonus = 100.0 if addr < 0x100 else (-80.0 if 0x0200 <= addr <= 0x02FF else 0.0)
            pair_bonus = 35.0 if is_x_neighbor else (20.0 if (player_x_addr is not None and abs(addr - player_x_addr) <= 2) else 0.0)
            oam_fit = -(abs(da - oam_da) * 2.0) if (player_slot is not None and abs(oam_da) >= 2) else 0.0
            lr_pen = (dr + dl) * 3.0
            y_scored.append((zp_bonus + pair_bonus + oam_fit - lr_pen + vert_mag * 0.2, addr))
    y_scored.sort(key=lambda item: (-item[0], item[1]))
    y_cands = tuple(addr for _, addr in y_scored[:16])
    player_y_addr = y_cands[0] if y_cands else None

    # 5. Velocity candidates: signed variables that flip sign L vs R and rest at ~0 on idle.
    x_vel_addr: int | None = None
    y_vel_addr: int | None = None
    for addr in range(0x100):
        if addr in (controller_addr, player_y_addr):
            continue
        idle_signed = _signed_byte_delta(0, idle_ram[addr])
        if rams["R"][addr] != rams["L"][addr] and abs(idle_signed) <= 2:
            v_r = _signed_byte_delta(idle_ram[addr], rams["R"][addr])
            v_l = _signed_byte_delta(idle_ram[addr], rams["L"][addr])
            if (v_r >= 2 and v_l <= -2) and addr != player_x_addr:
                x_vel_addr = addr
                break

    # 6. Movie timeline analysis: room variables, CIRAM/PALRAM transitions, speed ceilings, and deeper NMI PPU stack PCs.
    tl = ram_timeline
    measured_scene_transitions: set[int] | None = None
    if movie_entries:
        if tl is None:
            tl = adapter.capture_full_ram_timeline(checkpoint, movie_entries)
            _, mtr, _ = adapter.inspect_sequence(checkpoint, movie_entries[:60], trace_frames=min(len(movie_entries), 40))
            for step in mtr:
                if 0 < step.sp < 0x40 and step.pc >= 0x8000:
                    ppu_stack_pcs.add(step.pc)
        if len(movie_entries) >= 20:
            sc_watches = (
                [ProbeWatch(f"sc{i}", "CIRAM (nametables)", i * 60, 4, signed=False) for i in range(16)]
                + [ProbeWatch(f"sc{16 + i}", "CIRAM (nametables)", 1024 + i * 120, 4, signed=False) for i in range(8)]
                + [ProbeWatch(f"sp{i}", "PALRAM", i * 4, 4, signed=False) for i in range(8)]
            )
            with adapter.spawn_pool(checkpoint, workers=1, expected_trials=1) as sc_pool:
                sc_out = sc_pool.run_trial(0, list(movie_entries), sc_watches, each_frame=True)
            sc_rows = sc_out.watches_per_frame
            if len(sc_rows) >= 2:
                measured_scene_transitions = set()
                for f_i in range(1, len(sc_rows)):
                    cd = sum(1 for k in range(24) if sc_rows[f_i].get(f"sc{k}") != sc_rows[f_i - 1].get(f"sc{k}"))
                    pd = sum(1 for k in range(8) if sc_rows[f_i].get(f"sp{k}") != sc_rows[f_i - 1].get(f"sp{k}"))
                    if cd >= 5 or pd >= 2:
                        measured_scene_transitions.add(f_i)

    room_addrs: tuple[int, ...] = ()
    x_hi_addr: int | None = None
    y_hi_addr: int | None = None
    x_sub_addr: int | None = None
    y_sub_addr: int | None = None
    normal_max_dx = max(4, max(abs(oam_dr), abs(oam_dl), 6) // max(1, eff_probe_frames // 4))
    normal_max_dy = max(4, max(abs(oam_da), 6) // max(1, eff_probe_frames // 4))

    if tl and len(tl) >= 20:
        sample_n = min(len(tl), 800)
        oam_pages = {0x200} | {
            p for p in range(0x300, 0x800, 0x100) if _is_oam_shadow_page(tl[:sample_n], p)
        }
        # Refine player_x_addr against timeline smoothness, rejecting velocity bytes that collapse to 0 on stops
        # and OAM shadow pages ($0200 or game-specific $0300-$0700 shadow), while boosting 16-bit pairs!
        if len(x_cands) >= 2:
            refined_x: list[tuple[float, int]] = []
            for rank_i, xa in enumerate(x_cands):
                if xa == x_vel_addr:
                    continue
                vals_x = [tl[i][xa] for i in range(sample_n)]
                uniq_x = len(set(vals_x))
                subpix_jumps = sum(
                    1
                    for i in range(1, sample_n)
                    if vals_x[i] > 4 and vals_x[i - 1] > 4 and _wrapped_byte_dist(vals_x[i - 1], vals_x[i]) >= 28
                )
                # Velocity bytes collapse back to ~0 on `stop` probe OR on timeline plateaus while position persists!
                dr_x = _signed_byte_delta(idle_ram[xa], rams["R"][xa])
                dl_x = _signed_byte_delta(idle_ram[xa], rams["L"][xa])
                zero_frac = sum(1 for v in vals_x[min(12, sample_n // 4) :] if v == 0) / max(1, sample_n - min(12, sample_n // 4))
                vel_collapse_pen = 85.0 if (
                    _is_velocity_like_stop(xa, dr_x, dl_x)
                    or (zero_frac >= 0.35 and max(vals_x) >= 16 and idle_ram[xa] <= 4)
                ) else 0.0
                hi_partner = _infer_hi_addr(tl[:sample_n], xa, exclude={a for a in (controller_addr, player_y_addr) if a is not None})
                if hi_partner is not None and hi_partner == xa + 1:
                    pair_16_bonus = 44.0  # native 6502 little-endian (lo, lo+1)
                elif hi_partner is not None and hi_partner == xa - 1:
                    pair_16_bonus = 18.0  # big-endian / prev-frame shadow
                elif hi_partner is not None:
                    pair_16_bonus = 12.0
                else:
                    pair_16_bonus = 0.0
                zp_b = 120.0 if xa < 0x100 else (-140.0 if (xa & 0xFF00) in oam_pages else 0.0)
                span_b = min(uniq_x, 40) * 0.8 if uniq_x >= 4 else -30.0
                eff_jumps = subpix_jumps if subpix_jumps >= 3 else 0
                scratch_spikes = 0
                for si in range(1, sample_n - 2):
                    if vals_x[si] > 4 and vals_x[si - 1] > 4 and _wrapped_byte_dist(vals_x[si - 1], vals_x[si]) >= 12:
                        if any(_wrapped_byte_dist(vals_x[si - 1], vals_x[k]) <= 8 for k in range(si + 1, min(sample_n, si + 4))):
                            scratch_spikes += 1
                refined_x.append((zp_b + span_b + pair_16_bonus - vel_collapse_pen - eff_jumps * 15.0 - min(scratch_spikes, 3) * 20.0 - rank_i * 2.0, xa))
            refined_x.sort(key=lambda item: (-item[0], item[1]))
            if refined_x:
                x_cands = tuple(addr for _, addr in refined_x[:8])
                player_x_addr = x_cands[0]
            if x_vel_addr is None:
                for cand_v in x_cands[1:]:
                    idle_s = _signed_byte_delta(0, idle_ram[cand_v])
                    vr_s = _signed_byte_delta(idle_ram[cand_v], rams["R"][cand_v])
                    vl_s = _signed_byte_delta(idle_ram[cand_v], rams["L"][cand_v])
                    if cand_v < 0x100 and abs(idle_s) <= 2 and vr_s >= 2 and vl_s <= -2:
                        v_vals = [tl[i][cand_v] for i in range(sample_n)]
                        if sum(1 for v in v_vals if v == 0) >= sample_n // 4:
                            x_vel_addr = cand_v
                            break

        # Refine player_y_addr against timeline smoothness & continuous pixel span (reject discrete/velocity bytes).
        if len(y_cands) >= 2:
            refined_y: list[tuple[float, int]] = []
            y_vel_cands: list[int] = []
            for rank_i, ya in enumerate(y_cands):
                vals_y = [tl[i][ya] for i in range(sample_n)]
                uniq_y = len(set(vals_y))
                jumps = sum(
                    1
                    for i in range(1, sample_n)
                    if abs(vals_y[i] - vals_y[i - 1]) in range(25, 190)
                )
                max_1f_y = max((abs(vals_y[i] - vals_y[i - 1]) for i in range(1, sample_n)), default=0)
                zero_frac_y = sum(1 for v in vals_y[min(12, sample_n // 4) :] if v == 0) / max(1, sample_n - min(12, sample_n // 4))
                idle_y_s = _signed_byte_delta(0, idle_ram[ya])
                is_y_vel = abs(idle_y_s) <= 2 and (
                    any(vals_y[i - 1] <= 4 and 128 <= vals_y[i] <= 232 for i in range(1, sample_n))
                    or (zero_frac_y >= 0.40 and max_1f_y >= 32)
                )
                if is_y_vel:
                    y_vel_cands.append(ya)
                vel_pen_y = 95.0 if is_y_vel else 0.0
                in_bounds = sum(1 for v in vals_y if 1 <= v <= 239) / sample_n
                span_bonus = min(uniq_y, 60) * 1.2 if uniq_y >= 15 else -50.0
                zp_b = 100.0 if ya < 0x100 else (-140.0 if (ya & 0xFF00) in oam_pages else 0.0)
                pair_b = 20.0 if (player_x_addr is not None and abs(ya - player_x_addr) == 1) else 0.0
                refined_y.append((zp_b + pair_b + span_bonus + in_bounds * 20.0 - vel_pen_y - jumps * 1.5 - rank_i * 0.5, ya))
            refined_y.sort(key=lambda item: (-item[0], item[1]))
            y_cands = tuple(addr for _, addr in refined_y[:8])
            player_y_addr = y_cands[0]
            if y_vel_addr is None and y_vel_cands:
                y_vel_addr = next((cand_v for cand_v in y_vel_cands if cand_v != player_y_addr), None)

        excl = {a for a in (controller_addr, player_x_addr, player_y_addr, x_vel_addr, y_vel_addr) if a is not None}
        excl.update(x_cands[:3])
        excl.update(y_cands[:3])
        active_probes = [
            k
            for k in ("R", "L", "A", "U", "D")
            if player_x_addr is None or abs(_signed_byte_delta(idle_ram[player_x_addr], rams[k][player_x_addr])) < 64
        ]
        for addr in range(0x100):
            if sum(1 for k in active_probes if rams[k][addr] != idle_ram[addr]) >= 2:
                excl.add(addr)

        # Identify 16-bit X/Y high bytes and subpixel bytes BEFORE room_addrs
        if player_x_addr is not None:
            x_hi_excl = {a for a in (controller_addr, player_y_addr, x_vel_addr) if a is not None}
            x_hi_addr = _infer_hi_addr(tl, player_x_addr, exclude=x_hi_excl)
            if x_hi_addr is None:
                # Run a 180f run+jump sprint probe across the first 256px screen seam / hill
                sprint_seq = (["|.B.....R|"] * 20 + ["|AB.....R|"] * 16) * 5
                sprint_tl = adapter.capture_full_ram_timeline(checkpoint, sprint_seq)
                x_hi_addr = _infer_hi_addr(sprint_tl, player_x_addr, exclude=x_hi_excl)
            if x_hi_addr is not None:
                excl.add(x_hi_addr)
            x_sub_addr = _infer_subpixel_addr(tl, player_x_addr, exclude=excl)
            if x_sub_addr is not None:
                excl.add(x_sub_addr)

        if player_y_addr is not None:
            y_hi_excl = {a for a in (controller_addr, player_x_addr, x_hi_addr, y_vel_addr) if a is not None}
            y_hi_addr = _infer_hi_addr(tl, player_y_addr, exclude=y_hi_excl)
            if y_hi_addr is not None:
                excl.add(y_hi_addr)
            y_sub_addr = _infer_subpixel_addr(tl, player_y_addr, exclude=excl)
            if y_sub_addr is not None:
                excl.add(y_sub_addr)

        room_addrs = _infer_room_addrs(
            tl,
            exclude=excl,
            x_addr=player_x_addr,
            y_addr=player_y_addr,
            x_hi_addr=x_hi_addr,
            scene_transitions=measured_scene_transitions,
        )

        if player_x_addr is not None:
            dx_samples: list[int] = []
            dy_samples: list[int] = []
            trans_f = measured_scene_transitions or set()
            for i in range(1, len(tl)):
                if any(abs(i - tf) <= 2 for tf in trans_f):
                    continue
                same_room = not room_addrs or all(tl[i][ra] == tl[i - 1][ra] for ra in room_addrs)
                if not same_room:
                    continue
                x0, x1 = tl[i - 1][player_x_addr], tl[i][player_x_addr]
                y0 = tl[i - 1][player_y_addr] if player_y_addr is not None else 1
                y1 = tl[i][player_y_addr] if player_y_addr is not None else 1
                if (x0 == 0 and y0 == 0) or (x1 == 0 and y1 == 0):
                    continue
                dx = _wrapped_byte_dist(x0, x1)
                if dx <= 16:
                    dx_samples.append(dx)
                if player_y_addr is not None:
                    dy = _wrapped_byte_dist(y0, y1)
                    if dy <= 20:
                        dy_samples.append(dy)
            if dx_samples:
                dx_samples.sort()
                normal_max_dx = max(4, dx_samples[min(len(dx_samples) - 1, int(len(dx_samples) * 0.98))])
            if dy_samples:
                dy_samples.sort()
                normal_max_dy = max(4, dy_samples[min(len(dy_samples) - 1, int(len(dy_samples) * 0.98))])
    else:
        # Even without a full movie, run a 180f run+jump probe to catch 16-bit X_hi page wrap & subpixels!
        if player_x_addr is not None:
            sprint_seq = (["|.B.....R|"] * 20 + ["|AB.....R|"] * 16) * 5
            sprint_tl = adapter.capture_full_ram_timeline(checkpoint, sprint_seq)
            x_hi_excl = {a for a in (controller_addr, player_y_addr, x_vel_addr) if a is not None}
            x_hi_addr = _infer_hi_addr(sprint_tl, player_x_addr, exclude=x_hi_excl)
            sub_excl = set(x_hi_excl) | ({x_hi_addr} if x_hi_addr is not None else set())
            x_sub_addr = _infer_subpixel_addr(sprint_tl, player_x_addr, exclude=sub_excl)

    return NesRamMap(
        controller_addr=controller_addr,
        player_oam_slot=player_slot,
        player_x_addr=player_x_addr,
        player_y_addr=player_y_addr,
        x_vel_addr=x_vel_addr,
        y_vel_addr=y_vel_addr,
        room_addrs=room_addrs,
        normal_max_dx=normal_max_dx,
        normal_max_dy=normal_max_dy,
        player_x_hi_addr=x_hi_addr,
        player_y_hi_addr=y_hi_addr,
        x_subpixel_addr=x_sub_addr,
        y_subpixel_addr=y_sub_addr,
        ppu_stack_pcs=tuple(sorted(ppu_stack_pcs)),
        x_candidates=x_cands,
        y_candidates=y_cands,
        detail={
            "oam_dx_R": oam_dr,
            "oam_dx_L": oam_dl,
            "oam_dy_A": oam_da,
            "timeline_frames": len(tl) if tl else 0,
        },
    )
