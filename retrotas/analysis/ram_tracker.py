"""RAM diffing, automatic variable classification, and object-table stride detection."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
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
            if 0 <= addr < self.size and addr not in seen and len(selected) < limit:
                seen.add(addr)
                selected.append(addr)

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

    strides = _detect_strides([a for a in dynamic_addrs if not 0x0100 <= a <= 0x01FF])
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
    for addr in priority:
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


def _infer_x_hi_addr(
    frames_ram: list[bytes],
    x_lo_addr: int,
    *,
    exclude: set[int],
) -> int | None:
    """Detect the high-byte / screen-page coordinate incremented on 8-bit X wraparound (255->0)."""
    if len(frames_ram) < 8:
        return None
    carry_up: list[int] = []
    carry_dn: list[int] = []
    for i in range(1, len(frames_ram)):
        x0, x1 = frames_ram[i - 1][x_lo_addr], frames_ram[i][x_lo_addr]
        if x0 >= 192 and x1 <= 64:
            carry_up.append(i)
        elif x0 <= 64 and x1 >= 192:
            carry_dn.append(i)
    if not carry_up and not carry_dn:
        return None
    best: tuple[int, int] = (0, -1)
    for addr in range(0x200):
        if addr in exclude or addr == x_lo_addr or 0x0100 <= addr <= 0x01FF:
            continue
        hits = sum(1 for i in carry_up if frames_ram[i][addr] == ((frames_ram[i - 1][addr] + 1) & 0xFF))
        hits += sum(1 for i in carry_dn if frames_ram[i][addr] == ((frames_ram[i - 1][addr] - 1) & 0xFF))
        total_changes = sum(1 for i in range(1, len(frames_ram)) if frames_ram[i][addr] != frames_ram[i - 1][addr])
        if hits > 0 and total_changes <= len(carry_up) + len(carry_dn) + 2:
            score = hits * 10 - total_changes
            if score > best[0]:
                best = (score, addr)
    return best[1] if best[1] >= 0 else None


def auto_reach_gameplay(
    adapter: ChimeraAdapter,
    *,
    max_intro_frames: int = 240,
    step_frames: int = 24,
) -> tuple[int, list[str]]:
    """Autonomously navigate NES title screens & intros from frame 0 until Left/Right produces player motion."""
    from retrotas.adapters.chimera_client import decode_oam

    header = "LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"
    patterns: list[tuple[str, list[str]]] = [
        ("immediate", []),
        ("single_start", [("|...S....|" if i in (16, 17, 112, 113) else "|........|") for i in range(max_intro_frames)]),
        (
            "start_then_a",
            [
                ("|...S....|" if i in (16, 17, 128, 129) else ("|A.......|" if i in (48, 49, 80, 81, 160, 161, 192, 193) else "|........|"))
                for i in range(max_intro_frames)
            ],
        ),
        ("delayed_start", [("|...S....|" if i in (48, 49, 96, 97, 160, 161) else "|........|") for i in range(max_intro_frames)]),
    ]

    def _is_ckpt_controllable(ck: Checkpoint) -> bool:
        dr, _, _ = adapter.read_domains_at(ck, ["|.......R|"] * 8, domains=("RAM", "OAM"))
        dl, _, _ = adapter.read_domains_at(ck, ["|......L.|"] * 8, domains=("RAM", "OAM"))
        rr = dr.get("RAM") or adapter.inspect_sequence(ck, ["|.......R|"] * 8, trace_frames=-1)[0]
        rl = dl.get("RAM") or adapter.inspect_sequence(ck, ["|......L.|"] * 8, trace_frames=-1)[0]
        if rr == rl:
            return False
        or_map = {int(s["slot"]): int(s["x"]) for s in decode_oam(dr.get("OAM", b""), only_visible=True)}
        ol_map = {int(s["slot"]): int(s["x"]) for s in decode_oam(dl.get("OAM", b""), only_visible=True)}
        if any(sl in ol_map and 2 <= _signed_byte_delta(ol_map[sl], or_map[sl]) <= 64 for sl in or_map):
            return True
        r0 = ck.ram
        zp_hits = sum(
            1
            for a in range(0x100)
            if 2 <= _signed_byte_delta(r0[a], rr[a]) <= 48 and -48 <= _signed_byte_delta(r0[a], rl[a]) <= -2
        )
        return zp_hits >= 1

    for _pname, body in patterns:
        if not body:
            mov = [header] + ["|........|"] * 16
            ck0 = adapter.create_checkpoint(mov, 2)
            try:
                if _is_ckpt_controllable(ck0):
                    return 2, [header, "|........|", "|........|"]
            finally:
                ck0.close()
            continue

        cur_f = step_frames
        cur_ck = adapter.create_checkpoint([header] + body, cur_f)
        try:
            if _is_ckpt_controllable(cur_ck):
                return cur_f, [header] + body[:cur_f]
            while cur_f + step_frames <= max_intro_frames:
                nxt_f = cur_f + step_frames
                nxt_ck = adapter.advance_checkpoint(cur_ck, body[cur_f:nxt_f])
                cur_ck.close()
                cur_ck = nxt_ck
                cur_f = nxt_f
                if _is_ckpt_controllable(cur_ck):
                    return cur_f, [header] + body[:cur_f]
        finally:
            cur_ck.close()

    # Fallback: return after brief 30f Start warmup if game checks other buttons or vertical motion first.
    fallback_body = [("|...S....|" if i in (8, 9) else "|........|") for i in range(40)]
    return 40, [header] + fallback_body


def _infer_room_addrs(
    frames_ram: list[bytes],
    *,
    exclude: set[int],
    x_addr: int | None,
    y_addr: int | None,
) -> tuple[int, ...]:
    """Identify plateau variables (room/screen/level IDs) synced with navigation transitions."""
    n = len(frames_ram)
    if n < 30:
        return ()

    # Detect screen scroll / transition frames where X or Y jumps sharply (> 96px) or zeroes.
    scroll_frames: set[int] = set()
    for i in range(1, n):
        for ca in (x_addr, y_addr):
            if ca is not None and abs(frames_ram[i][ca] - frames_ram[i - 1][ca]) > 96:
                scroll_frames.add(i)

    max_changes = max(6, n // 45)
    min_plateau_req = min(60, max(12, n // 15))
    scored: list[tuple[float, int]] = []
    for addr in range(0x100):
        if addr in exclude or 0x0100 <= addr <= 0x01FF:
            continue
        vals = [buf[addr] for buf in frames_ram]
        changes = [i for i in range(1, n) if vals[i] != vals[i - 1]]
        if not (1 <= len(changes) <= max_changes):
            continue
        deltas = [vals[i] - vals[i - 1] for i in changes]
        plateau_lengths = [changes[0]] + [changes[k] - changes[k - 1] for k in range(1, len(changes))] + [n - 1 - changes[-1]]
        median_plateau = sorted(plateau_lengths)[len(plateau_lengths) // 2]
        if median_plateau < min_plateau_req:
            continue
        uniq_vals = len(set(vals))
        if uniq_vals < 2:
            continue
        # Prefer integer room/map IDs (+1/-1/small steps) over binary flags or pixel-aligned scroll offsets (multiples of 8).
        state_variety_ratio = (uniq_vals - 1) / max(1, len(changes))
        unit_step_ratio = sum(1 for d in deltas if 1 <= abs(d) <= 6) / max(1, len(deltas))
        small_step_ratio = sum(1 for d in deltas if 1 <= abs(d) <= 16) / max(1, len(deltas))
        sync_hits = sum(1 for c in changes if any(abs(c - sf) <= 8 for sf in scroll_frames))
        two_val_penalty = -35.0 if uniq_vals <= 2 and len(changes) >= 4 else 0.0
        pixel_grid_penalty = -30.0 if (uniq_vals >= 2 and all((v & 0x07) == 0 for v in vals)) else 0.0
        score = (
            unit_step_ratio * 24.0
            + small_step_ratio * 12.0
            + sync_hits * 18.0
            + state_variety_ratio * 25.0
            + min(uniq_vals, 12) * 3.0
            + min(median_plateau, 300) * 0.05
            + two_val_penalty
            + pixel_grid_penalty
        )
        scored.append((score, addr))

    scored.sort(key=lambda item: (-item[0], item[1]))
    # Keep top plateau variables (cap at 3 so room_tuple stays crisp and clean).
    return tuple(addr for _, addr in scored[:3])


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

    probes: dict[str, list[str]] = {
        "idle": ["|........|"] * probe_frames,
        "R": ["|.......R|"] * probe_frames,
        "L": ["|......L.|"] * probe_frames,
        "A": ["|A.......|"] * probe_frames,
        "U": ["|....U...|"] * probe_frames,
        "D": ["|.....D..|"] * probe_frames,
    }
    rams: dict[str, bytes] = {}
    oams: dict[str, dict[int, dict[str, Any]]] = {}
    ppu_stack_pcs: set[int] = set()

    for pname, seq in probes.items():
        if pname == "idle":
            ram, tr, _ = adapter.inspect_sequence(checkpoint, seq, trace_frames=2)
            doms, _, _ = adapter.read_domains_at(checkpoint, seq, domains=("OAM",))
        else:
            tr = []
            doms, _, _ = adapter.read_domains_at(checkpoint, seq, domains=("RAM", "OAM"))
            ram = doms.get("RAM") or adapter.inspect_sequence(checkpoint, seq, trace_frames=-1)[0]
        rams[pname] = ram
        oams[pname] = {int(s["slot"]): s for s in decode_oam(doms.get("OAM", b""), only_visible=True)}
        for step in tr:
            if 0 < step.sp < 0x40 and step.pc >= 0x8000:
                ppu_stack_pcs.add(step.pc)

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
    player_slot: int | None = None
    best_oam_score = -1.0
    oam_dr = 0
    oam_dl = 0
    oam_da = 0
    for sl, s0 in oams["idle"].items():
        if sl in oams["R"] and sl in oams["L"]:
            dxr = _signed_byte_delta(int(s0["x"]), int(oams["R"][sl]["x"]))
            dxl = _signed_byte_delta(int(s0["x"]), int(oams["L"][sl]["x"]))
            if 2 <= dxr <= 48 and -48 <= dxl <= -2:
                dya = _signed_byte_delta(int(s0["y"]), int(oams["A"][sl]["y"])) if sl in oams["A"] else 0
                sc = float(dxr - dxl) + abs(dya) * 0.5
                if sc > best_oam_score:
                    best_oam_score = sc
                    player_slot = sl
                    oam_dr, oam_dl, oam_da = dxr, dxl, dya

    # 3. Locate player_x_addr (prefer Zero Page < $100 over shadow OAM pages $0200..$07FF).
    idle_ram = rams["idle"]
    ram_size = len(idle_ram)
    x_scored: list[tuple[float, int]] = []
    for addr in range(ram_size):
        if 0x0100 <= addr <= 0x01FF or addr == controller_addr:
            continue
        dr = _signed_byte_delta(idle_ram[addr], rams["R"][addr])
        dl = _signed_byte_delta(idle_ram[addr], rams["L"][addr])
        da = abs(_signed_byte_delta(idle_ram[addr], rams["A"][addr]))
        if dr >= 2 and dl <= -2 and 4 <= (dr - dl) <= 96 and da <= 4:
            zp_bonus = 100.0 if addr < 0x100 else 0.0
            oam_fit = -(abs(dr - oam_dr) + abs(dl - oam_dl)) if player_slot is not None else 0.0
            x_scored.append((zp_bonus + oam_fit - da * 2.0, addr))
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
            zp_bonus = 100.0 if addr < 0x100 else 0.0
            pair_bonus = 35.0 if is_x_neighbor else (20.0 if (player_x_addr is not None and abs(addr - player_x_addr) <= 2) else 0.0)
            oam_fit = -(abs(da - oam_da) * 2.0) if (player_slot is not None and abs(oam_da) >= 2) else 0.0
            lr_pen = (dr + dl) * 3.0
            y_scored.append((zp_bonus + pair_bonus + oam_fit - lr_pen + vert_mag * 0.2, addr))
    y_scored.sort(key=lambda item: (-item[0], item[1]))
    y_cands = tuple(addr for _, addr in y_scored[:16])
    player_y_addr = y_cands[0] if y_cands else None

    # 5. Velocity candidates: signed variables that flip sign L vs R or jump on A and return to 0 on idle.
    x_vel_addr: int | None = None
    y_vel_addr: int | None = None
    for addr in range(0x100):
        if addr in (controller_addr, player_x_addr, player_y_addr):
            continue
        if rams["R"][addr] != rams["L"][addr] and idle_ram[addr] == 0:
            v_r = _signed_byte_delta(0, rams["R"][addr])
            v_l = _signed_byte_delta(0, rams["L"][addr])
            if (v_r > 0 and v_l < 0) or (v_r < 0 and v_l > 0) or abs(v_r - v_l) >= 2:
                x_vel_addr = addr
                break

    # 6. Movie timeline analysis: room variables, legal speed ceilings, and deeper NMI PPU stack PCs.
    tl = ram_timeline
    if tl is None and movie_entries:
        tl = adapter.capture_full_ram_timeline(checkpoint, movie_entries)
        _, mtr, _ = adapter.inspect_sequence(checkpoint, movie_entries[:60], trace_frames=min(len(movie_entries), 40))
        for step in mtr:
            if 0 < step.sp < 0x40 and step.pc >= 0x8000:
                ppu_stack_pcs.add(step.pc)

    room_addrs: tuple[int, ...] = ()
    normal_max_dx = max(4, max(abs(oam_dr), abs(oam_dl), 6) // max(1, probe_frames // 4))
    normal_max_dy = max(4, max(abs(oam_da), 6) // max(1, probe_frames // 4))

    if tl and len(tl) >= 20:
        # Refine player_y_addr against timeline smoothness & continuous pixel span (reject discrete 4-value mode flags).
        if len(y_cands) >= 2:
            sample_n = min(len(tl), 800)
            refined_y: list[tuple[float, int]] = []
            for rank_i, ya in enumerate(y_cands):
                vals_y = [tl[i][ya] for i in range(sample_n)]
                uniq_y = len(set(vals_y))
                jumps = sum(
                    1
                    for i in range(1, sample_n)
                    if abs(vals_y[i] - vals_y[i - 1]) in range(25, 190)
                )
                in_bounds = sum(1 for v in vals_y if 1 <= v <= 239) / sample_n
                span_bonus = min(uniq_y, 60) * 1.2 if uniq_y >= 15 else -50.0
                zp_b = 40.0 if ya < 0x100 else 0.0
                pair_b = 20.0 if (player_x_addr is not None and abs(ya - player_x_addr) == 1) else 0.0
                refined_y.append((zp_b + pair_b + span_bonus + in_bounds * 20.0 - jumps * 1.5 - rank_i * 0.5, ya))
            refined_y.sort(key=lambda item: (-item[0], item[1]))
            y_cands = tuple(addr for _, addr in refined_y[:8])
            player_y_addr = y_cands[0]

        excl = {a for a in (controller_addr, player_x_addr, player_y_addr, x_vel_addr, y_vel_addr) if a is not None}
        excl.update(x_cands[:3])
        excl.update(y_cands[:3])
        # Room/stage IDs NEVER shift across multiple normal directional pushes inside the same room.
        # Only exclude an address if it shifts in >=2 non-warping probes (e.g. facing/state flags).
        active_probes = [
            k
            for k in ("R", "L", "A", "U", "D")
            if player_x_addr is None or abs(_signed_byte_delta(idle_ram[player_x_addr], rams[k][player_x_addr])) < 64
        ]
        for addr in range(0x100):
            if sum(1 for k in active_probes if rams[k][addr] != idle_ram[addr]) >= 2:
                excl.add(addr)
        # Identify 16-bit X high byte (screen page) BEFORE room_addrs so page wraps don't masquerade as room IDs.
        if player_x_addr is not None:
            x_hi_excl = {a for a in (controller_addr, player_y_addr) if a is not None}
            x_hi_addr = _infer_x_hi_addr(tl, player_x_addr, exclude=x_hi_excl)
            if x_hi_addr is not None:
                excl.add(x_hi_addr)
        else:
            x_hi_addr = None

        room_addrs = _infer_room_addrs(tl, exclude=excl, x_addr=player_x_addr, y_addr=player_y_addr)

        if player_x_addr is not None:
            dx_samples: list[int] = []
            dy_samples: list[int] = []
            for i in range(1, len(tl)):
                same_room = not room_addrs or all(tl[i][ra] == tl[i - 1][ra] for ra in room_addrs)
                if not same_room:
                    continue
                x0, x1 = tl[i - 1][player_x_addr], tl[i][player_x_addr]
                y0 = tl[i - 1][player_y_addr] if player_y_addr is not None else 1
                y1 = tl[i][player_y_addr] if player_y_addr is not None else 1
                if (x0 == 0 and y0 == 0) or (x1 == 0 and y1 == 0):
                    continue
                dx = _wrapped_byte_dist(x0, x1)
                if dx < 64:
                    dx_samples.append(dx)
                if player_y_addr is not None:
                    dy = _wrapped_byte_dist(y0, y1)
                    if dy < 64:
                        dy_samples.append(dy)
            if dx_samples:
                dx_samples.sort()
                normal_max_dx = max(4, dx_samples[min(len(dx_samples) - 1, int(len(dx_samples) * 0.99))])
            if dy_samples:
                dy_samples.sort()
                normal_max_dy = max(4, dy_samples[min(len(dy_samples) - 1, int(len(dy_samples) * 0.99))])
    else:
        # Even without a full movie, run a 48f sprint probe to catch 16-bit X_hi page wrap!
        x_hi_addr = None
        if player_x_addr is not None:
            sprint_tl = adapter.capture_full_ram_timeline(checkpoint, ["|.B.....R|"] * 48)
            x_hi_addr = _infer_x_hi_addr(sprint_tl, player_x_addr, exclude={a for a in (controller_addr, player_y_addr) if a is not None})

    # Re-filter room_addrs so x_hi_addr isn't mislabeled as a room transition if we also want world_x tracking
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
