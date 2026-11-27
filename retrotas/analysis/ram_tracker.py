"""RAM diffing, automatic variable classification, and object-table stride detection."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from retrotas.adapters.base import ByteDiff, ProbeWatch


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
