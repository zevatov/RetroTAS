"""Go-Explore deterministic cell archive & high-throughput native exploration engine for NES."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass, field
import gc
import math
import random
from typing import Any, Callable, Sequence

from retrotas.adapters.base import ReplayVerification
from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter, decode_oam, read_nes_address_safe
from retrotas.adapters.quickernes_native import (
    EXPLORE_FRAME_BAD_ACCESS,
    EXPLORE_FRAME_LAG,
    FLAG_MASK_NTAB,
    PAD_BYTE_TO_LINE,
    QuickerNesHandle,
    QuickerNesWorkerPool,
    RtExploreSpec,
    SOCD_CLEAN_PAD_TABLE,
    entries_to_pad_bytes,
    pc_bitmap_has,
    quickernes_native_available,
)
from retrotas.analysis.game_memory import GameMemory
from retrotas.analysis.ram_tracker import NesRamMap
from retrotas.fuzz.mutators import (
    PHASE4C_EXPLOIT_STRATEGIES,
    WALL_CLIP_STRATEGIES,
    mutate_nes_entries,
    targeted_hunt_mutations,
)
from retrotas.probes.detectors import (
    ClipOrZipEvent,
    WallBarrier,
    detect_lag_frame_trigger,
    detect_nes_physics_clip_or_skip,
    hud_masked_ciram_diff,
    hud_masked_ciram_sig,
)

CellKey = tuple[tuple[int, ...], int, int, int, int]


def _extract_world_x(ram: bytes, ram_map: NesRamMap) -> int | None:
    if ram_map.player_x_addr is None or not (0 <= ram_map.player_x_addr < len(ram)):
        return None
    lo = int(ram[ram_map.player_x_addr])
    hi = (
        int(ram[ram_map.player_x_hi_addr])
        if (ram_map.player_x_hi_addr is not None and 0 <= ram_map.player_x_hi_addr < len(ram))
        else 0
    )
    return (hi << 8) | lo

_BASE_MACROS: tuple[list[str], ...] = (
    ["|.......R|"] * 24,
    ["|.B.....R|"] * 24,
    ["|A......R|"] * 12 + ["|.......R|"] * 12,
    ["|AB.....R|"] * 14 + ["|.B.....R|"] * 10,
    ["|......L.|"] * 24,
    ["|A.....L.|"] * 12 + ["|......L.|"] * 12,
    ["|....U...|"] * 20,
    ["|.....D..|"] * 20,
    ["|...S....|"] * 2 + ["|.......R|"] * 22,
    ["|.B...U.R|"] * 24,
    ["|AB.....R|"] * 6 + ["|AB....L.|"] * 6 + ["|AB.....R|"] * 12,
    ["|........|"] * 24,
)


def compute_behavior_cell(
    ram: bytes,
    ram_map: NesRamMap,
    *,
    flag_addrs: tuple[int, ...] = (),
    oam_bytes: bytes | None = None,
    vis_sprites_override: int | None = None,
    wram: bytes = b"",
) -> tuple[CellKey, tuple[int, ...], int, int]:
    """Build deterministic cell `(room_tuple, x//16, y//16, visible_oam_bucket, flags_hash)`."""
    room = tuple(
        int(v)
        for a in ram_map.room_addrs[:4]
        if (v := read_nes_address_safe(ram, a, wram=wram)) is not None
    )
    wx = _extract_world_x(ram, ram_map)
    x_bucket = wx // 16 if wx is not None else 0
    py_hi_addr: int | None = getattr(ram_map, "player_y_hi_addr", None)
    py_lo = read_nes_address_safe(ram, ram_map.player_y_addr, wram=wram) if ram_map.player_y_addr is not None else None
    py_hi = read_nes_address_safe(ram, py_hi_addr, wram=wram) if py_hi_addr is not None else 0
    py = (((py_hi or 0) << 8) | int(py_lo)) if py_lo is not None else 0
    y_bucket = py // 16
    if vis_sprites_override is not None:
        vis_sprites = int(vis_sprites_override)
    elif oam_bytes is not None and len(oam_bytes) >= 4:
        vis_sprites = sum(1 for s in range(min(64, len(oam_bytes) // 4)) if oam_bytes[s * 4] < 0xEF)
    else:
        vis_sprites = len(decode_oam(ram[0x200:0x300], only_visible=True)) if len(ram) >= 0x300 else 0
    oam_bucket = vis_sprites // 4
    if flag_addrs:
        fh = 2166136261
        any_f = False
        for a in flag_addrs[:4]:
            fv = read_nes_address_safe(ram, a, wram=wram)
            if fv is not None:
                any_f = True
                fh = ((fh ^ int(fv)) * 16777619) & 0xFFFFFFFF
        flags_hash = ((fh ^ (fh >> 16)) & 0xFFFF) if any_f else 0
    else:
        flags_hash = 0
    return (room, x_bucket, y_bucket, oam_bucket, flags_hash), room, wx or 0, py


def _build_explore_spec(ram_map: NesRamMap, flag_addrs: tuple[int, ...]) -> tuple[RtExploreSpec, int]:
    spec = RtExploreSpec()
    spec.x_lo_addr = int(ram_map.player_x_addr) if ram_map.player_x_addr is not None else -1
    spec.x_hi_addr = int(ram_map.player_x_hi_addr) if ram_map.player_x_hi_addr is not None else -1
    spec.y_lo_addr = int(ram_map.player_y_addr) if ram_map.player_y_addr is not None else -1
    y_hi = getattr(ram_map, "player_y_hi_addr", None)
    x_sub = getattr(ram_map, "x_subpixel_addr", None)
    y_sub = getattr(ram_map, "y_subpixel_addr", None)
    spec.y_hi_addr = int(y_hi) if y_hi is not None else -1
    spec.x_sub_addr = int(x_sub) if x_sub is not None else -1
    spec.y_sub_addr = int(y_sub) if y_sub is not None else -1
    r_slice = tuple(int(a) for a in ram_map.room_addrs[:4])
    for i in range(4):
        spec.room_addrs[i] = r_slice[i] if i < len(r_slice) else -1
    f_slice = tuple(int(a) for a in flag_addrs[:4])
    for i in range(4):
        spec.flag_addrs[i] = f_slice[i] if i < len(f_slice) else -1
    return spec, len(r_slice)


def _unpack_room_tuple(room_packed: int, n_rooms: int) -> tuple[int, ...]:
    if n_rooms <= 0:
        return ()
    if n_rooms == 1:
        return (room_packed & 0xFF,)
    if n_rooms == 2:
        return (room_packed & 0xFF, (room_packed >> 8) & 0xFF)
    if n_rooms == 3:
        return (room_packed & 0xFF, (room_packed >> 8) & 0xFF, (room_packed >> 16) & 0xFF)
    return (
        room_packed & 0xFF,
        (room_packed >> 8) & 0xFF,
        (room_packed >> 16) & 0xFF,
        (room_packed >> 24) & 0xFF,
    )


def _mutate_pad_bytes_fast(
    seed: bytes,
    rng: random.Random,
    *,
    horizon: int,
    allow_socd: bool,
) -> bytes:
    n = len(seed)
    if n == 0:
        buf = bytearray(max(8, horizon))
    else:
        buf = bytearray(seed[:horizon])
    cur_len = len(buf)
    op = rng.randrange(7)
    if op == 0:
        # Burst toggle
        st = rng.randrange(cur_len)
        dur = rng.randint(1, min(12, cur_len - st))
        mask = 1 << rng.choice((0, 1, 4, 5, 6, 7, 0, 7))
        if rng.random() < 0.35:
            mask |= 1 << rng.choice((0, 1, 6, 7))
        for i in range(st, st + dur):
            buf[i] ^= mask
    elif op == 1:
        # Subpixel 1f L/R micro-oscillation
        if cur_len < 2:
            buf[0] ^= 0x80
        else:
            st = rng.randrange(cur_len - 1)
            dur = rng.randint(2, min(10, cur_len - st))
            base_b = buf[st] & 0x03
            for k, i in enumerate(range(st, st + dur)):
                buf[i] = base_b | (0x80 if (k & 1) == 0 else 0x40)
    elif op == 2:
        # Hold stretch / compress
        idx = rng.randrange(cur_len)
        if cur_len < horizon and rng.random() < 0.6:
            rep = rng.randint(1, min(6, horizon - cur_len))
            buf[idx:idx] = bytes([buf[idx]]) * rep
        elif cur_len > max(8, horizon // 2):
            drop = rng.randint(1, min(4, cur_len - max(8, horizon // 2)))
            del buf[idx : idx + drop]
    elif op == 3:
        # Edge 1-2f jump/action pulse
        idx = rng.randrange(cur_len)
        pulse = 0x01 if rng.random() < 0.65 else (0x02 if rng.random() < 0.8 else 0x08)
        for i in range(idx, min(cur_len, idx + rng.randint(1, 3))):
            buf[i] |= pulse
    elif op == 4:
        # Turnaround clip burst (charge dir -> 1-2f opposite + jump/action)
        split = rng.randrange(max(1, cur_len // 3), max(2, (cur_len * 2) // 3))
        d1, d2 = (0x80, 0x40) if rng.random() < 0.7 else (0x40, 0x80)
        act = 0x02 if rng.random() < 0.5 else 0x03
        for i in range(split):
            buf[i] = d1 | (act & 0x02)
        for i in range(split, min(cur_len, split + 2)):
            buf[i] = d2 | act
        for i in range(min(cur_len, split + 2), cur_len):
            buf[i] = d1 | (act & 0x01)
    elif op == 5:
        # Pause-buffer 1f Start tap around frame boundary
        idx = rng.randrange(cur_len)
        buf[idx] = 0x08
        if idx + 1 < cur_len:
            buf[idx + 1] &= ~0x08
    else:
        # Shift window
        shift = rng.randint(1, min(5, cur_len - 1)) if cur_len > 2 else 0
        if shift > 0:
            buf = buf[shift:] + bytearray([buf[-1]]) * shift

    if not allow_socd:
        for i in range(len(buf)):
            buf[i] = SOCD_CLEAN_PAD_TABLE[buf[i]]
    return bytes(buf)


@dataclass
class CellRecord:
    cell_key: CellKey
    min_frame: int
    room: tuple[int, ...]
    world_x: int
    player_y: int
    native_state: bytes
    ram: bytes
    metrohash: tuple[int, int]
    path_entries: list[str]
    visits: int = 1
    bad_access_seen: bool = False
    lag_frames: int = 0
    frontier_score: float = 0.0
    init_dist: float = 0.0
    pc_novel_count: int = 0
    ciram_sig: int = 0
    ciram_bytes: bytes = b""


@dataclass
class GoExploreDiscovery:
    kind: str  # "timesave", "room_transition", "bad_access_or_glitch", "frontier"
    cell_key: CellKey
    frame: int
    old_frame: int | None
    timesave_frames: int
    world_x: int
    room: tuple[int, ...]
    entries: list[str]
    cold_verified: bool | None = None
    cold_detail: str = ""
    socd_used: bool = False
    classification: str = "local_cell_shortcut"
    details: dict[str, Any] = field(default_factory=dict)
    requires_cycle_accurate_emu: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "classification": self.classification,
            "cell_key": [list(self.cell_key[0]), self.cell_key[1], self.cell_key[2], self.cell_key[3], self.cell_key[4]],
            "frame": self.frame,
            "old_frame": self.old_frame,
            "timesave_frames": self.timesave_frames,
            "world_x": self.world_x,
            "room": list(self.room),
            "entries_count": len(self.entries),
            "cold_verified": self.cold_verified,
            "cold_detail": self.cold_detail,
            "socd_used": self.socd_used,
            "details": self.details,
            "requires_cycle_accurate_emu": self.requires_cycle_accurate_emu,
        }


class GoExploreArchive:
    """In-memory deterministic cell archive keeping earliest-frame state & path per cell."""

    def __init__(self, initial_cell: CellRecord) -> None:
        self.cells: dict[CellKey, CellRecord] = {initial_cell.cell_key: initial_cell}
        self.seen_metrohashes: set[tuple[int, int]] = {initial_cell.metrohash}
        self.initial_room = initial_cell.room
        self.init_world_x = initial_cell.world_x
        self.init_player_y = initial_cell.player_y
        self.best_room_rank: tuple[int, int] = (0, initial_cell.world_x)
        self.rooms_seen: set[tuple[int, ...]] = {initial_cell.room}
        self.seen_end_pcs: set[int] = set()
        self.total_updates = 1
        self.timesaves_found: list[tuple[CellKey, int, int]] = []

    def has_better_or_equal(self, key: CellKey, frame: int) -> bool:
        ex = self.cells.get(key)
        return ex is not None and ex.min_frame <= frame

    def add_or_update(self, rec: CellRecord) -> tuple[bool, int]:
        """Insert new cell or replace existing cell when `rec.min_frame` beats stored frame.

        Returns `(is_new_cell, timesave_frames)`.
        """
        self.seen_metrohashes.add(rec.metrohash)
        self.rooms_seen.add(rec.room)
        if rec.init_dist <= 0.0:
            rec.init_dist = float(abs(rec.world_x - self.init_world_x) + abs(rec.player_y - self.init_player_y))
        existing = self.cells.get(rec.cell_key)
        if existing is None:
            self.cells[rec.cell_key] = rec
            self.total_updates += 1
            return True, 0
        if rec.min_frame < existing.min_frame:
            saved = existing.min_frame - rec.min_frame
            rec.visits = existing.visits + 1
            rec.pc_novel_count = max(rec.pc_novel_count, existing.pc_novel_count)
            self.cells[rec.cell_key] = rec
            self.timesaves_found.append((rec.cell_key, existing.min_frame, rec.min_frame))
            self.total_updates += 1
            return False, saved
        existing.visits += 1
        return False, 0

    def select_cell(self, rng: random.Random) -> CellRecord:
        """Select a frontier or rarely-visited cell weighted by rarity, omni-directional excursion, PC novelty, and rooms."""
        records = list(self.cells.values())
        excursions = [abs(r.world_x - self.init_world_x) + abs(r.player_y - self.init_player_y) for r in records]
        max_exc = max(excursions, default=1)
        weights: list[float] = []
        for r, exc in zip(records, excursions, strict=True):
            rarity = 1.0 / math.sqrt(max(1, r.visits))
            room_bonus = 2.2 if r.room != self.initial_room else 1.0
            dist_bonus = 1.0 + (exc / max(1.0, float(max_exc))) * 1.4
            pc_bonus = min(1.5, 0.25 * float(r.pc_novel_count))
            w = rarity * room_bonus * (dist_bonus + pc_bonus) + max(0.0, r.frontier_score) * 0.25
            weights.append(max(0.01, w))
        chosen = rng.choices(records, weights=weights, k=1)[0]
        return chosen

    def furthest_cell(self) -> CellRecord:
        return max(
            self.cells.values(),
            key=lambda r: (
                1 if r.room != self.initial_room else 0,
                r.world_x,
                abs(r.world_x - self.init_world_x) + abs(r.player_y - self.init_player_y),
                -r.min_frame,
            ),
        )

    def summarize(self) -> dict[str, Any]:
        furthest = self.furthest_cell()
        return {
            "cells_discovered": len(self.cells),
            "rooms_seen": [list(r) for r in sorted(self.rooms_seen)],
            "unique_states_hashed": len(self.seen_metrohashes),
            "timesaves_count": len(self.timesaves_found),
            "max_timesave_frames": max((old - new for _, old, new in self.timesaves_found), default=0),
            "furthest_world_x": furthest.world_x,
            "furthest_room": list(furthest.room),
            "furthest_frame": furthest.min_frame,
        }


@dataclass
class GoExploreConfig:
    waves: int = 8
    cells_per_wave: int = 3
    trials_per_cell: int = 28
    horizon_frames: int = 24
    workers: int = 8
    seed: int = 20261203
    allow_socd: bool = False
    verify_runs: int = 10
    dedup_mode: int = 2
    flat_code_map: bool = False
    state_mask_flags: int = 0
    save_memory: bool = True
    verify_top_k: int = 2
    use_concolic: bool = False
    concolic_budget: int = 2
    track_pc_novelty: bool = False
    wall_barriers: tuple[WallBarrier, ...] = ()
    target_pcs: tuple[int, ...] = ()


@dataclass
class GoExploreResult:
    cells_discovered: int
    rooms_seen: list[list[int]]
    unique_states_hashed: int
    total_frames_emulated: int
    dedup_l1_hits: int
    dedup_l2_hits: int
    elapsed_sec: float
    emu_fps: float
    furthest_path: list[str]
    furthest_fm2: str
    furthest_cell: dict[str, Any]
    discoveries: list[GoExploreDiscovery]
    archive_summary: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "cells_discovered": self.cells_discovered,
            "rooms_seen": self.rooms_seen,
            "unique_states_hashed": self.unique_states_hashed,
            "total_frames_emulated": self.total_frames_emulated,
            "dedup_l1_hits": self.dedup_l1_hits,
            "dedup_l2_hits": self.dedup_l2_hits,
            "elapsed_sec": round(self.elapsed_sec, 4),
            "emu_fps": round(self.emu_fps, 1),
            "furthest_path_frames": len(self.furthest_path),
            "furthest_cell": self.furthest_cell,
            "discoveries": [d.to_dict() for d in self.discoveries],
            "archive_summary": self.archive_summary,
        }


def _compute_ciram_fnv1a_sig(ciram: bytes) -> int:
    return hud_masked_ciram_sig(ciram)


def _frames_to_clip_timeline(
    c_frames: Any,
    row_off: int,
    tlen: int,
    cell: CellRecord,
    *,
    ram_map: NesRamMap,
    n_rooms: int,
) -> tuple[list[dict[str, int]], list[int]]:
    has_x_hi = ram_map.player_x_hi_addr is not None
    has_x_sub = getattr(ram_map, "x_subpixel_addr", None) is not None
    has_y_sub = getattr(ram_map, "y_subpixel_addr", None) is not None
    rkeys = tuple(f"r{i}" for i in range(n_rooms))

    def _row(
        f_idx: int,
        wx: int,
        py: int,
        rm: tuple[int, ...],
        x_sub: int,
        y_sub: int,
        lag_bit: int,
    ) -> dict[str, int]:
        d: dict[str, int] = {
            "frame": f_idx,
            "x_lo": wx & 0xFF,
            "y_lo": py & 0xFF,
            "lag_frame": lag_bit,
        }
        if has_x_hi:
            d["x_hi"] = (wx >> 8) & 0xFF
        if has_x_sub:
            d["x_sub"] = x_sub & 0xFF
        if has_y_sub:
            d["y_sub"] = y_sub & 0xFF
        for i, rk in enumerate(rkeys):
            d[rk] = rm[i] if i < len(rm) else 0
        return d

    tl: list[dict[str, int]] = [
        _row(0, cell.world_x, cell.player_y, cell.room, 0, 0, 0)
    ]
    ciram_sigs: list[int] = [int(cell.ciram_sig)]
    for fi in range(tlen):
        fr = c_frames[row_off + fi]
        wx_f = int(fr.world_x)
        py_f = int(fr.world_y)
        rm_f = _unpack_room_tuple(int(fr.room_packed), n_rooms)
        lag_bit = 1 if (int(fr.frame_flags) & EXPLORE_FRAME_LAG) else 0
        tl.append(_row(fi + 1, wx_f, py_f, rm_f, int(fr.x_sub), int(fr.y_sub), lag_bit))
        ciram_sigs.append(int(fr.ciram_sig))
    return tl, ciram_sigs


_CLASSIFICATION_PRIORITY: dict[str, int] = {
    "controlled_ace": 0,
    "wall_bypass_clip": 1,
    "ciram_wall_clip": 2,
    "sequence_break_room": 3,
    "subpixel_zip_anomaly": 4,
    "coord_wrap_or_teleport": 5,
    "velocity_or_coord_jump": 6,
    "lag_frame_trigger": 7,
    "bad_access_or_glitch": 8,
    "frontier_room_transition": 9,
    "local_cell_shortcut": 10,
}


def _classify_explore_discovery(
    *,
    base_kind: str,
    saved_frames: int,
    c_frames: Any,
    row_off: int,
    tlen: int,
    cell: CellRecord,
    rm_end: tuple[int, ...],
    wx_end: int,
    max_abs_dx: int,
    max_abs_dy: int,
    bad_acc: bool,
    end_pc: int,
    lag_frames: int,
    ram_map: NesRamMap,
    n_rooms: int,
    earlier_rooms: set[tuple[int, ...]],
    ciram_bytes: bytes,
    end_ciram_bytes: bytes = b"",
    wall_barriers: tuple[WallBarrier, ...],
) -> tuple[str, dict[str, Any]]:
    details: dict[str, Any] = {
        "base_kind": base_kind,
        "max_abs_dx": max_abs_dx,
        "max_abs_dy": max_abs_dy,
        "lag_frames": lag_frames,
    }
    if bad_acc:
        bad_pc = end_pc if end_pc < 0x8000 else -1
        bad_f = tlen
        for fi in range(tlen):
            fr = c_frames[row_off + fi]
            if (int(fr.frame_flags) & EXPLORE_FRAME_BAD_ACCESS) and int(fr.pc) < 0x8000:
                bad_pc = int(fr.pc)
                bad_f = fi + 1
                break
        if 0 <= bad_pc < 0x8000:
            details["pc"] = f"0x{bad_pc:04X}"
            details["bad_frame"] = bad_f
            return "controlled_ace", details
        if base_kind == "bad_access_or_glitch":
            return "bad_access_or_glitch", details

    dx_gate = max(ram_map.normal_max_dx * 2 + 2, 10)
    dy_gate = max(ram_map.normal_max_dy * 2 + 2, 10)
    barrier_cross = any(
        (wb.direction == "R" and cell.world_x <= wb.wall_x + 4 and wx_end >= wb.wall_x + 6)
        or (wb.direction == "L" and cell.world_x >= wb.wall_x - 4 and wx_end <= wb.wall_x - 6)
        for wb in wall_barriers
    )
    worth_clip_scan = (
        rm_end != cell.room
        or max_abs_dx > dx_gate
        or max_abs_dy > dy_gate
        or barrier_cross
    )
    if worth_clip_scan and tlen >= 1:
        tl, ciram_sigs = _frames_to_clip_timeline(
            c_frames,
            row_off,
            tlen,
            cell,
            ram_map=ram_map,
            n_rooms=n_rooms,
        )
        rkeys = tuple(f"r{i}" for i in range(n_rooms))
        sub_keys_list: list[str] = []
        if getattr(ram_map, "x_subpixel_addr", None) is not None:
            sub_keys_list.append("x_sub")
        if getattr(ram_map, "y_subpixel_addr", None) is not None:
            sub_keys_list.append("y_sub")
        cevs: list[ClipOrZipEvent] = detect_nes_physics_clip_or_skip(
            tl,
            x_key="x_lo",
            x_hi_key="x_hi" if ram_map.player_x_hi_addr is not None else None,
            y_key="y_lo",
            subpixel_keys=tuple(sub_keys_list),
            room_keys=rkeys,
            normal_max_dx=ram_map.normal_max_dx,
            normal_max_dy=ram_map.normal_max_dy,
            earlier_rooms=earlier_rooms or None,
            ciram_bytes=ciram_bytes,
            end_ciram_bytes=end_ciram_bytes,
            ciram_sigs=ciram_sigs,
            wall_barriers=wall_barriers,
        )
        if cevs:
            cevs.sort(key=lambda e: _CLASSIFICATION_PRIORITY.get(e.kind, 99))
            top = cevs[0]
            details["clip_events"] = [
                {"kind": e.kind, "frame": e.frame, "desc": e.description, "details": e.details}
                for e in cevs[:4]
            ]
            return top.kind, details
        ciram_diff = hud_masked_ciram_diff(ciram_bytes, end_ciram_bytes) if (ciram_bytes and end_ciram_bytes) else 0
        if (
            n_rooms == 0
            and len(ciram_sigs) >= 2
            and ciram_sigs[-1] != ciram_sigs[0]
            and (ciram_diff >= 24 or not (ciram_bytes and end_ciram_bytes))
        ):
            details["ciram_diff"] = ciram_diff
            details["ciram_transition"] = True
            return "frontier_room_transition", details
        if (
            base_kind == "timesave"
            and saved_frames >= 4
            and lag_frames >= 3
            and rm_end == cell.room
            and max_abs_dx < 48
            and max_abs_dy < 48
            and len(ciram_sigs) >= 2
            and ciram_sigs[-1] == ciram_sigs[0]
        ):
            lag_evs = detect_lag_frame_trigger(tl, min_streak=2)
            if lag_evs:
                details["lag_events"] = [e.details for e in lag_evs[:3]]
                return "lag_frame_trigger", details

    if base_kind == "room_transition":
        return "frontier_room_transition", details
    if n_rooms == 0 and ciram_bytes and end_ciram_bytes:
        ciram_diff_fb = hud_masked_ciram_diff(ciram_bytes, end_ciram_bytes)
        if ciram_diff_fb >= 24:
            details["ciram_diff"] = ciram_diff_fb
            details["ciram_transition"] = True
            return "frontier_room_transition", details
    return "local_cell_shortcut", details


def run_go_explore_nes(
    adapter: ChimeraAdapter,
    start_ckpt: Checkpoint,
    ram_map: NesRamMap,
    *,
    cfg: GoExploreConfig | None = None,
    flag_addrs: tuple[int, ...] = (),
    macro_library: Sequence[Sequence[str]] | None = None,
    goal_predicate: Callable[[bytes, NesRamMap], bool] | None = None,
    seed_checkpoints: Sequence[Checkpoint] | None = None,
) -> GoExploreResult:
    """Execute high-throughput Go-Explore search backed by native libquickerNES + MetroHash dedup."""
    import time

    if not quickernes_native_available():
        raise RuntimeError("Native libquickerNES is required for GoExplore; run `bash scripts/build_quickernes.sh`.")

    c = cfg or GoExploreConfig()
    rng = random.Random(c.seed)
    rom_bytes = adapter.game.read_bytes()
    header_lines = [l for l in start_ckpt.movie_prefix if not l.startswith("|")]
    if not header_lines:
        header_lines = [f"LogKey:{start_ckpt.input_key}"]
    base_prefix = [l for l in start_ckpt.movie_prefix if l.startswith("|")]

    with QuickerNesHandle(
        rom_bytes,
        flat_code_map=c.flat_code_map,
        state_mask_flags=c.state_mask_flags,
    ) as h0:
        if start_ckpt.native_state is not None:
            if c.state_mask_flags != 0 and len(start_ckpt.native_state) != h0.state_size():
                st0 = h0.convert_state(start_ckpt.native_state, 0, c.state_mask_flags)
                h0.load_state(st0)
            else:
                h0.load_state(start_ckpt.native_state)
                st0 = start_ckpt.native_state
        else:
            h0.step_many(base_prefix, render=False)
            st0 = h0.save_state()
        h0.load_state(st0)
        ram0 = h0.ram_bytes()
        oam0 = h0.read_domain("OAM")
        wram0 = h0.read_domain("WRAM")
        ciram0 = h0.read_domain("CIRAM (nametables)")
        mh0 = h0.metrohash128(include_phase=False)

        k0, r0, wx0, py0 = compute_behavior_cell(
            ram0,
            ram_map,
            flag_addrs=flag_addrs,
            oam_bytes=oam0,
            wram=wram0,
        )
        root_rec = CellRecord(
            cell_key=k0,
            min_frame=len(base_prefix),
            room=r0,
            world_x=wx0,
            player_y=py0,
            native_state=st0,
            ram=ram0,
            metrohash=mh0,
            path_entries=list(base_prefix),
            ciram_sig=_compute_ciram_fnv1a_sig(ciram0),
            ciram_bytes=ciram0,
        )
        archive = GoExploreArchive(root_rec)

        if seed_checkpoints:
            for sc in seed_checkpoints:
                sc_prefix = [l for l in sc.movie_prefix if l.startswith("|")]
                if sc.native_state is not None:
                    if c.state_mask_flags != 0 and len(sc.native_state) != h0.state_size():
                        st_s = h0.convert_state(sc.native_state, 0, c.state_mask_flags)
                    else:
                        st_s = sc.native_state
                else:
                    h0.reset()
                    h0.step_many(sc_prefix, render=False)
                    st_s = h0.save_state()
                h0.load_state(st_s)
                ram_s = h0.ram_bytes()
                oam_s = h0.read_domain("OAM")
                wram_s = h0.read_domain("WRAM")
                ciram_s = h0.read_domain("CIRAM (nametables)")
                mh_s = h0.metrohash128(include_phase=False)
                ks, rs, wxs, pys = compute_behavior_cell(
                    ram_s,
                    ram_map,
                    flag_addrs=flag_addrs,
                    oam_bytes=oam_s,
                    wram=wram_s,
                )
                archive.add_or_update(
                    CellRecord(
                        cell_key=ks,
                        min_frame=len(sc_prefix),
                        room=rs,
                        world_x=wxs,
                        player_y=pys,
                        native_state=st_s,
                        ram=ram_s,
                        metrohash=mh_s,
                        path_entries=sc_prefix,
                        frontier_score=max(0.0, float(abs(wxs - wx0) + abs(pys - py0)) / 32.0),
                        ciram_sig=_compute_ciram_fnv1a_sig(ciram_s),
                        ciram_bytes=ciram_s,
                    )
                )

    earlier_rooms: set[tuple[int, ...]] = set(archive.rooms_seen)
    seen_pc_bitmap = bytearray(8192)
    if c.track_pc_novelty:
        init_bmap, _, _, _ = adapter.run_pc_probe(start_ckpt, ["|........|"])
        if len(init_bmap) == len(seen_pc_bitmap):
            seen_pc_bitmap[:] = init_bmap

    macros: list[list[str]] = [list(m[: c.horizon_frames]) for m in _BASE_MACROS]
    if macro_library:
        for m in macro_library:
            if m:
                macros.append(list(m[: c.horizon_frames]))

    memory: GameMemory | None = GameMemory.for_rom(adapter.game) if c.save_memory else None
    if memory is not None:
        _, saved_macros = memory.load_skills()
        for m in saved_macros.values():
            if m:
                macros.append(list(m[: c.horizon_frames]))

    macro_pad_bytes: list[bytes] = []
    for m in macros:
        pb = entries_to_pad_bytes(m)
        if not c.allow_socd:
            pb = bytes(SOCD_CLEAN_PAD_TABLE[b] for b in pb)
        if pb:
            macro_pad_bytes.append(pb)
    if not macro_pad_bytes:
        macro_pad_bytes.append(bytes([0x80] * max(1, c.horizon_frames)))

    exploit_strats = tuple(
        s for s in (WALL_CLIP_STRATEGIES + PHASE4C_EXPLOIT_STRATEGIES) if c.allow_socd or s != "opposite_dir_cancel"
    )
    explore_spec, n_rooms = _build_explore_spec(ram_map, flag_addrs)

    discoveries: list[GoExploreDiscovery] = []
    seen_disc_keys: set[tuple[str, CellKey, int]] = set()
    total_frames = 0
    total_l1 = 0
    total_l2 = 0
    concolic_used = 0
    concolic_sec = 0.0
    concolic_tried_cells: set[CellKey] = set()
    gc.collect()
    t_start = time.perf_counter()

    def _count_novel_pcs_row(row_off: int, tlen: int, c_frames: Any) -> int:
        if not c.track_pc_novelty or tlen <= 0:
            return 0
        added = 0
        for fi in range(tlen):
            pc_v = int(c_frames[row_off + fi].pc)
            if pc_v >= 0x8000 and not pc_bitmap_has(seen_pc_bitmap, pc_v):
                seen_pc_bitmap[pc_v >> 3] |= 1 << (pc_v & 7)
                added += 1
        return added

    h_ciram: QuickerNesHandle | None = None

    with QuickerNesWorkerPool(
        rom_bytes,
        st0,
        workers=c.workers,
        dedup_mode=c.dedup_mode,
        flat_code_map=c.flat_code_map,
        state_mask_flags=c.state_mask_flags,
    ) as pool, ExitStack() as ciram_stack:
        if c.state_mask_flags != 0 and start_ckpt.native_state is not None:
            # Prime all workers with full PPU/APU state once so masked blocks start clean
            st0 = pool.prime_base_state(start_ckpt.native_state, c.state_mask_flags)
            root_rec.native_state = st0

        def _get_h_ciram() -> QuickerNesHandle:
            nonlocal h_ciram
            if h_ciram is None:
                h_ciram = ciram_stack.enter_context(
                    QuickerNesHandle(
                        rom_bytes,
                        flat_code_map=c.flat_code_map,
                        state_mask_flags=c.state_mask_flags,
                    )
                )
                if c.state_mask_flags != 0 and start_ckpt.native_state is not None:
                    h_ciram.load_state(st0)
            return h_ciram

        def _resolve_cell_ciram(
            parent_cell: CellRecord,
            st_new: bytes | None,
            seq_lines: list[str] | None,
            ciram_sig_new: int,
        ) -> bytes:
            if ciram_sig_new == parent_cell.ciram_sig and parent_cell.ciram_bytes:
                return parent_cell.ciram_bytes
            hc = _get_h_ciram()
            if st_new is not None and (c.state_mask_flags & FLAG_MASK_NTAB) == 0:
                hc.load_state(st_new)
                return hc.read_domain("CIRAM (nametables)")
            if seq_lines is not None:
                if c.state_mask_flags == 0 and parent_cell.native_state:
                    hc.load_state(parent_cell.native_state)
                    hc.step_many(seq_lines, render=False)
                    return hc.read_domain("CIRAM (nametables)")
                hc.reset()
                hc.step_many(list(parent_cell.path_entries) + list(seq_lines), render=False)
                return hc.read_domain("CIRAM (nametables)")
            return parent_cell.ciram_bytes or ciram0

        for _wave in range(max(1, c.waves)):
            chosen_cells: list[CellRecord] = []
            seen_sel: set[CellKey] = set()
            for _ in range(max(1, c.cells_per_wave)):
                cand = archive.select_cell(rng)
                if cand.cell_key not in seen_sel:
                    chosen_cells.append(cand)
                    seen_sel.add(cand.cell_key)
                elif archive.cells:
                    alt = rng.choice(list(archive.cells.values()))
                    if alt.cell_key not in seen_sel:
                        chosen_cells.append(alt)
                        seen_sel.add(alt.cell_key)

            base_states_wave = [cell.native_state for cell in chosen_cells]
            wave_trials: list[tuple[int, bytes]] = []
            trial_cell_idx: list[int] = []
            tpc = max(1, c.trials_per_cell)
            for ci in range(len(chosen_cells)):
                if (
                    c.use_concolic
                    and concolic_used < c.concolic_budget
                    and chosen_cells[ci].cell_key not in concolic_tried_cells
                    and c.state_mask_flags == 0
                ):
                    concolic_tried_cells.add(chosen_cells[ci].cell_key)
                    concolic_used += 1
                    t_c0 = time.perf_counter()
                    try:
                        from dataclasses import replace as _dc_replace

                        from retrotas.analysis.concolic_z3 import solve_concolic_branch_flip

                        cell_ckpt = _dc_replace(
                            start_ckpt,
                            frame=chosen_cells[ci].min_frame,
                            ram=chosen_cells[ci].ram,
                            native_state=chosen_cells[ci].native_state,
                            movie_prefix=header_lines + chosen_cells[ci].path_entries,
                            anchor_project=None,
                            anchor_state_file=None,
                            anchor_prefix=(),
                        )
                        fl_res = solve_concolic_branch_flip(
                            adapter,
                            cell_ckpt,
                            seed_entries=macros[0][:4],
                            target_pcs=c.target_pcs,
                            controller_addr=ram_map.controller_addr,
                            allow_socd=c.allow_socd,
                            verify_runs=0,
                            max_candidates=4,
                            max_frames=min(8, max(4, c.horizon_frames)),
                            unroll_schedule=(4, 8),
                        )
                        if fl_res.solved and fl_res.candidate_entries:
                            f_pb = entries_to_pad_bytes(fl_res.candidate_entries)
                            tail_pb = macro_pad_bytes[0][len(f_pb) :] if len(f_pb) < c.horizon_frames else b""
                            inj_pb = (f_pb + tail_pb)[: c.horizon_frames]
                            if not c.allow_socd:
                                inj_pb = bytes(SOCD_CLEAN_PAD_TABLE[b] for b in inj_pb)
                            wave_trials.append((ci, inj_pb))
                            trial_cell_idx.append(ci)
                    except Exception:
                        pass
                    finally:
                        concolic_sec += time.perf_counter() - t_c0
                exploit_mod = 5 if tpc <= 48 else 8
                mut_mod = 8 if tpc <= 48 else 16
                for ti in range(tpc):
                    if ti < len(macro_pad_bytes):
                        pseq = macro_pad_bytes[ti]
                    elif ti % exploit_mod == 0 and exploit_strats:
                        seed_s = list(rng.choice(macros))
                        _st_name, mseq = targeted_hunt_mutations(
                            seed_s,
                            rng,
                            allowed_buttons=0xFF,
                            strategy=rng.choice(exploit_strats),
                            allow_socd=c.allow_socd,
                        )
                        pseq = entries_to_pad_bytes(mseq)
                        if not c.allow_socd:
                            pseq = bytes(SOCD_CLEAN_PAD_TABLE[b] for b in pseq)
                    elif ti % mut_mod == (0 if mut_mod == 8 else 4):
                        seed_s = list(rng.choice(macros))
                        mseq = mutate_nes_entries(
                            seed_s,
                            rng,
                            allowed_buttons=0xFF,
                            allow_socd=c.allow_socd,
                            min_len=max(8, c.horizon_frames // 2),
                            max_len=c.horizon_frames,
                            include_v4c=True,
                        )
                        pseq = entries_to_pad_bytes(mseq)
                        if not c.allow_socd:
                            pseq = bytes(SOCD_CLEAN_PAD_TABLE[b] for b in pseq)
                    else:
                        seed_pb = rng.choice(macro_pad_bytes)
                        pseq = _mutate_pad_bytes_fast(
                            seed_pb,
                            rng,
                            horizon=c.horizon_frames,
                            allow_socd=c.allow_socd,
                        )
                    wave_trials.append((ci, pseq))
                    trial_cell_idx.append(ci)

            need_end_ram = True
            res = pool.run_explore_fast(
                base_states_wave,
                wave_trials,
                explore_spec,
                dedup_mode=c.dedup_mode,
                state_mask_flags=c.state_mask_flags,
                save_unique_states=True,
                need_ram=need_end_ram,
            )
            total_frames += int(res["frames_total"])

            c_frames = res["frames"]
            c_trials = res["trials"]
            lengths = res["lengths"]
            max_h = int(res["max_horizon"])
            st_stride = int(res["state_stride"])
            ram_mv = res["ram_view"]
            st_mv = res["states_view"]

            # Collect mid-horizon novel/faster cell candidates that need parallel state serialization
            mid_candidates: dict[CellKey, tuple[int, int, bytes, CellKey, tuple[int, ...], int, int, bool, int, int, int, int]] = {}
            missing_end_reqs: list[tuple[int, int, bytes, CellKey, tuple[int, ...], int, int, int, bool, tuple[int, int], bytes, int, int, int]] = []
            cells_map = archive.cells

            for idx, (ci, pseq) in enumerate(wave_trials):
                tlen = lengths[idx]
                if tlen <= 0:
                    continue
                cell = chosen_cells[ci]
                tr_out = c_trials[idx]
                bad_acc = bool(tr_out.bad_access)
                lag_f = int(tr_out.lag_frames)
                max_dx = int(tr_out.max_abs_dx)
                max_dy = int(tr_out.max_abs_dy)
                end_pc = int(tr_out.end_pc)
                mh = (int(tr_out.hash_hi), int(tr_out.hash_lo))

                # Scan intermediate frames 0 .. tlen - 2 for transient room transitions / faster cells
                row_off = idx * max_h
                for f_idx in range(max(0, tlen - 1)):
                    fr = c_frames[row_off + f_idx]
                    f_abs = cell.min_frame + f_idx + 1
                    rm_raw = int(fr.room_packed)
                    if n_rooms == 0:
                        rm_mid: tuple[int, ...] = ()
                    elif n_rooms == 1:
                        rm_mid = (rm_raw & 0xFF,)
                    else:
                        rm_mid = _unpack_room_tuple(rm_raw, n_rooms)
                    wx_mid = int(fr.world_x)
                    py_mid = int(fr.world_y)
                    ck_mid: CellKey = (
                        rm_mid,
                        wx_mid // 16,
                        py_mid // 16,
                        int(fr.vis_sprites) // 4,
                        int(fr.flags_hash),
                    )
                    ex_m = cells_map.get(ck_mid)
                    if ex_m is None or f_abs < ex_m.min_frame:
                        prev_best = mid_candidates.get(ck_mid)
                        if prev_best is None or f_abs < prev_best[0]:
                            f_bad = bool(int(fr.frame_flags) & EXPLORE_FRAME_BAD_ACCESS)
                            mid_candidates[ck_mid] = (
                                f_abs,
                                ci,
                                pseq[: f_idx + 1],
                                ck_mid,
                                rm_mid,
                                wx_mid,
                                py_mid,
                                f_bad,
                                lag_f,
                                int(fr.ciram_sig),
                                idx,
                                f_idx + 1,
                            )

                # End-of-trial frame (tlen - 1) — savestate already serialized in parallel by C++ worker!
                fr_end = c_frames[row_off + (tlen - 1)]
                end_frame = cell.min_frame + tlen
                rm_end = _unpack_room_tuple(int(fr_end.room_packed), n_rooms)
                wx_end = int(fr_end.world_x)
                py_end = int(fr_end.world_y)
                ciram_end = int(fr_end.ciram_sig)
                ck_end: CellKey = (
                    rm_end,
                    wx_end // 16,
                    py_end // 16,
                    int(fr_end.vis_sprites) // 4,
                    int(fr_end.flags_hash),
                )
                end_ram = bytes(ram_mv[idx * 2048 : (idx + 1) * 2048])
                goal_hit = bool(goal_predicate is not None and goal_predicate(end_ram, ram_map))
                seq_lines_end: list[str] | None = None
                end_ciram: bytes | None = None

                if not archive.has_better_or_equal(ck_end, end_frame) or goal_hit:
                    # Drop redundant mid-candidate if end-of-trial hits same cell at same/better frame
                    mid_c = mid_candidates.get(ck_end)
                    if mid_c is not None and end_frame <= mid_c[0]:
                        mid_candidates.pop(ck_end, None)
                    if int(tr_out.state_saved) != 0:
                        st_new = bytes(st_mv[idx * st_stride : (idx + 1) * st_stride])
                        seq_lines_end = [PAD_BYTE_TO_LINE[b] for b in pseq]
                        full_path = list(cell.path_entries) + seq_lines_end
                        novel_pcs = _count_novel_pcs_row(row_off, tlen, c_frames)
                        end_ciram = _resolve_cell_ciram(cell, st_new, seq_lines_end, ciram_end)
                        parent_ciram = cell.ciram_bytes or ciram0
                        is_new, saved_frames = archive.add_or_update(
                            CellRecord(
                                cell_key=ck_end,
                                min_frame=end_frame,
                                room=rm_end,
                                world_x=wx_end,
                                player_y=py_end,
                                native_state=st_new,
                                ram=end_ram,
                                metrohash=mh,
                                path_entries=full_path,
                                bad_access_seen=bad_acc,
                                lag_frames=lag_f,
                                frontier_score=max(0.0, float(abs(wx_end - cell.world_x) + abs(py_end - cell.player_y)) / 16.0),
                                pc_novel_count=novel_pcs,
                                ciram_sig=ciram_end,
                                ciram_bytes=end_ciram,
                            )
                        )
                        is_room_shift = rm_end != cell.room or (
                            n_rooms == 0
                            and ciram_end != cell.ciram_sig
                            and hud_masked_ciram_diff(parent_ciram, end_ciram) >= 24
                        )
                        if saved_frames > 0:
                            dkey = ("timesave", ck_end, end_frame)
                            if dkey not in seen_disc_keys:
                                seen_disc_keys.add(dkey)
                                cls, det = _classify_explore_discovery(
                                    base_kind="timesave",
                                    saved_frames=saved_frames,
                                    c_frames=c_frames,
                                    row_off=row_off,
                                    tlen=tlen,
                                    cell=cell,
                                    rm_end=rm_end,
                                    wx_end=wx_end,
                                    max_abs_dx=max_dx,
                                    max_abs_dy=max_dy,
                                    bad_acc=bad_acc,
                                    end_pc=end_pc,
                                    lag_frames=lag_f,
                                    ram_map=ram_map,
                                    n_rooms=n_rooms,
                                    earlier_rooms=earlier_rooms,
                                    ciram_bytes=parent_ciram,
                                    end_ciram_bytes=end_ciram,
                                    wall_barriers=c.wall_barriers,
                                )
                                discoveries.append(
                                    GoExploreDiscovery(
                                        kind="timesave",
                                        cell_key=ck_end,
                                        frame=end_frame,
                                        old_frame=end_frame + saved_frames,
                                        timesave_frames=saved_frames,
                                        world_x=wx_end,
                                        room=rm_end,
                                        entries=full_path,
                                        classification=cls,
                                        details=det,
                                    )
                                )
                        elif is_new and is_room_shift:
                            dkey = ("room_transition", ck_end, end_frame)
                            if dkey not in seen_disc_keys:
                                seen_disc_keys.add(dkey)
                                cls, det = _classify_explore_discovery(
                                    base_kind="room_transition",
                                    saved_frames=0,
                                    c_frames=c_frames,
                                    row_off=row_off,
                                    tlen=tlen,
                                    cell=cell,
                                    rm_end=rm_end,
                                    wx_end=wx_end,
                                    max_abs_dx=max_dx,
                                    max_abs_dy=max_dy,
                                    bad_acc=bad_acc,
                                    end_pc=end_pc,
                                    lag_frames=lag_f,
                                    ram_map=ram_map,
                                    n_rooms=n_rooms,
                                    earlier_rooms=earlier_rooms,
                                    ciram_bytes=parent_ciram,
                                    end_ciram_bytes=end_ciram,
                                    wall_barriers=c.wall_barriers,
                                )
                                discoveries.append(
                                    GoExploreDiscovery(
                                        kind="room_transition",
                                        cell_key=ck_end,
                                        frame=end_frame,
                                        old_frame=None,
                                        timesave_frames=0,
                                        world_x=wx_end,
                                        room=rm_end,
                                        entries=full_path,
                                        classification=cls,
                                        details=det,
                                    )
                                )
                    else:
                        missing_end_reqs.append(
                            (end_frame, ci, pseq, ck_end, rm_end, wx_end, py_end, lag_f, bad_acc, mh, end_ram, ciram_end, idx, tlen)
                        )

                if bad_acc:
                    dkey = ("bad_access", ck_end, end_frame)
                    if dkey not in seen_disc_keys:
                        seen_disc_keys.add(dkey)
                        seq_lines_bad = seq_lines_end if seq_lines_end is not None else [PAD_BYTE_TO_LINE[b] for b in pseq]
                        parent_ciram_bad = cell.ciram_bytes or ciram0
                        bad_ciram = (
                            end_ciram
                            if end_ciram is not None
                            else _resolve_cell_ciram(cell, None, seq_lines_bad, ciram_end)
                        )
                        cls, det = _classify_explore_discovery(
                            base_kind="bad_access_or_glitch",
                            saved_frames=0,
                            c_frames=c_frames,
                            row_off=row_off,
                            tlen=tlen,
                            cell=cell,
                            rm_end=rm_end,
                            wx_end=wx_end,
                            max_abs_dx=max_dx,
                            max_abs_dy=max_dy,
                            bad_acc=bad_acc,
                            end_pc=end_pc,
                            lag_frames=lag_f,
                            ram_map=ram_map,
                            n_rooms=n_rooms,
                            earlier_rooms=earlier_rooms,
                            ciram_bytes=parent_ciram_bad,
                            end_ciram_bytes=bad_ciram,
                            wall_barriers=c.wall_barriers,
                        )
                        discoveries.append(
                            GoExploreDiscovery(
                                kind="bad_access_or_glitch",
                                cell_key=ck_end,
                                frame=end_frame,
                                old_frame=None,
                                timesave_frames=0,
                                world_x=wx_end,
                                room=rm_end,
                                entries=list(cell.path_entries) + seq_lines_bad,
                                classification=cls,
                                details=det,
                            )
                        )

            # Save any mid-horizon or dedup-collided states in ONE parallel C++ pool call (zero single-thread replay!)
            save_jobs: list[tuple[int, bytes]] = []
            save_meta: list[tuple[int, int, bytes, CellKey, tuple[int, ...], int, int, bool, int, int, int, int]] = []
            for item in mid_candidates.values():
                f_abs, ci, psub, ck_m, rm_m, wx_m, py_m, bad_m, lag_m, csig_m, tidx_m, tsub_m = item
                if not archive.has_better_or_equal(ck_m, f_abs):
                    save_jobs.append((ci, psub))
                    save_meta.append(item)
            for end_f, ci, pseq, ck_e, rm_e, wx_e, py_e, lag_e, bad_e, _mh_e, _ram_e, csig_e, tidx_e, tsub_e in missing_end_reqs:
                if not archive.has_better_or_equal(ck_e, end_f):
                    save_jobs.append((ci, pseq))
                    save_meta.append((end_f, ci, pseq, ck_e, rm_e, wx_e, py_e, bad_e, lag_e, csig_e, tidx_e, tsub_e))

            if save_jobs:
                saved_parallel = pool.save_states_parallel(
                    base_states_wave,
                    save_jobs,
                    state_mask_flags=c.state_mask_flags,
                )
                for (st_p, ram_p, mh_p), (f_abs, ci, psub, ck_p, rm_p, wx_p, py_p, bad_p, lag_p, csig_p, tidx_p, tsub_p) in zip(
                    saved_parallel, save_meta
                ):
                    if archive.has_better_or_equal(ck_p, f_abs):
                        continue
                    cell = chosen_cells[ci]
                    tr_out_p = c_trials[tidx_p]
                    row_off_p = tidx_p * max_h
                    p_seq_lines = [PAD_BYTE_TO_LINE[b] for b in psub]
                    full_path = list(cell.path_entries) + p_seq_lines
                    novel_pcs = _count_novel_pcs_row(row_off_p, tsub_p, c_frames)
                    parent_ciram_p = cell.ciram_bytes or ciram0
                    ciram_p = _resolve_cell_ciram(cell, st_p, p_seq_lines, csig_p)
                    is_new, saved_frames = archive.add_or_update(
                        CellRecord(
                            cell_key=ck_p,
                            min_frame=f_abs,
                            room=rm_p,
                            world_x=wx_p,
                            player_y=py_p,
                            native_state=st_p,
                            ram=ram_p,
                            metrohash=mh_p,
                            path_entries=full_path,
                            bad_access_seen=bad_p,
                            lag_frames=lag_p,
                            frontier_score=max(0.0, float(abs(wx_p - cell.world_x) + abs(py_p - cell.player_y)) / 16.0),
                            pc_novel_count=novel_pcs,
                            ciram_sig=csig_p,
                            ciram_bytes=ciram_p,
                        )
                    )
                    is_room_shift_p = rm_p != cell.room or (
                        n_rooms == 0
                        and csig_p != cell.ciram_sig
                        and hud_masked_ciram_diff(parent_ciram_p, ciram_p) >= 24
                    )
                    if saved_frames > 0:
                        dkey = ("timesave", ck_p, f_abs)
                        if dkey not in seen_disc_keys:
                            seen_disc_keys.add(dkey)
                            cls, det = _classify_explore_discovery(
                                base_kind="timesave",
                                saved_frames=saved_frames,
                                c_frames=c_frames,
                                row_off=row_off_p,
                                tlen=tsub_p,
                                cell=cell,
                                rm_end=rm_p,
                                wx_end=wx_p,
                                max_abs_dx=int(tr_out_p.max_abs_dx),
                                max_abs_dy=int(tr_out_p.max_abs_dy),
                                bad_acc=bad_p,
                                end_pc=int(tr_out_p.end_pc),
                                lag_frames=lag_p,
                                ram_map=ram_map,
                                n_rooms=n_rooms,
                                earlier_rooms=earlier_rooms,
                                ciram_bytes=parent_ciram_p,
                                end_ciram_bytes=ciram_p,
                                wall_barriers=c.wall_barriers,
                            )
                            discoveries.append(
                                GoExploreDiscovery(
                                    kind="timesave",
                                    cell_key=ck_p,
                                    frame=f_abs,
                                    old_frame=f_abs + saved_frames,
                                    timesave_frames=saved_frames,
                                    world_x=wx_p,
                                    room=rm_p,
                                    entries=full_path,
                                    classification=cls,
                                    details=det,
                                )
                            )
                    elif is_new and is_room_shift_p:
                        dkey = ("room_transition", ck_p, f_abs)
                        if dkey not in seen_disc_keys:
                            seen_disc_keys.add(dkey)
                            cls, det = _classify_explore_discovery(
                                base_kind="room_transition",
                                saved_frames=0,
                                c_frames=c_frames,
                                row_off=row_off_p,
                                tlen=tsub_p,
                                cell=cell,
                                rm_end=rm_p,
                                wx_end=wx_p,
                                max_abs_dx=int(tr_out_p.max_abs_dx),
                                max_abs_dy=int(tr_out_p.max_abs_dy),
                                bad_acc=bad_p,
                                end_pc=int(tr_out_p.end_pc),
                                lag_frames=lag_p,
                                ram_map=ram_map,
                                n_rooms=n_rooms,
                                earlier_rooms=earlier_rooms,
                                ciram_bytes=parent_ciram_p,
                                end_ciram_bytes=ciram_p,
                                wall_barriers=c.wall_barriers,
                            )
                            discoveries.append(
                                GoExploreDiscovery(
                                    kind="room_transition",
                                    cell_key=ck_p,
                                    frame=f_abs,
                                    old_frame=None,
                                    timesave_frames=0,
                                    world_x=wx_p,
                                    room=rm_p,
                                    entries=full_path,
                                    classification=cls,
                                    details=det,
                                )
                            )
        total_l1 = pool.dedup_l1_hits
        total_l2 = pool.dedup_l2_hits

    elapsed = max(1e-6, time.perf_counter() - t_start)
    pure_emu_elapsed = max(1e-6, elapsed - concolic_sec)
    fps = total_frames / pure_emu_elapsed

    # Cold verify highest-leverage discoveries through reference chimera-run
    verify_targets = sorted(
        discoveries,
        key=lambda d: (
            _CLASSIFICATION_PRIORITY.get(d.classification, 50),
            1 if d.kind == "timesave" else (2 if d.kind == "room_transition" else 3),
            -d.timesave_frames,
            d.frame,
        ),
    )[: max(0, c.verify_top_k)]
    for d in verify_targets:
        if c.verify_runs > 0:
            v: ReplayVerification = adapter.cold_replay_verify(header_lines + d.entries, runs=c.verify_runs)
            d.cold_verified = v.passed
            d.cold_detail = v.detail

    from retrotas.adapters.fm2 import nes_entries_to_fm2

    furthest = archive.furthest_cell()
    fm2_text, _ = nes_entries_to_fm2(
        furthest.path_entries,
        allow_socd=c.allow_socd,
        comment=f"GoExplore furthest cell room={list(furthest.room)} wx={furthest.world_x} frame={furthest.min_frame}",
    )

    if memory is not None:
        memory.append_finding_note(
            "Go-Explore run",
            f"cells={len(archive.cells)}, rooms={len(archive.rooms_seen)}, "
            f"frames={total_frames:,} ({fps:,.0f} fps), max_wx={furthest.world_x}@f{furthest.min_frame}",
        )
        if furthest.path_entries:
            memory.save_regression_fm2("go_explore_furthest", furthest.path_entries, allow_socd=c.allow_socd)

    summary = archive.summarize()
    return GoExploreResult(
        cells_discovered=len(archive.cells),
        rooms_seen=[list(r) for r in sorted(archive.rooms_seen)],
        unique_states_hashed=len(archive.seen_metrohashes),
        total_frames_emulated=total_frames,
        dedup_l1_hits=total_l1,
        dedup_l2_hits=total_l2,
        elapsed_sec=elapsed,
        emu_fps=fps,
        furthest_path=list(furthest.path_entries),
        furthest_fm2=fm2_text,
        furthest_cell={
            "room": list(furthest.room),
            "world_x": furthest.world_x,
            "player_y": furthest.player_y,
            "min_frame": furthest.min_frame,
        },
        discoveries=discoveries,
        archive_summary=summary,
    )


def build_go_explore_seeds_from_entries(
    adapter: ChimeraAdapter,
    start_ckpt: Checkpoint,
    entries: Sequence[str],
    ram_map: NesRamMap,
    *,
    stride_frames: int = 40,
    state_mask_flags: int = 0,
    flat_code_map: bool = False,
) -> list[Checkpoint]:
    """Extract evenly spaced, room-transition, and wall-contact warm-start Checkpoints along `entries`."""
    if not quickernes_native_available():
        return []
    seq = [line for line in entries if line.startswith("|")]
    if not seq:
        return []
    rom_bytes = adapter.game.read_bytes()
    header_lines = [l for l in start_ckpt.movie_prefix if not l.startswith("|")]
    base_prefix = [l for l in start_ckpt.movie_prefix if l.startswith("|")]
    out: list[Checkpoint] = []
    stride = max(8, stride_frames)

    def _read_room(ram: bytes, wram: bytes) -> tuple[int, ...]:
        return tuple(
            int(v)
            for a in ram_map.room_addrs[:4]
            if (v := read_nes_address_safe(ram, a, wram=wram)) is not None
        )

    with QuickerNesHandle(
        rom_bytes,
        flat_code_map=flat_code_map,
        state_mask_flags=state_mask_flags,
    ) as h:
        if start_ckpt.native_state is not None:
            if state_mask_flags != 0 and len(start_ckpt.native_state) != h.state_size():
                st_cur = h.convert_state(start_ckpt.native_state, 0, state_mask_flags)
                h.load_state(st_cur)
            else:
                h.load_state(start_ckpt.native_state)
        else:
            h.step_many(base_prefix, render=False)
        ram_prev = h.ram_bytes()
        wram_prev = h.read_domain("WRAM")
        prev_room = _read_room(ram_prev, wram_prev)
        prev_x = _extract_world_x(ram_prev, ram_map)
        stall_run = 0
        last_saved = -stride
        pending_room_settle = 0
        pad_seq = entries_to_pad_bytes(seq)

        for idx, (line, pb) in enumerate(zip(seq, pad_seq, strict=True)):
            h.step(pb, render=False)
            ram_now = h.ram_bytes()
            wram_now = h.read_domain("WRAM") if ram_map.room_addrs and any(a >= 0x6000 for a in ram_map.room_addrs) else b""
            room_now = _read_room(ram_now, wram_now)
            x_now = _extract_world_x(ram_now, ram_map)
            dir_held = len(line) >= 10 and any(line[pos] != "." for pos in (5, 6, 7, 8))
            if dir_held and prev_x is not None and x_now is not None and x_now == prev_x:
                stall_run += 1
            else:
                stall_run = 0
            room_changed = bool(room_now and room_now != prev_room)
            if room_changed:
                pending_room_settle = 3
            elif pending_room_settle > 0:
                pending_room_settle -= 1
            wall_hit = stall_run == 8
            on_stride = (idx - last_saved) >= stride
            settled_room_hit = pending_room_settle == 1
            if (
                (settled_room_hit or wall_hit or on_stride or idx == len(seq) - 1)
                and not room_changed
                and pending_room_settle <= 1
            ):
                last_saved = idx
                out.append(
                    Checkpoint(
                        frame=start_ckpt.frame + idx + 1,
                        project=start_ckpt.project,
                        state_file=None,
                        ram=ram_now,
                        prg_rom=start_ckpt.prg_rom,
                        registers=h.registers(),
                        input_key=start_ckpt.input_key,
                        movie_prefix=header_lines + base_prefix + list(seq[: idx + 1]),
                        ines_header=start_ckpt.ines_header,
                        mapper_id=start_ckpt.mapper_id,
                        native_state=h.save_state(),
                    )
                )
            prev_room = room_now
            prev_x = x_now
    return out
