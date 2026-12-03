"""Go-Explore deterministic cell archive & high-throughput native exploration engine for NES."""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
import random
from typing import Any, Callable, Sequence
from zlib import crc32

from retrotas.adapters.base import ReplayVerification
from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter, decode_oam
from retrotas.adapters.quickernes_native import (
    QuickerNesHandle,
    QuickerNesWorkerPool,
    quickernes_native_available,
)
from retrotas.analysis.game_memory import GameMemory
from retrotas.analysis.ram_tracker import NesRamMap
from retrotas.fuzz.mutators import mutate_nes_entries, parse_nes_line, sanitize_socd_bits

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
) -> tuple[CellKey, tuple[int, ...], int, int]:
    """Build deterministic cell `(room_tuple, x//16, y//16, visible_oam_bucket, flags_hash)`."""
    room = tuple(int(ram[a]) for a in ram_map.room_addrs if 0 <= a < len(ram))
    wx = _extract_world_x(ram, ram_map)
    x_bucket = wx // 16 if wx is not None else 0
    if ram_map.player_y_addr is not None and 0 <= ram_map.player_y_addr < len(ram):
        py = int(ram[ram_map.player_y_addr])
    else:
        py = 0
    y_bucket = py // 16
    vis_sprites = len(decode_oam(ram[0x200:0x300], only_visible=True)) if len(ram) >= 0x300 else 0
    oam_bucket = vis_sprites // 4
    if flag_addrs:
        flag_bytes = bytes(ram[a] for a in flag_addrs if 0 <= a < len(ram))
        flags_hash = crc32(flag_bytes) & 0xFFFF
    else:
        flags_hash = 0
    return (room, x_bucket, y_bucket, oam_bucket, flags_hash), room, wx or 0, py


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

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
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
        }


class GoExploreArchive:
    """In-memory deterministic cell archive keeping earliest-frame state & path per cell."""

    def __init__(self, initial_cell: CellRecord) -> None:
        self.cells: dict[CellKey, CellRecord] = {initial_cell.cell_key: initial_cell}
        self.seen_metrohashes: set[tuple[int, int]] = {initial_cell.metrohash}
        self.initial_room = initial_cell.room
        self.best_room_rank: tuple[int, int] = (len(set()) , initial_cell.world_x)
        self.rooms_seen: set[tuple[int, ...]] = {initial_cell.room}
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
        existing = self.cells.get(rec.cell_key)
        if existing is None:
            self.cells[rec.cell_key] = rec
            self.total_updates += 1
            return True, 0
        if rec.min_frame < existing.min_frame:
            saved = existing.min_frame - rec.min_frame
            rec.visits = existing.visits + 1
            self.cells[rec.cell_key] = rec
            self.timesaves_found.append((rec.cell_key, existing.min_frame, rec.min_frame))
            self.total_updates += 1
            return False, saved
        existing.visits += 1
        return False, 0

    def select_cell(self, rng: random.Random) -> CellRecord:
        """Select a frontier or rarely-visited cell weighted by rarity, distance, and novel rooms."""
        records = list(self.cells.values())
        weights: list[float] = []
        max_wx = max((r.world_x for r in records), default=1)
        for r in records:
            rarity = 1.0 / math.sqrt(max(1, r.visits))
            room_bonus = 2.2 if r.room != self.initial_room else 1.0
            dist_bonus = 1.0 + (r.world_x / max(1.0, float(max_wx))) * 1.4
            w = rarity * room_bonus * dist_bonus + max(0.0, r.frontier_score) * 0.25
            weights.append(max(0.01, w))
        chosen = rng.choices(records, weights=weights, k=1)[0]
        return chosen

    def furthest_cell(self) -> CellRecord:
        return max(
            self.cells.values(),
            key=lambda r: (1 if r.room != self.initial_room else 0, r.world_x, -r.min_frame),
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
    save_memory: bool = True
    verify_top_k: int = 2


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


def run_go_explore_nes(
    adapter: ChimeraAdapter,
    start_ckpt: Checkpoint,
    ram_map: NesRamMap,
    *,
    cfg: GoExploreConfig | None = None,
    flag_addrs: tuple[int, ...] = (),
    macro_library: Sequence[Sequence[str]] | None = None,
    goal_predicate: Callable[[bytes, NesRamMap], bool] | None = None,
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

    with QuickerNesHandle(rom_bytes, flat_code_map=c.flat_code_map) as h0:
        if start_ckpt.native_state is not None:
            h0.load_state(start_ckpt.native_state)
            st0 = start_ckpt.native_state
        else:
            h0.step_many(base_prefix, render=False)
            st0 = h0.save_state()
        h0.load_state(st0)
        ram0 = h0.ram_bytes()
        mh0 = h0.metrohash128(include_phase=False)

    k0, r0, wx0, py0 = compute_behavior_cell(ram0, ram_map, flag_addrs=flag_addrs)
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
    )
    archive = GoExploreArchive(root_rec)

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

    discoveries: list[GoExploreDiscovery] = []
    seen_disc_keys: set[tuple[str, CellKey, int]] = set()
    total_frames = 0
    total_l1 = 0
    total_l2 = 0
    t_start = time.perf_counter()

    with (
        QuickerNesHandle(rom_bytes, flat_code_map=c.flat_code_map) as state_builder,
        QuickerNesWorkerPool(
            rom_bytes,
            st0,
            workers=c.workers,
            dedup_mode=c.dedup_mode,
            flat_code_map=c.flat_code_map,
        ) as pool,
    ):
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

            for cell in chosen_cells:
                batch_inputs: list[tuple[int, list[str]]] = []
                for ti in range(max(1, c.trials_per_cell)):
                    if ti < len(macros):
                        seq = list(macros[ti])
                    else:
                        seed_seq = list(rng.choice(macros))
                        seq = mutate_nes_entries(
                            seed_seq,
                            rng,
                            allowed_buttons=0xFF,
                            allow_socd=c.allow_socd,
                            min_len=max(8, c.horizon_frames // 2),
                            max_len=c.horizon_frames,
                        )
                    if not c.allow_socd:
                        seq = [
                            "|"
                            + "".join(
                                ch if (sanitize_socd_bits(parse_nes_line(ln)) & (1 << bi)) else "."
                                for bi, ch in enumerate("ABsSUDLR")
                            )
                            + "|"
                            for ln in seq
                        ]
                    batch_inputs.append((ti, seq))

                res = pool.run_batch_fast(
                    batch_inputs,
                    need_ram=True,
                    need_regs=False,
                    base_state=cell.native_state,
                )
                total_frames += int(res["frames_total"])

                for ti, (_, seq) in enumerate(batch_inputs):
                    end_ram: bytes = res["ram"][ti]
                    mh: tuple[int, int] = res["hashes"][ti]
                    lag_f: int = res["lag"][ti]
                    bad_acc: bool = res["bad_access"][ti]
                    end_frame = cell.min_frame + len(seq)
                    ck, rm, wx, py = compute_behavior_cell(end_ram, ram_map, flag_addrs=flag_addrs)

                    need_save = (not archive.has_better_or_equal(ck, end_frame)) or bad_acc
                    if goal_predicate is not None and goal_predicate(end_ram, ram_map):
                        need_save = True

                    if need_save:
                        state_builder.load_state(cell.native_state)
                        state_builder.step_many(seq, render=False)
                        st_new = state_builder.save_state()
                    else:
                        st_new = b""

                    if not archive.has_better_or_equal(ck, end_frame):
                        full_path = list(cell.path_entries) + list(seq)
                        is_new, saved_frames = archive.add_or_update(
                            CellRecord(
                                cell_key=ck,
                                min_frame=end_frame,
                                room=rm,
                                world_x=wx,
                                player_y=py,
                                native_state=st_new,
                                ram=end_ram,
                                metrohash=mh,
                                path_entries=full_path,
                                bad_access_seen=bad_acc,
                                lag_frames=lag_f,
                                frontier_score=max(0.0, float(wx - cell.world_x) / 16.0),
                            )
                        )
                        if saved_frames > 0:
                            dkey = ("timesave", ck, end_frame)
                            if dkey not in seen_disc_keys:
                                seen_disc_keys.add(dkey)
                                discoveries.append(
                                    GoExploreDiscovery(
                                        kind="timesave",
                                        cell_key=ck,
                                        frame=end_frame,
                                        old_frame=end_frame + saved_frames,
                                        timesave_frames=saved_frames,
                                        world_x=wx,
                                        room=rm,
                                        entries=full_path,
                                    )
                                )
                        elif is_new and rm != cell.room:
                            dkey = ("room_transition", ck, end_frame)
                            if dkey not in seen_disc_keys:
                                seen_disc_keys.add(dkey)
                                discoveries.append(
                                    GoExploreDiscovery(
                                        kind="room_transition",
                                        cell_key=ck,
                                        frame=end_frame,
                                        old_frame=None,
                                        timesave_frames=0,
                                        world_x=wx,
                                        room=rm,
                                        entries=full_path,
                                    )
                                )
                    if bad_acc:
                        full_path = list(cell.path_entries) + list(seq)
                        dkey = ("bad_access", ck, end_frame)
                        if dkey not in seen_disc_keys:
                            seen_disc_keys.add(dkey)
                            discoveries.append(
                                GoExploreDiscovery(
                                    kind="bad_access_or_glitch",
                                    cell_key=ck,
                                    frame=end_frame,
                                    old_frame=None,
                                    timesave_frames=0,
                                    world_x=wx,
                                    room=rm,
                                    entries=full_path,
                                )
                            )
        total_l1 = pool.dedup_l1_hits
        total_l2 = pool.dedup_l2_hits

    elapsed = max(1e-6, time.perf_counter() - t_start)
    fps = total_frames / elapsed

    # Cold verify top discoveries through reference chimera-run
    verify_targets = sorted(
        discoveries,
        key=lambda d: (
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
