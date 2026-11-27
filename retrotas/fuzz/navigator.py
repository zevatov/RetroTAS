"""Targeted beam-search route & PC reachability navigator (jaffarPlus-style) for Celeste and NES."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import heapq
import math
from pathlib import Path
import time
from typing import Any

from retrotas.adapters.base import ProbeWatch
from retrotas.adapters.ccleste_adapter import (
    BTN_DASH,
    BTN_DOWN,
    BTN_JUMP,
    BTN_LEFT,
    BTN_RIGHT,
    BTN_UP,
    CelesteAdapter,
    CelesteState,
)
from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter, ChimeraPipeClient
from retrotas.fuzz.mutators import NES_BUTTON_CHARS, make_nes_line


@dataclass
class CelesteNavConfig:
    goal_kind: str = "coord"  # "coord", "object", "next_room", "platform_wrap"
    target_x: float = 64.0
    target_y: float = 16.0
    target_object: str = "KEY"
    tolerance: float = 8.0
    forbid_key: bool = False
    beam_width: int = 48
    max_frames: int = 240
    chunk_frames: int = 6
    fallback_chunk_frames: int | None = 4
    allowed_mask: int = 0x3F


@dataclass
class CelesteNavResult:
    reached: bool
    frames_used: int
    evaluations: int
    elapsed_sec: float
    best_distance: float
    final_state: CelesteState
    inputs: list[int]
    final_checkpoint_state: bytes
    detail: str
    trigger_events: list[dict[str, Any]] = field(default_factory=list)


def _celeste_macro_chunks(
    state: CelesteState,
    chunk_len: int,
    allowed_mask: int,
) -> list[list[int]]:
    """Build physics-aware controller chunks for Celeste beam expansion."""
    chunks: list[list[int]] = []
    seen: set[tuple[int, ...]] = set()

    def add(seq: list[int]) -> None:
        masked = tuple(b & allowed_mask for b in seq)
        if masked not in seen:
            seen.add(masked)
            chunks.append(list(masked))

    # Horizontal movement + neutral
    for h in (0, BTN_LEFT, BTN_RIGHT):
        add([h] * chunk_len)

    # Jump bursts (release 1 frame + hold jump so re-jumps trigger cleanly on land/wall/coyote)
    for h in (0, BTN_LEFT, BTN_RIGHT):
        add([h | BTN_JUMP] * chunk_len)
        if chunk_len >= 2:
            add([h] + [h | BTN_JUMP] * (chunk_len - 1))
        if chunk_len >= 4:
            half = chunk_len // 2
            add([h] * half + [h | BTN_JUMP] * (chunk_len - half))
            add([h | BTN_JUMP] * half + [h] * (chunk_len - half))

    # Reverse wall-kick / tight shaft climbs
    if chunk_len >= 4:
        for h, opp in ((BTN_LEFT, BTN_RIGHT), (BTN_RIGHT, BTN_LEFT)):
            add([h | BTN_JUMP, h | BTN_JUMP] + [opp] * (chunk_len - 2))
            add([h | BTN_JUMP, 0] + [opp | BTN_JUMP] * (chunk_len - 2))
            add([h | BTN_JUMP, h] + [opp | BTN_JUMP] * (chunk_len - 2))

    # Dash bursts (only when player actually has a dash charge!)
    if state.djump > 0 and (allowed_mask & BTN_DASH):
        dash_dirs = [
            BTN_UP,
            BTN_RIGHT,
            BTN_LEFT,
            BTN_UP | BTN_RIGHT,
            BTN_UP | BTN_LEFT,
            BTN_DOWN | BTN_RIGHT,
            BTN_DOWN | BTN_LEFT,
        ]
        for d in dash_dirs:
            seq = [d | BTN_DASH] + [d] * max(0, chunk_len - 1)
            add(seq)
            if chunk_len >= 3:
                add([d | BTN_DASH, d] + [0] * (chunk_len - 2))
            if chunk_len >= 4:
                # Hyper/super dash-jump setup inside one chunk
                h = d & (BTN_LEFT | BTN_RIGHT)
                add([d | BTN_DASH, d, d, h | BTN_JUMP] + [h | BTN_JUMP] * (chunk_len - 4))

    return chunks


def _bfs_tile_dist(tilemap: list[str], tx: int, ty: int) -> list[list[float]]:
    """Compute shortest 4-neighbor tile distance on 16x16 room grid avoiding '#' walls and penalizing '^' spikes."""
    dist = [[999.0] * 16 for _ in range(16)]
    gx = max(0, min(15, tx))
    gy = max(0, min(15, ty))
    dist[gy][gx] = 0.0
    pq: list[tuple[float, int, int]] = [(0.0, gx, gy)]
    while pq:
        cd, cx, cy = heapq.heappop(pq)
        if cd > dist[cy][cx]:
            continue
        for nx, ny in ((cx - 1, cy), (cx + 1, cy), (cx, cy - 1), (cx, cy + 1)):
            if 0 <= nx < 16 and 0 <= ny < 16:
                ch = tilemap[ny][nx]
                if ch == "#":
                    continue
                step_cost = 4.0 if ch == "^" else 1.0
                nd = cd + step_cost
                if nd < dist[ny][nx]:
                    dist[ny][nx] = nd
                    heapq.heappush(pq, (nd, nx, ny))
    return dist


def reach_celeste_target(
    adapter: CelesteAdapter,
    checkpoint_state: bytes,
    cfg: CelesteNavConfig,
) -> CelesteNavResult:
    """Beam-search from `checkpoint_state` to reach coordinates, objects, room exits, or platform wraps."""
    t0 = time.perf_counter()
    adapter.load_state(checkpoint_state)
    start_st = adapter.observe()
    base_deaths = start_st.deaths
    start_room = start_st.level_index
    tmap = adapter.tilemap()

    bfs_cache: dict[tuple[int, int], list[list[float]]] = {}

    def tile_aware_dist(px: float, py: float, tx: float, ty: float) -> float:
        gx, gy = max(0, min(15, int(tx // 8))), max(0, min(15, int(ty // 8)))
        key = (gx, gy)
        if key not in bfs_cache:
            bfs_cache[key] = _bfs_tile_dist(tmap, gx, gy)
        cx, cy = max(0, min(15, int((px + 4.0) // 8))), max(0, min(15, int((py + 4.0) // 8)))
        td = bfs_cache[key][cy][cx]
        if td >= 999.0:
            # If hitbox center grazed a solid corner, pick best adjacent walkable tile distance + 1.
            adj = [
                bfs_cache[key][ny][nx] + 1.0
                for nx, ny in ((cx - 1, cy), (cx + 1, cy), (cx, cy - 1), (cx, cy + 1))
                if 0 <= nx < 16 and 0 <= ny < 16 and bfs_cache[key][ny][nx] < 999.0
            ]
            if adj:
                td = min(adj)
        euclid = math.hypot(px - tx, py - ty)
        return (2000.0 + euclid) if td >= 999.0 else (td * 8.0 + 0.25 * euclid)

    def eval_goal(st: CelesteState, trace: list[CelesteState]) -> tuple[bool, float, list[dict[str, Any]]]:
        if st.deaths > base_deaths or (cfg.forbid_key and any(s.has_key for s in trace)):
            return False, 1e6, []
        if cfg.goal_kind == "next_room":
            if st.level_index > start_room:
                return True, 0.0, [{"event": "next_room", "level_index": st.level_index, "has_key": st.has_key}]
            # Follow true BFS corridor around walls; prefer '.' exit columns over spike columns.
            exit_cols = [cx for cx in range(16) if tmap[0][cx] == "."]
            if not exit_cols:
                exit_cols = [cx for cx in range(16) if tmap[0][cx] != "#"]
            y_dist = max(0.0, st.y + 4.0)
            if exit_cols:
                bfs_d = min(tile_aware_dist(st.x, st.y, cx * 8.0 + 4.0, 0.0) for cx in exit_cols)
                dist = y_dist if bfs_d >= 2000.0 else (0.9 * bfs_d + 0.1 * y_dist)
            else:
                dist = y_dist
            dist += 0.0 if (st.djump > 0 or st.y <= 20.0) else 16.0
            return False, dist, []
        if cfg.goal_kind == "coord":
            euclid = math.hypot(st.x - cfg.target_x, st.y - cfg.target_y)
            return euclid <= cfg.tolerance, tile_aware_dist(st.x, st.y, cfg.target_x, cfg.target_y), (
                [{"event": "coord_reached", "x": st.x, "y": st.y}] if euclid <= cfg.tolerance else []
            )
        if cfg.goal_kind == "object":
            objs = [o for o in adapter.objects() if o.type_name == cfg.target_object]
            if not objs:
                # Object already collected (e.g. KEY / BALLOON / FRUIT disappeared on pickup!)
                if cfg.target_object == "KEY" and st.has_key:
                    return True, 0.0, [{"event": "key_collected", "x": st.x, "y": st.y}]
                return False, 500.0, []
            nearest = min(objs, key=lambda o: tile_aware_dist(st.x, st.y, o.x, o.y))
            euclid = math.hypot(nearest.x - st.x, nearest.y - st.y)
            return euclid <= cfg.tolerance, tile_aware_dist(st.x, st.y, nearest.x, nearest.y), (
                [{"event": "object_reached", "type": nearest.type_name, "x": nearest.x, "y": nearest.y}]
                if euclid <= cfg.tolerance
                else []
            )
        if cfg.goal_kind == "platform_wrap":
            # Look for sudden > 10 px single-frame horizontal carry/teleport or OOB push past x=122
            anomalies: list[dict[str, Any]] = []
            for idx, (p, c) in enumerate(zip(trace, trace[1:]), start=1):
                dx = abs(c.x - p.x)
                if (dx > 10.0 or c.x > 122.0 or c.x < -3.0) and c.deaths == base_deaths and c.level_index == start_room:
                    anomalies.append(
                        {"event": "platform_wrap_teleport", "frame_offset": idx, "prev_x": p.x, "new_x": c.x, "dx": round(dx, 2), "y": c.y}
                    )
                    return True, 0.0, anomalies
            plats = [o for o in adapter.objects() if o.type_name == "PLATFORM"]
            if not plats:
                return False, 500.0, []
            # Score getting player to the edge capture zone (x<=4 for vx>0 wrapping 128->-16, or x>=118 for vx<0 wrapping -16->128)
            best_p_dist = 1e6
            for plat in plats:
                edge_x = 0.0 if plat.vx > 0 else 120.0
                edge_y = plat.y - 8.0
                d_edge = tile_aware_dist(st.x, st.y, edge_x, edge_y)
                frames_to_wrap = ((128.0 - plat.x) if plat.vx > 0 else (plat.x + 16.0)) / max(0.1, abs(plat.vx))
                best_p_dist = min(best_p_dist, d_edge + 0.15 * frames_to_wrap)
            return False, best_p_dist, []
        raise ValueError(f"unsupported Celeste goal_kind: {cfg.goal_kind}")

    # Beam element: (score, state_bytes, inputs_so_far, final_state, reached, triggers)
    _, init_dist, _ = eval_goal(start_st, [start_st])
    beam: list[tuple[float, bytes, list[int], CelesteState, bool, list[dict[str, Any]]]] = [
        (init_dist, checkpoint_state, [], start_st, False, [])
    ]
    best = beam[0]
    evals = 0
    visited_tiles: set[tuple[int, int, int]] = set()
    steps = max(1, cfg.max_frames // max(1, cfg.chunk_frames))

    for _step in range(steps):
        next_candidates: list[tuple[float, bytes, list[int], CelesteState, bool, list[dict[str, Any]]]] = []
        novel_candidates: list[tuple[float, bytes, list[int], CelesteState, bool, list[dict[str, Any]]]] = []
        seen_cells: set[tuple[int, ...]] = set()
        for _score, b_state, b_inputs, b_st, _r, _tr in beam:
            chunks = _celeste_macro_chunks(b_st, cfg.chunk_frames, cfg.allowed_mask)
            for chunk in chunks:
                evals += 1
                trace = adapter.run_from_state(b_state, chunk)
                fin = trace[-1]
                if fin.deaths > base_deaths:
                    continue
                if cfg.forbid_key and any(s.has_key for s in trace):
                    continue
                reached, dist, trigs = eval_goal(fin, trace)
                new_seq = b_inputs + chunk
                if reached:
                    fin_bytes = adapter.save_state()
                    return CelesteNavResult(
                        reached=True,
                        frames_used=len(new_seq),
                        evaluations=evals,
                        elapsed_sec=round(time.perf_counter() - t0, 3),
                        best_distance=round(dist, 3),
                        final_state=fin,
                        inputs=new_seq,
                        final_checkpoint_state=fin_bytes,
                        detail=f"goal '{cfg.goal_kind}' reached in {len(new_seq)}f ({evals} evals)",
                        trigger_events=trigs,
                    )
                obj_sig = tuple(
                    (o.slot, o.state)
                    for o in adapter.objects()
                    if o.type_name in ("BALLOON", "FALL_FLOOR", "SPRING", "CHEST")
                )
                cell = (
                    fin.level_index,
                    int(fin.x // 2),
                    int(fin.y // 2),
                    int(round(fin.vx * 2)),
                    int(round(fin.vy)),
                    fin.djump,
                    1 if fin.has_key else 0,
                    hash(obj_sig),
                )
                if cell in seen_cells:
                    continue
                seen_cells.add(cell)
                fin_bytes = adapter.save_state()
                cand = (dist, fin_bytes, new_seq, fin, False, trigs)
                next_candidates.append(cand)
                tile_key = (int(fin.x // 8), int(fin.y // 8), 1 if fin.has_key else 0)
                if tile_key not in visited_tiles:
                    visited_tiles.add(tile_key)
                    novel_candidates.append(cand)
                if dist < best[0]:
                    best = cand
        if not next_candidates:
            break
        next_candidates.sort(key=lambda item: item[0])
        novel_candidates.sort(key=lambda item: item[0])
        # Mix 65% lowest-score (capped per 8x8 tile so the beam cannot pile into one corner) + 35% novel tiles
        top_k = max(1, (cfg.beam_width * 65) // 100)
        chosen: list[tuple[float, bytes, list[int], CelesteState, bool, list[dict[str, Any]]]] = []
        chosen_seqs: set[tuple[int, ...]] = set()
        tile_counts: dict[tuple[int, int, int], int] = {}
        for cand in next_candidates:
            if len(chosen) >= top_k:
                break
            st_c = cand[3]
            tb = (int(st_c.x // 8), int(st_c.y // 8), 1 if st_c.djump > 0 else 0)
            if tile_counts.get(tb, 0) >= 2:
                continue
            tile_counts[tb] = tile_counts.get(tb, 0) + 1
            chosen.append(cand)
            chosen_seqs.add(tuple(cand[2]))
        for nc in novel_candidates:
            if len(chosen) >= cfg.beam_width:
                break
            if tuple(nc[2]) not in chosen_seqs:
                chosen.append(nc)
                chosen_seqs.add(tuple(nc[2]))
        for nc in next_candidates:
            if len(chosen) >= cfg.beam_width:
                break
            if tuple(nc[2]) not in chosen_seqs:
                chosen.append(nc)
                chosen_seqs.add(tuple(nc[2]))
        beam = chosen

    if (
        cfg.fallback_chunk_frames is not None
        and cfg.fallback_chunk_frames != cfg.chunk_frames
        and cfg.max_frames >= 120
        and cfg.goal_kind in ("next_room", "object")
    ):
        alt_cfg = CelesteNavConfig(
            goal_kind=cfg.goal_kind,
            target_x=cfg.target_x,
            target_y=cfg.target_y,
            target_object=cfg.target_object,
            tolerance=cfg.tolerance,
            forbid_key=cfg.forbid_key,
            beam_width=max(cfg.beam_width, 80),
            max_frames=cfg.max_frames,
            chunk_frames=cfg.fallback_chunk_frames,
            fallback_chunk_frames=None,
            allowed_mask=cfg.allowed_mask,
        )
        alt_res = reach_celeste_target(adapter, checkpoint_state, alt_cfg)
        if alt_res.reached:
            alt_res.evaluations += evals
            alt_res.elapsed_sec = round(time.perf_counter() - t0, 3)
            return alt_res

    return CelesteNavResult(
        reached=False,
        frames_used=len(best[2]),
        evaluations=evals,
        elapsed_sec=round(time.perf_counter() - t0, 3),
        best_distance=round(best[0], 3),
        final_state=best[3],
        inputs=best[2],
        final_checkpoint_state=best[1],
        detail=f"goal '{cfg.goal_kind}' not reached within {cfg.max_frames}f (best_dist={best[0]:.2f})",
        trigger_events=best[5],
    )


def solve_celeste_key_chest_baseline(
    adapter: CelesteAdapter,
    checkpoint_state: bytes,
    *,
    max_frames: int = 320,
    beam_width: int = 48,
    chunk_frames: int = 6,
) -> CelesteNavResult:
    """Two-phase honest Celeste baseline route: collect KEY first, then climb to next_room."""
    key_res = reach_celeste_target(
        adapter,
        checkpoint_state,
        CelesteNavConfig(
            goal_kind="object",
            target_object="KEY",
            tolerance=10.0,
            forbid_key=False,
            beam_width=beam_width,
            max_frames=max_frames // 2,
            chunk_frames=chunk_frames,
        ),
    )
    if not key_res.reached:
        return reach_celeste_target(
            adapter,
            checkpoint_state,
            CelesteNavConfig(
                goal_kind="next_room",
                forbid_key=False,
                beam_width=beam_width,
                max_frames=max_frames,
                chunk_frames=chunk_frames,
            ),
        )
    exit_res = reach_celeste_target(
        adapter,
        key_res.final_checkpoint_state,
        CelesteNavConfig(
            goal_kind="next_room",
            forbid_key=False,
            beam_width=beam_width,
            max_frames=max(60, max_frames - key_res.frames_used),
            chunk_frames=chunk_frames,
        ),
    )
    combined_inputs = key_res.inputs + exit_res.inputs
    return CelesteNavResult(
        reached=exit_res.reached,
        frames_used=len(combined_inputs),
        evaluations=key_res.evaluations + exit_res.evaluations,
        elapsed_sec=round(key_res.elapsed_sec + exit_res.elapsed_sec, 3),
        best_distance=exit_res.best_distance,
        final_state=exit_res.final_state,
        inputs=combined_inputs,
        final_checkpoint_state=exit_res.final_checkpoint_state,
        detail=f"KEY({key_res.frames_used}f)->exit({exit_res.frames_used}f): {exit_res.detail}",
        trigger_events=key_res.trigger_events + exit_res.trigger_events,
    )


@dataclass
class NesNavConfig:
    goal_kind: str = "ram_value"  # "ram_value", "ram_coord", "oam_coord", "oam_tile", "target_pc"
    ram_x_addr: int | None = None
    ram_y_addr: int | None = None
    ram_x_hi_addr: int | None = None
    ram_y_hi_addr: int | None = None
    goal_ram_addr: int | None = None
    goal_ram_val: int = 1
    oam_slot: int = 0
    oam_tile_id: int | None = None
    oam_tile_ids: tuple[int, ...] = ()
    oam_attr_mask: int | None = None
    oam_max_slots: int = 64
    target_x: int = 128
    target_y: int = 128
    target_val: int = 1
    target_pc: int | None = None
    tolerance: int = 6
    beam_width: int = 8
    stage_frames: int = 40
    chunk_frames: int = 8
    max_stages: int = 4
    workers: int = 4
    allowed_buttons: int = 0xF3  # AB + UDLR (no Start/Select pause spam by default)


@dataclass
class NesNavResult:
    reached: bool
    frames_used: int
    evaluations: int
    elapsed_sec: float
    best_score: float
    target_pc_hit: bool
    inputs: list[str]
    final_watches: dict[str, int]
    detail: str


def _nes_macro_chunks(chunk_frames: int, allowed_buttons: int) -> list[list[str]]:
    """Build NES directional + action macro chunks masked by `allowed_buttons`."""
    bit_by_char = {ch: (1 << i) for i, ch in enumerate(NES_BUTTON_CHARS)}
    combos = [
        "",
        "R",
        "L",
        "U",
        "D",
        "A",
        "B",
        "RA",
        "LA",
        "RB",
        "LB",
        "UA",
        "DA",
    ]
    chunks: list[list[str]] = []
    seen: set[tuple[str, ...]] = set()
    for c in combos:
        mask = 0
        for ch in c:
            mask |= bit_by_char[ch]
        masked = mask & allowed_buttons
        line = make_nes_line(masked)
        seq = tuple([line] * chunk_frames)
        if seq not in seen:
            seen.add(seq)
            chunks.append(list(seq))
        # Also include release-then-press and charge-then-release chunks (catches B-charge -> A+R clips).
        if ("A" in c or "B" in c) and chunk_frames >= 3 and (masked & 0x03):
            dir_line = make_nes_line(masked & ~0x03)
            seq2 = tuple([dir_line] + [line] * (chunk_frames - 1))
            if seq2 not in seen:
                seen.add(seq2)
                chunks.append(list(seq2))
    if chunk_frames >= 4:
        b_bit = bit_by_char["B"] & allowed_buttons
        a_bit = bit_by_char["A"] & allowed_buttons
        r_bit = bit_by_char["R"] & allowed_buttons
        l_bit = bit_by_char["L"] & allowed_buttons
        half = chunk_frames // 2
        for dbit in (r_bit, l_bit):
            if b_bit and (a_bit or dbit):
                seq_br = tuple([make_nes_line(b_bit | dbit)] * half + [make_nes_line(a_bit | dbit)] * (chunk_frames - half))
                if seq_br not in seen:
                    seen.add(seq_br)
                    chunks.append(list(seq_br))
                seq_b0 = tuple([make_nes_line(b_bit)] * half + [make_nes_line(a_bit | dbit)] * (chunk_frames - half))
                if seq_b0 not in seen:
                    seen.add(seq_b0)
                    chunks.append(list(seq_b0))
    return chunks


def reach_nes_target(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    cfg: NesNavConfig,
) -> NesNavResult:
    """Multi-stage beam-search navigator on NES using ChimeraWorkerPool + incremental savestate anchors."""
    t0 = time.perf_counter()
    watches: list[ProbeWatch] = []
    if cfg.goal_kind in ("ram_value", "ram_coord", "target_pc"):
        if cfg.ram_x_addr is not None:
            watches.append(ProbeWatch("nav_x", "RAM", cfg.ram_x_addr, 1))
        if cfg.ram_x_hi_addr is not None:
            watches.append(ProbeWatch("nav_x_hi", "RAM", cfg.ram_x_hi_addr, 1))
        if cfg.ram_y_addr is not None and cfg.ram_y_addr != cfg.ram_x_addr:
            watches.append(ProbeWatch("nav_y", "RAM", cfg.ram_y_addr, 1))
        if cfg.ram_y_hi_addr is not None and cfg.ram_y_hi_addr != cfg.ram_x_hi_addr:
            watches.append(ProbeWatch("nav_y_hi", "RAM", cfg.ram_y_hi_addr, 1))
    elif cfg.goal_kind == "oam_coord":
        slot = max(0, min(63, cfg.oam_slot))
        watches.append(ProbeWatch("nav_y", "OAM", slot * 4 + 0, 1))
        watches.append(ProbeWatch("nav_x", "OAM", slot * 4 + 3, 1))
    elif cfg.goal_kind == "oam_tile":
        n_slots = max(1, min(64, cfg.oam_max_slots))
        for s in range(n_slots):
            watches.append(ProbeWatch(f"oam_{s}", "OAM", s * 4, 4, signed=False))
    if cfg.goal_ram_addr is not None:
        watches.append(ProbeWatch("nav_goal", "RAM", cfg.goal_ram_addr, 1))
    if not watches:
        watches.append(ProbeWatch("nav_x", "RAM", 0x00, 1))

    def _decode_xy(w: dict[str, int]) -> tuple[int, int]:
        vx = w.get("nav_x", 0)
        if cfg.ram_x_hi_addr is not None:
            vx = (w.get("nav_x_hi", 0) << 8) | (vx & 0xFF)
        vy = w.get("nav_y", 0) if "nav_y" in w else cfg.target_y
        if cfg.ram_y_hi_addr is not None and "nav_y" in w:
            vy = (w.get("nav_y_hi", 0) << 8) | (vy & 0xFF)
        return vx, vy

    allowed_tiles: set[int] = set(cfg.oam_tile_ids)
    if cfg.oam_tile_id is not None:
        allowed_tiles.add(cfg.oam_tile_id)

    def _best_oam_tile_match(w: dict[str, int]) -> tuple[float, int, int, int]:
        best_d = 500.0
        best_x = -1
        best_y = -1
        matches = 0
        for s in range(max(1, min(64, cfg.oam_max_slots))):
            raw = w.get(f"oam_{s}", 0xFFFFFFFF)
            y_raw = raw & 0xFF
            if y_raw >= 0xEF:
                continue
            tile = (raw >> 8) & 0xFF
            attr = (raw >> 16) & 0xFF
            x = (raw >> 24) & 0xFF
            if allowed_tiles and tile not in allowed_tiles:
                continue
            if cfg.oam_attr_mask is not None and (attr & cfg.oam_attr_mask) != cfg.oam_attr_mask:
                continue
            matches += 1
            y = (y_raw + 1) & 0xFF
            d = math.hypot(x - cfg.target_x, y - cfg.target_y)
            if d < best_d:
                best_d = d
                best_x = x
                best_y = y
        return best_d, best_x, best_y, matches

    def score_watches(w: dict[str, int]) -> tuple[bool, float]:
        if cfg.goal_ram_addr is not None and w.get("nav_goal") == cfg.goal_ram_val:
            return True, 0.0
        if cfg.goal_kind == "ram_value":
            val = w.get("nav_x", 0)
            if cfg.ram_x_hi_addr is not None:
                val = (w.get("nav_x_hi", 0) << 8) | (val & 0xFF)
            dist = float(abs(val - cfg.target_val))
            return (dist <= cfg.tolerance) if cfg.goal_ram_addr is None else False, dist
        if cfg.goal_kind in ("ram_coord", "oam_coord"):
            vx, vy = _decode_xy(w)
            dist = math.hypot(vx - cfg.target_x, vy - cfg.target_y)
            return (dist <= cfg.tolerance) if cfg.goal_ram_addr is None else False, dist
        if cfg.goal_kind == "oam_tile":
            dist, _, _, matches = _best_oam_tile_match(w)
            return (matches > 0 and dist <= cfg.tolerance) if cfg.goal_ram_addr is None else False, dist
        if cfg.goal_kind == "target_pc":
            vx, vy = _decode_xy(w)
            return False, math.hypot(vx - cfg.target_x, vy - cfg.target_y)
        raise ValueError(f"unsupported NES goal_kind: {cfg.goal_kind}")

    def watch_sig(w: dict[str, int]) -> tuple[int, ...]:
        if cfg.goal_kind == "oam_tile":
            _, bx, by, cnt = _best_oam_tile_match(w)
            return (bx, by, cnt, w.get("nav_goal", -1))
        return tuple(w.get(watch.name, 0) for watch in watches)

    chunks = _nes_macro_chunks(cfg.chunk_frames, cfg.allowed_buttons)
    evals = 0
    pc_hit = False
    best_overall: tuple[float, list[str], dict[str, int], bool] = (1e9, [], {}, False)

    # Start from initial checkpoint prefix relative to session checkpoint
    stage_anchors: list[tuple[Checkpoint, list[str], bool]] = [(checkpoint, [], False)]
    temp_ckpts: list[Checkpoint] = []

    try:
        steps_per_stage = max(1, cfg.stage_frames // max(1, cfg.chunk_frames))
        for stage in range(cfg.max_stages):
            stage_candidates: list[tuple[float, Checkpoint, list[str], list[str], dict[str, int], bool]] = []
            for anchor_ckpt, anchor_rel_inputs, _ in stage_anchors:
                beam: list[tuple[float, list[str], dict[str, int], bool]] = [(1e9, [], {}, False)]
                with adapter.spawn_pool(anchor_ckpt, workers=cfg.workers) as pool:
                    for _step in range(steps_per_stage):
                        batch: list[tuple[int, list[str]]] = []
                        parents: list[list[str]] = []
                        tid = 1
                        for _, prefix_rel, _, _ in beam:
                            for ch in chunks:
                                seq = prefix_rel + ch
                                batch.append((tid, seq))
                                parents.append(seq)
                                tid += 1
                        outcomes = pool.run_batch(batch, watches, each_frame=False)
                        evals += len(outcomes)
                        local_next: list[tuple[float, list[str], dict[str, int], bool]] = []
                        seen_w: set[tuple[int, ...]] = set()
                        for out in outcomes:
                            reached, dist = score_watches(out.watches_final)
                            sig = watch_sig(out.watches_final)
                            if sig in seen_w and not reached:
                                continue
                            seen_w.add(sig)
                            full_rel = anchor_rel_inputs + out.inputs
                            if dist < best_overall[0] or reached:
                                best_overall = (dist, full_rel, out.watches_final, reached)
                            if reached and cfg.goal_kind != "target_pc":
                                return NesNavResult(
                                    reached=True,
                                    frames_used=len(full_rel),
                                    evaluations=evals,
                                    elapsed_sec=round(time.perf_counter() - t0, 3),
                                    best_score=round(dist, 3),
                                    target_pc_hit=False,
                                    inputs=full_rel,
                                    final_watches=out.watches_final,
                                    detail=f"NES goal '{cfg.goal_kind}' reached in {len(full_rel)}f ({evals} evals)",
                                )
                            local_next.append((dist, out.inputs, out.watches_final, reached))
                        local_next.sort(key=lambda item: item[0])
                        top_n = max(2, min(cfg.beam_width, 6))
                        chosen = list(local_next[: max(1, top_n - 2)])
                        # Preserve diverse watch states (e.g. charging B while staying at same X)
                        for item in reversed(local_next):
                            if len(chosen) >= top_n:
                                break
                            if item not in chosen:
                                chosen.append(item)
                        beam = chosen

                # Optional PC check on top candidates of this anchor if target_pc is specified
                for dist, rel_stage_seq, wfinal, reached in beam[:3]:
                    full_rel = anchor_rel_inputs + rel_stage_seq
                    if cfg.target_pc is not None and rel_stage_seq:
                        if _check_pc_hit(adapter, anchor_ckpt, rel_stage_seq, cfg.target_pc):
                            pc_hit = True
                            return NesNavResult(
                                reached=True,
                                frames_used=len(full_rel),
                                evaluations=evals,
                                elapsed_sec=round(time.perf_counter() - t0, 3),
                                best_score=round(dist, 3),
                                target_pc_hit=True,
                                inputs=full_rel,
                                final_watches=wfinal,
                                detail=f"target PC ${cfg.target_pc:04X} executed in {len(full_rel)}f ({evals} evals)",
                            )
                    stage_candidates.append((dist, anchor_ckpt, rel_stage_seq, full_rel, wfinal, reached))

            if stage + 1 >= cfg.max_stages or not stage_candidates:
                break
            stage_candidates.sort(key=lambda item: item[0])
            # Materialize top 2 diverse stage anchors incrementally via --state-file instead of replaying from frame 0
            new_anchors: list[tuple[Checkpoint, list[str], bool]] = []
            for dist, anc_ckpt, rel_s, full_rel, _wf, _r in stage_candidates[:2]:
                if rel_s:
                    ckpt_next = adapter.advance_checkpoint(anc_ckpt, rel_s)
                    temp_ckpts.append(ckpt_next)
                else:
                    ckpt_next = anc_ckpt
                new_anchors.append((ckpt_next, full_rel, False))
            stage_anchors = new_anchors
    finally:
        for c in temp_ckpts:
            c.close()

    return NesNavResult(
        reached=best_overall[3] or pc_hit,
        frames_used=len(best_overall[1]),
        evaluations=evals,
        elapsed_sec=round(time.perf_counter() - t0, 3),
        best_score=round(best_overall[0], 3),
        target_pc_hit=pc_hit,
        inputs=best_overall[1],
        final_watches=best_overall[2],
        detail=(
            f"NES goal '{cfg.goal_kind}' best score={best_overall[0]:.2f} over {len(best_overall[1])}f ({evals} evals)"
        ),
    )


def _check_pc_hit(
    adapter: ChimeraAdapter,
    ckpt: Checkpoint,
    entries: list[str],
    target_pc: int,
) -> bool:
    """Check whether `entries` executes `target_pc` from `ckpt` using Chimera's fast PC filter."""
    from tempfile import TemporaryDirectory

    with TemporaryDirectory(prefix="retrotas-pc-") as work:
        wpath = Path(work)
        header = [l for l in ckpt.movie_prefix if not l.startswith("|")]
        if not header:
            header = [f"LogKey:{ckpt.input_key}"]
        _, proj = adapter.create_project(header + entries, wpath, "pccheck")
        with ChimeraPipeClient(
            adapter.runner,
            adapter.core,
            proj,
            adapter.game.parent,
            frames=0,
            state_file=ckpt.state_file,
            allow_changes=True,
        ) as client:
            steps = client.trace_cpu(
                frames=len(entries),
                max_lines=10,
                pc_filter=f"PC:{target_pc:04X}",
            )
            return len(steps) > 0
