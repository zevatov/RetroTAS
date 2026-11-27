"""Automatic geometric Seam & Interaction Frontier discovery for NES (CIRAM + OAM) and Celeste Classic."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
import math
from typing import Any

from retrotas.adapters.ccleste_adapter import CelesteAdapter
from retrotas.adapters.chimera_client import decode_oam


@dataclass(frozen=True)
class SeamTarget:
    kind: str
    x: float
    y: float
    score: float
    rationale: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def find_nes_seam_targets(
    ciram_bytes: bytes,
    oam_bytes: bytes,
    *,
    player_x: int | None = None,
    player_y: int | None = None,
    max_targets: int = 16,
) -> list[SeamTarget]:
    """Identify wall corners, screen seams, and 2-object overlap hotspots from NES CIRAM nametable + OAM."""
    targets: list[SeamTarget] = []
    seen_cells: set[tuple[str, int, int]] = set()

    def add(kind: str, x: float, y: float, score: float, rationale: str, **details: Any) -> None:
        key = (kind, int(x // 8), int(y // 8))
        if key in seen_cells:
            return
        seen_cells.add(key)
        targets.append(SeamTarget(kind=kind, x=float(x), y=float(y), score=round(score, 2), rationale=rationale, details=details))

    # 1. Decode Nametable 0 (32x30 tiles = 960 bytes) when CIRAM is available
    if len(ciram_bytes) >= 960:
        nt0 = ciram_bytes[:960]
        bg_tile = Counter(nt0).most_common(1)[0][0]
        grid = [[nt0[r * 32 + c] for c in range(32)] for r in range(30)]

        # Detect geometric wall corners (3/4 solid-vs-empty transitions around 2x2 tile vertices)
        for r in range(1, 29):
            for c in range(1, 31):
                solid_cnt = sum(
                    1
                    for dr, dc in ((0, 0), (0, 1), (1, 0), (1, 1))
                    if grid[r + dr][c + dc] != bg_tile
                )
                if solid_cnt in (1, 3):
                    wx, wy = c * 8, r * 8
                    prox = 0.0
                    if player_x is not None and player_y is not None:
                        prox = max(0.0, 200.0 - math.hypot(wx - player_x, wy - player_y))
                    edge_bonus = 40.0 if (c <= 2 or c >= 29 or r <= 2 or r >= 27) else 0.0
                    add(
                        "wall_corner",
                        wx,
                        wy,
                        50.0 + edge_bonus + prox * 0.25,
                        f"Nametable corner transition at tile ({c},{r}) -> ({wx},{wy})",
                        tile_x=c,
                        tile_y=r,
                        bg_tile=bg_tile,
                    )

        # Detect screen edge seams where open corridor meets x=0/255 or y=0/239
        for r in range(2, 28, 3):
            if grid[r][0] == bg_tile:
                add("screen_edge_seam", 4, r * 8 + 4, 75.0, f"Left screen seam opening at row {r}")
            if grid[r][31] == bg_tile:
                add("screen_edge_seam", 250, r * 8 + 4, 75.0, f"Right screen seam opening at row {r}")

    # 2. Decode visible OAM sprites and cluster nearby metasprites into distinct objects
    sprites = decode_oam(oam_bytes, only_visible=True)
    clusters: list[dict[str, Any]] = []
    for sp in sprites:
        sx, sy, spal = int(sp["x"]), int(sp["y"]), int(sp["palette"])
        placed = False
        for cl in clusters:
            if abs(sx - cl["cx"]) <= 8 and abs(sy - cl["cy"]) <= 8 and spal == cl["palette"]:
                cl["xs"].append(sx)
                cl["ys"].append(sy)
                cl["cx"] = sum(cl["xs"]) / len(cl["xs"])
                cl["cy"] = sum(cl["ys"]) / len(cl["ys"])
                cl["slots"].append(sp["slot"])
                placed = True
                break
        if not placed:
            clusters.append({"cx": float(sx), "cy": float(sy), "xs": [sx], "ys": [sy], "slots": [sp["slot"]], "palette": spal})

    for i in range(len(clusters)):
        for j in range(i + 1, len(clusters)):
            c1, c2 = clusters[i], clusters[j]
            d = math.hypot(c1["cx"] - c2["cx"], c1["cy"] - c2["cy"])
            if d <= 36.0:
                mx = (c1["cx"] + c2["cx"]) / 2.0
                my = (c1["cy"] + c2["cy"]) / 2.0
                add(
                    "two_object_overlap",
                    mx,
                    my,
                    120.0 - d,
                    f"Two sprite clusters within {d:.1f}px near ({mx:.0f},{my:.0f})",
                    slots_a=c1["slots"],
                    slots_b=c2["slots"],
                    separation_px=round(d, 1),
                )

    # Always include cardinal screen-seam targets anchored to player_x/player_y when known
    px = player_x if player_x is not None else 128
    py = player_y if player_y is not None else 120
    add("screen_edge_seam", 250, py, 65.0, "Right screen wrap/scroll seam")
    add("screen_edge_seam", 4, py, 65.0, "Left screen wrap/scroll seam")
    add("screen_edge_seam", px, 12, 55.0, "Top screen wrap/exit seam")

    targets.sort(key=lambda t: (-t.score, t.kind, t.x, t.y))
    return targets[:max_targets]


def find_celeste_seam_targets(adapter: CelesteAdapter, *, max_targets: int = 16) -> list[SeamTarget]:
    """Identify high-value physics/collision seam hotspots in the current Celeste Classic room."""
    tmap = adapter.rich_tilemap()
    objs = [o for o in adapter.objects() if o.type_name not in ("PLAYER", "SMOKE", "ROOM_TITLE")]
    targets: list[SeamTarget] = []
    seen: set[tuple[str, int, int]] = set()

    def add(kind: str, x: float, y: float, score: float, rationale: str, **details: Any) -> None:
        key = (kind, int(x // 8), int(y // 8))
        if key not in seen:
            seen.add(key)
            targets.append(SeamTarget(kind=kind, x=x, y=y, score=round(score, 2), rationale=rationale, details=details))

    spike_coords: list[tuple[float, float]] = []
    for ty in range(16):
        for tx in range(16):
            ch = tmap[ty][tx]
            if ch in ("^", "v", "<", ">"):
                spike_coords.append((tx * 8.0 + 4.0, ty * 8.0 + 4.0))
            elif ch == "=":
                # Ice wall adjacent to open air or spike enables ice-wallboost / corner setups
                has_air = any(
                    0 <= tx + dx < 16 and 0 <= ty + dy < 16 and tmap[ty + dy][tx + dx] in (".", "^", "v", "<", ">")
                    for dx, dy in ((-1, 0), (1, 0), (0, -1))
                )
                if has_air:
                    add("ice_wallboost", tx * 8.0 + 4.0, ty * 8.0 + 4.0, 75.0, f"Ice block edge at tile ({tx},{ty})")

    for obj in objs:
        if obj.type_name == "SPRING":
            for sx, sy in spike_coords:
                d = math.hypot(obj.x + 4.0 - sx, obj.y + 4.0 - sy)
                if d <= 24.0:
                    add("spring_spike", obj.x, obj.y, 110.0 - d, f"Spring within {d:.1f}px of spike", obj_slot=obj.slot)
        if obj.type_name == "FALL_FLOOR":
            for sx, sy in spike_coords:
                d = math.hypot(obj.x + 4.0 - sx, obj.y + 4.0 - sy)
                if d <= 20.0:
                    add("fall_floor_dash", obj.x, obj.y, 95.0 - d, f"Fall-floor adjacent to spike ({d:.1f}px)", obj_slot=obj.slot)

    for i in range(len(objs)):
        for j in range(i + 1, len(objs)):
            o1, o2 = objs[i], objs[j]
            d = math.hypot(o1.x - o2.x, o1.y - o2.y)
            if d <= 24.0:
                add(
                    "two_object_overlap",
                    (o1.x + o2.x) / 2.0,
                    (o1.y + o2.y) / 2.0,
                    120.0 - d,
                    f"{o1.type_name} + {o2.type_name} within {d:.1f}px",
                    obj_a=o1.type_name,
                    obj_b=o2.type_name,
                )

    targets.sort(key=lambda t: (-t.score, t.kind, t.x, t.y))
    return targets[:max_targets]
