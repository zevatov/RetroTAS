"""Controller-only timing benchmark for the ccleste headless port."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import TypedDict

from retrotas.paths import resolve_ccleste_paths, resolve_celeste_host_c, resolve_retrotas_root

ROOT = resolve_retrotas_root()
_, LIB = resolve_ccleste_paths(ROOT)
PIN = "261d96f15af430b8111abc7a5250229246654f52"
STARTUP, SETTLE, HORIZON = 289, 40, 30
RIGHT, JUMP = 2, 16
BUDGET = 5
TARGET = 60


class State(TypedDict):
    room: int
    deaths: int
    visible: bool
    x: float | None
    y: float | None
    vx: float | None
    vy: float | None
    grounded: bool | None


class Trial(TypedDict):
    jump_frame: int
    reached_frame: int | None
    success: bool
    final: State
    takeoff: int | None


def boot(source: Path) -> ctypes.CDLL:
    game = ctypes.CDLL(str(LIB))
    game.game_init.argtypes = (ctypes.c_uint,)
    game.game_init.restype = None
    game.game_step.argtypes = (ctypes.c_uint,)
    game.game_step.restype = None
    game.game_state.argtypes = (ctypes.POINTER(ctypes.c_double),)
    game.game_state.restype = ctypes.c_int
    game.game_tile.argtypes = (ctypes.c_int, ctypes.c_int)
    game.game_tile.restype = ctypes.c_int
    game.game_init(1234)
    prefix = [int(t) for t in (source / "test-tas.txt").read_text().strip().split(",") if t.strip()][:STARTUP]
    if len(prefix) != STARTUP or any(not 0 <= b < 64 for b in prefix):
        raise ValueError("invalid startup replay")
    for button in prefix + [0] * SETTLE:
        game.game_step(button)
    state = observe(game)
    if (state["room"], state["deaths"], state["x"], state["y"]) != (3, 0, 8, 96):
        raise ValueError(f"unexpected starting state: {state}")
    return game


def observe(game: ctypes.CDLL) -> State:
    raw = (ctypes.c_double * 8)()
    visible = bool(game.game_state(raw))
    room, deaths, x, y, vx, vy, ground, _ = raw
    return dict(room=int(room), deaths=int(deaths), visible=visible, x=x if visible else None,
                y=y if visible else None, vx=vx if visible else None, vy=vy if visible else None,
                grounded=bool(ground) if visible else None)


def play(game: ctypes.CDLL, jump_at: int) -> tuple[Trial, list[State]]:
    timeline = [observe(game)]
    for frame in range(1, HORIZON + 1):
        game.game_step(RIGHT | (JUMP if frame == jump_at else 0))
        timeline.append(observe(game))
    final = timeline[-1]
    reached = next((i for i, s in enumerate(timeline)
                    if s["room"] == 3 and s["deaths"] == 0
                    and s["x"] is not None and s["x"] >= TARGET), None)
    takeoff = next((i for i, s in enumerate(timeline)
                    if s["vy"] is not None and s["vy"] < 0), None)
    return (dict(jump_frame=jump_at, reached_frame=reached,
                 success=reached is not None and final["deaths"] == 0,
                 final=final, takeoff=takeoff), timeline)


def cold(source: Path, mode: str, *extra: str) -> str:
    result = subprocess.run([sys.executable, "-m", "demo.celeste_blind", "--source", str(source), mode, *extra],
                            cwd=ROOT, text=True, capture_output=True, check=True, timeout=30)
    return result.stdout


def collect(source: Path, frame: int) -> Trial:
    value: Trial = json.loads(cold(source, "trial", str(frame)))
    return value


def verify_build(source: Path) -> None:
    rev = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
    if rev != PIN:
        raise ValueError(f"need ccleste {PIN}, got {rev}")
    dirty = subprocess.check_output(["git", "-C", source, "status", "--porcelain", "--untracked-files=no"], text=True)
    if dirty:
        raise ValueError("ccleste tracked files differ from the pinned revision")
    LIB.parent.mkdir(parents=True, exist_ok=True)
    shared_flags = ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC"]
    subprocess.run(["cc", "-O2", "-std=c99", "-Wall", "-Wextra", "-Wno-unused-parameter",
                    "-I", source, *shared_flags, "-o", LIB, resolve_celeste_host_c(ROOT), "-lm"], check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    subs = parser.add_subparsers(dest="cmd", required=True)
    subs.add_parser("build")
    subs.add_parser("observe")
    trial = subs.add_parser("trial")
    trial.add_argument("frame", type=int, choices=range(HORIZON + 1))
    compare = subs.add_parser("compare")
    compare.add_argument("agent_log", type=Path)
    compare.add_argument("out", type=Path)
    args = parser.parse_args()
    source = args.source.resolve()
    if args.cmd == "build":
        verify_build(source)
    elif args.cmd == "trial":
        print(json.dumps(play(boot(source), args.frame)[0]))
    elif args.cmd == "observe":
        game = boot(source)
        tilemap = ["".join(".#^"[game.game_tile(x, y)] for x in range(16)) for y in range(16)]
        _, timeline = play(game, 0)
        early, early_timeline = play(boot(source), 7)
        print(json.dumps(dict(room="400m", tile_px=8, tilemap=tilemap, right_only=timeline,
                              ordinary_replay=early, ordinary_trace=early_timeline), indent=2))
    else:
        agent = [json.loads(line) for line in args.agent_log.read_text().splitlines() if line.strip()]
        frames = [row["jump_frame"] for row in agent]
        if not 1 <= len(agent) <= BUDGET or len(set(frames)) != len(frames) or any(not 1 <= n <= HORIZON for n in frames):
            raise ValueError("invalid agent budget or duplicate trials")
        if any(row != collect(source, n) for row, n in zip(agent, frames, strict=True)):
            raise ValueError("agent log is not reproducible")
        full = [collect(source, n) for n in range(HORIZON + 1)]
        first = full[1:1 + BUDGET]
        spread = [full[1 + (i * (HORIZON - 1) + (BUDGET - 1) // 2) // (BUDGET - 1)]
                  for i in range(BUDGET)]
        no_jump = cold(source, "observe")
        observation = json.loads(no_jump)
        # Use the same no-mutation trace given to the model: center a window
        # on the first grounded-to-airborne transition before the first death.
        leave = next(i for i, state in enumerate(observation["right_only"][1:], 1)
                     if observation["right_only"][i - 1]["grounded"] and state["grounded"] is False)
        edge = [full[n] for n in range(max(1, leave - 2), min(HORIZON, leave + 2) + 1)]
        repeated: dict[int, int] = {}
        for row in full:
            n = row["jump_frame"]
            if row["success"]:
                if any(collect(source, n) != row for _ in range(10)):
                    raise ValueError(f"determinism failed for jump at {n}")
                repeated[n] = 10
        report = dict(case="Celeste Classic C port, 400m", pin=PIN,
                      library_sha256=hashlib.sha256(LIB.read_bytes()).hexdigest(),
                      budget=BUDGET, metric="x >= 60 within 30 frames, room 400m, no death or dash",
                      baseline=observation["ordinary_replay"], no_jump=full[0],
                      agent=agent, chronological=first, even_spread=spread, edge_centered=edge,
                      full_sweep=full, identical_cold_replays=repeated)
        args.out.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
