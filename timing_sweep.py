#!/usr/bin/env python3
"""Measure the effect of shifting one digital button hold in a Chimera replay."""

import argparse
from collections.abc import Iterable, Sequence
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from typing import TypedDict

Outcome = int | None
Window = tuple[int, int]


class Selection(TypedDict):
    offset: int
    finish_frame: int
    window: Window
    width_frames: int
    minimum_savings_in_window: int
    movie: str
    project: str


class Measurement(TypedDict):
    offset: int
    finish_frame: Outcome
    frames_saved: Outcome


class TimingReport(TypedDict):
    schema: str
    baseline_finish_frame: int
    goal: str
    goal_from_completed_frame: int
    hold: dict[str, int]
    sha256: dict[str, str]
    cold_runs_per_verified_offset: int
    verified_offsets: list[int]
    measured_offsets: list[Measurement]
    selections: dict[str, Selection]


def move_hold(movie: Sequence[str], column: int, start: int, length: int,
              offset: int) -> list[str]:
    """Move only the selected hold; keep all other inputs and frames intact."""
    rows = [i for i, line in enumerate(movie) if line.startswith("|")]
    end = start + length
    shifted = start + offset
    if length < 1 or start < 0 or end > len(rows) or shifted < 0 or shifted + length > len(rows):
        raise ValueError("button hold is outside the movie")
    if column < 1 or any(column >= len(movie[i]) or movie[i][column] == "|" for i in rows):
        raise ValueError("not a digital column in every input row")
    pressed = movie[rows[start]][column]
    if not pressed.isascii() or not pressed.isalnum():
        raise ValueError("expected a pressed digital button (single ASCII letter or digit)")
    lo, hi = min(start, shifted), max(end, shifted + length)
    # Check adjacent frames too: don't merge this hold with another press.
    for frame in range(max(0, lo - 1), min(len(rows), hi + 1)):
        expected = pressed if start <= frame < end else "."
        if movie[rows[frame]][column] != expected:
            raise ValueError(f"selected hold is not isolated on input row {frame}")
    result = list(movie)
    for frame in range(lo, hi):
        i = rows[frame]
        key = pressed if shifted <= frame < shifted + length else "."
        result[i] = movie[i][:column] + key + movie[i][column + 1:]
    return result


def intervals(offsets: Iterable[int]) -> list[Window]:
    windows: list[Window] = []
    for offset in sorted(set(offsets)):
        if windows and offset == windows[-1][1] + 1:
            windows[-1] = (windows[-1][0], offset)
        else:
            windows.append((offset, offset))
    return windows


def picks(results: dict[int, Outcome], baseline: int) -> dict[str, Window]:
    winning = {k: v for k, v in results.items() if v is not None and v < baseline}

    def priority(w: Window) -> tuple[int, int, int]:
        lo, hi = w
        return (lo - hi, abs((lo + hi) // 2), lo)

    if not winning:
        return {}
    best = min(winning.values())
    return {
        "fastest": min(intervals(k for k, v in winning.items() if v == best), key=priority),
        "most_forgiving": min(intervals(winning), key=priority),
    }


def call(runner: Path, args: Sequence[str | Path], directory: Path,
         timeout: float) -> None:
    result = subprocess.run([runner, *args], cwd=directory, capture_output=True,
                            text=True, timeout=timeout, check=False)
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise ValueError(f"Chimera exit {result.returncode}: {detail}")


def replay(runner: Path, project: Path, core: Path, game: Path, goal: str,
           goal_from: int, temp: Path, timeout: float) -> Outcome:
    meta = temp / "result.meta"
    meta.unlink(missing_ok=True)
    call(runner, ["--project", project, core, "--files", game.parent, "--first-byte", goal,
                  "--first-byte-from", str(goal_from), "--meta", meta], temp, timeout)
    fields = dict(line.split("=", 1) for line in meta.read_text().splitlines() if "=" in line)
    hit = fields.get("first_byte_frame")
    if fields.get("status") != "OK" or fields.get("startframe") != "0" or hit is None:
        raise ValueError("runner did not report first_byte_frame from frame 0; apply the patch")
    if hit == "none":
        return None
    frame = int(hit)
    if not goal_from <= frame <= int(fields["frames"]):
        raise ValueError(f"runner returned an out-of-range finish: {frame}")
    return frame


def confirm(expected: Outcome, trials: Iterable[Outcome], label: str) -> None:
    for index, actual in enumerate(trials, start=1):
        if actual != expected:
            raise ValueError(f"{label}: trial {index} finished at {actual}, expected {expected}")


def digest(path: Path) -> str:
    with path.open("rb") as f:
        result = sha256()
        for chunk in iter(lambda: f.read(65536), b""):
            result.update(chunk)
        return result.hexdigest()


def sweep(args: argparse.Namespace) -> TimingReport:
    runner, core, game, movie, out = (p.resolve() for p in
                                     (args.runner, args.core, args.game, args.movie, args.out))
    if out.exists():
        raise ValueError(f"output already exists: {out}")
    lines = movie.read_text(encoding="utf-8").splitlines()
    offsets = range(-args.radius, args.radius + 1)
    # Validate the whole requested sweep before launching any subprocess.
    for k in offsets:
        move_hold(lines, args.column, args.start, args.length, k)
    with TemporaryDirectory(prefix="retrotas-") as work:
        temp = Path(work)
        files: dict[int, tuple[Path, Path]] = {}

        def run(offset: int) -> Outcome:
            if offset not in files:
                txt, project = temp / f"{offset:+d}.txt", temp / f"{offset:+d}.chimeraProject"
                rows = move_hold(lines, args.column, args.start, args.length, offset)
                txt.write_text("\n".join(rows) + "\n", encoding="utf-8")
                call(runner, ["--new-project", project, core, game, txt,
                              "--clock-start", "946684800"], temp, args.timeout)
                files[offset] = txt, project
            return replay(runner, files[offset][1], core, game, args.goal, args.goal_from,
                          temp, args.timeout)

        baseline = run(0)
        if baseline is None:
            raise ValueError("baseline did not reach the specified goal")
        confirm(baseline, (run(0) for _ in range(args.verify - 1)), "baseline")
        results = {k: baseline if k == 0 else run(k) for k in offsets}
        selections: dict[str, Selection] = {}
        artifacts: dict[str, tuple[Path, Path]] = {}
        for label, (lo, hi) in picks(results, baseline).items():
            offset = (lo + hi) // 2
            finish = results[offset]
            assert finish is not None
            artifacts[label] = files[offset]
            selections[label] = {
                "offset": offset, "finish_frame": finish,
                "window": (lo, hi), "width_frames": hi - lo + 1,
                "minimum_savings_in_window": min(
                    baseline - hit for k, hit in results.items() if lo <= k <= hi and hit is not None
                ),
                "movie": f"{label}.txt", "project": f"{label}.chimeraProject",
            }
        # Verify all offsets claimed as part of either winning window, not just its midpoint.
        rechecked = {k for selection in selections.values()
                     for k in range(selection["window"][0], selection["window"][1] + 1)}
        for k in sorted(rechecked):
            confirm(results[k], (run(k) for _ in range(args.verify - 1)), f"offset {k:+d}")

        report: TimingReport = {
            "schema": "retrotas.timing/v1", "baseline_finish_frame": baseline,
            "goal": args.goal, "goal_from_completed_frame": args.goal_from,
            "hold": {"column": args.column, "zero_based_start": args.start, "length": args.length},
            "sha256": {k: digest(p) for k, p in
                       [("runner", runner), ("core", core), ("game", game), ("source_movie", movie)]},
            "cold_runs_per_verified_offset": args.verify,
            "verified_offsets": [0, *sorted(rechecked)],
            "measured_offsets": [{
                "offset": k, "finish_frame": hit,
                "frames_saved": None if hit is None else baseline - hit,
            } for k, hit in results.items()],
            "selections": selections,
        }
        out.mkdir(parents=True)
        for label, (txt, project) in {"baseline": files[0], **artifacts}.items():
            (out / f"{label}.txt").write_bytes(txt.read_bytes())
            (out / f"{label}.chimeraProject").write_bytes(project.read_bytes())
        (out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runner", "core", "game", "movie", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--goal", required=True, help="domain:decimal offset:decimal byte")
    parser.add_argument("--goal-from", type=int, default=1, help="first completed frame to test (default: 1)")
    parser.add_argument("--column", type=int, required=True, help="character index including the leading |")
    parser.add_argument("--start", type=int, required=True, help="zero-based input row where the hold starts")
    parser.add_argument("--length", type=int, required=True, help="hold length in frames")
    parser.add_argument("--radius", type=int, default=5, help="try every offset from -radius to +radius")
    parser.add_argument("--verify", type=int, default=10, help="fresh processes per baseline/claimed offset")
    parser.add_argument("--timeout", type=float, default=60, help="timeout in seconds per process")
    args = parser.parse_args()
    if not 1 <= args.radius <= 60 or not 2 <= args.verify <= 50 or args.goal_from < 1 or not 0 < args.timeout <= 3600:
        parser.error("need radius in 1..60, verify in 2..50, positive goal-from, timeout in (0,3600]")
    try:
        report = sweep(args)
    except (OSError, ValueError, subprocess.TimeoutExpired, KeyError) as exc:
        parser.exit(2, f"timing_sweep: {exc}\n")
    print(f"baseline: frame {report['baseline_finish_frame']}")
    for label, pick in report["selections"].items():
        print(f"{label}: frame {pick['finish_frame']}, offset {pick['offset']:+d}, "
              f"{pick['width_frames']} tested consecutive frames")
    if not report["selections"]:
        print("no faster variant in the tested range")
    print(f"report: {args.out / 'report.json'}")


if __name__ == "__main__":
    main()
