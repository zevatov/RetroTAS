"""Declarative config-driven timing scenario runner (Track B) reusing timing_sweep primitives."""

from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
import json
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory
from typing import Any

from retrotas.paths import resolve_default_core, resolve_default_runner, resolve_retrotas_root
from timing_sweep import confirm, digest, move_hold, picks, replay

ROOT = resolve_retrotas_root()
DEFAULT_RUNNER = resolve_default_runner()
DEFAULT_CORE = resolve_default_core()
TGA_HEADER = struct.Struct("<BBBHHBHHHHBB")


def hash_tga_region(path: Path, box: tuple[int, int, int, int]) -> str:
    raw = path.read_bytes()
    id_len, cm, kind, _, _, _, _, _, w, h, bpp, flags = TGA_HEADER.unpack_from(raw)
    if (id_len, cm, kind, w, h, bpp, flags) != (0, 0, 2, 256, 240, 32, 8) or len(raw) != 18 + w * h * 4:
        raise ValueError(f"not a 256x240 BGRA Chimera TGA screenshot: {path}")
    x, y, cw, ch = box
    if x < 0 or y < 0 or x + cw > w or y + ch > h or cw <= 0 or ch <= 0:
        raise ValueError(f"region {box} out of bounds for {w}x{h}")
    rows = [raw[18 + ((h - 1 - row) * w + x) * 4 : 18 + ((h - 1 - row) * w + x) * 4 + cw * 4] for row in range(y, y + ch)]
    return sha256(b"".join(rows)).hexdigest()


@dataclass(frozen=True)
class VisualMarker:
    name: str
    region_xywh: tuple[int, int, int, int]
    expected_sha256: str
    observed_frames: tuple[int, int]  # 1-based completed frame inclusive range


@dataclass(frozen=True)
class ScenarioConfig:
    name: str
    game: Path
    movie: Path
    column: int
    start: int
    length: int
    offsets: list[int]
    verify_runs: int = 10
    target_kind: str = "ram_byte"  # "ram_byte" or "visual_crop"
    goal: str = ""
    goal_from: int = 1
    markers: list[VisualMarker] = field(default_factory=list)
    pad_idle_to_frame: int | None = None
    runner: Path = DEFAULT_RUNNER
    core: Path = DEFAULT_CORE
    timeout: float = 60.0

    @classmethod
    def from_json(cls, path: Path) -> ScenarioConfig:
        raw = json.loads(path.read_text(encoding="utf-8"))
        base = path.parent

        def resolve_rel(val: str) -> Path:
            p = Path(val).expanduser()
            if p.is_absolute():
                return p
            cand = (base / p).resolve()
            return cand if cand.exists() else (ROOT / p).resolve()

        hold = raw["hold"]
        if "offsets" in hold:
            offsets = [int(x) for x in hold["offsets"]]
        else:
            lo, hi = int(hold.get("min_offset", -hold.get("radius", 5))), int(hold.get("max_offset", hold.get("radius", 5)))
            offsets = list(range(lo, hi + 1))

        target = raw["target"]
        kind = str(target["kind"])
        markers: list[VisualMarker] = []
        if kind == "visual_crop":
            for m in target.get("markers", [target]):
                raw_box = m["region_xywh"]
                box = (int(raw_box[0]), int(raw_box[1]), int(raw_box[2]), int(raw_box[3]))
                obs = m["observed_completed_frames"]
                expected_hash = m.get("sha256_tga_bgra_top_row_first")
                if not expected_hash and "reference_tga" in m:
                    expected_hash = hash_tga_region(resolve_rel(m["reference_tga"]), box)
                if not expected_hash:
                    raise ValueError(f"marker {m.get('name', 'target')} missing sha256 or reference_tga")
                markers.append(
                    VisualMarker(
                        name=str(m.get("name", "finish")),
                        region_xywh=box,
                        expected_sha256=str(expected_hash),
                        observed_frames=(int(obs[0]), int(obs[1])),
                    )
                )

        return cls(
            name=str(raw.get("name", path.stem)),
            game=resolve_rel(raw["game"]),
            movie=resolve_rel(raw["movie"]),
            column=int(hold["column"]),
            start=int(hold["start"]),
            length=int(hold["length"]),
            offsets=offsets,
            verify_runs=int(raw.get("verify", 10)),
            target_kind=kind,
            goal=str(target.get("goal", "")),
            goal_from=int(target.get("goal_from", 1)),
            markers=markers,
            pad_idle_to_frame=int(raw["pad_idle_to_frame"]) if "pad_idle_to_frame" in raw else None,
            runner=resolve_rel(raw["runner"]) if "runner" in raw else resolve_default_runner(),
            core=resolve_rel(raw["core"]) if "core" in raw else resolve_default_core(),
            timeout=float(raw.get("timeout", 60.0)),
        )


@dataclass
class ScenarioResult:
    report: dict[str, Any]
    out_dir: Path


def _run_visual_trial(
    runner: Path,
    project: Path,
    core: Path,
    game: Path,
    markers: list[VisualMarker],
    temp: Path,
    timeout: float,
    shot_dir: Path | None = None,
) -> dict[str, int | None]:
    lo = min(m.observed_frames[0] for m in markers)
    hi = max(m.observed_frames[1] for m in markers)
    target_dir = shot_dir or temp
    shots = {i: target_dir / f"f{i}.tga" for i in range(lo, hi + 1)}
    args: list[str | Path] = ["--project", project, core, "--files", game.parent]
    for i, s_path in shots.items():
        args.extend(["--screenshot", f"{i - 1}={s_path}"])
    res = subprocess.run([runner, *args], cwd=temp, capture_output=True, text=True, timeout=timeout, check=False)
    if res.returncode:
        raise ValueError(f"Chimera exit {res.returncode}: {res.stderr.strip() or res.stdout.strip()}")

    hits: dict[str, int | None] = {}
    for m in markers:
        found: int | None = None
        for i in range(m.observed_frames[0], m.observed_frames[1] + 1):
            if hash_tga_region(shots[i], m.region_xywh) == m.expected_sha256:
                found = i
                break
        hits[m.name] = found
    return hits


def run_scenario(cfg: ScenarioConfig, out_dir: Path, *, overwrite: bool = False) -> ScenarioResult:
    out_dir = out_dir.resolve()
    if out_dir.exists():
        if not overwrite:
            raise ValueError(f"output directory already exists: {out_dir}")
        shutil.rmtree(out_dir)

    movie_lines = cfg.movie.read_text(encoding="utf-8").splitlines()
    for k in cfg.offsets:
        move_hold(movie_lines, cfg.column, cfg.start, cfg.length, k)

    with TemporaryDirectory(prefix="retrotas-scen-") as work:
        temp = Path(work)
        files: dict[int, tuple[Path, Path]] = {}
        marker_results: dict[int, dict[str, int | None]] = {}

        def prepare(offset: int) -> tuple[Path, Path]:
            if offset not in files:
                rows = move_hold(movie_lines, cfg.column, cfg.start, cfg.length, offset)
                if cfg.pad_idle_to_frame is not None:
                    cur = sum(1 for r in rows if r.startswith("|"))
                    width = len(next(r for r in rows if r.startswith("|")))
                    idle = "|" + "." * (width - 2) + "|"
                    if cur < cfg.pad_idle_to_frame:
                        rows.extend([idle] * (cfg.pad_idle_to_frame - cur))
                txt = temp / f"offset-{offset:+d}.txt"
                proj = temp / f"offset-{offset:+d}.chimeraProject"
                txt.write_text("\n".join(rows) + "\n", encoding="utf-8")
                res = subprocess.run(
                    [cfg.runner, "--new-project", proj, cfg.core, cfg.game, txt, "--clock-start", "946684800"],
                    cwd=temp,
                    capture_output=True,
                    text=True,
                    timeout=cfg.timeout,
                    check=False,
                )
                if res.returncode:
                    raise ValueError(f"project creation failed: {res.stderr.strip() or res.stdout.strip()}")
                files[offset] = (txt, proj)
            return files[offset]

        def evaluate(offset: int) -> int | None:
            _, proj = prepare(offset)
            if cfg.target_kind == "ram_byte":
                hit = replay(cfg.runner, proj, cfg.core, cfg.game, cfg.goal, cfg.goal_from, temp, cfg.timeout)
                marker_results[offset] = {"finish": hit}
                return hit
            if cfg.target_kind == "visual_crop":
                hits = _run_visual_trial(cfg.runner, proj, cfg.core, cfg.game, cfg.markers, temp, cfg.timeout)
                marker_results[offset] = hits
                return hits[cfg.markers[-1].name]
            raise ValueError(f"unsupported target kind: {cfg.target_kind}")

        baseline = evaluate(0)
        if baseline is None:
            raise ValueError("baseline did not reach target marker")
        confirm(baseline, (evaluate(0) for _ in range(cfg.verify_runs - 1)), "baseline")

        results: dict[int, int | None] = {k: baseline if k == 0 else evaluate(k) for k in cfg.offsets}
        raw_picks = picks(results, baseline)
        selections: dict[str, Any] = {}
        artifacts: dict[str, tuple[Path, Path]] = {}

        for label, (lo, hi) in raw_picks.items():
            mid = (lo + hi) // 2
            finish = results[mid]
            assert finish is not None
            artifacts[label] = files[mid]
            selections[label] = {
                "offset": mid,
                "finish_frame": finish,
                "window": [lo, hi],
                "width_frames": hi - lo + 1,
                "minimum_savings_in_window": min(
                    baseline - hit for k, hit in results.items() if lo <= k <= hi and hit is not None
                ),
                "movie": f"{label}.txt",
                "project": f"{label}.chimeraProject",
            }

        verified = {0} | {k for lo, hi in raw_picks.values() for k in range(lo, hi + 1)}
        for k in sorted(verified):
            if k == 0:
                continue
            confirm(results[k], (evaluate(k) for _ in range(cfg.verify_runs - 1)), f"offset {k:+d}")

        out_dir.mkdir(parents=True, exist_ok=True)
        for label, (txt, proj) in {"baseline": files[0], **artifacts}.items():
            shutil.copyfile(txt, out_dir / f"{label}.txt")
            shutil.copyfile(proj, out_dir / f"{label}.chimeraProject")

        if cfg.target_kind == "visual_crop":
            shot_dir = temp / "export_shots"
            shot_dir.mkdir(exist_ok=True)
            _run_visual_trial(cfg.runner, files[0][1], cfg.core, cfg.game, cfg.markers, temp, cfg.timeout, shot_dir)
            shutil.copyfile(shot_dir / f"f{baseline}.tga", out_dir / "baseline-finish.tga")

        stage_breakdown = None
        if len(cfg.markers) >= 2:
            first_name, last_name = cfg.markers[0].name, cfg.markers[-1].name
            stage_breakdown = {}
            for k in cfg.offsets:
                f_val = marker_results[k][first_name]
                l_val = marker_results[k][last_name]
                stage_breakdown[str(k)] = {
                    **marker_results[k],
                    "delta_between_stages": (l_val - f_val) if (f_val is not None and l_val is not None) else None,
                }

        report: dict[str, Any] = {
            "schema": "retrotas.scenario/v1",
            "name": cfg.name,
            "target_kind": cfg.target_kind,
            "sha256": {
                "runner": digest(cfg.runner),
                "core": digest(cfg.core),
                "game": digest(cfg.game),
                "source_movie": digest(cfg.movie),
            },
            "hold": {"column": cfg.column, "zero_based_start": cfg.start, "length": cfg.length},
            "baseline_finish_frame": baseline,
            "cold_runs_per_verified_offset": cfg.verify_runs,
            "verified_offsets": sorted(verified),
            "measured_offsets": [
                {
                    "offset": k,
                    "finish_frame": results[k],
                    "frames_saved": None if (v := results[k]) is None else baseline - v,
                }
                for k in cfg.offsets
            ],
            "selections": selections,
        }
        if stage_breakdown is not None:
            report["stage_breakdown"] = stage_breakdown
        (out_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return ScenarioResult(report=report, out_dir=out_dir)
