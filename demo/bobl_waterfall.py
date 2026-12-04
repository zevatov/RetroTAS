"""Reproduce the Böbl waterfall timing measurement with a visual checkpoint."""

from hashlib import sha256
from pathlib import Path
import json
import shutil
import struct
import subprocess
import argparse
from tempfile import TemporaryDirectory

from retrotas.paths import resolve_default_core, resolve_default_runner, resolve_retrotas_root
from timing_sweep import move_hold, picks

ROOT = resolve_retrotas_root()
RUN = resolve_default_runner(ROOT)
CORE = resolve_default_core(ROOT)
BOX = (2, 25, 60, 64)
FIRST, LAST = 460, 545  # completed frames, 1-based
STUDY = range(-8, 9)
PULSE = (1, 389, 46)
HEADER = struct.Struct("<BBBHHBHHHHBB")


def crop(path: Path) -> str:
    raw = path.read_bytes()
    id_len, cm, kind, _, _, _, _, _, w, h, bpp, flags = HEADER.unpack_from(raw)
    if (id_len, cm, kind, w, h, bpp, flags) != (0, 0, 2, 256, 240, 32, 8) or len(raw) != 18 + w * h * 4:
        raise ValueError(f"not a Chimera screenshot: {path}")
    x, y, cw, ch = BOX
    pixels = []
    for row in range(y, y + ch):
        at = 18 + ((h - 1 - row) * w + x) * 4
        pixels.append(raw[at:at + cw * 4])
    return sha256(b"".join(pixels)).hexdigest()


def call(args: list[str | Path]) -> None:
    subprocess.run([RUN, *args], check=True, capture_output=True, timeout=30)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rom", type=Path)
    parser.add_argument("output", type=Path, help="new directory for the measurement artifacts")
    args = parser.parse_args()
    rom, output = args.rom.resolve(), args.output.resolve()
    if output.exists():
        parser.error(f"output already exists: {output}")
    saved = ROOT / "results/bobl-waterfall"
    movie = (saved / "offset-+0.txt").read_text(encoding="ascii").splitlines()
    expected = crop(saved / "offset-+0-finish.tga")
    with TemporaryDirectory() as work:
        temp = Path(work)
        frames = {i: temp / f"{i}.tga" for i in range(FIRST, LAST + 1)}
        screenshots = [part for i, screenshot in frames.items() for part in ("--screenshot", f"{i - 1}={screenshot}")]
        for k in STUDY:
            rows = move_hold(movie, *PULSE, k)
            rows.extend(["|........|"] * (LAST - sum(row.startswith("|") for row in rows)))
            (temp / f"{k}.txt").write_text("\n".join(rows) + "\n")
            call(["--new-project", temp / f"{k}.chimeraProject", CORE, rom,
                  temp / f"{k}.txt", "--clock-start", "946684800"])

        def play(k: int) -> int | None:
            call(["--project", temp / f"{k}.chimeraProject", CORE, "--files", rom.parent, *screenshots])
            return next((i for i, shot in frames.items() if crop(shot) == expected), None)

        baseline = play(0)
        if baseline is None:
            raise ValueError("baseline did not reach the waterfall")
        results = {k: baseline if k == 0 else play(k) for k in STUDY}
        print(results, flush=True)
        winners = picks(results, baseline)
        verified = {0, *(k for lo, hi in winners.values() for k in range(lo, hi + 1))}
        for k in sorted(verified):
            for _ in range(9):
                if play(k) != results[k]:
                    raise ValueError(f"replay drift at offset {k}")
        output.mkdir()
        for k in {0, *((lo + hi)//2 for lo, hi in winners.values())}:
            play(k)
            for ext in ("txt", "chimeraProject"):
                shutil.copyfile(temp / f"{k}.{ext}", output / f"offset-{k:+}.\x7bext\x7d".replace("{ext}", ext))
            frame = results[k]
            assert frame is not None
            shutil.copyfile(frames[frame], output / f"offset-{k:+}-finish.tga")
        report = {
            "game": "Böbl 1.1",
            "core_sha256": sha256(CORE.read_bytes()).hexdigest(),
            "runner_sha256": sha256(RUN.read_bytes()).hexdigest(),
            "rom_sha256": sha256(rom.read_bytes()).hexdigest(),
            "target": {"region_xywh": BOX, "sha256_tga_bgra_top_row_first": expected,
                       "observed_completed_frames": [FIRST, LAST]},
            "hold": {"start_row": PULSE[1], "length": PULSE[2], "button": "A"},
            "baseline_finish_frame": baseline,
            "results": results,
            "selections": winners,
            "verified_offsets": sorted(verified),
            "clean_runs_per_verified_offset": 10,
        }
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report), flush=True)


if __name__ == "__main__":
    main()
