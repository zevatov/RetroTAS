"""Focused live speedrun discovery hunt on Böbl 1.1 across all rooms of the playthrough movie."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from retrotas.adapters.chimera_client import ChimeraAdapter
from retrotas.fuzz.hunter import PlaythroughHuntConfig, hunt_playthrough_nes

ROOT = Path(__file__).resolve().parents[1]
BOBL_ROM = Path.home() / "Downloads/böbl-1.1.nes"
BOBL_MOVIE = ROOT / "benchmarks/movies/bobl_pipe_base.txt"
OUT_JSON = ROOT / "results/v3-discovery-hunt/bobl_speedrun_hunt.json"


def main() -> None:
    if not BOBL_ROM.exists():
        raise FileNotFoundError(f"Böbl ROM missing: {BOBL_ROM}")
    lines = BOBL_MOVIE.read_text(encoding="utf-8").splitlines()
    adapter = ChimeraAdapter(BOBL_ROM)

    def _on_seg(seg: dict[str, Any]) -> None:
        s = seg["segment"]
        r = seg["route"]
        sm = seg["seams"]
        fl = seg["reachable_flaws"]
        print(
            f"[Seg {s['segment_index']:2d}] f={s['start_frame']}..{s['exit_frame']} room={s['room_tuple']}->{s['next_room_tuple']} | "
            f"route={r} | seams={sm} | flaws={fl}",
            flush=True,
        )

    res = hunt_playthrough_nes(
        adapter,
        lines,
        cfg=PlaythroughHuntConfig(
            start_frame=300,
            max_segments=12,
            allow_socd=False,
            route_variants=96,
            clip_trials=48,
            flaw_trials=28,
            top_flaws_per_segment=1,
            workers=4,
            allowed_buttons=0xFB,  # A, B, Start, Up, Down, Left, Right (no Select reset/menu if any)
            verify_runs=10,
        ),
        progress_cb=_on_seg,
    )

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")

    print("Saved Böbl speedrun hunt to", OUT_JSON)
    print("Auto-discovered RAM map:", json.dumps(res["ram_map"], indent=2))
    print(f"Segments detected: {res['segments_total']}, hunted: {res['segments_hunted']}, elapsed: {res['elapsed_sec']}s")
    for seg in res["segment_summaries"]:
        s = seg["segment"]
        r = seg["route"]
        sm = seg["seams"]
        print(
            f"  Seg {s['segment_index']:2d} f={s['start_frame']}..{s['exit_frame']} room={s['room_tuple']}->{s['next_room_tuple']}: "
            f"route={r} | seams={sm} | flaws={seg['reachable_flaws']} (hits={seg['flaw_discoveries']})"
        )
    print(f"\nConfirmed discoveries: {res['confirmed_discoveries_count']}")
    for idx, d in enumerate(res["discoveries"]):
        print(
            f"  [{idx}] {d['tier']} | {d['title']} | cold={d['cold_verified']} ({d['cold_detail']}) | "
            f"timesave={d['net_timesave_frames']} rta={d['rta_window']} | {d['mechanism_explanation'][:160]}"
        )


if __name__ == "__main__":
    main()
