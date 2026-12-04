"""Minimal runnable example: AutoPILOT closed-loop NES controller + .fm2 export on timing-race.nes."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory

from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.fuzz.autopilot import ControllerConfig, run_nes_controller

ROOT = Path(__file__).resolve().parents[1]
TIMING_ROM = ROOT / "results/timing-race/timing-race.nes"
TIMING_MOVIE = ROOT / "results/timing-race/baseline.txt"


def main() -> None:
    if not chimera_available():
        raise SystemExit("Chimera runner/core missing in .build/local/. Run ./scripts/setup_chimera.sh first.")

    adapter = ChimeraAdapter(TIMING_ROM)
    movie_lines = TIMING_MOVIE.read_text(encoding="ascii").splitlines()
    checkpoint = adapter.create_checkpoint(movie_lines, frame=30)
    try:
        script = """
def policy(obs):
    # Closed-loop controller: release Right and hold A as soon as timer opens
    if obs["ram"][0x0010] == 0:
        return ("A+R", 4)
    return ("none", 1)
"""
        with TemporaryDirectory() as tmp:
            fm2_out = Path(tmp) / "autopilot_timing_race.fm2"
            res = run_nes_controller(
                adapter,
                checkpoint,
                script,
                cfg=ControllerConfig(
                    max_frames=60,
                    goal_ram_addr=0x0010,
                    goal_ram_val=1,
                    progress_addrs=(0x0010,),
                    detect_scene_change=False,
                    allow_socd=False,
                    export_fm2_path=fm2_out,
                ),
            )
            print(
                f"Wake={res.wake_reason} at relative frame {res.wake_frame} "
                f"(abs frame {res.abs_frame}), socd_used={res.socd_used}, "
                f"fm2_bytes={fm2_out.stat().st_size}"
            )
    finally:
        checkpoint.close()
        adapter.close()


if __name__ == "__main__":
    main()
