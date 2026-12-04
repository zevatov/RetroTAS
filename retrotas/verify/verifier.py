"""Independent zero-state verification for candidate exploits and routes."""

from __future__ import annotations

from pathlib import Path
import shutil

from retrotas.adapters.base import ReplayVerification
from retrotas.adapters.ccleste_adapter import CelesteAdapter, CelesteState
from retrotas.adapters.chimera_client import ChimeraAdapter
from retrotas.verify.mesen_cross_check import (
    CycleAccurateCheckResult,
    mesen_available,
    verify_nes_with_mesen2,
)


def verify_chimera_cold(
    adapter: ChimeraAdapter,
    full_movie_lines: list[str],
    *,
    expected_ram: bytes | None = None,
    runs: int = 10,
    trace_tail_frames: int = 0,
    export_dir: Path | None = None,
    export_stem: str = "verified",
) -> ReplayVerification:
    """Verify full NES movie from frame 0 in `runs` independent processes and optionally export artifacts."""
    verification = adapter.cold_replay_verify(
        full_movie_lines,
        expected_ram=expected_ram,
        runs=runs,
        trace_tail_frames=trace_tail_frames,
    )
    if verification.passed and export_dir is not None:
        export_dir.mkdir(parents=True, exist_ok=True)
        _, proj = adapter.create_project(full_movie_lines, export_dir, stem=export_stem)
        if not proj.exists():
            raise RuntimeError(f"failed to export verified project at {proj}")
    return verification


def verify_celeste_cold(
    adapter: CelesteAdapter,
    full_inputs: list[int],
    *,
    expected_state: CelesteState | None = None,
    runs: int = 10,
    start_level: int | None = None,
) -> tuple[bool, CelesteState, list[str]]:
    """Verify Celeste input stream across `runs` fresh processes."""
    ok, final_state, digests = adapter.cold_verify(full_inputs, runs=runs, start_level=start_level)
    if expected_state is not None and final_state.digest() != expected_state.digest():
        return False, final_state, digests
    return ok, final_state, digests


def save_verified_bundle(
    source_movie: Path,
    source_project: Path,
    dest_dir: Path,
    label: str,
) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source_movie, dest_dir / f"{label}.txt")
    shutil.copyfile(source_project, dest_dir / f"{label}.chimeraProject")
