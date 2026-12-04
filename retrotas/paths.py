"""Cross-platform path and environment resolution for editable installs, wheels, macOS, and Linux."""

from __future__ import annotations

import os
from pathlib import Path
import platform
import shutil
import sys

PACKAGE_ROOT = Path(__file__).resolve().parents[1]


def _has_workspace_markers(directory: Path) -> bool:
    return (
        (directory / ".build").is_dir()
        or (directory / "results/timing-race/timing-race.nes").is_file()
        or (directory / "pyproject.toml").is_file()
    )


def resolve_retrotas_root() -> Path:
    """Resolve the active RetroTAS workspace root across env, CWD, and editable package layout."""
    env_home = os.environ.get("RETROTAS_HOME", "").strip()
    if env_home:
        cand = Path(env_home).expanduser().resolve()
        if cand.is_dir():
            return cand
    cwd = Path.cwd().resolve()
    if _has_workspace_markers(cwd):
        return cwd
    return PACKAGE_ROOT


def normalized_host_arch() -> str:
    """Return canonical architecture label (`aarch64` or `x86_64`) matching Chimera core names."""
    raw = platform.machine().strip().lower()
    if raw in ("arm64", "aarch64"):
        return "aarch64"
    if raw in ("x86_64", "amd64"):
        return "x86_64"
    return raw or "aarch64"


def _candidate_roots(root: Path | None = None) -> tuple[Path, ...]:
    if root is not None:
        return (root.resolve(),)
    resolved = resolve_retrotas_root()
    out = [resolved]
    cwd = Path.cwd().resolve()
    if cwd not in out:
        out.append(cwd)
    if PACKAGE_ROOT not in out:
        out.append(PACKAGE_ROOT)
    return tuple(out)


def resolve_default_runner(root: Path | None = None) -> Path:
    """Resolve `chimera-run` via `RETROTAS_RUNNER`, workspace `.build/local/`, or `PATH`."""
    env_runner = os.environ.get("RETROTAS_RUNNER", "").strip()
    if env_runner:
        return Path(env_runner).expanduser()
    roots = _candidate_roots(root)
    for base in roots:
        staged = base / ".build/local/chimera-run"
        if staged.exists():
            return staged
    on_path = shutil.which("chimera-run")
    if on_path:
        return Path(on_path)
    return roots[0] / ".build/local/chimera-run"


def resolve_default_core(root: Path | None = None) -> Path:
    """Resolve `.chimeraCore` via `RETROTAS_CORE`, host arch name, or `.build/local/quickernes*.chimeraCore`."""
    env_core = os.environ.get("RETROTAS_CORE", "").strip()
    if env_core:
        return Path(env_core).expanduser()
    arch = normalized_host_arch()
    roots = _candidate_roots(root)
    for base in roots:
        local_dir = base / ".build/local"
        for name in (f"quickernes-{arch}.chimeraCore", "quickernes.chimeraCore"):
            cand = local_dir / name
            if cand.exists():
                return cand
        if local_dir.is_dir():
            globbed = sorted(local_dir.glob("quickernes*.chimeraCore"))
            if globbed:
                return globbed[0]
    return roots[0] / f".build/local/quickernes-{arch}.chimeraCore"


def resolve_quickernes_lib(root: Path | None = None) -> Path | None:
    """Resolve native `libquickerNES.{dylib,so}` via `RETROTAS_QUICKERNES_LIB` or workspace `.build/local/`."""
    env_lib = os.environ.get("RETROTAS_QUICKERNES_LIB", "").strip()
    if env_lib:
        cand = Path(env_lib).expanduser()
        return cand if cand.is_file() else None
    preferred_names = ("libquickerNES.dylib", "libquickerNES.so") if sys.platform == "darwin" else ("libquickerNES.so", "libquickerNES.dylib")
    for base in _candidate_roots(root):
        for fname in preferred_names:
            cand = base / ".build/local" / fname
            if cand.is_file():
                return cand
    return None


def resolve_ccleste_paths(root: Path | None = None) -> tuple[Path, Path]:
    """Resolve `(source_dir, shared_lib_path)` for Celeste Classic (`ccleste`)."""
    base = root.resolve() if root is not None else resolve_retrotas_root()
    ext = "dylib" if sys.platform == "darwin" else "so"
    env_src = os.environ.get("RETROTAS_CELESTE_SRC", "").strip()
    env_lib = os.environ.get("RETROTAS_CELESTE_LIB", "").strip()
    src = Path(env_src).expanduser() if env_src else (base / ".build/ccleste-src")
    lib = Path(env_lib).expanduser() if env_lib else (base / f".build/celeste/game.{ext}")
    return src, lib


def resolve_celeste_host_c(root: Path | None = None) -> Path:
    """Locate `demo/celeste_host.c` across workspace root and editable package root."""
    for base in _candidate_roots(root):
        cand = base / "demo/celeste_host.c"
        if cand.is_file():
            return cand
    return PACKAGE_ROOT / "demo/celeste_host.c"
