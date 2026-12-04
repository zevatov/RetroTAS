"""Optional cycle-accurate emulator cross-checker (`Mesen2` CLI `--testRunner`) for hardware-sensitive TAS proofs."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from typing import Any, Sequence

from retrotas.adapters.fm2 import nes_entries_to_fm2
from retrotas.fuzz.mutators import has_socd_conflict


@dataclass(frozen=True)
class CycleAccurateCheckResult:
    """Honest verification summary from an optional cycle-accurate emulator backend (`Mesen2`)."""

    available: bool
    backend: str
    binary_path: str | None
    executed: bool
    passed: bool | None
    ram_sha256: str | None = None
    ram_match: bool | None = None
    exit_code: int | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def find_mesen2_binary(override_bin: Path | str | None = None) -> Path | None:
    """Locate an installed Mesen2 executable without hardcoding personal directories."""
    if override_bin is not None:
        p = Path(override_bin).expanduser()
        return p if p.is_file() and os.access(p, os.X_OK) else None

    env_bin = os.environ.get("RETROTAS_MESEN_BIN", "").strip()
    if env_bin:
        p = Path(env_bin).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return p

    for exe_name in ("mesen2", "Mesen2", "mesen", "Mesen"):
        found = shutil.which(exe_name)
        if found:
            return Path(found)

    for std_path in (
        Path("/Applications/Mesen.app/Contents/MacOS/Mesen"),
        Path("/Applications/Mesen2.app/Contents/MacOS/Mesen2"),
        Path("/usr/local/bin/mesen2"),
        Path("/opt/homebrew/bin/mesen2"),
    ):
        if std_path.is_file() and os.access(std_path, os.X_OK):
            return std_path
    return None


def mesen_available(override_bin: Path | str | None = None) -> bool:
    """Return True iff a runnable `Mesen2` binary is available on this host."""
    return find_mesen2_binary(override_bin=override_bin) is not None


def _build_ram_dump_lua(ram_out_path: Path, frame_count: int) -> str:
    """Minimal Mesen2 Lua harness to dump 2048 bytes of NES internal RAM on the final frame and stop."""
    safe_out = str(ram_out_path).replace("\\", "\\\\").replace('"', '\\"')
    stop_f = max(1, int(frame_count))
    return (
        f'local target = {stop_f}\n'
        'local dumped = false\n'
        'emu.addEventCallback(function()\n'
        '    if dumped then return end\n'
        '    local st = emu.getState()\n'
        '    if st["ppu.frameCount"] >= target then\n'
        '        dumped = true\n'
        '        local bytes = {}\n'
        '        for a = 0, 2047 do\n'
        '            bytes[a + 1] = string.char(emu.read(a, emu.memType.nesInternalRam))\n'
        '        end\n'
        f'        local f = assert(io.open("{safe_out}", "wb"))\n'
        '        f:write(table.concat(bytes))\n'
        '        f:close()\n'
        '        emu.stop(0)\n'
        '    end\n'
        'end, emu.eventType.endFrame)\n'
    )


def verify_nes_with_mesen2(
    rom_path: Path,
    movie_lines: Sequence[str],
    *,
    expected_ram: bytes | None = None,
    allow_socd: bool = False,
    timeout_sec: float = 30.0,
    mesen_bin: Path | str | None = None,
) -> CycleAccurateCheckResult:
    """Cross-verify an `.fm2`/Chimera movie on Mesen2 (`--testRunner`) when installed, reporting unavailability honestly."""
    binary = find_mesen2_binary(override_bin=mesen_bin)
    if binary is None:
        return CycleAccurateCheckResult(
            available=False,
            backend="mesen2",
            binary_path=None,
            executed=False,
            passed=None,
            detail="mesen2_not_installed",
        )

    input_rows = [l for l in movie_lines if l.startswith("|")]
    if not input_rows:
        return CycleAccurateCheckResult(
            available=True,
            backend="mesen2",
            binary_path=binary.name,
            executed=False,
            passed=False,
            detail="empty_movie_rows",
        )
    if not allow_socd and any(has_socd_conflict(r) for r in input_rows):
        return CycleAccurateCheckResult(
            available=True,
            backend="mesen2",
            binary_path=binary.name,
            executed=False,
            passed=False,
            detail="socd_rejected_before_mesen2_run",
        )

    with TemporaryDirectory() as tmp_dir:
        tdir = Path(tmp_dir)
        fm2_path = tdir / "verify.fm2"
        lua_path = tdir / "dump_ram.lua"
        ram_path = tdir / "ram_final.bin"

        fm2_txt, _socd_used = nes_entries_to_fm2(input_rows, rom_name=rom_path.name, allow_socd=allow_socd)
        fm2_path.write_text(fm2_txt, encoding="utf-8")
        lua_path.write_text(_build_ram_dump_lua(ram_path, len(input_rows)), encoding="utf-8")

        cmd = [str(binary), "--testRunner", str(rom_path), str(fm2_path), str(lua_path)]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return CycleAccurateCheckResult(
                available=True,
                backend="mesen2",
                binary_path=binary.name,
                executed=True,
                passed=False,
                detail=f"mesen2_timeout_{timeout_sec}s",
            )
        except OSError as exc:
            return CycleAccurateCheckResult(
                available=True,
                backend="mesen2",
                binary_path=binary.name,
                executed=False,
                passed=False,
                detail=f"mesen2_exec_error: {type(exc).__name__}",
            )

        ram_sha: str | None = None
        ram_ok: bool | None = None
        if ram_path.exists():
            actual_ram = ram_path.read_bytes()
            ram_sha = sha256(actual_ram).hexdigest()[:16]
            if expected_ram is not None and len(expected_ram) >= 2048 and len(actual_ram) >= 2048:
                ram_ok = actual_ram[:2048] == expected_ram[:2048]

        if proc.returncode != 0:
            err_tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-1:] or [""]
            return CycleAccurateCheckResult(
                available=True,
                backend="mesen2",
                binary_path=binary.name,
                executed=True,
                passed=False,
                ram_sha256=ram_sha,
                ram_match=ram_ok,
                exit_code=int(proc.returncode),
                detail=f"mesen2_rc={proc.returncode} ({err_tail[0][:120]})",
            )

        if expected_ram is not None and ram_ok is False:
            return CycleAccurateCheckResult(
                available=True,
                backend="mesen2",
                binary_path=binary.name,
                executed=True,
                passed=False,
                ram_sha256=ram_sha,
                ram_match=False,
                exit_code=0,
                detail=f"mesen2_ram_mismatch (sha256={ram_sha})",
            )

        return CycleAccurateCheckResult(
            available=True,
            backend="mesen2",
            binary_path=binary.name,
            executed=True,
            passed=True,
            ram_sha256=ram_sha,
            ram_match=ram_ok,
            exit_code=0,
            detail=f"mesen2_ok (sha256={ram_sha or 'n/a'}, ram_match={ram_ok})",
        )
