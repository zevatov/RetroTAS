"""Cycle-accurate emulator cross-checker (`Mesen2` CLI `--testRunner`) for hardware-sensitive TAS proofs."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from typing import Any, Sequence

from retrotas.adapters.fm2 import nes_entries_to_fm2
from retrotas.adapters.quickernes_native import QuickerNesHandle, entries_to_pad_bytes, quickernes_native_available
from retrotas.fuzz.mutators import has_socd_conflict, parse_nes_line
from retrotas.paths import resolve_retrotas_root

_REPO_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class CycleAccurateCheckResult:
    """Honest verification summary from a cycle-accurate emulator backend (`Mesen2`)."""

    available: bool
    backend: str
    binary_path: str | None
    executed: bool
    passed: bool | None
    ram_sha256: str | None = None
    ram_match: bool | None = None
    active_addrs_match: bool | None = None
    ram_similarity_pct: float | None = None
    exit_code: int | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DpcmCrossCheckResult:
    """Comparison between non-cycle-accurate `libquickerNES` and real `Mesen2` on DPCM `$4016` reads."""

    available: bool
    executed: bool
    quicker_corrupted_reads: int
    mesen_corrupted_reads: int
    mesen_mismatch_pad: int
    quicker_ram_sha256: str
    mesen_ram_sha256: str
    dpcm_glitch_reproduced: bool | None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def find_mesen2_binary(override_bin: Path | str | None = None) -> Path | None:
    """Locate a runnable Mesen2 executable across repo `.build/tools/`, env, PATH, and standard installs."""
    if override_bin is not None:
        p = Path(override_bin).expanduser()
        return p if p.is_file() and os.access(p, os.X_OK) else None

    env_bin = os.environ.get("RETROTAS_MESEN_BIN", "").strip()
    if env_bin:
        p = Path(env_bin).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return p

    bases = [resolve_retrotas_root()]
    if _REPO_ROOT not in bases:
        bases.append(_REPO_ROOT)
    staged_candidates = tuple(
        rel
        for base in bases
        for rel in (
            base / ".build/tools/mesen2/Mesen.app/Contents/MacOS/Mesen",
            base / ".build/tools/mesen2/Mesen",
            base / ".build/local/mesen2/Mesen.app/Contents/MacOS/Mesen",
            base / ".build/local/mesen2/Mesen",
            base / ".build/local/mesen2",
        )
    )
    for staged in staged_candidates:
        if staged.is_file() and os.access(staged, os.X_OK):
            return staged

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


def _ensure_mesen_portable_config(binary: Path) -> None:
    """Ensure portable `settings.json` inside `.build/` so `--testRunner` skips wizard & enables P1 + Lua I/O."""
    if ".build" not in binary.parts or binary.suffix == ".py":
        return
    cfg_path = binary.parent / "settings.json"
    desired: dict[str, Any] = {
        "Debug": {"ScriptWindow": {"AllowIoOsAccess": True}},
        "Nes": {"Port1": {"Type": "NesController"}, "AutoConfigureInput": False},
    }
    if cfg_path.exists():
        try:
            cur = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(cur, dict):
                dbg = cur.get("Debug", {})
                nes = cur.get("Nes", {})
                if (
                    isinstance(dbg, dict)
                    and isinstance(dbg.get("ScriptWindow"), dict)
                    and dbg["ScriptWindow"].get("AllowIoOsAccess") is True
                    and isinstance(nes, dict)
                    and isinstance(nes.get("Port1"), dict)
                    and nes["Port1"].get("Type") == "NesController"
                ):
                    return
                cur.setdefault("Debug", {}).setdefault("ScriptWindow", {})["AllowIoOsAccess"] = True
                cur.setdefault("Nes", {}).setdefault("Port1", {})["Type"] = "NesController"
                cur["Nes"].setdefault("AutoConfigureInput", False)
                desired = cur
        except Exception:
            pass
    try:
        cfg_path.write_text(json.dumps(desired, indent=2), encoding="utf-8")
    except OSError:
        pass


def _encode_lua_inputs(input_rows: Sequence[str]) -> str:
    entries: list[str] = []
    for row in input_rows:
        bits = parse_nes_line(row)
        entries.append(
            "{"
            f"a={str(bool(bits & 0x01)).lower()},"
            f"b={str(bool(bits & 0x02)).lower()},"
            f"select={str(bool(bits & 0x04)).lower()},"
            f"start={str(bool(bits & 0x08)).lower()},"
            f"up={str(bool(bits & 0x10)).lower()},"
            f"down={str(bool(bits & 0x20)).lower()},"
            f"left={str(bool(bits & 0x40)).lower()},"
            f"right={str(bool(bits & 0x80)).lower()}"
            "}"
        )
    return "{ " + ", ".join(entries) + " }"


def _build_ram_dump_lua(
    ram_out_path: Path,
    input_rows: Sequence[str],
) -> str:
    """Build Mesen2 Lua script driving exact per-frame P1 joypad inputs and dumping 2KB RAM on final frame."""
    safe_out = str(ram_out_path).replace("\\", "\\\\").replace('"', '\\"')
    stop_f = max(1, len(input_rows))
    lua_inputs = _encode_lua_inputs(input_rows)
    return (
        f"local inputs = {lua_inputs}\n"
        f"local target = {stop_f}\n"
        "local dumped = false\n"
        "emu.addEventCallback(function()\n"
        "    local st = emu.getState()\n"
        '    local fc = st["ppu.frameCount"] or st["frameCount"] or 0\n'
        "    local idx = math.max(1, math.min(target, fc))\n"
        "    local inp = inputs[idx]\n"
        "    if inp then emu.setInput(inp, 0) end\n"
        "end, emu.eventType.inputPolled)\n"
        "emu.addEventCallback(function()\n"
        "    if dumped then return end\n"
        "    local st = emu.getState()\n"
        '    local fc = st["ppu.frameCount"] or st["frameCount"] or 0\n'
        "    if fc >= target then\n"
        "        dumped = true\n"
        "        local bytes = {}\n"
        "        for a = 0, 2047 do\n"
        "            bytes[a + 1] = string.char(emu.read(a, emu.memType.nesInternalRam))\n"
        "        end\n"
        f'        local f = assert(io.open("{safe_out}", "wb"))\n'
        "        f:write(table.concat(bytes))\n"
        "        f:close()\n"
        "        emu.stop(0)\n"
        "    end\n"
        "end, emu.eventType.endFrame)\n"
    )


def verify_nes_with_mesen2(
    rom_path: Path,
    movie_lines: Sequence[str],
    *,
    expected_ram: bytes | None = None,
    check_addrs: Sequence[int] | None = None,
    strict_full_ram: bool = True,
    allow_socd: bool = False,
    timeout_sec: float = 30.0,
    mesen_bin: Path | str | None = None,
) -> CycleAccurateCheckResult:
    """Cross-verify an `.fm2`/Chimera movie on Mesen2 (`--testRunner`) when installed, reporting availability honestly."""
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

    _ensure_mesen_portable_config(binary)

    with TemporaryDirectory() as tmp_dir:
        tdir = Path(tmp_dir)
        fm2_path = tdir / "verify.fm2"
        lua_path = tdir / "dump_ram.lua"
        ram_path = tdir / "ram_final.bin"

        fm2_txt, _socd_used = nes_entries_to_fm2(input_rows, rom_name=rom_path.name, allow_socd=allow_socd)
        fm2_path.write_text(fm2_txt, encoding="utf-8")
        lua_path.write_text(_build_ram_dump_lua(ram_path, input_rows), encoding="utf-8")

        # Real Mesen2 CLI syntax (UI/Utilities/CommandLineHelper.cs & TestRunner.cs):
        # --testRunner [--timeout=N] [--doNotSaveSettings] [lua script] [rom file]
        cmd = [
            str(binary),
            "--testRunner",
            f"--timeout={max(5, int(timeout_sec))}",
            "--doNotSaveSettings",
            str(lua_path),
            str(rom_path.resolve()),
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_sec + 5.0,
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
        addrs_ok: bool | None = None
        sim_pct: float | None = None
        actual_ram = b""
        if ram_path.exists():
            actual_ram = ram_path.read_bytes()
            ram_sha = sha256(actual_ram).hexdigest()[:16]
            if expected_ram is not None and len(expected_ram) >= 2048 and len(actual_ram) >= 2048:
                ram_ok = actual_ram[:2048] == expected_ram[:2048]
                same_cnt = sum(1 for a, b in zip(actual_ram[:2048], expected_ram[:2048]) if a == b)
                sim_pct = round(100.0 * same_cnt / 2048.0, 2)
                if check_addrs:
                    addrs_ok = all(
                        actual_ram[a & 0x07FF] == expected_ram[a & 0x07FF]
                        for a in check_addrs
                        if 0 <= a < 2048
                    )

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
                active_addrs_match=addrs_ok,
                ram_similarity_pct=sim_pct,
                exit_code=int(proc.returncode),
                detail=f"mesen2_rc={proc.returncode} ({err_tail[0][:120]})",
            )

        if not ram_path.exists() or len(actual_ram) < 2048:
            return CycleAccurateCheckResult(
                available=True,
                backend="mesen2",
                binary_path=binary.name,
                executed=True,
                passed=False,
                ram_sha256=ram_sha,
                exit_code=0,
                detail="mesen2_no_ram_dump_produced",
            )

        failed_strict = strict_full_ram and expected_ram is not None and ram_ok is False
        failed_addrs = (not strict_full_ram) and (check_addrs is not None) and addrs_ok is False
        if failed_strict or failed_addrs:
            return CycleAccurateCheckResult(
                available=True,
                backend="mesen2",
                binary_path=binary.name,
                executed=True,
                passed=False,
                ram_sha256=ram_sha,
                ram_match=ram_ok,
                active_addrs_match=addrs_ok,
                ram_similarity_pct=sim_pct,
                exit_code=0,
                detail=f"mesen2_ram_mismatch (sha256={ram_sha}, addrs_ok={addrs_ok}, sim={sim_pct}%)",
            )

        return CycleAccurateCheckResult(
            available=True,
            backend="mesen2",
            binary_path=binary.name,
            executed=True,
            passed=True,
            ram_sha256=ram_sha,
            ram_match=ram_ok,
            active_addrs_match=addrs_ok,
            ram_similarity_pct=sim_pct,
            exit_code=0,
            detail=f"mesen2_ok (sha256={ram_sha}, ram_match={ram_ok}, addrs_ok={addrs_ok}, sim={sim_pct}%)",
        )


def verify_dpcm_hazard_with_mesen2(
    rom_path: Path,
    movie_lines: Sequence[str],
    *,
    corrupt_count_addr: int = 0x11,
    mismatch_pad_addr: int = 0x12,
    allow_socd: bool = False,
    timeout_sec: float = 20.0,
    mesen_bin: Path | str | None = None,
) -> DpcmCrossCheckResult:
    """Compare non-cycle-accurate `libquickerNES` vs real `Mesen2` on DPCM DMA `$4016` controller corruption."""
    input_rows = [l for l in movie_lines if l.startswith("|")]
    rom_bytes = rom_path.read_bytes()
    qn_ram = b""
    qn_corr = 0
    if quickernes_native_available() and input_rows:
        with QuickerNesHandle(rom_bytes) as qh:
            for pb in entries_to_pad_bytes(input_rows):
                qh.step(pb, render=False)
            qn_ram = qh.read_domain("RAM")[:2048]
        if 0 <= corrupt_count_addr < len(qn_ram):
            qn_corr = int(qn_ram[corrupt_count_addr])
    qn_sha = sha256(qn_ram).hexdigest()[:16]

    binary = find_mesen2_binary(override_bin=mesen_bin)
    if binary is None:
        return DpcmCrossCheckResult(
            available=False,
            executed=False,
            quicker_corrupted_reads=qn_corr,
            mesen_corrupted_reads=0,
            mesen_mismatch_pad=0,
            quicker_ram_sha256=qn_sha,
            mesen_ram_sha256="",
            dpcm_glitch_reproduced=None,
            detail="mesen2_not_installed",
        )

    _ensure_mesen_portable_config(binary)
    with TemporaryDirectory() as tmp_dir:
        tdir = Path(tmp_dir)
        lua_path = tdir / "dpcm_check.lua"
        ram_path = tdir / "dpcm_ram.bin"
        lua_path.write_text(_build_ram_dump_lua(ram_path, input_rows), encoding="utf-8")
        cmd = [
            str(binary),
            "--testRunner",
            f"--timeout={max(5, int(timeout_sec))}",
            "--doNotSaveSettings",
            str(lua_path),
            str(rom_path.resolve()),
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec + 5.0, check=False)
        except (subprocess.TimeoutExpired, OSError) as exc:
            return DpcmCrossCheckResult(
                available=True,
                executed=False,
                quicker_corrupted_reads=qn_corr,
                mesen_corrupted_reads=0,
                mesen_mismatch_pad=0,
                quicker_ram_sha256=qn_sha,
                mesen_ram_sha256="",
                dpcm_glitch_reproduced=False,
                detail=f"mesen2_dpcm_exec_error: {type(exc).__name__}",
            )

        if proc.returncode != 0 or not ram_path.exists():
            return DpcmCrossCheckResult(
                available=True,
                executed=True,
                quicker_corrupted_reads=qn_corr,
                mesen_corrupted_reads=0,
                mesen_mismatch_pad=0,
                quicker_ram_sha256=qn_sha,
                mesen_ram_sha256="",
                dpcm_glitch_reproduced=False,
                detail=f"mesen2_dpcm_failed_rc={proc.returncode}",
            )

        m_ram = ram_path.read_bytes()[:2048]
        m_sha = sha256(m_ram).hexdigest()[:16]
        m_corr = int(m_ram[corrupt_count_addr]) if corrupt_count_addr < len(m_ram) else 0
        m_pad = int(m_ram[mismatch_pad_addr]) if mismatch_pad_addr < len(m_ram) else 0
        reproduced = m_corr > 0 and (m_corr != qn_corr or m_sha != qn_sha)
        return DpcmCrossCheckResult(
            available=True,
            executed=True,
            quicker_corrupted_reads=qn_corr,
            mesen_corrupted_reads=m_corr,
            mesen_mismatch_pad=m_pad,
            quicker_ram_sha256=qn_sha,
            mesen_ram_sha256=m_sha,
            dpcm_glitch_reproduced=reproduced,
            detail=(
                f"Mesen2 DPCM $4016 corrupted_reads={m_corr} (mismatch_pad=0x{m_pad:02X}) "
                f"vs libquickerNES={qn_corr}"
            ),
        )
