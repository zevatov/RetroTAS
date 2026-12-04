"""Native FIFO McpLink client and high-throughput Chimera adapter."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from hashlib import sha256
import json
import os
from pathlib import Path
import queue
import re
import select
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory
import threading
import time
from typing import TYPE_CHECKING, Any
import uuid
import weakref
import zipfile

from retrotas.paths import resolve_default_core, resolve_default_runner, resolve_retrotas_root

from .base import CpuStep, MemoryDomain, ProbeWatch, ReplayVerification, TrialOutcome

if TYPE_CHECKING:
    from retrotas.adapters.quickernes_native import (
        FrameTraceCapture,
        PcWatchSnapshot,
        QuickerNesAdapter,
        QuickerNesClient,
    )

ROOT = resolve_retrotas_root()
DEFAULT_RUNNER = resolve_default_runner()
DEFAULT_CORE = resolve_default_core()
DEFAULT_CLOCK_START = "946684800"
_SMALL_BATCH_WORKER_THRESHOLD = 48
_MAX_WARM_POOLS = 4
_ANCHOR_REPLAY_BUDGET_FRAMES = 3072


def chimera_available(
    runner: Path | None = None,
    core: Path | None = None,
) -> bool:
    """Return True when the local Chimera headless runner and core exist."""
    r = runner if runner is not None else resolve_default_runner()
    c = core if core is not None else resolve_default_core()
    return r.exists() and c.exists()

_TRACE_LINE_RE = re.compile(
    r"PC:([0-9A-Fa-f]+)\s+OP:([0-9A-Fa-f]+)\s+A:([0-9A-Fa-f]+)\s+X:([0-9A-Fa-f]+)\s+Y:([0-9A-Fa-f]+)\s+SP:([0-9A-Fa-f]+)\s+P:([0-9A-Fa-f]+)"
)


class ChimeraError(RuntimeError):
    """Raised when chimera-run or its local FIFO MCP bridge fails."""


def _pipe_dir(mcp_name: str) -> Path:
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    base = Path(runtime) / "chimera-mcp" if runtime else Path(f"/tmp/chimera-mcp-{os.getuid()}")
    clean = "".join(c if c.isalnum() else "_" for c in mcp_name)[:60]
    return Path(f"{base}-{clean}") if clean else base


class ChimeraPipeClient:
    """Persistent client speaking Chimera's local FIFO McpLink protocol."""

    def __init__(
        self,
        runner: Path,
        core: Path,
        project: Path,
        files_dir: Path,
        *,
        frames: int = 0,
        state_file: Path | None = None,
        allow_changes: bool = True,
        mcp_name: str | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.runner = runner.resolve()
        self.core = core.resolve()
        self.project = project.resolve()
        self.files_dir = files_dir.resolve()
        self.frames = frames
        self.state_file = state_file.resolve() if state_file is not None else None
        self.allow_changes = allow_changes
        self.mcp_name = mcp_name or f"rt_{os.getpid()}_{uuid.uuid4().hex[:8]}"
        self.timeout = timeout

        self._proc: subprocess.Popen[bytes] | None = None
        self._fd_r: int = -1
        self._fd_w: int = -1
        self._buf = b""
        self._next_id = 1
        self._lock = threading.Lock()
        self.tools: list[str] = []

    def __enter__(self) -> ChimeraPipeClient:
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def start(self) -> None:
        if self._proc is not None:
            return
        cmd: list[str] = [
            str(self.runner),
            "--project",
            str(self.project),
            str(self.core),
            "--files",
            str(self.files_dir),
            "--frames",
            str(self.frames),
        ]
        if self.state_file is not None:
            cmd.extend(["--state-file", str(self.state_file)])
        cmd.append("--mcp-serve")
        if self.allow_changes:
            cmd.append("changes")

        env = dict(os.environ, CHIMERA_MCP_NAME=self.mcp_name)
        pipe_dir = _pipe_dir(self.mcp_name)
        self._proc = subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + self.timeout
        from_fifo = pipe_dir / "from-chimera"
        to_fifo = pipe_dir / "to-chimera"
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                stderr = self._proc.stderr.read().decode("utf-8", errors="replace") if self._proc.stderr else ""
                raise ChimeraError(f"chimera-run exited early ({self._proc.returncode}): {stderr.strip()}")
            if from_fifo.exists() and to_fifo.exists():
                break
            time.sleep(0.004)
        else:
            self.close()
            raise ChimeraError(f"timed out waiting for Chimera FIFO at {pipe_dir}")

        # Open reader nonblocking first, then writer, matching PipeServer::wait.
        while time.monotonic() < deadline:
            try:
                if self._fd_r < 0:
                    self._fd_r = os.open(from_fifo, os.O_RDONLY | os.O_NONBLOCK)
                if self._fd_w < 0:
                    self._fd_w = os.open(to_fifo, os.O_WRONLY | os.O_NONBLOCK)
                break
            except OSError:
                time.sleep(0.004)
        if self._fd_w < 0:
            self.close()
            raise ChimeraError(f"failed to open Chimera FIFO pair in {pipe_dir}")

        self._write_line({"hello": "retrotas", "build": "89ff7b02"})
        hello = self._recv_line(timeout=self.timeout)
        self.tools = list(hello.get("tools", []))

    def close(self) -> None:
        if self._fd_w >= 0:
            try:
                os.close(self._fd_w)
            except OSError:
                pass
            self._fd_w = -1
        if self._fd_r >= 0:
            try:
                os.close(self._fd_r)
            except OSError:
                pass
            self._fd_r = -1
        if self._proc is not None:
            try:
                self._proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=2.0)
            if self._proc.stdout:
                self._proc.stdout.close()
            if self._proc.stderr:
                self._proc.stderr.close()
            self._proc = None

    def _write_line(self, payload: dict[str, Any]) -> None:
        raw = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        view = memoryview(raw)
        sent = 0
        deadline = time.monotonic() + self.timeout
        while sent < len(raw):
            try:
                n = os.write(self._fd_w, view[sent:])
                sent += n
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ChimeraError("timed out writing to Chimera FIFO")
                select.select([], [self._fd_w], [], 0.05)

    def _recv_line(self, timeout: float | None = None) -> dict[str, Any]:
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        while time.monotonic() < deadline:
            while b"\n" in self._buf:
                line, self._buf = self._buf.split(b"\n", 1)
                if line.strip():
                    parsed = json.loads(line.decode("utf-8"))
                    assert isinstance(parsed, dict)
                    return parsed
            wait = max(0.01, min(0.2, deadline - time.monotonic()))
            ready, _, _ = select.select([self._fd_r], [], [], wait)
            if ready:
                try:
                    chunk = os.read(self._fd_r, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    raise ChimeraError("Chimera closed MCP FIFO")
                self._buf += chunk
        raise ChimeraError("timed out waiting for response from Chimera")

    def call(self, tool: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            call_id = self._next_id
            self._next_id += 1
            self._write_line({"id": call_id, "tool": tool, "arguments": arguments or {}})
            while True:
                msg = self._recv_line()
                if msg.get("id") != call_id:
                    continue
                if msg.get("started") is True and "content" not in msg:
                    continue
                if msg.get("isError"):
                    text = _extract_text(msg)
                    raise ChimeraError(f"{tool} failed: {text}")
                text = _extract_text(msg)
                return json.loads(text) if text else {}

    def list_memory(self) -> list[MemoryDomain]:
        data = self.call("list_memory")
        return [
            MemoryDomain(name=d["name"], size=int(d["size"]), writable=bool(d["writable"]))
            for d in data.get("domains", [])
        ]

    def read_memory(self, domain: str, address: int, count: int = 1) -> bytes:
        out = bytearray()
        offset = address
        remaining = count
        while remaining > 0:
            chunk = min(remaining, 4096)
            data = self.call(
                "read_memory",
                {"domain": domain, "address": offset, "count": chunk, "type": "u8"},
            )
            out.extend(int(v) & 0xFF for v in data["values"])
            offset += chunk
            remaining -= chunk
        return bytes(out)

    def read_ram(self, size: int = 2048) -> bytes:
        return self.read_memory("RAM", 0, size)

    def registers(self) -> dict[str, int]:
        data = self.call("registers")
        return {r["name"]: int(r["value"], 16) for r in data.get("registers", [])}

    def try_input(
        self,
        entries: list[str],
        watches: list[ProbeWatch],
        *,
        frames: int | None = None,
        each_frame: bool = False,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "frames": frames if frames is not None else len(entries),
            "entries": entries,
            "read": [w.to_chimera() for w in watches[:32]],
            "each_frame": each_frame,
        }
        return self.call("try_input", payload)

    def trace_cpu(self, frames: int = 1, max_lines: int = 5000, pc_filter: str | None = None) -> list[CpuStep]:
        args: dict[str, Any] = {"frames": frames, "max_lines": max_lines}
        if pc_filter:
            args["filter"] = pc_filter
        data = self.call("trace_cpu", args)
        steps: list[CpuStep] = []
        for row in data.get("lines", []):
            m = _TRACE_LINE_RE.search(row["line"])
            if not m:
                continue
            steps.append(
                CpuStep(
                    frame=int(row["frame"]),
                    pc=int(m.group(1), 16),
                    opcode=int(m.group(2), 16),
                    a=int(m.group(3), 16),
                    x=int(m.group(4), 16),
                    y=int(m.group(5), 16),
                    sp=int(m.group(6), 16),
                    p=int(m.group(7), 16),
                )
            )
        return steps


def _extract_text(msg: dict[str, Any]) -> str:
    parts = [c.get("text", "") for c in msg.get("content", []) if c.get("type") == "text"]
    return "\n".join(parts)


def _decode_watch_map(items: list[dict[str, Any]]) -> dict[str, int]:
    out: dict[str, int] = {}
    for item in items:
        if "value" in item:
            out[item["name"]] = int(item["value"])
    return out


class ChimeraWorkerPool:
    """Pool of persistent chimera-run --mcp-serve workers parked at a savestate."""

    def __init__(
        self,
        runner: Path,
        core: Path,
        project: Path,
        files_dir: Path,
        *,
        state_file: Path | None = None,
        frames: int = 0,
        workers: int = 4,
        expected_trials: int | None = None,
        timeout: float = 20.0,
    ) -> None:
        eff_workers = 1 if (expected_trials is not None and 1 <= expected_trials <= _SMALL_BATCH_WORKER_THRESHOLD) else max(1, workers)
        self._runner = runner
        self._core = core
        self._project = project
        self._files_dir = files_dir
        self._state_file = state_file
        self._frames = frames
        self._timeout = timeout
        self.workers_count = eff_workers
        self._clients: list[ChimeraPipeClient] = []
        self._queue: queue.Queue[ChimeraPipeClient] = queue.Queue()
        self._executor = ThreadPoolExecutor(max_workers=max(8, eff_workers))
        self._closed = False
        self._scale_lock = threading.Lock()
        try:
            self._spawn_workers(eff_workers)
        except Exception:
            self.close()
            raise

    def _spawn_one_worker(self, idx: int) -> ChimeraPipeClient:
        client = ChimeraPipeClient(
            self._runner,
            self._core,
            self._project,
            self._files_dir,
            frames=self._frames,
            state_file=self._state_file,
            allow_changes=True,
            mcp_name=f"pool_{os.getpid()}_{idx}_{uuid.uuid4().hex[:6]}",
            timeout=self._timeout,
        )
        client.start()
        return client

    def _spawn_workers(self, count: int) -> None:
        if count <= 0:
            return
        start_idx = len(self._clients)
        if count == 1:
            cli = self._spawn_one_worker(start_idx)
            self._clients.append(cli)
            self._queue.put(cli)
            return
        futures = [self._executor.submit(self._spawn_one_worker, start_idx + i) for i in range(count)]
        for fut in futures:
            cli = fut.result()
            self._clients.append(cli)
            self._queue.put(cli)

    def scale_to(self, target_workers: int) -> None:
        """Grow worker pool concurrently without restarting already-warm workers."""
        with self._scale_lock:
            if self._closed or target_workers <= self.workers_count:
                return
            delta = target_workers - self.workers_count
            self._spawn_workers(delta)
            self.workers_count = len(self._clients)

    def __enter__(self) -> ChimeraWorkerPool:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._executor.shutdown(wait=True)
        for client in self._clients:
            client.close()
        self._clients.clear()

    def run_trial(
        self,
        trial_id: int,
        entries: list[str],
        watches: list[ProbeWatch],
        *,
        frames: int | None = None,
        each_frame: bool = False,
    ) -> TrialOutcome:
        client = self._queue.get()
        try:
            watch_chunks = [watches[i : i + 32] for i in range(0, len(watches), 32)] if watches else [[]]
            final: dict[str, int] = {}
            per_frame: list[dict[str, int]] = []
            frames_played = len(entries) if frames is None else frames
            lag_frames = 0
            from_frame = 0
            core_stopped: Any = None
            for chunk_idx, wchunk in enumerate(watch_chunks):
                res = client.try_input(entries, wchunk, frames=frames, each_frame=each_frame)
                if chunk_idx == 0:
                    frames_played = int(res["frames_played"])
                    core_stopped = res.get("core_stopped")
                    lag_frames = int(res.get("lag_frames", 0))
                    from_frame = int(res.get("from_frame", 0))
                    per_frame = [_decode_watch_map(row["values"]) for row in res.get("each_frame", [])]
                else:
                    for idx, row in enumerate(res.get("each_frame", [])):
                        if idx < len(per_frame):
                            per_frame[idx].update(_decode_watch_map(row["values"]))
                final.update(_decode_watch_map(res.get("values", [])))
            return TrialOutcome(
                trial_id=trial_id,
                inputs=entries,
                frames_played=frames_played,
                watches_final=final,
                watches_per_frame=per_frame,
                core_stopped=core_stopped,
                metadata={"from_frame": from_frame, "lag_frames": lag_frames},
            )
        finally:
            self._queue.put(client)

    def run_trial_prefixed(
        self,
        trial_id: int,
        prefix: list[str],
        entries: list[str],
        watches: list[ProbeWatch],
        *,
        frames: int | None = None,
        each_frame: bool = False,
    ) -> TrialOutcome:
        full_entries = prefix + entries
        p_len = len(prefix)
        target_frames = (p_len + frames) if frames is not None else len(full_entries)
        out = self.run_trial(trial_id, full_entries, watches, frames=target_frames, each_frame=each_frame)
        return TrialOutcome(
            trial_id=out.trial_id,
            inputs=list(entries),
            frames_played=max(0, out.frames_played - p_len),
            watches_final=out.watches_final,
            watches_per_frame=out.watches_per_frame[p_len:] if each_frame else [],
            core_stopped=out.core_stopped,
            metadata=out.metadata,
        )

    def run_batch(
        self,
        trials: list[tuple[int, list[str]]],
        watches: list[ProbeWatch],
        *,
        each_frame: bool = False,
    ) -> list[TrialOutcome]:
        if self.workers_count <= 1 or len(trials) <= 1:
            return [self.run_trial(tid, entries, watches, each_frame=each_frame) for tid, entries in trials]
        futures = [
            self._executor.submit(self.run_trial, tid, entries, watches, each_frame=each_frame)
            for tid, entries in trials
        ]
        return [f.result() for f in futures]

    def run_batch_prefixed(
        self,
        prefix: list[str],
        trials: list[tuple[int, list[str]]],
        watches: list[ProbeWatch],
        *,
        each_frame: bool = False,
    ) -> list[TrialOutcome]:
        if not prefix:
            return self.run_batch(trials, watches, each_frame=each_frame)
        if self.workers_count <= 1 or len(trials) <= 1:
            return [
                self.run_trial_prefixed(tid, prefix, entries, watches, each_frame=each_frame)
                for tid, entries in trials
            ]
        futures = [
            self._executor.submit(self.run_trial_prefixed, tid, prefix, entries, watches, each_frame=each_frame)
            for tid, entries in trials
        ]
        return [f.result() for f in futures]

    def run_watch_slices(
        self,
        entries: list[str],
        watch_slices: list[list[ProbeWatch]],
        *,
        prefix: list[str] | None = None,
        each_frame: bool = False,
    ) -> list[TrialOutcome]:
        """Run identical `entries` with disjoint `<=32` watch slices in parallel across pool workers."""
        pfx = prefix or []

        def _exec(idx: int, wslice: list[ProbeWatch]) -> TrialOutcome:
            if pfx:
                return self.run_trial_prefixed(idx, pfx, entries, wslice, each_frame=each_frame)
            return self.run_trial(idx, entries, wslice, each_frame=each_frame)

        if self.workers_count <= 1 or len(watch_slices) <= 1:
            return [_exec(idx, ws) for idx, ws in enumerate(watch_slices)]
        futures = [self._executor.submit(_exec, idx, ws) for idx, ws in enumerate(watch_slices)]
        return [f.result() for f in futures]

    def borrow_client(self) -> ChimeraPipeClient | None:
        """Non-blocking borrow of an idle worker client for read-only domain inspection."""
        try:
            return self._queue.get_nowait()
        except queue.Empty:
            return None

    def release_client(self, client: ChimeraPipeClient) -> None:
        self._queue.put(client)


class _PooledWorkerLease(ChimeraWorkerPool):
    """Lightweight non-closing lease view onto a persistent ChimeraWorkerPool."""

    def __init__(self, base: ChimeraWorkerPool, *, prefix: list[str] | None = None) -> None:
        self._base = base
        self._prefix = list(prefix) if prefix else []
        self.workers_count = base.workers_count

    def __enter__(self) -> _PooledWorkerLease:
        return self

    def __exit__(self, *_: object) -> None:
        pass

    def close(self) -> None:
        pass

    def run_trial(
        self,
        trial_id: int,
        entries: list[str],
        watches: list[ProbeWatch],
        *,
        frames: int | None = None,
        each_frame: bool = False,
    ) -> TrialOutcome:
        if not self._prefix:
            return self._base.run_trial(trial_id, entries, watches, frames=frames, each_frame=each_frame)
        return self._base.run_trial_prefixed(trial_id, self._prefix, entries, watches, frames=frames, each_frame=each_frame)

    def run_batch(
        self,
        trials: list[tuple[int, list[str]]],
        watches: list[ProbeWatch],
        *,
        each_frame: bool = False,
    ) -> list[TrialOutcome]:
        if not self._prefix:
            return self._base.run_batch(trials, watches, each_frame=each_frame)
        return self._base.run_batch_prefixed(self._prefix, trials, watches, each_frame=each_frame)

    def run_watch_slices(
        self,
        entries: list[str],
        watch_slices: list[list[ProbeWatch]],
        *,
        prefix: list[str] | None = None,
        each_frame: bool = False,
    ) -> list[TrialOutcome]:
        combined = (self._prefix + list(prefix)) if prefix else self._prefix
        return self._base.run_watch_slices(entries, watch_slices, prefix=combined, each_frame=each_frame)


def _close_pools_finalizer(pools: dict[tuple[str, str], ChimeraWorkerPool]) -> None:
    for pool in list(pools.values()):
        try:
            pool.close()
        except Exception:
            pass
    pools.clear()


def normalize_nes_watch(
    watch_or_addr: ProbeWatch | int,
    *,
    name: str | None = None,
    wram_size: int = 8192,
) -> ProbeWatch | None:
    """Map NES CPU RAM mirrors ($0800-$1FFF) and WRAM ($6000-$7FFF) to valid Chimera domain watches."""
    if isinstance(watch_or_addr, int):
        addr = watch_or_addr
        domain = "RAM"
        width = 1
        signed = False
        big_endian = False
        wname = name or f"ram_{addr:04x}"
    else:
        addr = watch_or_addr.address
        domain = watch_or_addr.domain
        width = watch_or_addr.width
        signed = watch_or_addr.signed
        big_endian = watch_or_addr.big_endian
        wname = name or watch_or_addr.name

    if domain == "RAM":
        if 0 <= addr < 0x2000:
            phys = addr & 0x07FF
            if phys + width <= 0x0800:
                return ProbeWatch(name=wname, domain="RAM", address=phys, width=width, signed=signed, big_endian=big_endian)
            return None
        if 0x6000 <= addr < 0x8000:
            off = addr - 0x6000
            if wram_size > 0 and off + width <= wram_size:
                return ProbeWatch(name=wname, domain="WRAM", address=off, width=width, signed=signed, big_endian=big_endian)
            return None
        return None
    if domain == "WRAM":
        off = addr - 0x6000 if addr >= 0x6000 else addr
        if wram_size > 0 and 0 <= off and off + width <= wram_size:
            return ProbeWatch(name=wname, domain="WRAM", address=off, width=width, signed=signed, big_endian=big_endian)
        return None
    return ProbeWatch(name=wname, domain=domain, address=addr, width=width, signed=signed, big_endian=big_endian)


def read_nes_address_safe(ram: bytes, address: int, *, wram: bytes = b"") -> int | None:
    """Safely read an NES CPU address ($0000-$1FFF mirrors or $6000-$7FFF WRAM) without IndexError."""
    if 0 <= address < 0x2000:
        phys = address & 0x07FF
        return ram[phys] if phys < len(ram) else None
    if 0x6000 <= address < 0x8000:
        off = address - 0x6000
        return wram[off] if 0 <= off < len(wram) else None
    return None


def decode_oam(oam_bytes: bytes, *, only_visible: bool = True) -> list[dict[str, Any]]:
    """Decode NES 256-byte OAM into 64 sprite records (y, tile, attr, x)."""
    sprites: list[dict[str, Any]] = []
    count = min(64, len(oam_bytes) // 4)
    for slot in range(count):
        base = slot * 4
        y_raw = oam_bytes[base]
        tile = oam_bytes[base + 1]
        attr = oam_bytes[base + 2]
        x = oam_bytes[base + 3]
        visible = y_raw < 0xEF
        if only_visible and not visible:
            continue
        sprites.append(
            {
                "slot": slot,
                "x": x,
                "y_raw": y_raw,
                "y": (y_raw + 1) & 0xFF,
                "tile": f"0x{tile:02X}",
                "attr": f"0x{attr:02X}",
                "palette": attr & 0x03,
                "behind_bg": bool(attr & 0x20),
                "flip_h": bool(attr & 0x40),
                "flip_v": bool(attr & 0x80),
                "visible": visible,
            }
        )
    return sprites


@dataclass
class Checkpoint:
    frame: int
    project: Path
    state_file: Path | None
    ram: bytes
    prg_rom: bytes
    registers: dict[str, int]
    input_key: str
    movie_prefix: list[str]
    work_dir: TemporaryDirectory[str] | None = None
    ines_header: bytes = b""
    mapper_id: int = 0
    anchor_project: Path | None = None
    anchor_state_file: Path | None = None
    anchor_prefix: tuple[str, ...] = ()
    native_state: bytes | None = None
    _close_callbacks: list[Callable[[], None]] = field(default_factory=list, repr=False, compare=False)

    def close(self) -> None:
        callbacks = list(self._close_callbacks)
        self._close_callbacks.clear()
        for cb in callbacks:
            try:
                cb()
            except Exception:
                pass
        if self.work_dir is not None:
            self.work_dir.cleanup()
            self.work_dir = None


class _ManagedPoolLease(_PooledWorkerLease):
    """Lease onto a cached ChimeraWorkerPool that tracks active leases and retires cleanly if evicted."""

    def __init__(
        self,
        adapter: ChimeraAdapter,
        pool: ChimeraWorkerPool,
        *,
        prefix: list[str] | None = None,
    ) -> None:
        super().__init__(pool, prefix=prefix)
        self._adapter = adapter
        self._released = False

    def __enter__(self) -> _ManagedPoolLease:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if not self._released:
            self._released = True
            self._adapter._release_pool_lease(self._base)


class ChimeraAdapter:
    """High-level wrapper for creating Chimera projects, checkpoints, full dumps, and cold verification."""

    def __init__(
        self,
        game: Path,
        *,
        runner: Path | None = None,
        core: Path | None = None,
        timeout: float = 30.0,
        use_native: bool | None = None,
    ) -> None:
        self.runner = (runner if runner is not None else resolve_default_runner()).resolve()
        self.core = (core if core is not None else resolve_default_core()).resolve()
        self.game = game.resolve()
        self.timeout = timeout
        self._use_native = use_native
        self._native_checked = False
        self._native_adapter: QuickerNesAdapter | None = None
        self._pools: dict[tuple[str, str], Any] = {}
        self._pool_order: list[tuple[str, str]] = []
        self._pool_leases: dict[int, int] = {}
        self._retired_pools: dict[int, Any] = {}
        self._native_shared_key: tuple[str, str] = ("native:shared", str(self.game))
        self._native_open_ckpts: set[int] = set()
        self._pool_lock = threading.Lock()
        self._finalizer = weakref.finalize(self, _close_pools_finalizer, self._pools)

    def _get_native(self) -> QuickerNesAdapter | None:
        """Lazily initialize in-process QuickerNesAdapter when native libquickerNES is built for an NES ROM."""
        if self._native_checked:
            return self._native_adapter
        self._native_checked = True
        env_flag = os.environ.get("RETROTAS_NATIVE_CORE", "1").strip().lower()
        want = self._use_native if self._use_native is not None else (env_flag not in ("0", "false", "no"))
        if not want or self.game.suffix.lower() != ".nes" or not self.game.is_file():
            return None
        try:
            raw_hdr = self.game.read_bytes()[:4]
        except OSError:
            return None
        if raw_hdr != b"NES\x1a":
            return None
        from retrotas.adapters.quickernes_native import QuickerNesAdapter, quickernes_native_available

        if not quickernes_native_available():
            return None
        try:
            self._native_adapter = QuickerNesAdapter(self.game, runner=self.runner, core=self.core)
        except Exception:
            self._native_adapter = None
        return self._native_adapter

    def close(self) -> None:
        """Close all cached worker pools owned by this adapter."""
        with self._pool_lock:
            self._pools.pop(self._native_shared_key, None)
            if self._native_shared_key in self._pool_order:
                self._pool_order.remove(self._native_shared_key)
            self._native_open_ckpts.clear()
            to_close = list(self._pools.values())
            self._pools.clear()
            self._pool_order.clear()
            for pid, p in list(self._retired_pools.items()):
                if self._pool_leases.get(pid, 0) <= 0:
                    to_close.append(p)
                    self._retired_pools.pop(pid, None)
        for p in to_close:
            p.close()
        if self._native_adapter is not None:
            self._native_adapter.close()

    def _register_native_ckpt(self, ckpt: Checkpoint) -> None:
        cid = id(ckpt)
        with self._pool_lock:
            self._native_open_ckpts.add(cid)

        def _on_close() -> None:
            with self._pool_lock:
                self._native_open_ckpts.discard(cid)
                if not self._native_open_ckpts:
                    self._pools.pop(self._native_shared_key, None)
                    if self._native_shared_key in self._pool_order:
                        self._pool_order.remove(self._native_shared_key)

        ckpt._close_callbacks.append(_on_close)

    def _ckpt_key(self, project: Path, state_file: Path | None) -> tuple[str, str]:
        return (str(project.resolve()), str(state_file.resolve()) if state_file is not None else "")

    def _evict_pool_key(self, key: tuple[str, str]) -> None:
        to_close: ChimeraWorkerPool | None = None
        with self._pool_lock:
            pool = self._pools.pop(key, None)
            if key in self._pool_order:
                self._pool_order.remove(key)
            if pool is not None:
                pid = id(pool)
                if self._pool_leases.get(pid, 0) > 0:
                    self._retired_pools[pid] = pool
                else:
                    to_close = pool
        if to_close is not None:
            to_close.close()

    def _release_pool_lease(self, pool: ChimeraWorkerPool) -> None:
        to_close: ChimeraWorkerPool | None = None
        pid = id(pool)
        with self._pool_lock:
            rem = max(0, self._pool_leases.get(pid, 1) - 1)
            if rem == 0:
                self._pool_leases.pop(pid, None)
                to_close = self._retired_pools.pop(pid, None)
            else:
                self._pool_leases[pid] = rem
        if to_close is not None:
            to_close.close()

    def _clone_project_with_entries(
        self,
        src_project: Path,
        out_dir: Path,
        entries: list[str],
        stem: str = "run",
    ) -> Path:
        """Clone an existing .chimeraProject zip while swapping only input.input (~0.2ms vs ~120ms CLI)."""
        out_dir.mkdir(parents=True, exist_ok=True)
        out_proj = out_dir / f"{stem}.chimeraProject"
        rows = [e if e.startswith("|") else "|........|" for e in entries]
        if not rows:
            rows = ["|........|"]
        input_payload = ("\n".join(rows) + "\n").encode("utf-8")
        with zipfile.ZipFile(src_project, "r") as zin, zipfile.ZipFile(
            out_proj, "w", compression=zipfile.ZIP_STORED
        ) as zout:
            for item in zin.infolist():
                if item.filename == "input.input":
                    continue
                zout.writestr(item.filename, zin.read(item.filename))
            zout.writestr("input.input", input_payload)
        return out_proj

    def run_cli(self, args: list[str | Path], cwd: Path) -> subprocess.CompletedProcess[str]:
        if not self.runner.exists() or not self.core.exists():
            raise ChimeraError(
                f"Chimera runner/core missing (runner={self.runner}, core={self.core}). "
                "Run './scripts/setup_chimera.sh' (or 'retrotas doctor' to diagnose)."
            )
        res = subprocess.run(
            [str(self.runner), *(str(a) for a in args)],
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=self.timeout,
            check=False,
        )
        if res.returncode != 0:
            detail = res.stderr.strip() or res.stdout.strip()
            raise ChimeraError(f"chimera-run exit {res.returncode}: {detail}")
        return res

    def create_project(self, movie_lines: list[str], out_dir: Path, stem: str = "run") -> tuple[Path, Path]:
        out_dir.mkdir(parents=True, exist_ok=True)
        movie_path = out_dir / f"{stem}.txt"
        proj_path = out_dir / f"{stem}.chimeraProject"
        movie_path.write_text("\n".join(movie_lines) + "\n", encoding="utf-8")
        self.run_cli(
            [
                "--new-project",
                proj_path,
                self.core,
                self.game,
                movie_path,
                "--clock-start",
                DEFAULT_CLOCK_START,
            ],
            cwd=out_dir,
        )
        return movie_path, proj_path

    def open_client(self, checkpoint: Checkpoint, *, frames: int = 0, allow_changes: bool = True) -> ChimeraPipeClient | QuickerNesClient:
        """Open a live emulator client positioned at `checkpoint` (native in-process when available)."""
        nat = self._get_native()
        if nat is not None and frames == 0:
            return nat.open_client(checkpoint, frames=0, allow_changes=allow_changes)
        return ChimeraPipeClient(
            self.runner,
            self.core,
            checkpoint.project,
            self.game.parent,
            frames=frames,
            state_file=checkpoint.state_file,
            allow_changes=allow_changes,
        )

    def create_checkpoint(self, movie_lines: list[str], frame: int, *, diskless: bool = False) -> Checkpoint:
        """Replay movie deterministically to `frame`, save binary savestate, and snapshot RAM/PRG/registers."""
        if frame < 0:
            raise ValueError("checkpoint frame must be >= 0")
        nat = self._get_native()
        header = [l for l in movie_lines if not l.startswith("|")]
        rows = [l for l in movie_lines if l.startswith("|")]
        if nat is not None and diskless:
            ckpt = nat.create_checkpoint(movie_lines, frame, diskless=True)
            self._register_native_ckpt(ckpt)
            return ckpt

        workdir = TemporaryDirectory(prefix="retrotas-ckpt-")
        wpath = Path(workdir.name)
        pad = frame + 5
        padded = list(rows)
        if len(padded) < pad:
            width = len(rows[0]) if rows else 10
            padded.extend(["|" + "." * (width - 2) + "|"] * (pad - len(padded)))
        full_movie = header + padded
        _, proj = self.create_project(full_movie, wpath, "checkpoint")
        state_file: Path | None = None
        if frame > 0:
            state_file = wpath / f"f{frame}.state"
            # --save-state-file i=path saves AFTER executing input row i, so i = frame - 1
            # leaves the emulator ready to execute input row `frame`.
            self.run_cli(
                [
                    "--project",
                    proj,
                    self.core,
                    "--files",
                    self.game.parent,
                    "--frames",
                    str(frame),
                    "--save-state-file",
                    f"{frame - 1}={state_file}",
                ],
                cwd=wpath,
            )
        native_state: bytes | None = None
        input_key = "#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"
        for hl in header:
            if hl.startswith("LogKey:"):
                input_key = hl.split("LogKey:", 1)[1].strip()
                break
        if nat is not None:
            nat_ckpt = nat.create_checkpoint(movie_lines, frame, diskless=True)
            try:
                ram = nat_ckpt.ram
                prg_rom = nat_ckpt.prg_rom
                regs = nat_ckpt.registers
                native_state = nat_ckpt.native_state
            finally:
                nat_ckpt.close()
        else:
            with ChimeraPipeClient(
                self.runner,
                self.core,
                proj,
                self.game.parent,
                frames=0,
                state_file=state_file,
                allow_changes=True,
            ) as client:
                ram = client.read_ram(2048)
                domains = {d.name: d for d in client.list_memory()}
                prg_size = domains["PRG ROM"].size if "PRG ROM" in domains else 16384
                prg_rom = client.read_memory("PRG ROM", 0, prg_size)
                regs = client.registers()
                controls = client.call("controls")
                input_key = controls.get("key", input_key)
        raw_hdr = self.game.read_bytes()[:16] if self.game.exists() else b""
        ines_hdr = raw_hdr if raw_hdr[:4] == b"NES\x1a" else b""
        mapper_id = ((ines_hdr[6] >> 4) | (ines_hdr[7] & 0xF0)) if len(ines_hdr) == 16 else 0
        ckpt = Checkpoint(
            frame=frame,
            project=proj,
            state_file=state_file,
            ram=ram,
            prg_rom=prg_rom,
            registers=regs,
            input_key=input_key,
            movie_prefix=header + rows[:frame],
            work_dir=workdir,
            ines_header=ines_hdr,
            mapper_id=mapper_id,
            native_state=native_state,
        )
        if nat is not None:
            self._register_native_ckpt(ckpt)
        else:
            key = self._ckpt_key(proj, state_file)

            def _cleanup_ckpt() -> None:
                self._evict_pool_key(key)

            ckpt._close_callbacks.append(_cleanup_ckpt)
        return ckpt

    def advance_checkpoint(self, checkpoint: Checkpoint, entries: list[str], *, diskless: bool = False) -> Checkpoint:
        """Incrementally advance a savestate checkpoint by `entries` using `--state-file` + `--save-state-file`."""
        n = len(entries)
        if n == 0:
            return self.create_checkpoint(checkpoint.movie_prefix, checkpoint.frame, diskless=diskless)
        nat = self._get_native()
        if nat is not None and (diskless or checkpoint.state_file is None):
            adv = nat.advance_checkpoint(checkpoint, entries, diskless=True)
            anchor_proj = checkpoint.anchor_project if checkpoint.anchor_project is not None else checkpoint.project
            anchor_state = checkpoint.anchor_state_file if checkpoint.anchor_project is not None else checkpoint.state_file
            anchor_prefix = checkpoint.anchor_prefix + tuple(entries)
            adv.anchor_project = anchor_proj
            adv.anchor_state_file = anchor_state
            adv.anchor_prefix = anchor_prefix
            self._register_native_ckpt(adv)
            return adv

        workdir = TemporaryDirectory(prefix="retrotas-adv-")
        wpath = Path(workdir.name)
        width = len(entries[0]) if entries else 10
        pad = ["|" + "." * (width - 2) + "|"] * 5
        proj = self._clone_project_with_entries(checkpoint.project, wpath, list(entries) + pad, "advance")
        next_frame = checkpoint.frame + n
        next_state = wpath / f"f{next_frame}.state"
        cli_args: list[str | Path] = [
            "--project",
            proj,
            self.core,
            "--files",
            self.game.parent,
        ]
        if checkpoint.state_file is not None:
            cli_args.extend(["--state-file", checkpoint.state_file])
        cli_args.extend(
            [
                "--frames",
                str(n),
                "--save-state-file",
                f"{n - 1}={next_state}",
            ]
        )
        self.run_cli(cli_args, cwd=wpath)
        native_state: bytes | None = None
        if nat is not None:
            nat_adv = nat.advance_checkpoint(checkpoint, entries, diskless=True)
            try:
                ram = nat_adv.ram
                regs = nat_adv.registers
                native_state = nat_adv.native_state
            finally:
                nat_adv.close()
        else:
            with ChimeraPipeClient(
                self.runner,
                self.core,
                proj,
                self.game.parent,
                frames=0,
                state_file=next_state,
                allow_changes=True,
            ) as client:
                ram = client.read_ram(2048)
                regs = client.registers()
        anchor_proj = checkpoint.anchor_project if checkpoint.anchor_project is not None else checkpoint.project
        anchor_state = checkpoint.anchor_state_file if checkpoint.anchor_project is not None else checkpoint.state_file
        anchor_prefix = checkpoint.anchor_prefix + tuple(entries)
        ckpt = Checkpoint(
            frame=next_frame,
            project=proj,
            state_file=next_state,
            ram=ram,
            prg_rom=checkpoint.prg_rom,
            registers=regs,
            input_key=checkpoint.input_key,
            movie_prefix=list(checkpoint.movie_prefix) + list(entries),
            work_dir=workdir,
            ines_header=checkpoint.ines_header,
            mapper_id=checkpoint.mapper_id,
            anchor_project=anchor_proj,
            anchor_state_file=anchor_state,
            anchor_prefix=anchor_prefix,
            native_state=native_state,
        )
        if nat is not None:
            self._register_native_ckpt(ckpt)
        else:
            key = self._ckpt_key(proj, next_state)

            def _cleanup_adv() -> None:
                self._evict_pool_key(key)

            ckpt._close_callbacks.append(_cleanup_adv)
        return ckpt

    def capture_full_ram_timeline(
        self,
        checkpoint: Checkpoint,
        entries: list[str],
        *,
        ram_size: int = 2048,
    ) -> list[bytes]:
        """Capture every byte of NES RAM across every frame in `entries`."""
        nat = self._get_native()
        if nat is not None and ram_size <= 2048:
            return [b[:ram_size] for b in nat.capture_full_ram_timeline(checkpoint, entries, ram_size=ram_size)]
        n_frames = len(entries)
        if n_frames == 0:
            return []
        watch_slices = [
            [
                ProbeWatch(name=f"w{addr}", domain="RAM", address=addr, width=4, signed=False)
                for addr in range(base, min(ram_size, base + 128), 4)
            ]
            for base in range(0, ram_size, 128)
        ]
        frame_bufs = [bytearray(ram_size) for _ in range(n_frames)]
        with self.spawn_pool(checkpoint, workers=4) as pool:
            outcomes = pool.run_watch_slices(entries, watch_slices, each_frame=True)
        for out in outcomes:
            for f_idx, row in enumerate(out.watches_per_frame[:n_frames]):
                for name, val in row.items():
                    addr = int(name[1:])
                    packed = struct.pack("<I", val & 0xFFFFFFFF)
                    end = min(ram_size, addr + 4)
                    frame_bufs[f_idx][addr:end] = packed[: end - addr]
        return [bytes(b) for b in frame_bufs]

    def inspect_sequence(
        self,
        checkpoint: Checkpoint,
        entries: list[str],
        *,
        trace_frames: int = 0,
    ) -> tuple[bytes, list[CpuStep], dict[str, int]]:
        """Run a candidate suffix from checkpoint to extract full RAM, registers, and CPU trace."""
        if not entries:
            return checkpoint.ram, [], dict(checkpoint.registers)
        nat = self._get_native()
        if nat is not None:
            return nat.inspect_sequence(checkpoint, entries, trace_frames=trace_frames)

        if trace_frames < 0:
            watch_slices = [
                [
                    ProbeWatch(name=f"w{addr}", domain="RAM", address=addr, width=4, signed=False)
                    for addr in range(base, min(2048, base + 128), 4)
                ]
                for base in range(0, 2048, 128)
            ]
            buf = bytearray(2048)
            est_slices = 64 if len(entries) > 64 else len(watch_slices)
            with self.spawn_pool(checkpoint, workers=4, expected_trials=est_slices) as pool:
                outcomes = pool.run_watch_slices(entries, watch_slices, each_frame=False)
            for out in outcomes:
                for name, val in out.watches_final.items():
                    addr = int(name[1:])
                    buf[addr : addr + 4] = struct.pack("<I", val & 0xFFFFFFFF)
            return bytes(buf), [], {}

        with TemporaryDirectory(prefix="retrotas-inspect-") as work:
            wpath = Path(work)
            proj = self._clone_project_with_entries(
                checkpoint.project,
                wpath,
                list(entries) + ["|........|"],
                "inspect",
            )
            n_trace = trace_frames if trace_frames > 0 else len(entries)

            def _run_end() -> tuple[bytes, dict[str, int]]:
                with ChimeraPipeClient(
                    self.runner,
                    self.core,
                    proj,
                    self.game.parent,
                    frames=len(entries),
                    state_file=checkpoint.state_file,
                    allow_changes=False,
                ) as cli:
                    return cli.read_ram(2048), cli.registers()

            def _run_head_trace() -> list[CpuStep]:
                if n_trace <= 0:
                    return []
                steps: list[CpuStep] = []
                with ChimeraPipeClient(
                    self.runner,
                    self.core,
                    proj,
                    self.game.parent,
                    frames=0,
                    state_file=checkpoint.state_file,
                    allow_changes=True,
                ) as cli:
                    # Scan suffix for non-ROM (<$1000) execution and capture frame 1 for PRG coverage.
                    steps.extend(cli.trace_cpu(frames=min(n_trace, 600), max_lines=5000, pc_filter="PC:0"))
                    steps.extend(cli.trace_cpu(frames=1, max_lines=5000))
                return steps

            def _run_tail_trace() -> list[CpuStep]:
                if n_trace <= 1:
                    return []
                tail_start = 1 if n_trace == 2 else max(0, n_trace - 2)
                tail_count = 1 if n_trace == 2 else min(2, n_trace)
                with ChimeraPipeClient(
                    self.runner,
                    self.core,
                    proj,
                    self.game.parent,
                    frames=tail_start,
                    state_file=checkpoint.state_file,
                    allow_changes=True,
                ) as cli:
                    return cli.trace_cpu(frames=tail_count, max_lines=5000)

            if n_trace <= 0:
                final_ram, regs = _run_end()
                return final_ram, [], regs

            with ThreadPoolExecutor(max_workers=3) as ex:
                fut_end = ex.submit(_run_end)
                fut_head = ex.submit(_run_head_trace)
                fut_tail = ex.submit(_run_tail_trace) if n_trace >= 2 else None
                final_ram, regs = fut_end.result()
                trace_steps = fut_head.result()
                if fut_tail is not None:
                    trace_steps.extend(fut_tail.result())
            return final_ram, trace_steps, regs

    def cold_replay_verify(
        self,
        full_movie_lines: list[str],
        *,
        expected_ram: bytes | None = None,
        runs: int = 10,
        trace_tail_frames: int = 0,
    ) -> ReplayVerification:
        """Independently verify a full movie from frame 0 in `runs` fresh processes with zero savestates."""
        hashes: list[str] = []
        last_ram: bytes | None = None
        cpu_pcs: list[int] = []
        with TemporaryDirectory(prefix="retrotas-cold-") as work:
            wpath = Path(work)
            _, proj = self.create_project(full_movie_lines, wpath, "cold")
            n_frames = sum(1 for l in full_movie_lines if l.startswith("|"))

            def _run_once(idx: int) -> tuple[int, str, bytes]:
                dump_path = wpath / f"ram_{idx}.bin"
                self.run_cli(
                    [
                        "--project",
                        proj,
                        self.core,
                        "--files",
                        self.game.parent,
                        "--frames",
                        str(n_frames),
                        "--dump",
                        f"RAM={dump_path}",
                    ],
                    cwd=wpath,
                )
                ram_bytes = dump_path.read_bytes()
                return idx, sha256(ram_bytes).hexdigest(), ram_bytes

            results: list[tuple[int, str, bytes]] = []
            if runs <= 1:
                results = [_run_once(i) for i in range(runs)]
            else:
                with ThreadPoolExecutor(max_workers=min(runs, 4)) as pool:
                    results = list(pool.map(_run_once, range(runs)))
                results.sort(key=lambda item: item[0])
            for _i, digest, ram_bytes in results:
                last_ram = ram_bytes
                hashes.append(digest)
            if trace_tail_frames > 0 and n_frames > 0:
                start_f = max(0, n_frames - trace_tail_frames)
                with ChimeraPipeClient(
                    self.runner,
                    self.core,
                    proj,
                    self.game.parent,
                    frames=0,
                    allow_changes=True,
                ) as client_scan:
                    scan = client_scan.trace_cpu(frames=min(n_frames, 600), max_lines=5000, pc_filter="PC:0")
                with ChimeraPipeClient(
                    self.runner,
                    self.core,
                    proj,
                    self.game.parent,
                    frames=start_f,
                    allow_changes=True,
                ) as client:
                    steps = client.trace_cpu(frames=n_frames - start_f, max_lines=5000)
                    cpu_pcs = sorted({s.pc for s in (*scan, *steps)})
        unique_hashes = sorted(set(hashes))
        expected_hash = sha256(expected_ram).hexdigest() if expected_ram is not None else None
        matched_expected = expected_hash is None or (len(unique_hashes) == 1 and unique_hashes[0] == expected_hash)
        passed = len(unique_hashes) == 1 and matched_expected
        detail = (
            f"{runs}/{runs} cold runs identical (sha256={unique_hashes[0][:12]})"
            if passed
            else f"mismatch: hashes={unique_hashes}, expected={expected_hash[:12] if expected_hash else 'n/a'}"
        )
        return ReplayVerification(
            passed=passed,
            runs=runs,
            unique_ram_hashes=unique_hashes,
            matched_expected=matched_expected,
            detail=detail,
            final_ram=last_ram,
            cpu_pcs=cpu_pcs,
        )

    def read_domains_at(
        self,
        checkpoint: Checkpoint,
        entries: list[str] | None = None,
        *,
        domains: tuple[str, ...] = ("OAM", "RAM"),
    ) -> tuple[dict[str, bytes], dict[str, int], list[MemoryDomain]]:
        """Read arbitrary memory domains (RAM, OAM, WRAM, CIRAM, PALRAM) at checkpoint or after `entries`."""
        nat = self._get_native()
        if nat is not None:
            return nat.read_domains_at(checkpoint, entries, domains=domains)
        seq = list(entries or [])
        if not seq:
            key = self._ckpt_key(checkpoint.project, checkpoint.state_file)
            borrowed: ChimeraPipeClient | None = None
            warm_pool: ChimeraWorkerPool | None = None
            with self._pool_lock:
                warm_pool = self._pools.get(key)
            if warm_pool is not None:
                borrowed = warm_pool.borrow_client()
            if borrowed is not None and warm_pool is not None:
                try:
                    dom_list = borrowed.list_memory()
                    by_name = {d.name: d for d in dom_list}
                    out: dict[str, bytes] = {}
                    for dname in domains:
                        if dname in by_name and by_name[dname].size > 0:
                            out[dname] = borrowed.read_memory(dname, 0, by_name[dname].size)
                    return out, borrowed.registers(), dom_list
                finally:
                    warm_pool.release_client(borrowed)

            with ChimeraPipeClient(
                self.runner,
                self.core,
                checkpoint.project,
                self.game.parent,
                frames=0,
                state_file=checkpoint.state_file,
                allow_changes=False,
            ) as client:
                dom_list = client.list_memory()
                by_name = {d.name: d for d in dom_list}
                out = {}
                for dname in domains:
                    if dname in by_name and by_name[dname].size > 0:
                        out[dname] = client.read_memory(dname, 0, by_name[dname].size)
                return out, client.registers(), dom_list

        with TemporaryDirectory(prefix="retrotas-dom-") as work:
            wpath = Path(work)
            proj = self._clone_project_with_entries(checkpoint.project, wpath, seq, "dom")
            with ChimeraPipeClient(
                self.runner,
                self.core,
                proj,
                self.game.parent,
                frames=len(seq),
                state_file=checkpoint.state_file,
                allow_changes=False,
            ) as client:
                dom_list = client.list_memory()
                by_name = {d.name: d for d in dom_list}
                out = {}
                for dname in domains:
                    if dname in by_name and by_name[dname].size > 0:
                        out[dname] = client.read_memory(dname, 0, by_name[dname].size)
                return out, client.registers(), dom_list

    def run_pc_probe(
        self,
        checkpoint: Checkpoint,
        entries: Sequence[str],
        *,
        watch_pcs: Sequence[int] = (),
        max_hits: int = 64,
    ) -> tuple[bytes, list[PcWatchSnapshot], int, bool]:
        """Collect 64 KB PC-visited bitmap across ALL frames of `entries` + optional watched-PC snapshots."""
        nat = self._get_native()
        if nat is not None:
            return nat.run_pc_probe(checkpoint, entries, watch_pcs=watch_pcs, max_hits=max_hits)
        seq = list(entries)
        _, steps, _ = self.inspect_sequence(checkpoint, seq, trace_frames=len(seq))
        bmap = bytearray(8192)
        for s in steps:
            if 0 <= s.pc <= 0xFFFF:
                bmap[s.pc >> 3] |= 1 << (s.pc & 7)
        return bytes(bmap), [], 0, any(s.pc < 0x8000 for s in steps)

    def capture_frame_trace(
        self,
        checkpoint: Checkpoint,
        entries: Sequence[str],
        *,
        max_steps: int = 250000,
    ) -> FrameTraceCapture | None:
        """Capture full sequential dynamic trace of `entries` when native libquickerNES is available."""
        nat = self._get_native()
        if nat is not None:
            return nat.capture_frame_trace(checkpoint, entries, max_steps=max_steps)
        return None

    def spawn_pool(
        self,
        checkpoint: Checkpoint,
        workers: int = 4,
        *,
        expected_trials: int | None = None,
        persistent: bool = True,
    ) -> Any:
        """Obtain a warm worker pool for `checkpoint`, sharing one native C++ pool across checkpoints when available."""
        nat = self._get_native()
        if nat is not None:
            if not persistent:
                return nat.spawn_pool(
                    checkpoint,
                    workers=workers,
                    expected_trials=expected_trials,
                    persistent=False,
                )
            shared_pool, lease = nat.acquire_shared_lease(
                checkpoint,
                workers=workers,
                expected_trials=expected_trials,
            )
            with self._pool_lock:
                self._pools[self._native_shared_key] = shared_pool
                if self._native_shared_key not in self._pool_order:
                    self._pool_order.append(self._native_shared_key)
            return lease

        eff_workers = (
            1
            if (expected_trials is not None and 1 <= expected_trials <= _SMALL_BATCH_WORKER_THRESHOLD)
            else max(1, workers)
        )

        def _make_pool(w_count: int) -> Any:
            return ChimeraWorkerPool(
                self.runner,
                self.core,
                checkpoint.project,
                self.game.parent,
                state_file=checkpoint.state_file,
                frames=0,
                workers=w_count,
                expected_trials=expected_trials,
            )

        if not persistent:
            return _make_pool(eff_workers)

        key = self._ckpt_key(checkpoint.project, checkpoint.state_file)
        pool_to_use: Any = None
        prefix_to_use: list[str] = []
        evicted: list[Any] = []

        with self._pool_lock:
            existing = self._pools.get(key)
            if existing is not None:
                if key in self._pool_order:
                    self._pool_order.remove(key)
                self._pool_order.append(key)
                pool_to_use = existing
            elif checkpoint.anchor_project is not None and checkpoint.anchor_prefix:
                anchor_key = self._ckpt_key(checkpoint.anchor_project, checkpoint.anchor_state_file)
                anchor_pool = self._pools.get(anchor_key)
                pfx_len = len(checkpoint.anchor_prefix)
                est_trials = expected_trials if expected_trials is not None else 24
                scale_budget = max(1, (anchor_pool.workers_count if anchor_pool is not None else 1) // 2)
                if (
                    anchor_pool is not None
                    and pfx_len <= 96
                    and est_trials * pfx_len <= _ANCHOR_REPLAY_BUDGET_FRAMES * scale_budget
                ):
                    if anchor_key in self._pool_order:
                        self._pool_order.remove(anchor_key)
                    self._pool_order.append(anchor_key)
                    pool_to_use = anchor_pool
                    prefix_to_use = list(checkpoint.anchor_prefix)

        if pool_to_use is not None:
            if (
                not prefix_to_use
                and eff_workers > pool_to_use.workers_count
                and (expected_trials is None or expected_trials > _SMALL_BATCH_WORKER_THRESHOLD)
            ):
                pool_to_use.scale_to(eff_workers)
            with self._pool_lock:
                pid = id(pool_to_use)
                self._pool_leases[pid] = self._pool_leases.get(pid, 0) + 1
            return _ManagedPoolLease(self, pool_to_use, prefix=prefix_to_use or None)

        new_pool = _make_pool(eff_workers)
        with self._pool_lock:
            raced = self._pools.get(key)
            if raced is not None:
                evicted.append(new_pool)
                chosen = raced
            else:
                self._pools[key] = new_pool
                self._pool_order.append(key)
                while len(self._pool_order) > _MAX_WARM_POOLS:
                    old_key = self._pool_order.pop(0)
                    if old_key == key:
                        self._pool_order.append(old_key)
                        break
                    old_pool = self._pools.pop(old_key, None)
                    if old_pool is not None:
                        opid = id(old_pool)
                        if self._pool_leases.get(opid, 0) > 0:
                            self._retired_pools[opid] = old_pool
                        else:
                            evicted.append(old_pool)
                chosen = new_pool
            pid = id(chosen)
            self._pool_leases[pid] = self._pool_leases.get(pid, 0) + 1
        for p in evicted:
            p.close()
        return _ManagedPoolLease(self, chosen)
