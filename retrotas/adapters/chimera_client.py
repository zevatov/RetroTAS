"""Native FIFO McpLink client and high-throughput Chimera adapter."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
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
from typing import Any
import uuid

from .base import CpuStep, MemoryDomain, ProbeWatch, ReplayVerification, TrialOutcome

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RUNNER = ROOT / ".build/local/chimera-run"
DEFAULT_CORE = ROOT / ".build/local/quickernes-aarch64.chimeraCore"
DEFAULT_CLOCK_START = "946684800"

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
            time.sleep(0.02)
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
                time.sleep(0.02)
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
        timeout: float = 20.0,
    ) -> None:
        self.workers_count = max(1, workers)
        self._clients: list[ChimeraPipeClient] = []
        self._queue: queue.Queue[ChimeraPipeClient] = queue.Queue()
        self._executor = ThreadPoolExecutor(max_workers=self.workers_count)
        for i in range(self.workers_count):
            client = ChimeraPipeClient(
                runner,
                core,
                project,
                files_dir,
                frames=frames,
                state_file=state_file,
                allow_changes=True,
                mcp_name=f"pool_{os.getpid()}_{i}_{uuid.uuid4().hex[:6]}",
                timeout=timeout,
            )
            client.start()
            self._clients.append(client)
            self._queue.put(client)

    def __enter__(self) -> ChimeraWorkerPool:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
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

    def run_batch(
        self,
        trials: list[tuple[int, list[str]]],
        watches: list[ProbeWatch],
        *,
        each_frame: bool = False,
    ) -> list[TrialOutcome]:
        futures = [
            self._executor.submit(self.run_trial, tid, entries, watches, each_frame=each_frame)
            for tid, entries in trials
        ]
        return [f.result() for f in futures]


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
    work_dir: TemporaryDirectory[str]
    ines_header: bytes = b""
    mapper_id: int = 0

    def close(self) -> None:
        self.work_dir.cleanup()


class ChimeraAdapter:
    """High-level wrapper for creating Chimera projects, checkpoints, full dumps, and cold verification."""

    def __init__(
        self,
        game: Path,
        *,
        runner: Path = DEFAULT_RUNNER,
        core: Path = DEFAULT_CORE,
        timeout: float = 30.0,
    ) -> None:
        self.runner = runner.resolve()
        self.core = core.resolve()
        self.game = game.resolve()
        self.timeout = timeout

    def run_cli(self, args: list[str | Path], cwd: Path) -> subprocess.CompletedProcess[str]:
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

    def create_checkpoint(self, movie_lines: list[str], frame: int) -> Checkpoint:
        """Replay movie deterministically to `frame`, save binary savestate, and snapshot RAM/PRG/registers."""
        workdir = TemporaryDirectory(prefix="retrotas-ckpt-")
        wpath = Path(workdir.name)
        header = [l for l in movie_lines if not l.startswith("|")]
        rows = [l for l in movie_lines if l.startswith("|")]
        if frame < 0:
            raise ValueError("checkpoint frame must be >= 0")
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
            input_key = controls.get("key", "#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|")
        raw_hdr = self.game.read_bytes()[:16] if self.game.exists() else b""
        ines_hdr = raw_hdr if raw_hdr[:4] == b"NES\x1a" else b""
        mapper_id = ((ines_hdr[6] >> 4) | (ines_hdr[7] & 0xF0)) if len(ines_hdr) == 16 else 0
        return Checkpoint(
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
        )

    def advance_checkpoint(self, checkpoint: Checkpoint, entries: list[str]) -> Checkpoint:
        """Incrementally advance a savestate checkpoint by `entries` using `--state-file` + `--save-state-file`."""
        n = len(entries)
        if n == 0:
            return self.create_checkpoint(checkpoint.movie_prefix, checkpoint.frame)
        workdir = TemporaryDirectory(prefix="retrotas-adv-")
        wpath = Path(workdir.name)
        header = [l for l in checkpoint.movie_prefix if not l.startswith("|")]
        if not header:
            header = [f"LogKey:{checkpoint.input_key}"]
        width = len(entries[0]) if entries else 10
        pad = ["|" + "." * (width - 2) + "|"] * 5
        _, proj = self.create_project(header + list(entries) + pad, wpath, "advance")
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
        return Checkpoint(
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
        )

    def capture_full_ram_timeline(
        self,
        checkpoint: Checkpoint,
        entries: list[str],
        *,
        ram_size: int = 2048,
    ) -> list[bytes]:
        """Capture every byte of NES RAM across every frame in `entries` using 32x u32 try_input slices."""
        n_frames = len(entries)
        if n_frames == 0:
            return []
        frame_bufs = [bytearray(ram_size) for _ in range(n_frames)]
        with ChimeraPipeClient(
            self.runner,
            self.core,
            checkpoint.project,
            self.game.parent,
            frames=0,
            state_file=checkpoint.state_file,
            allow_changes=True,
        ) as client:
            # 32 watches * 4 bytes (u32) = 128 bytes per call -> 16 calls cover 2048 bytes.
            for base in range(0, ram_size, 128):
                watches = [
                    ProbeWatch(name=f"w{addr}", domain="RAM", address=addr, width=4, signed=False)
                    for addr in range(base, min(ram_size, base + 128), 4)
                ]
                res = client.try_input(entries, watches, frames=n_frames, each_frame=True)
                each = res.get("each_frame", [])
                for f_idx, row in enumerate(each):
                    for item in row["values"]:
                        addr = int(item["name"][1:])
                        val = int(item["value"]) & 0xFFFFFFFF
                        frame_bufs[f_idx][addr : addr + 4] = struct.pack("<I", val)
        return [bytes(b) for b in frame_bufs]

    def inspect_sequence(
        self,
        checkpoint: Checkpoint,
        entries: list[str],
        *,
        trace_frames: int = 0,
    ) -> tuple[bytes, list[CpuStep], dict[str, int]]:
        """Run a candidate suffix from checkpoint in a dedicated movie to extract full RAM, registers, and CPU trace."""
        with TemporaryDirectory(prefix="retrotas-inspect-") as work:
            wpath = Path(work)
            header = [l for l in checkpoint.movie_prefix if not l.startswith("|")]
            if not header:
                header = [f"LogKey:{checkpoint.input_key}"]
            movie_lines = header + entries
            _, proj = self.create_project(movie_lines, wpath, "inspect")
            ram_dump = wpath / "final_ram.bin"
            cli_args: list[str | Path] = [
                "--project",
                proj,
                self.core,
                "--files",
                self.game.parent,
            ]
            if checkpoint.state_file is not None:
                cli_args.extend(["--state-file", checkpoint.state_file])
            cli_args.extend(["--frames", str(len(entries)), "--dump", f"RAM={ram_dump}"])
            self.run_cli(cli_args, cwd=wpath)
            final_ram = ram_dump.read_bytes()
            if trace_frames < 0:
                return final_ram, [], {}
            trace_steps: list[CpuStep] = []
            regs: dict[str, int] = {}
            n_trace = trace_frames if trace_frames > 0 else len(entries)
            if n_trace > 0:
                with ChimeraPipeClient(
                    self.runner,
                    self.core,
                    proj,
                    self.game.parent,
                    frames=0,
                    state_file=checkpoint.state_file,
                    allow_changes=True,
                ) as client:
                    # Scan entire suffix for any RAM/ZP/Stack (<$1000) execution without ROM idle noise.
                    ram_exec = client.trace_cpu(frames=min(n_trace, 600), max_lines=5000, pc_filter="PC:0")
                    trace_steps.extend(ram_exec)
                    # Capture 1st frame unfiltered for general PRG coverage.
                    trace_steps.extend(client.trace_cpu(frames=1, max_lines=5000))
                if n_trace > 1:
                    with ChimeraPipeClient(
                        self.runner,
                        self.core,
                        proj,
                        self.game.parent,
                        frames=max(0, n_trace - 2),
                        state_file=checkpoint.state_file,
                        allow_changes=True,
                    ) as client_tail:
                        trace_steps.extend(client_tail.trace_cpu(frames=min(2, n_trace), max_lines=5000))
            with ChimeraPipeClient(
                self.runner,
                self.core,
                proj,
                self.game.parent,
                frames=len(entries),
                state_file=checkpoint.state_file,
                allow_changes=False,
            ) as client_end:
                regs = client_end.registers()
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
        seq = list(entries or [])
        if not seq:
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
                out: dict[str, bytes] = {}
                for dname in domains:
                    if dname in by_name and by_name[dname].size > 0:
                        out[dname] = client.read_memory(dname, 0, by_name[dname].size)
                return out, client.registers(), dom_list

        with TemporaryDirectory(prefix="retrotas-dom-") as work:
            wpath = Path(work)
            header = [l for l in checkpoint.movie_prefix if not l.startswith("|")]
            if not header:
                header = [f"LogKey:{checkpoint.input_key}"]
            _, proj = self.create_project(header + seq, wpath, "dom")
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

    def spawn_pool(self, checkpoint: Checkpoint, workers: int = 4) -> ChimeraWorkerPool:
        return ChimeraWorkerPool(
            self.runner,
            self.core,
            checkpoint.project,
            self.game.parent,
            state_file=checkpoint.state_file,
            frames=0,
            workers=workers,
        )
