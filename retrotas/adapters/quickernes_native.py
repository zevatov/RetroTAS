"""In-process native quickerNES ctypes wrapper (zero Waterbox/FIFO overhead)."""

from __future__ import annotations

from contextlib import AbstractContextManager
import ctypes
from hashlib import sha256
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
from types import TracebackType
from typing import Any, Callable, Sequence

from retrotas.adapters.base import CpuStep, MemoryDomain, ProbeWatch, ReplayVerification, TrialOutcome
from retrotas.adapters.chimera_client import (
    DEFAULT_CORE,
    DEFAULT_RUNNER,
    Checkpoint,
    ChimeraError,
)


def _parse_nes_line_bits(line: str) -> int:
    if not line.startswith("|") or len(line) < 10:
        raise ValueError(f"unexpected NES input line: {line!r}")
    bits = 0
    for i in range(8):
        if line[1 + i] != ".":
            bits |= 1 << i
    return bits


def _parse_ines_rom(rom_bytes: bytes) -> tuple[bytes, bytes, int]:
    """Extract 16-byte iNES header, PRG-ROM payload, and mapper ID."""
    if len(rom_bytes) < 16 or rom_bytes[:4] != b"NES\x1a":
        return b"", rom_bytes, 0
    hdr = rom_bytes[:16]
    prg_banks = hdr[4]
    trainer = 512 if (hdr[6] & 0x04) else 0
    prg_len = max(16384, int(prg_banks) * 16384)
    prg = rom_bytes[16 + trainer : 16 + trainer + prg_len]
    mapper = (hdr[6] >> 4) | (hdr[7] & 0xF0)
    return hdr, prg, mapper

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_QUICKERNES_LIB_DARWIN = ROOT / ".build/local/libquickerNES.dylib"
DEFAULT_QUICKERNES_LIB_LINUX = ROOT / ".build/local/libquickerNES.so"

FLAG_RENDER = 1 << 0
FLAG_FLAT_MAP = 1 << 1
FLAG_MASK_APUR = 1 << 2
FLAG_MASK_CHRR = 1 << 3
FLAG_MASK_NTAB = 1 << 4

OUT_DEDUP_L1 = 1 << 0
OUT_DEDUP_L2 = 1 << 1

DOMAIN_NAME_TO_ID: dict[str, int] = {
    "RAM": 0,
    "OAM": 1,
    "WRAM": 2,
    "CIRAM (nametables)": 3,
    "CIRAM": 3,
    "PALRAM": 4,
    "CHR": 5,
}

_DOMAIN_SPECS: tuple[tuple[str, int, bool], ...] = (
    ("RAM", 0, True),
    ("OAM", 1, True),
    ("WRAM", 2, True),
    ("CIRAM (nametables)", 3, True),
    ("PALRAM", 4, True),
    ("CHR", 5, False),
)


class QuickerNesError(ChimeraError):
    """Error raised when loading or running native libquickerNES."""


class RtTraceStep(ctypes.Structure):
    """Matches C ABI RtTraceStep struct (16 bytes)."""

    _fields_ = [
        ("frame", ctypes.c_uint32),
        ("pc", ctypes.c_uint16),
        ("opcode", ctypes.c_uint8),
        ("a", ctypes.c_uint8),
        ("x", ctypes.c_uint8),
        ("y", ctypes.c_uint8),
        ("sp", ctypes.c_uint8),
        ("p", ctypes.c_uint8),
        ("pad", ctypes.c_uint32),
    ]


class RtWatchSpec(ctypes.Structure):
    """Matches C ABI RtWatchSpec struct (12 bytes)."""

    _fields_ = [
        ("domain_id", ctypes.c_uint32),
        ("address", ctypes.c_uint32),
        ("width", ctypes.c_uint8),
        ("is_signed", ctypes.c_uint8),
        ("pad", ctypes.c_uint16),
    ]


def find_quickernes_lib(lib_path: Path | None = None) -> Path | None:
    """Locate compiled native libquickerNES shared library if available."""
    if lib_path is not None:
        return lib_path if lib_path.is_file() else None
    env_path = os.environ.get("RETROTAS_QUICKERNES_LIB", "").strip()
    if env_path:
        p = Path(env_path)
        if p.is_file():
            return p
    for cand in (DEFAULT_QUICKERNES_LIB_DARWIN, DEFAULT_QUICKERNES_LIB_LINUX):
        if cand.is_file():
            return cand
    return None


def quickernes_native_available(lib_path: Path | None = None) -> bool:
    """Return True when the native libquickerNES shared library exists on disk."""
    return find_quickernes_lib(lib_path) is not None


class QuickerNesLib:
    """Loaded singleton wrapper around libquickerNES C ABI exports."""

    _instance_lock = threading.Lock()
    _cached: dict[Path, QuickerNesLib] = {}

    def __init__(self, path: Path) -> None:
        self.path = path.resolve()
        self.cdll = ctypes.CDLL(str(self.path))
        self._bind()

    @classmethod
    def get(cls, lib_path: Path | None = None) -> QuickerNesLib:
        resolved = find_quickernes_lib(lib_path)
        if resolved is None:
            raise QuickerNesError(
                "Native libquickerNES shared library missing. Run `bash scripts/build_quickernes.sh`."
            )
        r = resolved.resolve()
        with cls._instance_lock:
            existing = cls._cached.get(r)
            if existing is None:
                existing = cls(r)
                cls._cached[r] = existing
            return existing

    def _bind(self) -> None:
        c = self.cdll
        vp = ctypes.c_void_p
        u8p = ctypes.POINTER(ctypes.c_uint8)
        u32p = ctypes.POINTER(ctypes.c_uint32)
        u64p = ctypes.POINTER(ctypes.c_uint64)
        i64p = ctypes.POINTER(ctypes.c_int64)

        c.rt_qn_create.argtypes = [vp, ctypes.c_size_t]
        c.rt_qn_create.restype = vp
        c.rt_qn_destroy.argtypes = [vp]
        c.rt_qn_destroy.restype = None
        c.rt_qn_last_error.argtypes = [vp]
        c.rt_qn_last_error.restype = ctypes.c_char_p

        c.rt_qn_set_flat_code_map.argtypes = [vp, ctypes.c_int]
        c.rt_qn_set_flat_code_map.restype = ctypes.c_int
        c.rt_qn_set_state_mask.argtypes = [vp, ctypes.c_char_p, ctypes.c_int]
        c.rt_qn_set_state_mask.restype = ctypes.c_int

        c.rt_qn_state_size.argtypes = [vp]
        c.rt_qn_state_size.restype = ctypes.c_size_t
        c.rt_qn_save_state.argtypes = [vp, vp, ctypes.c_size_t]
        c.rt_qn_save_state.restype = ctypes.c_int
        c.rt_qn_load_state.argtypes = [vp, vp, ctypes.c_size_t]
        c.rt_qn_load_state.restype = ctypes.c_int

        c.rt_qn_step.argtypes = [vp, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_int]
        c.rt_qn_step.restype = ctypes.c_int
        c.rt_qn_step_many.argtypes = [vp, vp, ctypes.c_size_t, ctypes.c_int]
        c.rt_qn_step_many.restype = ctypes.c_int

        c.rt_qn_run_trace.argtypes = [
            vp,
            vp,
            ctypes.c_size_t,
            ctypes.c_size_t,
            vp,
            ctypes.c_size_t,
            ctypes.POINTER(RtTraceStep),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        c.rt_qn_run_trace.restype = ctypes.c_int

        c.rt_qn_ram_ptr.argtypes = [vp]
        c.rt_qn_ram_ptr.restype = u8p
        c.rt_qn_read_domain.argtypes = [vp, ctypes.c_int, vp, ctypes.c_size_t]
        c.rt_qn_read_domain.restype = ctypes.c_int
        c.rt_qn_domain_size.argtypes = [vp, ctypes.c_int]
        c.rt_qn_domain_size.restype = ctypes.c_int
        c.rt_qn_get_regs.argtypes = [vp, u32p]
        c.rt_qn_get_regs.restype = ctypes.c_int
        c.rt_qn_get_joypad_reads.argtypes = [vp]
        c.rt_qn_get_joypad_reads.restype = ctypes.c_int
        c.rt_qn_get_bad_access.argtypes = [vp]
        c.rt_qn_get_bad_access.restype = ctypes.c_int
        c.rt_qn_get_phase_state.argtypes = [vp, vp, ctypes.c_size_t]
        c.rt_qn_get_phase_state.restype = ctypes.c_int
        c.rt_qn_metrohash128.argtypes = [vp, ctypes.c_int, u64p]
        c.rt_qn_metrohash128.restype = ctypes.c_int

        c.rt_qn_pool_create.argtypes = [vp, ctypes.c_size_t, ctypes.c_int]
        c.rt_qn_pool_create.restype = vp
        c.rt_qn_pool_destroy.argtypes = [vp]
        c.rt_qn_pool_destroy.restype = None
        c.rt_qn_pool_scale.argtypes = [vp, ctypes.c_int]
        c.rt_qn_pool_scale.restype = ctypes.c_int
        c.rt_qn_pool_clear_dedup.argtypes = [vp]
        c.rt_qn_pool_clear_dedup.restype = None

        c.rt_qn_pool_run_batch.argtypes = [
            vp,
            vp,
            ctypes.c_size_t,
            vp,
            u32p,
            u32p,
            ctypes.c_uint32,
            ctypes.POINTER(RtWatchSpec),
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_uint32,
            u8p,
            i64p,
            i64p,
            u64p,
            u32p,
            u8p,
            u32p,
            u8p,
            u64p,
        ]
        c.rt_qn_pool_run_batch.restype = ctypes.c_int


def entries_to_pad_bytes(entries: Sequence[str]) -> bytes:
    """Convert RetroTAS `|ABsSUDLR|` lines to raw 8-bit pad masks."""
    return bytes(_parse_nes_line_bits(line) for line in entries)


def _encode_watches(watches: Sequence[ProbeWatch]) -> tuple[Any, list[ProbeWatch]]:
    """Convert `ProbeWatch` sequence into C `RtWatchSpec` array."""
    kept: list[ProbeWatch] = []
    specs: list[RtWatchSpec] = []
    for w in watches:
        did = DOMAIN_NAME_TO_ID.get(w.domain)
        if did is None:
            continue
        kept.append(w)
        specs.append(
            RtWatchSpec(
                domain_id=did,
                address=int(w.address),
                width=int(w.width),
                is_signed=1 if w.signed else 0,
                pad=0,
            )
        )
    arr_type = RtWatchSpec * max(1, len(specs))
    arr = arr_type(*specs) if specs else arr_type()
    return arr, kept


class QuickerNesHandle(AbstractContextManager["QuickerNesHandle"]):
    """In-process single-core handle for libquickerNES."""

    def __init__(
        self,
        rom_bytes: bytes,
        *,
        lib_path: Path | None = None,
        flat_code_map: bool = False,
    ) -> None:
        self._lib = QuickerNesLib.get(lib_path)
        self._c = self._lib.cdll
        self._rom_bytes = rom_bytes
        self._rom_buf = (ctypes.c_uint8 * len(rom_bytes)).from_buffer_copy(rom_bytes)
        handle = self._c.rt_qn_create(self._rom_buf, len(rom_bytes))
        if not handle:
            raise QuickerNesError("rt_qn_create returned NULL (unsupported or corrupt iNES ROM)")
        self._h: int = int(handle)
        if flat_code_map:
            self.set_flat_code_map(True)

    def __enter__(self) -> QuickerNesHandle:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        if getattr(self, "_h", 0):
            self._c.rt_qn_destroy(self._h)
            self._h = 0

    def _ensure_open(self) -> int:
        if not self._h:
            raise QuickerNesError("QuickerNesHandle is closed")
        return self._h

    def set_flat_code_map(self, enabled: bool) -> None:
        h = self._ensure_open()
        rc = self._c.rt_qn_set_flat_code_map(h, 1 if enabled else 0)
        if rc != 0:
            raise QuickerNesError(f"rt_qn_set_flat_code_map failed: {rc}")

    def set_state_mask(self, block_name: str, enabled: bool) -> None:
        h = self._ensure_open()
        rc = self._c.rt_qn_set_state_mask(h, block_name.encode("ascii"), 1 if enabled else 0)
        if rc != 0:
            raise QuickerNesError(f"rt_qn_set_state_mask({block_name}) failed: {rc}")

    def state_size(self) -> int:
        h = self._ensure_open()
        return int(self._c.rt_qn_state_size(h))

    def save_state(self) -> bytes:
        h = self._ensure_open()
        sz = int(self._c.rt_qn_state_size(h))
        buf = (ctypes.c_uint8 * sz)()
        rc = self._c.rt_qn_save_state(h, buf, sz)
        if rc < 0:
            raise QuickerNesError(f"rt_qn_save_state failed: {rc}")
        return bytes(buf[:rc])

    def load_state(self, state_bytes: bytes) -> None:
        h = self._ensure_open()
        buf = (ctypes.c_uint8 * len(state_bytes)).from_buffer_copy(state_bytes)
        rc = self._c.rt_qn_load_state(h, buf, len(state_bytes))
        if rc != 0:
            raise QuickerNesError(f"rt_qn_load_state failed: {rc}")

    def step(self, pad1: int, pad2: int = 0, *, render: bool = False) -> None:
        h = self._ensure_open()
        rc = self._c.rt_qn_step(h, int(pad1) & 0xFF, int(pad2) & 0xFF, 1 if render else 0)
        if rc != 0:
            raise QuickerNesError(f"rt_qn_step failed: {rc}")

    def step_many(self, inputs: Sequence[str] | bytes, *, render: bool = False) -> int:
        h = self._ensure_open()
        raw = inputs if isinstance(inputs, (bytes, bytearray)) else entries_to_pad_bytes(inputs)
        if not raw:
            return 0
        pbuf = (ctypes.c_uint8 * len(raw)).from_buffer_copy(raw)
        rc = self._c.rt_qn_step_many(h, pbuf, len(raw), 1 if render else 0)
        if rc < 0:
            raise QuickerNesError(f"rt_qn_step_many failed: {rc}")
        return int(rc)

    def run_trace(
        self,
        entries: Sequence[str],
        *,
        trace_frames: int = 0,
        capture_ram_timeline: bool = False,
        max_steps: int = 120000,
    ) -> tuple[bytes, list[CpuStep], dict[str, int], list[bytes], int, bool]:
        """Run sequence once in-process returning final RAM, CpuSteps, regs, RAM timeline, lag frames, bad_access."""
        h = self._ensure_open()
        raw = entries_to_pad_bytes(entries)
        n = len(raw)
        pbuf = (ctypes.c_uint8 * max(1, n)).from_buffer_copy(raw) if n > 0 else (ctypes.c_uint8 * 1)()
        ram_tl_buf = (ctypes.c_uint8 * (n * 2048))() if (capture_ram_timeline and n > 0) else None
        want_trace = trace_frames > 0 and max_steps > 0
        step_buf = (RtTraceStep * max_steps)() if want_trace else None
        step_cnt = ctypes.c_size_t(0)
        rc = self._c.rt_qn_run_trace(
            h,
            pbuf,
            n,
            max(0, trace_frames),
            ram_tl_buf,
            2048 if ram_tl_buf is not None else 0,
            step_buf,
            max_steps if want_trace else 0,
            ctypes.byref(step_cnt),
        )
        if rc < 0:
            raise QuickerNesError(f"rt_qn_run_trace failed: {rc}")

        lag_frames = int(rc & 0xFFFF)
        bad_access = bool((rc >> 24) & 0xFF)
        final_ram = self.ram_bytes()
        regs = self.registers() if trace_frames >= 0 else {}
        steps: list[CpuStep] = []
        if step_buf is not None and step_cnt.value > 0:
            for idx in range(int(step_cnt.value)):
                st = step_buf[idx]
                steps.append(
                    CpuStep(
                        frame=int(st.frame),
                        pc=int(st.pc),
                        opcode=int(st.opcode),
                        a=int(st.a),
                        x=int(st.x),
                        y=int(st.y),
                        sp=int(st.sp),
                        p=int(st.p),
                    )
                )
        timeline: list[bytes] = []
        if ram_tl_buf is not None:
            raw_bytes = bytes(ram_tl_buf)
            timeline = [raw_bytes[i * 2048 : (i + 1) * 2048] for i in range(n)]
        return final_ram, steps, regs, timeline, lag_frames, bad_access

    def ram_bytes(self) -> bytes:
        h = self._ensure_open()
        ptr = self._c.rt_qn_ram_ptr(h)
        return ctypes.string_at(ptr, 2048)

    def domain_size(self, domain: str) -> int:
        h = self._ensure_open()
        did = DOMAIN_NAME_TO_ID.get(domain)
        if did is None:
            return 0
        sz = int(self._c.rt_qn_domain_size(h, did))
        return max(0, sz)

    def read_domain(self, domain: str, address: int = 0, count: int | None = None) -> bytes:
        h = self._ensure_open()
        did = DOMAIN_NAME_TO_ID.get(domain)
        if did is None:
            raise QuickerNesError(f"Unsupported domain: {domain}")
        sz = int(self._c.rt_qn_domain_size(h, did))
        if sz <= 0:
            return b""
        buf = (ctypes.c_uint8 * sz)()
        n = int(self._c.rt_qn_read_domain(h, did, buf, sz))
        if n < 0:
            raise QuickerNesError(f"rt_qn_read_domain({domain}) failed: {n}")
        full = bytes(buf[:n])
        if count is None and address == 0:
            return full
        hi = n if count is None else min(n, address + count)
        return full[max(0, address) : hi]

    def list_memory(self) -> list[MemoryDomain]:
        out: list[MemoryDomain] = []
        for name, did, writable in _DOMAIN_SPECS:
            sz = int(self._c.rt_qn_domain_size(self._ensure_open(), did))
            if sz > 0:
                out.append(MemoryDomain(name=name, size=sz, writable=writable))
        return out

    def registers(self) -> dict[str, int]:
        h = self._ensure_open()
        arr = (ctypes.c_uint32 * 6)()
        rc = self._c.rt_qn_get_regs(h, arr)
        if rc != 0:
            raise QuickerNesError(f"rt_qn_get_regs failed: {rc}")
        return {
            "A": int(arr[0]),
            "X": int(arr[1]),
            "Y": int(arr[2]),
            "SP": int(arr[3]),
            "PC": int(arr[4]),
            "P": int(arr[5]),
        }

    def joypad_reads(self) -> int:
        return int(self._c.rt_qn_get_joypad_reads(self._ensure_open()))

    def bad_access(self) -> bool:
        return int(self._c.rt_qn_get_bad_access(self._ensure_open())) != 0

    def phase_state(self) -> bytes:
        h = self._ensure_open()
        buf = (ctypes.c_uint8 * 128)()
        n = int(self._c.rt_qn_get_phase_state(h, buf, 128))
        return bytes(buf[:max(0, n)])

    def metrohash128(self, *, include_phase: bool = True) -> tuple[int, int]:
        h = self._ensure_open()
        out = (ctypes.c_uint64 * 2)()
        rc = self._c.rt_qn_metrohash128(h, 1 if include_phase else 0, out)
        if rc != 0:
            raise QuickerNesError(f"rt_qn_metrohash128 failed: {rc}")
        return int(out[0]), int(out[1])


class QuickerNesClient(AbstractContextManager["QuickerNesClient"]):
    """In-process drop-in replacement for ChimeraPipeClient backed by QuickerNesHandle."""

    def __init__(
        self,
        rom_bytes: bytes,
        base_state: bytes,
        *,
        base_frame: int = 0,
        lib_path: Path | None = None,
        flat_code_map: bool = False,
    ) -> None:
        self._rom_bytes = rom_bytes
        self._base_state = base_state
        self._base_frame = base_frame
        self._lib_path = lib_path
        self._flat_code_map = flat_code_map
        self._handle: QuickerNesHandle | None = None

    def start(self) -> None:
        if self._handle is None:
            self._handle = QuickerNesHandle(
                self._rom_bytes,
                lib_path=self._lib_path,
                flat_code_map=self._flat_code_map,
            )
            self._handle.load_state(self._base_state)

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None

    def __enter__(self) -> QuickerNesClient:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def _need_handle(self) -> QuickerNesHandle:
        if self._handle is None:
            self.start()
        assert self._handle is not None
        return self._handle

    def list_memory(self) -> list[MemoryDomain]:
        return self._need_handle().list_memory()

    def read_memory(self, domain: str, address: int, count: int = 1) -> bytes:
        return self._need_handle().read_domain(domain, address, count)

    def read_ram(self, count: int = 2048) -> bytes:
        return self._need_handle().ram_bytes()[:count]

    def registers(self) -> dict[str, int]:
        return self._need_handle().registers()

    def try_input(
        self,
        entries: list[str],
        watches: list[ProbeWatch],
        *,
        frames: int | None = None,
        each_frame: bool = False,
    ) -> dict[str, Any]:
        h = self._need_handle()
        n = len(entries) if frames is None else min(frames, len(entries))
        pads = entries_to_pad_bytes(entries[:n])
        h.load_state(self._base_state)

        each_rows: list[dict[str, Any]] = []
        lag_frames = 0

        def _read_watch(w: ProbeWatch) -> int:
            raw = h.read_domain(w.domain, w.address, w.width)
            if len(raw) < w.width:
                return 0
            return int.from_bytes(raw[: w.width], "little", signed=w.signed)

        for idx, b in enumerate(pads, start=1):
            h.step(b, 0, render=False)
            if h.joypad_reads() == 0:
                lag_frames += 1
            if each_frame:
                each_rows.append(
                    {
                        "frame": idx,
                        "values": [{"name": w.name, "value": _read_watch(w)} for w in watches],
                    }
                )
        final_vals = [{"name": w.name, "value": _read_watch(w)} for w in watches]
        h.load_state(self._base_state)
        return {
            "from_frame": 0,
            "frames_played": n,
            "lag_frames": lag_frames,
            "values": final_vals,
            "each_frame": each_rows,
            "restored": True,
        }

    def trace_cpu(
        self,
        frames: int = 1,
        max_lines: int = 5000,
        pc_filter: str | None = None,
    ) -> list[CpuStep]:
        h = self._need_handle()
        h.load_state(self._base_state)
        seq = ["|........|"] * max(0, frames)
        _, steps, _, _, _, _ = h.run_trace(seq, trace_frames=frames, max_steps=max(max_lines * 4, max_lines))
        h.load_state(self._base_state)
        if pc_filter and pc_filter.upper().startswith("PC:"):
            target_pc = int(pc_filter.split(":", 1)[1], 16)
            return [s for s in steps if s.pc == target_pc][:max_lines]
        return steps[:max_lines]


class QuickerNesWorkerPool(AbstractContextManager["QuickerNesWorkerPool"]):
    """Persistent multi-threaded native C++ worker pool matching ChimeraWorkerPool."""

    def __init__(
        self,
        rom_bytes: bytes,
        base_state: bytes,
        *,
        workers: int = 4,
        prefix: Sequence[str] | None = None,
        lib_path: Path | None = None,
        flat_code_map: bool = False,
        dedup_mode: int = 2,
    ) -> None:
        self._lib = QuickerNesLib.get(lib_path)
        self._c = self._lib.cdll
        self._rom_bytes = rom_bytes
        self._rom_buf = (ctypes.c_uint8 * len(rom_bytes)).from_buffer_copy(rom_bytes)
        self._base_state = base_state
        self._base_state_buf = (ctypes.c_uint8 * len(base_state)).from_buffer_copy(base_state)
        self._workers = max(1, min(16, workers))
        self._prefix = list(prefix or [])
        self._flat_code_map = flat_code_map
        self._dedup_mode = dedup_mode
        self._lock = threading.Lock()
        self._pool_ptr: int = int(self._c.rt_qn_pool_create(self._rom_buf, len(rom_bytes), self._workers))
        if not self._pool_ptr:
            raise QuickerNesError("rt_qn_pool_create returned NULL")
        self._borrow_client: QuickerNesClient | None = None

        self.total_trials: int = 0
        self.dedup_l1_hits: int = 0
        self.dedup_l2_hits: int = 0
        self.total_frames_emulated: int = 0

    @property
    def workers_count(self) -> int:
        return self._workers

    def __enter__(self) -> QuickerNesWorkerPool:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            if getattr(self, "_borrow_client", None) is not None:
                assert self._borrow_client is not None
                self._borrow_client.close()
                self._borrow_client = None
            if getattr(self, "_pool_ptr", 0):
                self._c.rt_qn_pool_destroy(self._pool_ptr)
                self._pool_ptr = 0

    def scale_to(self, target_workers: int) -> None:
        want = max(1, min(16, int(target_workers)))
        with self._lock:
            if not self._pool_ptr or want <= self._workers:
                return
            rc = int(self._c.rt_qn_pool_scale(self._pool_ptr, want))
            if rc < 0:
                raise QuickerNesError(f"rt_qn_pool_scale failed: {rc}")
            self._workers = want

    def clear_dedup(self) -> None:
        with self._lock:
            if self._pool_ptr:
                self._c.rt_qn_pool_clear_dedup(self._pool_ptr)

    def borrow_client(self) -> QuickerNesClient | None:
        if not self._pool_ptr:
            return None
        if self._borrow_client is None:
            self._borrow_client = QuickerNesClient(
                self._rom_bytes,
                self._base_state,
                lib_path=self._lib.path,
                flat_code_map=self._flat_code_map,
            )
            self._borrow_client.start()
        return self._borrow_client

    def release_client(self, client: QuickerNesClient) -> None:
        if client._handle is not None:
            client._handle.load_state(self._base_state)

    def run_batch_fast(
        self,
        trials: Sequence[tuple[int, Sequence[str]]],
        *,
        watches: Sequence[ProbeWatch] = (),
        each_frame: bool = False,
        need_ram: bool = False,
        need_regs: bool = False,
        dedup_mode: int | None = None,
        prefix: Sequence[str] = (),
        base_state: bytes | None = None,
    ) -> dict[str, Any]:
        """Execute trials directly in C++ threads returning RAM/watches/MetroHashes/lag/bad_access."""
        if not trials:
            return {
                "ram": [],
                "watch_final": [],
                "watch_frames": [],
                "hashes": [],
                "lag": [],
                "bad_access": [],
                "regs": [],
                "flags": [],
                "frames_total": 0,
            }
        pfx = list(prefix) if prefix else self._prefix
        pfx_len = len(pfx)
        encoded: list[bytes] = []
        offsets: list[int] = []
        lengths: list[int] = []
        cursor = 0
        max_len = 0
        for _, entries in trials:
            seq = entries_to_pad_bytes(pfx + list(entries))
            encoded.append(seq)
            offsets.append(cursor)
            lengths.append(len(seq))
            cursor += len(seq)
            if len(seq) > max_len:
                max_len = len(seq)

        flat_bytes = b"".join(encoded)
        n_trials = len(trials)
        flat_buf = (ctypes.c_uint8 * max(1, len(flat_bytes))).from_buffer_copy(flat_bytes) if flat_bytes else (ctypes.c_uint8 * 1)()
        off_buf = (ctypes.c_uint32 * n_trials)(*offsets)
        len_buf = (ctypes.c_uint32 * n_trials)(*lengths)

        w_arr, kept_watches = _encode_watches(watches)
        n_watches = len(kept_watches)

        out_ram = (ctypes.c_uint8 * (n_trials * 2048))() if need_ram else None
        out_wf = (ctypes.c_int64 * (n_trials * n_watches))() if n_watches > 0 else None
        out_wf_frames = (
            (ctypes.c_int64 * (n_trials * max(1, max_len) * n_watches))()
            if (each_frame and n_watches > 0 and max_len > 0)
            else None
        )
        out_hashes = (ctypes.c_uint64 * (n_trials * 2))()
        out_lag = (ctypes.c_uint32 * n_trials)()
        out_bad = (ctypes.c_uint8 * n_trials)()
        out_regs = (ctypes.c_uint32 * (n_trials * 6))() if need_regs else None
        out_flags = (ctypes.c_uint8 * n_trials)()
        out_tot = ctypes.c_uint64(0)

        flags = FLAG_FLAT_MAP if self._flat_code_map else 0
        eff_dedup = self._dedup_mode if dedup_mode is None else dedup_mode

        eff_state = base_state if base_state is not None else self._base_state
        state_buf = (ctypes.c_uint8 * len(eff_state)).from_buffer_copy(eff_state) if base_state is not None else self._base_state_buf
        with self._lock:
            if not self._pool_ptr:
                raise QuickerNesError("QuickerNesWorkerPool is closed")
            rc = int(
                self._c.rt_qn_pool_run_batch(
                    self._pool_ptr,
                    state_buf,
                    len(eff_state),
                    flat_buf,
                    off_buf,
                    len_buf,
                    n_trials,
                    w_arr if n_watches > 0 else None,
                    n_watches,
                    flags,
                    eff_dedup,
                    1 if each_frame else 0,
                    max_len,
                    out_ram,
                    out_wf,
                    out_wf_frames,
                    out_hashes,
                    out_lag,
                    out_bad,
                    out_regs,
                    out_flags,
                    ctypes.byref(out_tot),
                )
            )
        if rc != 0:
            raise QuickerNesError(f"rt_qn_pool_run_batch failed: {rc}")

        flags_list = [int(out_flags[i]) for i in range(n_trials)]
        l1_hits = sum(1 for f in flags_list if f & OUT_DEDUP_L1)
        l2_hits = sum(1 for f in flags_list if f & OUT_DEDUP_L2)
        self.total_trials += n_trials
        self.dedup_l1_hits += l1_hits
        self.dedup_l2_hits += l2_hits
        self.total_frames_emulated += int(out_tot.value)

        ram_list: list[bytes] = []
        if out_ram is not None:
            raw_r = bytes(out_ram)
            ram_list = [raw_r[i * 2048 : (i + 1) * 2048] for i in range(n_trials)]

        wf_list: list[dict[str, int]] = []
        if out_wf is not None:
            for ti in range(n_trials):
                base_i = ti * n_watches
                wf_list.append({kept_watches[wi].name: int(out_wf[base_i + wi]) for wi in range(n_watches)})
        else:
            wf_list = [{} for _ in range(n_trials)]

        wf_frames_list: list[list[dict[str, int]]] = []
        if out_wf_frames is not None:
            for ti in range(n_trials):
                tlen = lengths[ti]
                rows: list[dict[str, int]] = []
                for f in range(pfx_len, tlen):
                    row_base = (ti * max_len + f) * n_watches
                    rows.append({kept_watches[wi].name: int(out_wf_frames[row_base + wi]) for wi in range(n_watches)})
                wf_frames_list.append(rows)
        else:
            wf_frames_list = [[] for _ in range(n_trials)]

        hashes_list = [(int(out_hashes[i * 2]), int(out_hashes[i * 2 + 1])) for i in range(n_trials)]
        regs_list: list[dict[str, int]] = []
        if out_regs is not None:
            for ti in range(n_trials):
                b = ti * 6
                regs_list.append(
                    {
                        "A": int(out_regs[b]),
                        "X": int(out_regs[b + 1]),
                        "Y": int(out_regs[b + 2]),
                        "SP": int(out_regs[b + 3]),
                        "PC": int(out_regs[b + 4]),
                        "P": int(out_regs[b + 5]),
                    }
                )

        return {
            "ram": ram_list,
            "watch_final": wf_list,
            "watch_frames": wf_frames_list,
            "hashes": hashes_list,
            "lag": [int(out_lag[i]) for i in range(n_trials)],
            "bad_access": [bool(out_bad[i]) for i in range(n_trials)],
            "regs": regs_list,
            "flags": flags_list,
            "frames_total": int(out_tot.value),
            "pfx_len": pfx_len,
        }

    def run_batch_prefixed(
        self,
        prefix: list[str],
        trials: list[tuple[int, list[str]]],
        watches: list[ProbeWatch],
        *,
        each_frame: bool = False,
    ) -> list[TrialOutcome]:
        if not trials:
            return []
        res = self.run_batch_fast(trials, watches=watches, each_frame=each_frame, need_ram=False, prefix=prefix)
        out: list[TrialOutcome] = []
        for idx, (trial_id, entries) in enumerate(trials):
            out.append(
                TrialOutcome(
                    trial_id=trial_id,
                    inputs=list(entries),
                    frames_played=len(entries),
                    watches_final=res["watch_final"][idx],
                    watches_per_frame=res["watch_frames"][idx],
                    metadata={
                        "native": True,
                        "lag_frames": res["lag"][idx],
                        "bad_access": res["bad_access"][idx],
                        "metrohash": f"{res['hashes'][idx][0]:016x}{res['hashes'][idx][1]:016x}",
                        "dedup_flag": res["flags"][idx],
                    },
                )
            )
        return out

    def run_batch(
        self,
        trials: list[tuple[int, list[str]]],
        watches: list[ProbeWatch],
        *,
        each_frame: bool = False,
    ) -> list[TrialOutcome]:
        return self.run_batch_prefixed([], trials, watches, each_frame=each_frame)

    def run_trial(
        self,
        trial_id: int,
        entries: list[str],
        watches: list[ProbeWatch],
        *,
        frames: int | None = None,
        each_frame: bool = False,
    ) -> TrialOutcome:
        seq = entries if frames is None else entries[:frames]
        return self.run_batch([(trial_id, seq)], watches, each_frame=each_frame)[0]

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
        seq = entries if frames is None else entries[:frames]
        return self.run_batch_prefixed(prefix, [(trial_id, seq)], watches, each_frame=each_frame)[0]

    def run_watch_slices(
        self,
        entries: list[str],
        watch_slices: list[list[ProbeWatch]],
        *,
        prefix: list[str] | None = None,
        each_frame: bool = False,
    ) -> list[TrialOutcome]:
        if not watch_slices:
            return []
        merged: list[ProbeWatch] = []
        seen_names: set[str] = set()
        for sl in watch_slices:
            for w in sl:
                if w.name not in seen_names:
                    seen_names.add(w.name)
                    merged.append(w)
        single = self.run_batch_prefixed(list(prefix or []), [(0, entries)], merged, each_frame=each_frame)[0]
        outcomes: list[TrialOutcome] = []
        for idx, sl in enumerate(watch_slices):
            names = {w.name for w in sl}
            outcomes.append(
                TrialOutcome(
                    trial_id=idx,
                    inputs=list(entries),
                    frames_played=single.frames_played,
                    watches_final={k: v for k, v in single.watches_final.items() if k in names},
                    watches_per_frame=[
                        {k: v for k, v in row.items() if k in names} for row in single.watches_per_frame
                    ],
                    metadata=dict(single.metadata),
                )
            )
        return outcomes


class _NativePoolLease(AbstractContextManager["_NativePoolLease"]):
    """Lease wrapper around a cached QuickerNesWorkerPool so `with` exit keeps pool warm."""

    def __init__(self, adapter: QuickerNesAdapter, pool: QuickerNesWorkerPool, prefix: Sequence[str] = ()) -> None:
        self._adapter = adapter
        self._pool = pool
        self._prefix = list(prefix)
        self._released = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._pool, name)

    def run_batch(self, trials: list[tuple[int, list[str]]], watches: list[ProbeWatch], *, each_frame: bool = False) -> list[TrialOutcome]:
        if self._prefix:
            return self._pool.run_batch_prefixed(self._prefix, trials, watches, each_frame=each_frame)
        return self._pool.run_batch(trials, watches, each_frame=each_frame)

    def run_trial(self, trial_id: int, entries: list[str], watches: list[ProbeWatch], *, frames: int | None = None, each_frame: bool = False) -> TrialOutcome:
        if self._prefix:
            return self._pool.run_trial_prefixed(trial_id, self._prefix, entries, watches, frames=frames, each_frame=each_frame)
        return self._pool.run_trial(trial_id, entries, watches, frames=frames, each_frame=each_frame)

    def run_watch_slices(self, entries: list[str], watch_slices: list[list[ProbeWatch]], *, prefix: list[str] | None = None, each_frame: bool = False) -> list[TrialOutcome]:
        merged_pfx = self._prefix + list(prefix or [])
        return self._pool.run_watch_slices(entries, watch_slices, prefix=merged_pfx or None, each_frame=each_frame)

    def __enter__(self) -> _NativePoolLease:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        if not self._released:
            self._released = True
            self._adapter._release_pool(self._pool)


class QuickerNesAdapter:
    """High-speed native quickerNES adapter retaining chimera-run for 10/10 cold verification."""

    def __init__(
        self,
        game: Path,
        *,
        runner: Path = DEFAULT_RUNNER,
        core: Path = DEFAULT_CORE,
        lib_path: Path | None = None,
        flat_code_map: bool = False,
    ) -> None:
        self.game = game.resolve()
        self.runner = runner.resolve()
        self.core = core.resolve()
        self._lib_path = lib_path
        self._flat_code_map = flat_code_map
        self._rom_bytes = self.game.read_bytes()
        hdr, prg_rom, mapper_id = _parse_ines_rom(self._rom_bytes)
        self._ines_header = hdr
        self._prg_rom = prg_rom
        self._mapper_id = mapper_id
        self._pool_lock = threading.Lock()
        self._pools: dict[str, QuickerNesWorkerPool] = {}
        self._pool_order: list[str] = []
        self._pool_leases: dict[int, int] = {}
        self._retired_pools: dict[int, QuickerNesWorkerPool] = {}

    def close(self) -> None:
        with self._pool_lock:
            pools = list(self._pools.values()) + list(self._retired_pools.values())
            self._pools.clear()
            self._pool_order.clear()
            self._retired_pools.clear()
            self._pool_leases.clear()
        for p in pools:
            p.close()

    def _release_pool(self, pool: QuickerNesWorkerPool) -> None:
        to_close: QuickerNesWorkerPool | None = None
        pid = id(pool)
        with self._pool_lock:
            cnt = max(0, self._pool_leases.get(pid, 1) - 1)
            if cnt == 0:
                self._pool_leases.pop(pid, None)
                to_close = self._retired_pools.pop(pid, None)
            else:
                self._pool_leases[pid] = cnt
        if to_close is not None:
            to_close.close()

    def create_checkpoint(
        self,
        movie_lines: list[str],
        frame: int,
        *,
        diskless: bool = True,
    ) -> Checkpoint:
        del diskless
        work_dir = TemporaryDirectory(prefix="retrotas-qn-")
        wpath = Path(work_dir.name)
        proj = wpath / "native.chimeraProj"
        raw_rows = [line for line in movie_lines if line.startswith("|")]
        if len(raw_rows) < frame:
            width = len(raw_rows[0]) if raw_rows else 10
            pad_line = "|" + "." * (width - 2) + "|"
            raw_rows.extend([pad_line] * (frame - len(raw_rows)))
        entries = raw_rows[: max(0, frame)]
        headers = [line for line in movie_lines if not line.startswith("|")]
        input_key = "#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"
        for hline in headers:
            if hline.startswith("LogKey:"):
                input_key = hline.split("LogKey:", 1)[1].strip()
                break
        with QuickerNesHandle(self._rom_bytes, lib_path=self._lib_path, flat_code_map=self._flat_code_map) as h:
            h.step_many(entries, render=False)
            state_bytes = h.save_state()
            ram = h.ram_bytes()
            regs = h.registers()
        return Checkpoint(
            frame=frame,
            project=proj,
            state_file=None,
            ram=ram,
            prg_rom=self._prg_rom,
            registers=regs,
            input_key=input_key,
            movie_prefix=list(headers) + entries,
            work_dir=work_dir,
            ines_header=self._ines_header,
            mapper_id=self._mapper_id,
            native_state=state_bytes,
        )

    def advance_checkpoint(
        self,
        checkpoint: Checkpoint,
        entries: list[str],
        *,
        diskless: bool = True,
    ) -> Checkpoint:
        del diskless
        base_state = self._need_state(checkpoint)
        work_dir = TemporaryDirectory(prefix="retrotas-qn-adv-")
        wpath = Path(work_dir.name)
        proj = wpath / "native.chimeraProj"
        with QuickerNesHandle(self._rom_bytes, lib_path=self._lib_path, flat_code_map=self._flat_code_map) as h:
            h.load_state(base_state)
            h.step_many(entries, render=False)
            next_state = h.save_state()
            ram = h.ram_bytes()
            regs = h.registers()
        headers = [line for line in checkpoint.movie_prefix if not line.startswith("|")]
        body = [line for line in checkpoint.movie_prefix if line.startswith("|")]
        return Checkpoint(
            frame=checkpoint.frame + len(entries),
            project=proj,
            state_file=None,
            ram=ram,
            prg_rom=checkpoint.prg_rom,
            registers=regs,
            input_key=checkpoint.input_key,
            movie_prefix=headers + body + list(entries),
            work_dir=work_dir,
            ines_header=checkpoint.ines_header,
            mapper_id=checkpoint.mapper_id,
            native_state=next_state,
        )

    def _need_state(self, checkpoint: Checkpoint) -> bytes:
        if checkpoint.native_state is not None:
            return checkpoint.native_state
        body = [line for line in checkpoint.movie_prefix if line.startswith("|")]
        with QuickerNesHandle(self._rom_bytes, lib_path=self._lib_path, flat_code_map=self._flat_code_map) as h:
            h.step_many(body, render=False)
            st = h.save_state()
        checkpoint.native_state = st
        return st

    def open_client(self, checkpoint: Checkpoint, *, frames: int = 0, allow_changes: bool = True) -> QuickerNesClient:
        del frames, allow_changes
        return QuickerNesClient(
            self._rom_bytes,
            self._need_state(checkpoint),
            base_frame=checkpoint.frame,
            lib_path=self._lib_path,
            flat_code_map=self._flat_code_map,
        )

    def capture_full_ram_timeline(
        self,
        checkpoint: Checkpoint,
        entries: list[str],
        *,
        ram_size: int = 2048,
    ) -> list[bytes]:
        del ram_size
        base_state = self._need_state(checkpoint)
        with QuickerNesHandle(self._rom_bytes, lib_path=self._lib_path, flat_code_map=self._flat_code_map) as h:
            h.load_state(base_state)
            _, _, _, timeline, _, _ = h.run_trace(entries, trace_frames=-1, capture_ram_timeline=True)
            return timeline

    def inspect_sequence(
        self,
        checkpoint: Checkpoint,
        entries: list[str],
        *,
        trace_frames: int = 0,
    ) -> tuple[bytes, list[CpuStep], dict[str, int]]:
        if not entries:
            return checkpoint.ram, [], dict(checkpoint.registers)
        base_state = self._need_state(checkpoint)
        eff_trace = -1 if trace_frames < 0 else (trace_frames if trace_frames > 0 else len(entries))
        with QuickerNesHandle(self._rom_bytes, lib_path=self._lib_path, flat_code_map=self._flat_code_map) as h:
            h.load_state(base_state)
            ram, steps, regs, _, _, _ = h.run_trace(entries, trace_frames=eff_trace, capture_ram_timeline=False)
            return ram, steps, regs

    def read_domains_at(
        self,
        checkpoint: Checkpoint,
        entries: list[str] | None = None,
        *,
        domains: tuple[str, ...] = ("OAM", "RAM"),
    ) -> tuple[dict[str, bytes], dict[str, int], list[MemoryDomain]]:
        base_state = self._need_state(checkpoint)
        with QuickerNesHandle(self._rom_bytes, lib_path=self._lib_path, flat_code_map=self._flat_code_map) as h:
            h.load_state(base_state)
            if entries:
                h.step_many(entries, render=False)
            dom_list = h.list_memory()
            out = {d: h.read_domain(d) for d in domains if h.domain_size(d) > 0}
            return out, h.registers(), dom_list

    def spawn_pool(
        self,
        checkpoint: Checkpoint,
        workers: int = 4,
        *,
        expected_trials: int | None = None,
        persistent: bool = True,
    ) -> QuickerNesWorkerPool | _NativePoolLease:
        base_state = self._need_state(checkpoint)
        eff_w = 1 if (expected_trials is not None and 1 <= expected_trials <= 48) else max(1, workers)
        if not persistent:
            return QuickerNesWorkerPool(
                self._rom_bytes,
                base_state,
                workers=eff_w,
                lib_path=self._lib_path,
                flat_code_map=self._flat_code_map,
            )
        state_key = sha256(base_state).hexdigest()[:24]
        evicted: list[QuickerNesWorkerPool] = []
        with self._pool_lock:
            existing = self._pools.get(state_key)
            if existing is not None:
                if state_key in self._pool_order:
                    self._pool_order.remove(state_key)
                self._pool_order.append(state_key)
                if eff_w > existing.workers_count and (expected_trials is None or expected_trials > 48):
                    existing.scale_to(eff_w)
                self._pool_leases[id(existing)] = self._pool_leases.get(id(existing), 0) + 1
                return _NativePoolLease(self, existing)
            pool = QuickerNesWorkerPool(
                self._rom_bytes,
                base_state,
                workers=eff_w,
                lib_path=self._lib_path,
                flat_code_map=self._flat_code_map,
            )
            self._pools[state_key] = pool
            self._pool_order.append(state_key)
            while len(self._pool_order) > 4:
                old_k = self._pool_order.pop(0)
                if old_k == state_key:
                    self._pool_order.append(old_k)
                    break
                old_p = self._pools.pop(old_k, None)
                if old_p is not None:
                    if self._pool_leases.get(id(old_p), 0) > 0:
                        self._retired_pools[id(old_p)] = old_p
                    else:
                        evicted.append(old_p)
            self._pool_leases[id(pool)] = self._pool_leases.get(id(pool), 0) + 1
        for p in evicted:
            p.close()
        return _NativePoolLease(self, pool)

    def cold_replay_verify(
        self,
        full_movie_lines: list[str],
        *,
        expected_ram: bytes | None = None,
        runs: int = 10,
        trace_tail_frames: int = 0,
    ) -> ReplayVerification:
        """Always verify candidates cold from frame 0 through chimera-run reference binary."""
        from retrotas.adapters.chimera_client import ChimeraAdapter

        ref = ChimeraAdapter(self.game, runner=self.runner, core=self.core, use_native=False)
        try:
            return ref.cold_replay_verify(
                full_movie_lines,
                expected_ram=expected_ram,
                runs=runs,
                trace_tail_frames=trace_tail_frames,
            )
        finally:
            ref.close()
