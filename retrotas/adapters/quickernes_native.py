"""In-process native quickerNES ctypes wrapper (zero Waterbox/FIFO overhead)."""

from __future__ import annotations

from contextlib import AbstractContextManager
import ctypes
from dataclasses import dataclass
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
from types import TracebackType
from typing import Any, Sequence
import weakref

from retrotas.adapters.base import CpuStep, MemoryDomain, ProbeWatch, ReplayVerification, TrialOutcome
from retrotas.adapters.chimera_client import (
    DEFAULT_CORE,
    DEFAULT_RUNNER,
    Checkpoint,
    ChimeraError,
)

EXPLORE_FRAME_LAG = 1 << 0
EXPLORE_FRAME_BAD_ACCESS = 1 << 1

_BUTTON_CHARS = "ABsSUDLR"


def _build_pad_tables() -> tuple[tuple[str, ...], dict[str, int], tuple[int, ...], dict[str, str]]:
    byte_to_line: list[str] = []
    line_to_byte: dict[str, int] = {}
    socd_clean_byte: list[int] = []
    for mask in range(256):
        line = "|" + "".join(_BUTTON_CHARS[i] if (mask & (1 << i)) else "." for i in range(8)) + "|"
        byte_to_line.append(line)
        line_to_byte[line] = mask
        cleaned = mask
        if (cleaned & 0x30) == 0x30:
            cleaned &= ~0x10
        if (cleaned & 0xC0) == 0xC0:
            cleaned &= ~0x40
        socd_clean_byte.append(cleaned)
    socd_line_map = {byte_to_line[m]: byte_to_line[socd_clean_byte[m]] for m in range(256)}
    return tuple(byte_to_line), line_to_byte, tuple(socd_clean_byte), socd_line_map


PAD_BYTE_TO_LINE, _FAST_LINE_TO_BYTE, SOCD_CLEAN_PAD_TABLE, _FAST_SOCD_LINE_MAP = _build_pad_tables()


def _parse_nes_line_bits(line: str) -> int:
    hit = _FAST_LINE_TO_BYTE.get(line)
    if hit is not None:
        return hit
    if not line.startswith("|") or len(line) < 10:
        raise ValueError(f"unexpected NES input line: {line!r}")
    bits = 0
    for i in range(8):
        if line[1 + i] != ".":
            bits |= 1 << i
    return bits


def sanitize_nes_line_fast(line: str) -> str:
    """Fast O(1) SOCD sanitizer for `|ABsSUDLR|` lines matching `sanitize_socd_bits`."""
    hit = _FAST_SOCD_LINE_MAP.get(line)
    if hit is not None:
        return hit
    b = _parse_nes_line_bits(line)
    if (b & 0x30) == 0x30:
        b &= ~0x10
    if (b & 0xC0) == 0xC0:
        b &= ~0x40
    return PAD_BYTE_TO_LINE[b]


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
FLAG_MASK_ALL = FLAG_MASK_APUR | FLAG_MASK_CHRR | FLAG_MASK_NTAB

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


class RtFrameTraceStep(ctypes.Structure):
    """Matches C ABI RtFrameTraceStep struct (16 bytes)."""

    _fields_ = [
        ("frame", ctypes.c_uint32),
        ("pc", ctypes.c_uint16),
        ("raw_op", ctypes.c_uint8),
        ("raw_b1", ctypes.c_uint8),
        ("raw_b2", ctypes.c_uint8),
        ("a", ctypes.c_uint8),
        ("x", ctypes.c_uint8),
        ("y", ctypes.c_uint8),
        ("sp", ctypes.c_uint8),
        ("p_latch", ctypes.c_uint8),
        ("flags", ctypes.c_uint16),
    ]


class RtPcWatchHit(ctypes.Structure):
    """Matches C ABI RtPcWatchHit struct (2064 bytes)."""

    _fields_ = [
        ("frame", ctypes.c_uint32),
        ("pc", ctypes.c_uint16),
        ("opcode", ctypes.c_uint8),
        ("raw_b1", ctypes.c_uint8),
        ("raw_b2", ctypes.c_uint8),
        ("a", ctypes.c_uint8),
        ("x", ctypes.c_uint8),
        ("y", ctypes.c_uint8),
        ("sp", ctypes.c_uint8),
        ("p_latch", ctypes.c_uint8),
        ("pad", ctypes.c_uint16),
        ("ram_2kb", ctypes.c_uint8 * 2048),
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


class RtExploreSpec(ctypes.Structure):
    """Matches C ABI RtExploreSpec struct (56 bytes)."""

    _fields_ = [
        ("x_lo_addr", ctypes.c_int32),
        ("x_hi_addr", ctypes.c_int32),
        ("y_lo_addr", ctypes.c_int32),
        ("y_hi_addr", ctypes.c_int32),
        ("x_sub_addr", ctypes.c_int32),
        ("y_sub_addr", ctypes.c_int32),
        ("room_addrs", ctypes.c_int32 * 4),
        ("flag_addrs", ctypes.c_int32 * 4),
    ]


class RtExploreFrame(ctypes.Structure):
    """Matches C ABI RtExploreFrame struct (24 bytes)."""

    _fields_ = [
        ("world_x", ctypes.c_int32),
        ("world_y", ctypes.c_int32),
        ("room_packed", ctypes.c_uint32),
        ("ciram_sig", ctypes.c_uint32),
        ("flags_hash", ctypes.c_uint16),
        ("vis_sprites", ctypes.c_uint8),
        ("x_sub", ctypes.c_uint8),
        ("y_sub", ctypes.c_uint8),
        ("frame_flags", ctypes.c_uint8),
        ("pc", ctypes.c_uint16),
    ]


class RtExploreTrialOut(ctypes.Structure):
    """Matches C ABI RtExploreTrialOut struct (40 bytes)."""

    _fields_ = [
        ("hash_hi", ctypes.c_uint64),
        ("hash_lo", ctypes.c_uint64),
        ("max_abs_dx", ctypes.c_int32),
        ("max_abs_dy", ctypes.c_int32),
        ("max_dx_frame", ctypes.c_uint16),
        ("max_dy_frame", ctypes.c_uint16),
        ("lag_frames", ctypes.c_uint16),
        ("end_pc", ctypes.c_uint16),
        ("dedup_flags", ctypes.c_uint8),
        ("bad_access", ctypes.c_uint8),
        ("state_saved", ctypes.c_uint8),
        ("pad", ctypes.c_uint8),
    ]


@dataclass(frozen=True)
class PcWatchSnapshot:
    """Exact CPU & memory snapshot captured when a watched PC executes."""

    frame: int
    pc: int
    opcode: int
    raw_b1: int
    raw_b2: int
    a: int
    x: int
    y: int
    sp: int
    p_latch: int
    ram: bytes
    wram: bytes


@dataclass(frozen=True)
class FrameTraceStepRecord:
    """Sequential dynamic 6502 instruction step with active-bank operand bytes and $4016 poll tag."""

    frame: int
    pc: int
    raw_op: int
    raw_b1: int
    raw_b2: int
    a: int
    x: int
    y: int
    sp: int
    p_latch: int
    joypad_read_ordinal: int  # >0 when this instruction polled $4016/$4017


@dataclass(frozen=True)
class FrameTraceCapture:
    """Complete sequential dynamic trace of 1..K frames for Trace-Guided Concolic Z3."""

    init_regs: dict[str, int]
    init_ram: bytes
    init_wram: bytes
    steps: list[FrameTraceStepRecord]
    lag_frames: int
    bad_access: bool


def pc_bitmap_has(bitmap: bytes | bytearray, pc: int) -> bool:
    """Return True if 16-bit `pc` bit is set in 8,192-byte (`uint64_t[1024]`) PC bitmap."""
    if not (0 <= pc <= 0xFFFF) or len(bitmap) < 8192:
        return False
    byte_idx = pc >> 3
    bit_mask = 1 << (pc & 7)
    return (bitmap[byte_idx] & bit_mask) != 0


def pc_bitmap_to_set(bitmap: bytes | bytearray, *, min_pc: int = 0) -> set[int]:
    """Decode all visited 16-bit PCs `>= min_pc` from an 8,192-byte PC bitmap."""
    out: set[int] = set()
    if len(bitmap) < 8192:
        return out
    start_byte = max(0, min_pc >> 3)
    mv = memoryview(bitmap)
    for b_idx in range(start_byte, 8192):
        bval = mv[b_idx]
        if bval == 0:
            continue
        base_pc = b_idx << 3
        for bit in range(8):
            if bval & (1 << bit):
                pc = base_pc + bit
                if pc >= min_pc:
                    out.add(pc)
    return out


def pc_bitmap_count_novel(seen_bitmap: bytearray, candidate_bitmap: bytes, *, min_pc: int = 0x8000) -> int:
    """Count and merge newly covered PCs (`>= min_pc`) from `candidate_bitmap` into `seen_bitmap`."""
    if len(seen_bitmap) < 8192 or len(candidate_bitmap) < 8192:
        return 0
    novel = 0
    start_byte = max(0, min_pc >> 3)
    for b_idx in range(start_byte, 8192):
        cval = candidate_bitmap[b_idx]
        if cval == 0:
            continue
        diff = cval & (~seen_bitmap[b_idx] & 0xFF)
        if diff:
            novel += diff.bit_count()
            seen_bitmap[b_idx] |= cval
    return novel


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
        u16p = ctypes.POINTER(ctypes.c_uint16)
        u32p = ctypes.POINTER(ctypes.c_uint32)
        u64p = ctypes.POINTER(ctypes.c_uint64)
        i64p = ctypes.POINTER(ctypes.c_int64)

        c.rt_qn_create.argtypes = [vp, ctypes.c_size_t]
        c.rt_qn_create.restype = vp
        c.rt_qn_destroy.argtypes = [vp]
        c.rt_qn_destroy.restype = None
        c.rt_qn_last_error.argtypes = [vp]
        c.rt_qn_last_error.restype = ctypes.c_char_p
        c.rt_qn_reset.argtypes = [vp]
        c.rt_qn_reset.restype = ctypes.c_int

        c.rt_qn_set_flat_code_map.argtypes = [vp, ctypes.c_int]
        c.rt_qn_set_flat_code_map.restype = ctypes.c_int
        c.rt_qn_set_state_mask.argtypes = [vp, ctypes.c_char_p, ctypes.c_int]
        c.rt_qn_set_state_mask.restype = ctypes.c_int
        c.rt_qn_set_state_mask_flags.argtypes = [vp, ctypes.c_uint32]
        c.rt_qn_set_state_mask_flags.restype = ctypes.c_int
        c.rt_qn_get_state_mask_flags.argtypes = [vp]
        c.rt_qn_get_state_mask_flags.restype = ctypes.c_uint32
        c.rt_qn_convert_state.argtypes = [
            vp,
            vp,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_uint32,
            vp,
            ctypes.c_size_t,
        ]
        c.rt_qn_convert_state.restype = ctypes.c_int

        c.rt_qn_state_size.argtypes = [vp]
        c.rt_qn_state_size.restype = ctypes.c_size_t
        c.rt_qn_save_state.argtypes = [vp, vp, ctypes.c_size_t]
        c.rt_qn_save_state.restype = ctypes.c_int
        c.rt_qn_load_state.argtypes = [vp, vp, ctypes.c_size_t]
        c.rt_qn_load_state.restype = ctypes.c_int

        c.rt_qn_step.argtypes = [vp, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_int]
        c.rt_qn_step.restype = ctypes.c_int
        c.rt_qn_step_watches.argtypes = [
            vp,
            ctypes.c_uint8,
            ctypes.POINTER(RtWatchSpec),
            ctypes.c_uint32,
            i64p,
        ]
        c.rt_qn_step_watches.restype = ctypes.c_int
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

        c.rt_qn_run_pc_probe.argtypes = [
            vp,
            vp,
            ctypes.c_size_t,
            u64p,
            u16p,
            ctypes.c_size_t,
            ctypes.POINTER(RtPcWatchHit),
            vp,
            ctypes.c_size_t,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        c.rt_qn_run_pc_probe.restype = ctypes.c_int

        c.rt_qn_capture_frame_trace.argtypes = [
            vp,
            vp,
            ctypes.c_size_t,
            u32p,
            vp,
            vp,
            ctypes.c_size_t,
            ctypes.POINTER(RtFrameTraceStep),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        c.rt_qn_capture_frame_trace.restype = ctypes.c_int

        c.rt_qn_ram_ptr.argtypes = [vp]
        c.rt_qn_ram_ptr.restype = u8p
        c.rt_qn_peek_code.argtypes = [vp, ctypes.c_uint16, vp, ctypes.c_size_t]
        c.rt_qn_peek_code.restype = ctypes.c_int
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
        c.rt_qn_pool_set_state_mask_flags.argtypes = [vp, ctypes.c_uint32]
        c.rt_qn_pool_set_state_mask_flags.restype = ctypes.c_int
        c.rt_qn_pool_state_size.argtypes = [vp]
        c.rt_qn_pool_state_size.restype = ctypes.c_size_t
        c.rt_qn_pool_prime_base_state.argtypes = [
            vp,
            vp,
            ctypes.c_size_t,
            ctypes.c_uint32,
            vp,
            ctypes.c_size_t,
        ]
        c.rt_qn_pool_prime_base_state.restype = ctypes.c_int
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

        c.rt_qn_pool_run_explore.argtypes = [
            vp,
            vp,
            ctypes.c_uint32,
            ctypes.c_size_t,
            u32p,
            vp,
            u32p,
            u32p,
            ctypes.c_uint32,
            ctypes.POINTER(RtExploreSpec),
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.POINTER(RtExploreFrame),
            ctypes.POINTER(RtExploreTrialOut),
            u8p,
            u8p,
            u64p,
        ]
        c.rt_qn_pool_run_explore.restype = ctypes.c_int

        c.rt_qn_pool_save_states.argtypes = [
            vp,
            vp,
            ctypes.c_uint32,
            ctypes.c_size_t,
            u32p,
            vp,
            u32p,
            u32p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            u8p,
            u8p,
            u64p,
        ]
        c.rt_qn_pool_save_states.restype = ctypes.c_int


def entries_to_pad_bytes(entries: Sequence[str]) -> bytes:
    """Convert RetroTAS `|ABsSUDLR|` lines to raw 8-bit pad masks using fast O(1) lookup."""
    fast = _FAST_LINE_TO_BYTE.get
    out = bytearray(len(entries))
    for i, line in enumerate(entries):
        b = fast(line)
        out[i] = b if b is not None else _parse_nes_line_bits(line)
    return bytes(out)


def encode_watches(watches: Sequence[ProbeWatch]) -> tuple[Any, list[ProbeWatch]]:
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
        state_mask_flags: int = 0,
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
        if state_mask_flags:
            self.set_state_mask_flags(state_mask_flags)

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

    def reset(self) -> None:
        h = self._ensure_open()
        rc = int(self._c.rt_qn_reset(h))
        if rc != 0:
            raise QuickerNesError(f"rt_qn_reset failed: {rc}")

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

    def set_state_mask_flags(self, mask_flags: int) -> int:
        h = self._ensure_open()
        rc = int(self._c.rt_qn_set_state_mask_flags(h, int(mask_flags) & FLAG_MASK_ALL))
        if rc < 0:
            raise QuickerNesError(f"rt_qn_set_state_mask_flags({mask_flags}) failed: {rc}")
        return rc

    def get_state_mask_flags(self) -> int:
        h = self._ensure_open()
        return int(self._c.rt_qn_get_state_mask_flags(h))

    def convert_state(self, state_bytes: bytes, in_mask_flags: int, out_mask_flags: int) -> bytes:
        h = self._ensure_open()
        in_buf = (ctypes.c_uint8 * len(state_bytes)).from_buffer_copy(state_bytes)
        prev = self.get_state_mask_flags()
        self.set_state_mask_flags(out_mask_flags)
        out_sz = self.state_size()
        self.set_state_mask_flags(prev)
        out_buf = (ctypes.c_uint8 * max(1, out_sz))()
        rc = int(
            self._c.rt_qn_convert_state(
                h,
                in_buf,
                len(state_bytes),
                int(in_mask_flags) & FLAG_MASK_ALL,
                int(out_mask_flags) & FLAG_MASK_ALL,
                out_buf,
                out_sz,
            )
        )
        if rc < 0:
            raise QuickerNesError(f"rt_qn_convert_state failed: {rc}")
        return bytes(out_buf[:rc])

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
            raise QuickerNesError(
                f"rt_qn_load_state failed: {rc} (got {len(state_bytes)}B vs expected {self.state_size()}B)"
            )

    def step(self, pad1: int, pad2: int = 0, *, render: bool = False) -> None:
        h = self._ensure_open()
        rc = self._c.rt_qn_step(h, int(pad1) & 0xFF, int(pad2) & 0xFF, 1 if render else 0)
        if rc != 0:
            raise QuickerNesError(f"rt_qn_step failed: {rc}")

    def step_watches_raw(
        self,
        pad1: int,
        c_watches: Any,
        n_watches: int,
        out_i64_buf: Any,
    ) -> tuple[int, bool]:
        """Step 1 headless frame on live handle and populate `out_i64_buf` in C++ (`O(1)`)."""
        h = self._ensure_open()
        rc = int(
            self._c.rt_qn_step_watches(
                h,
                int(pad1) & 0xFF,
                c_watches if n_watches > 0 else None,
                n_watches,
                out_i64_buf if n_watches > 0 else None,
            )
        )
        if rc < 0:
            raise QuickerNesError(f"rt_qn_step_watches failed: {rc}")
        joy_reads = rc & 0xFFFF
        bad_acc = bool((rc >> 24) & 0xFF)
        return joy_reads, bad_acc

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

    def run_pc_probe(
        self,
        entries: Sequence[str] | bytes,
        *,
        watch_pcs: Sequence[int] = (),
        max_hits: int = 64,
    ) -> tuple[bytes, list[PcWatchSnapshot], int, bool]:
        """Collect 100% lossless 64 KB PC-visited bitmap across ALL frames + optional watched-PC snapshots."""
        h = self._ensure_open()
        raw = entries if isinstance(entries, (bytes, bytearray)) else entries_to_pad_bytes(entries)
        n = len(raw)
        pbuf = (ctypes.c_uint8 * max(1, n)).from_buffer_copy(raw) if n > 0 else (ctypes.c_uint8 * 1)()
        bmap_u64 = (ctypes.c_uint64 * 1024)()

        valid_wpcs = [int(pc) & 0xFFFF for pc in watch_pcs if 0 <= int(pc) <= 0xFFFF]
        n_wpcs = len(valid_wpcs)
        eff_max_hits = max(1, max_hits) if n_wpcs > 0 else 0
        wpc_arr = (ctypes.c_uint16 * n_wpcs)(*valid_wpcs) if n_wpcs > 0 else None
        hit_arr = (RtPcWatchHit * eff_max_hits)() if eff_max_hits > 0 else None
        wram_sz = self.domain_size("WRAM")
        hit_wram_buf = (
            (ctypes.c_uint8 * (eff_max_hits * wram_sz))()
            if (eff_max_hits > 0 and wram_sz > 0)
            else None
        )
        hit_cnt = ctypes.c_size_t(0)

        rc = int(
            self._c.rt_qn_run_pc_probe(
                h,
                pbuf,
                n,
                bmap_u64,
                wpc_arr,
                n_wpcs,
                hit_arr,
                hit_wram_buf,
                wram_sz if hit_wram_buf is not None else 0,
                eff_max_hits,
                ctypes.byref(hit_cnt),
            )
        )
        if rc < 0:
            raise QuickerNesError(f"rt_qn_run_pc_probe failed: {rc}")

        lag_frames = int(rc & 0xFFFF)
        bad_access = bool((rc >> 24) & 0xFF)
        bmap_bytes = ctypes.string_at(ctypes.addressof(bmap_u64), 8192)
        snapshots: list[PcWatchSnapshot] = []
        if hit_arr is not None and hit_cnt.value > 0:
            raw_wram = bytes(hit_wram_buf) if hit_wram_buf is not None else b""
            for idx in range(int(hit_cnt.value)):
                ht = hit_arr[idx]
                w_slice = raw_wram[idx * wram_sz : (idx + 1) * wram_sz] if wram_sz > 0 else b""
                snapshots.append(
                    PcWatchSnapshot(
                        frame=int(ht.frame),
                        pc=int(ht.pc),
                        opcode=int(ht.opcode),
                        raw_b1=int(ht.raw_b1),
                        raw_b2=int(ht.raw_b2),
                        a=int(ht.a),
                        x=int(ht.x),
                        y=int(ht.y),
                        sp=int(ht.sp),
                        p_latch=int(ht.p_latch),
                        ram=bytes(ht.ram_2kb),
                        wram=w_slice,
                    )
                )
        return bmap_bytes, snapshots, lag_frames, bad_access

    def capture_frame_trace(
        self,
        entries: Sequence[str] | bytes,
        *,
        max_steps: int = 250000,
    ) -> FrameTraceCapture:
        """Capture full sequential dynamic trace of 1..K frames with active-bank bytes and $4016 poll tags."""
        h = self._ensure_open()
        raw = entries if isinstance(entries, (bytes, bytearray)) else entries_to_pad_bytes(entries)
        n = len(raw)
        pbuf = (ctypes.c_uint8 * max(1, n)).from_buffer_copy(raw) if n > 0 else (ctypes.c_uint8 * 1)()
        init_regs_arr = (ctypes.c_uint32 * 6)()
        init_ram_buf = (ctypes.c_uint8 * 2048)()
        wram_sz = self.domain_size("WRAM")
        init_wram_buf = (ctypes.c_uint8 * wram_sz)() if wram_sz > 0 else None
        eff_max = max(1, max_steps)
        step_buf = (RtFrameTraceStep * eff_max)()
        step_cnt = ctypes.c_size_t(0)

        rc = int(
            self._c.rt_qn_capture_frame_trace(
                h,
                pbuf,
                n,
                init_regs_arr,
                init_ram_buf,
                init_wram_buf,
                wram_sz,
                step_buf,
                eff_max,
                ctypes.byref(step_cnt),
            )
        )
        if rc < 0:
            raise QuickerNesError(f"rt_qn_capture_frame_trace failed: {rc}")

        lag_frames = int(rc & 0xFFFF)
        bad_access = bool((rc >> 24) & 0xFF)
        init_regs = {
            "A": int(init_regs_arr[0]),
            "X": int(init_regs_arr[1]),
            "Y": int(init_regs_arr[2]),
            "SP": int(init_regs_arr[3]),
            "PC": int(init_regs_arr[4]),
            "P": int(init_regs_arr[5]),
        }
        steps: list[FrameTraceStepRecord] = []
        for idx in range(int(step_cnt.value)):
            st = step_buf[idx]
            steps.append(
                FrameTraceStepRecord(
                    frame=int(st.frame),
                    pc=int(st.pc),
                    raw_op=int(st.raw_op),
                    raw_b1=int(st.raw_b1),
                    raw_b2=int(st.raw_b2),
                    a=int(st.a),
                    x=int(st.x),
                    y=int(st.y),
                    sp=int(st.sp),
                    p_latch=int(st.p_latch),
                    joypad_read_ordinal=int(st.flags),
                )
            )
        return FrameTraceCapture(
            init_regs=init_regs,
            init_ram=bytes(init_ram_buf),
            init_wram=bytes(init_wram_buf) if init_wram_buf is not None else b"",
            steps=steps,
            lag_frames=lag_frames,
            bad_access=bad_access,
        )

    def peek_code(self, address: int, count: int = 1) -> bytes:
        h = self._ensure_open()
        n = max(0, int(count))
        if n == 0:
            return b""
        buf = (ctypes.c_uint8 * n)()
        rc = int(self._c.rt_qn_peek_code(h, int(address) & 0xFFFF, buf, n))
        if rc < 0:
            raise QuickerNesError(f"rt_qn_peek_code failed: {rc}")
        return bytes(buf[:rc])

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
        return bytes(buf[: max(0, n)])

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

    def rebind_base_state(self, base_state: bytes) -> None:
        self._base_state = base_state
        if self._handle is not None:
            self._handle.load_state(base_state)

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

        c_watches, kept = encode_watches(watches)
        nw = len(kept)
        out_i64 = (ctypes.c_int64 * max(1, nw))()
        each_rows: list[dict[str, Any]] = []
        lag_frames = 0

        for idx, b in enumerate(pads, start=1):
            if each_frame and nw > 0:
                jreads, _ = h.step_watches_raw(b, c_watches, nw, out_i64)
                if jreads == 0:
                    lag_frames += 1
                each_rows.append(
                    {
                        "frame": idx,
                        "values": [{"name": kept[wi].name, "value": int(out_i64[wi])} for wi in range(nw)],
                    }
                )
            else:
                h.step(b, 0, render=False)
                if h.joypad_reads() == 0:
                    lag_frames += 1
                if each_frame:
                    each_rows.append({"frame": idx, "values": []})

        def _read_watch(w: ProbeWatch) -> int:
            raw = h.read_domain(w.domain, w.address, w.width)
            if len(raw) < w.width:
                return 0
            return int.from_bytes(raw[: w.width], "little", signed=w.signed)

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
        state_mask_flags: int = 0,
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
        self._state_mask_flags = int(state_mask_flags) & FLAG_MASK_ALL
        self._lock = threading.Lock()
        self._pool_ptr: int = int(self._c.rt_qn_pool_create(self._rom_buf, len(rom_bytes), self._workers))
        if not self._pool_ptr:
            raise QuickerNesError("rt_qn_pool_create returned NULL")
        self._full_state_size = int(self._c.rt_qn_pool_state_size(self._pool_ptr))
        if self._state_mask_flags:
            self._c.rt_qn_pool_set_state_mask_flags(self._pool_ptr, self._state_mask_flags)
        self._borrow_client: QuickerNesClient | None = None

        self.total_trials: int = 0
        self.dedup_l1_hits: int = 0
        self.dedup_l2_hits: int = 0
        self.total_frames_emulated: int = 0

    @property
    def workers_count(self) -> int:
        return self._workers

    @property
    def state_mask_flags(self) -> int:
        return self._state_mask_flags

    @property
    def full_state_size(self) -> int:
        return self._full_state_size

    def state_size(self) -> int:
        with self._lock:
            if not self._pool_ptr:
                return 0
            return int(self._c.rt_qn_pool_state_size(self._pool_ptr))

    def set_state_mask_flags(self, mask_flags: int) -> int:
        bits = int(mask_flags) & FLAG_MASK_ALL
        with self._lock:
            if not self._pool_ptr:
                raise QuickerNesError("QuickerNesWorkerPool is closed")
            rc = int(self._c.rt_qn_pool_set_state_mask_flags(self._pool_ptr, bits))
            if rc < 0:
                raise QuickerNesError(f"rt_qn_pool_set_state_mask_flags failed: {rc}")
            self._state_mask_flags = bits
            return rc

    def prime_base_state(self, full_state: bytes, mask_flags: int) -> bytes:
        """Load `full_state` (`mask=0`) into every C++ worker, apply `mask_flags`, and return masked state."""
        bits = int(mask_flags) & FLAG_MASK_ALL
        if bits == 0 and len(full_state) == self._full_state_size:
            self.set_state_mask_flags(0)
            return full_state
        in_buf = (ctypes.c_uint8 * len(full_state)).from_buffer_copy(full_state)
        out_buf = (ctypes.c_uint8 * self._full_state_size)()
        with self._lock:
            if not self._pool_ptr:
                raise QuickerNesError("QuickerNesWorkerPool is closed")
            rc = int(
                self._c.rt_qn_pool_prime_base_state(
                    self._pool_ptr,
                    in_buf,
                    len(full_state),
                    bits,
                    out_buf,
                    self._full_state_size,
                )
            )
            if rc < 0:
                raise QuickerNesError(f"rt_qn_pool_prime_base_state failed: {rc}")
            self._state_mask_flags = bits
            return bytes(out_buf[:rc])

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

    def borrow_client(self, *, base_state: bytes | None = None) -> QuickerNesClient | None:
        if not self._pool_ptr:
            return None
        target_state = base_state if base_state is not None else self._base_state
        if self._borrow_client is None:
            self._borrow_client = QuickerNesClient(
                self._rom_bytes,
                target_state,
                lib_path=self._lib.path,
                flat_code_map=self._flat_code_map,
            )
            self._borrow_client.start()
        elif base_state is not None:
            self._borrow_client.rebind_base_state(base_state)
        return self._borrow_client

    def release_client(self, client: QuickerNesClient) -> None:
        if client._handle is not None:
            client._handle.load_state(client._base_state)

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
        state_mask_flags: int | None = None,
    ) -> dict[str, Any]:
        """Execute trials directly in persistent C++ threads returning RAM/watches/MetroHashes/lag/bad_access."""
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
        pfx_bytes = entries_to_pad_bytes(pfx) if pfx else b""
        encoded: list[bytes] = []
        offsets: list[int] = []
        lengths: list[int] = []
        cursor = 0
        max_len = 0
        for _, entries in trials:
            seq = pfx_bytes + entries_to_pad_bytes(entries)
            encoded.append(seq)
            offsets.append(cursor)
            lengths.append(len(seq))
            cursor += len(seq)
            if len(seq) > max_len:
                max_len = len(seq)

        flat_bytes = b"".join(encoded)
        n_trials = len(trials)
        flat_buf = (
            (ctypes.c_uint8 * max(1, len(flat_bytes))).from_buffer_copy(flat_bytes)
            if flat_bytes
            else (ctypes.c_uint8 * 1)()
        )
        off_buf = (ctypes.c_uint32 * n_trials)(*offsets)
        len_buf = (ctypes.c_uint32 * n_trials)(*lengths)

        w_arr, kept_watches = encode_watches(watches)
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

        eff_mask = (self._state_mask_flags if state_mask_flags is None else int(state_mask_flags)) & FLAG_MASK_ALL
        eff_state = base_state if base_state is not None else self._base_state

        with self._lock:
            if not self._pool_ptr:
                raise QuickerNesError("QuickerNesWorkerPool is closed")
            if eff_mask != 0 and len(eff_state) == self._full_state_size:
                in_full = (ctypes.c_uint8 * len(eff_state)).from_buffer_copy(eff_state)
                primed_buf = (ctypes.c_uint8 * self._full_state_size)()
                prc = int(
                    self._c.rt_qn_pool_prime_base_state(
                        self._pool_ptr,
                        in_full,
                        len(eff_state),
                        eff_mask,
                        primed_buf,
                        self._full_state_size,
                    )
                )
                if prc < 0:
                    raise QuickerNesError(f"rt_qn_pool_prime_base_state failed: {prc}")
                self._state_mask_flags = eff_mask
                eff_state = bytes(primed_buf[:prc])
            elif eff_mask == 0 and self._state_mask_flags != 0 and len(eff_state) == self._full_state_size:
                self._c.rt_qn_pool_set_state_mask_flags(self._pool_ptr, 0)
                self._state_mask_flags = 0

            flags = (FLAG_FLAT_MAP if self._flat_code_map else 0) | eff_mask
            eff_dedup = self._dedup_mode if dedup_mode is None else dedup_mode
            state_buf = (
                (ctypes.c_uint8 * len(eff_state)).from_buffer_copy(eff_state)
                if (base_state is not None or eff_state is not self._base_state)
                else self._base_state_buf
            )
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

    def run_explore_fast(
        self,
        base_states: Sequence[bytes],
        trials: Sequence[tuple[int, bytes]],
        spec: RtExploreSpec,
        *,
        dedup_mode: int | None = None,
        state_mask_flags: int | None = None,
        save_unique_states: bool = True,
        need_ram: bool = True,
    ) -> dict[str, Any]:
        """Run multi-cell Go-Explore wave across persistent C++ workers with per-frame OAM/CIRAM/coord sampling & parallel state save."""
        if not trials or not base_states:
            return {
                "frames": None,
                "trials": [],
                "lengths": [],
                "max_horizon": 0,
                "state_stride": 0,
                "ram_buf": b"",
                "states_buf": b"",
                "frames_total": 0,
            }
        n_base = len(base_states)
        state_stride = len(base_states[0])
        for bs in base_states:
            if len(bs) != state_stride:
                raise QuickerNesError("All base_states in run_explore_fast must share identical state_stride")

        flat_states = b"".join(base_states)
        states_in_buf = (ctypes.c_uint8 * len(flat_states)).from_buffer_copy(flat_states)

        n_trials = len(trials)
        st_indices: list[int] = []
        offsets: list[int] = []
        lengths: list[int] = []
        encoded: list[bytes] = []
        cursor = 0
        max_len = 0
        for st_idx, pad_bytes in trials:
            st_indices.append(int(st_idx))
            encoded.append(pad_bytes)
            offsets.append(cursor)
            lengths.append(len(pad_bytes))
            cursor += len(pad_bytes)
            if len(pad_bytes) > max_len:
                max_len = len(pad_bytes)

        max_horizon = max(1, max_len)
        flat_inputs = b"".join(encoded)
        in_buf = (
            (ctypes.c_uint8 * max(1, len(flat_inputs))).from_buffer_copy(flat_inputs)
            if flat_inputs
            else (ctypes.c_uint8 * 1)()
        )
        idx_buf = (ctypes.c_uint32 * n_trials)(*st_indices)
        off_buf = (ctypes.c_uint32 * n_trials)(*offsets)
        len_buf = (ctypes.c_uint32 * n_trials)(*lengths)

        out_frames = (RtExploreFrame * (n_trials * max_horizon))()
        out_trials = (RtExploreTrialOut * n_trials)()
        out_ram = (ctypes.c_uint8 * (n_trials * 2048))() if need_ram else None
        out_end_states = (ctypes.c_uint8 * (n_trials * state_stride))() if save_unique_states else None
        out_tot = ctypes.c_uint64(0)

        eff_mask = (self._state_mask_flags if state_mask_flags is None else int(state_mask_flags)) & FLAG_MASK_ALL
        eff_dedup = self._dedup_mode if dedup_mode is None else dedup_mode

        with self._lock:
            if not self._pool_ptr:
                raise QuickerNesError("QuickerNesWorkerPool is closed")
            if eff_mask != self._state_mask_flags:
                self._c.rt_qn_pool_set_state_mask_flags(self._pool_ptr, eff_mask)
                self._state_mask_flags = eff_mask
            flags = (FLAG_FLAT_MAP if self._flat_code_map else 0) | eff_mask
            rc = int(
                self._c.rt_qn_pool_run_explore(
                    self._pool_ptr,
                    states_in_buf,
                    n_base,
                    state_stride,
                    idx_buf,
                    in_buf,
                    off_buf,
                    len_buf,
                    n_trials,
                    ctypes.byref(spec),
                    flags,
                    eff_dedup,
                    max_horizon,
                    1 if save_unique_states else 0,
                    out_frames,
                    out_trials,
                    out_ram,
                    out_end_states,
                    ctypes.byref(out_tot),
                )
            )
        if rc != 0:
            raise QuickerNesError(f"rt_qn_pool_run_explore failed: {rc}")

        l1_hits = sum(1 for i in range(n_trials) if int(out_trials[i].dedup_flags) & OUT_DEDUP_L1)
        l2_hits = sum(1 for i in range(n_trials) if int(out_trials[i].dedup_flags) & OUT_DEDUP_L2)
        self.total_trials += n_trials
        self.dedup_l1_hits += l1_hits
        self.dedup_l2_hits += l2_hits
        self.total_frames_emulated += int(out_tot.value)

        return {
            "frames": out_frames,
            "trials": out_trials,
            "lengths": lengths,
            "max_horizon": max_horizon,
            "state_stride": state_stride,
            "ram_view": memoryview(out_ram).cast("B") if out_ram is not None else memoryview(b""),
            "states_view": memoryview(out_end_states).cast("B") if out_end_states is not None else memoryview(b""),
            "ram_owner": out_ram,
            "states_owner": out_end_states,
            "frames_total": int(out_tot.value),
        }

    def save_states_parallel(
        self,
        base_states: Sequence[bytes],
        requests: Sequence[tuple[int, bytes]],
        *,
        state_mask_flags: int | None = None,
    ) -> list[tuple[bytes, bytes, tuple[int, int]]]:
        """Serialize intermediate-frame savestates in parallel across C++ pool workers."""
        if not requests or not base_states:
            return []
        n_base = len(base_states)
        state_stride = len(base_states[0])
        flat_states = b"".join(base_states)
        states_in_buf = (ctypes.c_uint8 * len(flat_states)).from_buffer_copy(flat_states)

        n_reqs = len(requests)
        st_indices: list[int] = []
        offsets: list[int] = []
        lengths: list[int] = []
        encoded: list[bytes] = []
        cursor = 0
        for st_idx, pad_bytes in requests:
            st_indices.append(int(st_idx))
            encoded.append(pad_bytes)
            offsets.append(cursor)
            lengths.append(len(pad_bytes))
            cursor += len(pad_bytes)

        flat_inputs = b"".join(encoded)
        in_buf = (
            (ctypes.c_uint8 * max(1, len(flat_inputs))).from_buffer_copy(flat_inputs)
            if flat_inputs
            else (ctypes.c_uint8 * 1)()
        )
        idx_buf = (ctypes.c_uint32 * n_reqs)(*st_indices)
        off_buf = (ctypes.c_uint32 * n_reqs)(*offsets)
        len_buf = (ctypes.c_uint32 * n_reqs)(*lengths)

        out_states = (ctypes.c_uint8 * (n_reqs * state_stride))()
        out_ram = (ctypes.c_uint8 * (n_reqs * 2048))()
        out_hashes = (ctypes.c_uint64 * (n_reqs * 2))()

        eff_mask = (self._state_mask_flags if state_mask_flags is None else int(state_mask_flags)) & FLAG_MASK_ALL
        with self._lock:
            if not self._pool_ptr:
                raise QuickerNesError("QuickerNesWorkerPool is closed")
            if eff_mask != self._state_mask_flags:
                self._c.rt_qn_pool_set_state_mask_flags(self._pool_ptr, eff_mask)
                self._state_mask_flags = eff_mask
            flags = (FLAG_FLAT_MAP if self._flat_code_map else 0) | eff_mask
            rc = int(
                self._c.rt_qn_pool_save_states(
                    self._pool_ptr,
                    states_in_buf,
                    n_base,
                    state_stride,
                    idx_buf,
                    in_buf,
                    off_buf,
                    len_buf,
                    n_reqs,
                    flags,
                    out_states,
                    out_ram,
                    out_hashes,
                )
            )
        if rc != 0:
            raise QuickerNesError(f"rt_qn_pool_save_states failed: {rc}")

        st_mv = memoryview(out_states).cast("B")
        ram_mv = memoryview(out_ram).cast("B")
        results: list[tuple[bytes, bytes, tuple[int, int]]] = []
        for r in range(n_reqs):
            st_b = bytes(st_mv[r * state_stride : (r + 1) * state_stride])
            rm_b = bytes(ram_mv[r * 2048 : (r + 1) * 2048])
            mh = (int(out_hashes[r * 2]), int(out_hashes[r * 2 + 1]))
            results.append((st_b, rm_b, mh))
        return results

    def run_batch_prefixed(
        self,
        prefix: list[str],
        trials: list[tuple[int, list[str]]],
        watches: list[ProbeWatch],
        *,
        each_frame: bool = False,
        base_state: bytes | None = None,
    ) -> list[TrialOutcome]:
        if not trials:
            return []
        res = self.run_batch_fast(
            trials,
            watches=watches,
            each_frame=each_frame,
            need_ram=False,
            prefix=prefix,
            base_state=base_state,
        )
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
        base_state: bytes | None = None,
    ) -> list[TrialOutcome]:
        return self.run_batch_prefixed([], trials, watches, each_frame=each_frame, base_state=base_state)

    def run_trial(
        self,
        trial_id: int,
        entries: list[str],
        watches: list[ProbeWatch],
        *,
        frames: int | None = None,
        each_frame: bool = False,
        base_state: bytes | None = None,
    ) -> TrialOutcome:
        seq = entries if frames is None else entries[:frames]
        return self.run_batch([(trial_id, seq)], watches, each_frame=each_frame, base_state=base_state)[0]

    def run_trial_prefixed(
        self,
        trial_id: int,
        prefix: list[str],
        entries: list[str],
        watches: list[ProbeWatch],
        *,
        frames: int | None = None,
        each_frame: bool = False,
        base_state: bytes | None = None,
    ) -> TrialOutcome:
        seq = entries if frames is None else entries[:frames]
        return self.run_batch_prefixed(prefix, [(trial_id, seq)], watches, each_frame=each_frame, base_state=base_state)[0]

    def run_watch_slices(
        self,
        entries: list[str],
        watch_slices: list[list[ProbeWatch]],
        *,
        prefix: list[str] | None = None,
        each_frame: bool = False,
        base_state: bytes | None = None,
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
        single = self.run_batch_prefixed(
            list(prefix or []),
            [(0, entries)],
            merged,
            each_frame=each_frame,
            base_state=base_state,
        )[0]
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
    """Lease wrapper around the shared QuickerNesWorkerPool binding a specific `base_state`."""

    def __init__(
        self,
        adapter: QuickerNesAdapter,
        pool: QuickerNesWorkerPool,
        *,
        base_state: bytes,
        prefix: Sequence[str] = (),
    ) -> None:
        self._adapter = adapter
        self._pool = pool
        self._base_state = base_state
        self._prefix = list(prefix)
        self._released = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._pool, name)

    def borrow_client(self) -> QuickerNesClient | None:
        return self._pool.borrow_client(base_state=self._base_state)

    def release_client(self, client: QuickerNesClient) -> None:
        self._pool.release_client(client)

    def run_batch_fast(self, trials: Sequence[tuple[int, Sequence[str]]], **kwargs: Any) -> dict[str, Any]:
        if kwargs.get("base_state") is None:
            kwargs["base_state"] = self._base_state
        return self._pool.run_batch_fast(trials, **kwargs)

    def run_batch(
        self,
        trials: list[tuple[int, list[str]]],
        watches: list[ProbeWatch],
        *,
        each_frame: bool = False,
    ) -> list[TrialOutcome]:
        return self._pool.run_batch_prefixed(
            self._prefix,
            trials,
            watches,
            each_frame=each_frame,
            base_state=self._base_state,
        )

    def run_batch_prefixed(
        self,
        prefix: list[str],
        trials: list[tuple[int, list[str]]],
        watches: list[ProbeWatch],
        *,
        each_frame: bool = False,
    ) -> list[TrialOutcome]:
        return self._pool.run_batch_prefixed(
            self._prefix + list(prefix),
            trials,
            watches,
            each_frame=each_frame,
            base_state=self._base_state,
        )

    def run_trial(
        self,
        trial_id: int,
        entries: list[str],
        watches: list[ProbeWatch],
        *,
        frames: int | None = None,
        each_frame: bool = False,
    ) -> TrialOutcome:
        return self._pool.run_trial_prefixed(
            trial_id,
            self._prefix,
            entries,
            watches,
            frames=frames,
            each_frame=each_frame,
            base_state=self._base_state,
        )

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
        return self._pool.run_trial_prefixed(
            trial_id,
            self._prefix + list(prefix),
            entries,
            watches,
            frames=frames,
            each_frame=each_frame,
            base_state=self._base_state,
        )

    def run_watch_slices(
        self,
        entries: list[str],
        watch_slices: list[list[ProbeWatch]],
        *,
        prefix: list[str] | None = None,
        each_frame: bool = False,
    ) -> list[TrialOutcome]:
        merged_pfx = self._prefix + list(prefix or [])
        return self._pool.run_watch_slices(
            entries,
            watch_slices,
            prefix=merged_pfx or None,
            each_frame=each_frame,
            base_state=self._base_state,
        )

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


def _close_native_resources(state: dict[str, Any]) -> None:
    pool = state.pop("pool", None)
    if pool is not None:
        try:
            pool.close()
        except Exception:
            pass
    handle = state.pop("handle", None)
    if handle is not None:
        try:
            handle.close()
        except Exception:
            pass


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

        self._handle_lock = threading.Lock()
        self._pool_lock = threading.Lock()
        self._res_state: dict[str, Any] = {"handle": None, "pool": None}
        self._poweron_state: bytes | None = None
        self._active_leases: int = 0
        self._closed = False
        self._finalizer = weakref.finalize(self, _close_native_resources, self._res_state)

    def _ensure_shared_handle_locked(self) -> tuple[QuickerNesHandle, bytes]:
        if self._closed:
            raise QuickerNesError("QuickerNesAdapter is closed")
        h: QuickerNesHandle | None = self._res_state.get("handle")
        if h is None:
            h = QuickerNesHandle(
                self._rom_bytes,
                lib_path=self._lib_path,
                flat_code_map=self._flat_code_map,
            )
            self._poweron_state = h.save_state()
            self._res_state["handle"] = h
        assert self._poweron_state is not None
        if h.get_state_mask_flags() != 0:
            h.set_state_mask_flags(0)
        return h, self._poweron_state

    def close(self) -> None:
        with self._pool_lock:
            self._closed = True
            pool: QuickerNesWorkerPool | None = self._res_state.pop("pool", None)
        with self._handle_lock:
            handle: QuickerNesHandle | None = self._res_state.pop("handle", None)
        if pool is not None:
            pool.close()
        if handle is not None:
            handle.close()

    def _release_pool(self, pool: QuickerNesWorkerPool) -> None:
        del pool
        with self._pool_lock:
            self._active_leases = max(0, self._active_leases - 1)

    def create_checkpoint(
        self,
        movie_lines: list[str],
        frame: int,
        *,
        diskless: bool = True,
    ) -> Checkpoint:
        work_dir: TemporaryDirectory[str] | None = None if diskless else TemporaryDirectory(prefix="retrotas-qn-")
        proj = (
            self.game.parent / f".diskless_{self.game.stem}_f{frame}.chimeraProj"
            if work_dir is None
            else Path(work_dir.name) / "native.chimeraProj"
        )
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
        with self._handle_lock:
            h, pwr_state = self._ensure_shared_handle_locked()
            h.reset()
            h.load_state(pwr_state)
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
        base_state = self._need_state(checkpoint)
        next_frame = checkpoint.frame + len(entries)
        work_dir: TemporaryDirectory[str] | None = None if diskless else TemporaryDirectory(prefix="retrotas-qn-adv-")
        proj = (
            self.game.parent / f".diskless_{self.game.stem}_f{next_frame}.chimeraProj"
            if work_dir is None
            else Path(work_dir.name) / "native.chimeraProj"
        )
        with self._handle_lock:
            h, _ = self._ensure_shared_handle_locked()
            h.load_state(base_state)
            h.step_many(entries, render=False)
            next_state = h.save_state()
            ram = h.ram_bytes()
            regs = h.registers()
        headers = [line for line in checkpoint.movie_prefix if not line.startswith("|")]
        body = [line for line in checkpoint.movie_prefix if line.startswith("|")]
        return Checkpoint(
            frame=next_frame,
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
        with self._handle_lock:
            h, pwr_state = self._ensure_shared_handle_locked()
            h.reset()
            h.load_state(pwr_state)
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
        with self._handle_lock:
            h, _ = self._ensure_shared_handle_locked()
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
        with self._handle_lock:
            h, _ = self._ensure_shared_handle_locked()
            h.load_state(base_state)
            ram, steps, regs, _, _, _ = h.run_trace(entries, trace_frames=eff_trace, capture_ram_timeline=False)
            return ram, steps, regs

    def run_pc_probe(
        self,
        checkpoint: Checkpoint,
        entries: Sequence[str],
        *,
        watch_pcs: Sequence[int] = (),
        max_hits: int = 64,
    ) -> tuple[bytes, list[PcWatchSnapshot], int, bool]:
        """Run `entries` from `checkpoint` collecting a 100% lossless 64 KB PC bitmap and watch snapshots."""
        base_state = self._need_state(checkpoint)
        with self._handle_lock:
            h, _ = self._ensure_shared_handle_locked()
            h.load_state(base_state)
            return h.run_pc_probe(entries, watch_pcs=watch_pcs, max_hits=max_hits)

    def capture_frame_trace(
        self,
        checkpoint: Checkpoint,
        entries: Sequence[str],
        *,
        max_steps: int = 250000,
    ) -> FrameTraceCapture:
        """Capture full sequential dynamic trace of `entries` from `checkpoint` for Concolic Z3 v2."""
        base_state = self._need_state(checkpoint)
        with self._handle_lock:
            h, _ = self._ensure_shared_handle_locked()
            h.load_state(base_state)
            return h.capture_frame_trace(entries, max_steps=max_steps)

    def read_domains_at(
        self,
        checkpoint: Checkpoint,
        entries: list[str] | None = None,
        *,
        domains: tuple[str, ...] = ("OAM", "RAM"),
    ) -> tuple[dict[str, bytes], dict[str, int], list[MemoryDomain]]:
        base_state = self._need_state(checkpoint)
        with self._handle_lock:
            h, _ = self._ensure_shared_handle_locked()
            h.load_state(base_state)
            if entries:
                h.step_many(entries, render=False)
            dom_list = h.list_memory()
            out = {d: h.read_domain(d) for d in domains if h.domain_size(d) > 0}
            return out, h.registers(), dom_list

    def get_shared_pool(
        self,
        base_state: bytes,
        workers: int = 4,
        *,
        expected_trials: int | None = None,
    ) -> QuickerNesWorkerPool:
        eff_w = 1 if (expected_trials is not None and 1 <= expected_trials <= 48) else max(1, workers)
        with self._pool_lock:
            if self._closed:
                raise QuickerNesError("QuickerNesAdapter is closed")
            pool: QuickerNesWorkerPool | None = self._res_state.get("pool")
            if pool is None:
                pool = QuickerNesWorkerPool(
                    self._rom_bytes,
                    base_state,
                    workers=eff_w,
                    lib_path=self._lib_path,
                    flat_code_map=self._flat_code_map,
                )
                self._res_state["pool"] = pool
            elif eff_w > pool.workers_count and (expected_trials is None or expected_trials > 48):
                pool.scale_to(eff_w)
            return pool

    def acquire_shared_lease(
        self,
        checkpoint: Checkpoint,
        workers: int = 4,
        *,
        expected_trials: int | None = None,
    ) -> tuple[QuickerNesWorkerPool, _NativePoolLease]:
        base_state = self._need_state(checkpoint)
        pool = self.get_shared_pool(base_state, workers=workers, expected_trials=expected_trials)
        with self._pool_lock:
            self._active_leases += 1
        return pool, _NativePoolLease(self, pool, base_state=base_state)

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
        _, lease = self.acquire_shared_lease(checkpoint, workers=workers, expected_trials=expected_trials)
        return lease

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
