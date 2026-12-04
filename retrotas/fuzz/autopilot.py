"""Stage 3 AutoPILOT + AutoResearch MVP: closed-loop NES controller over RAM/OAM/CIRAM and segmented keep/discard WR search."""

from __future__ import annotations

import ast
from collections.abc import Callable
import ctypes
from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
import math
from pathlib import Path
import random
import struct
from typing import Any, Sequence

from retrotas.adapters.base import ProbeWatch
from retrotas.adapters.chimera_client import (
    Checkpoint,
    ChimeraAdapter,
    ChimeraPipeClient,
    decode_oam,
    normalize_nes_watch,
    read_nes_address_safe,
)
from retrotas.adapters.fm2 import load_nes_movie_lines, nes_entries_to_fm2
from retrotas.adapters.quickernes_native import (
    QuickerNesClient,
    QuickerNesHandle,
    _parse_nes_line_bits,
    encode_watches,
)
from retrotas.analysis.game_memory import GameMemory
from retrotas.analysis.ram_tracker import NesRamMap, auto_discover_nes_ram
from retrotas.fuzz.mutators import (
    NES_BUTTON_CHARS,
    has_socd_conflict,
    make_nes_line,
    parse_nes_line,
    sanitize_socd_bits,
)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CACHE_DIR = ROOT / ".build/retrotas_cache"

_FORBIDDEN_BUILTIN_CALLS = frozenset(
    {
        "__import__",
        "breakpoint",
        "compile",
        "delattr",
        "dir",
        "eval",
        "exec",
        "exit",
        "getattr",
        "globals",
        "input",
        "locals",
        "open",
        "quit",
        "setattr",
        "vars",
    }
)

_SAFE_BUILTINS: dict[str, Any] = {
    "abs": abs,
    "all": all,
    "any": any,
    "bin": bin,
    "bool": bool,
    "bytes": bytes,
    "bytearray": bytearray,
    "dict": dict,
    "enumerate": enumerate,
    "filter": filter,
    "float": float,
    "hex": hex,
    "int": int,
    "isinstance": isinstance,
    "len": len,
    "list": list,
    "map": map,
    "max": max,
    "min": min,
    "pow": pow,
    "range": range,
    "reversed": reversed,
    "round": round,
    "set": set,
    "slice": slice,
    "sorted": sorted,
    "str": str,
    "sum": sum,
    "tuple": tuple,
    "zip": zip,
    "Exception": Exception,
    "RuntimeError": RuntimeError,
    "StopIteration": StopIteration,
    "ValueError": ValueError,
}

_BUTTON_TOKEN_BITS: dict[str, int] = {
    "A": 0x01,
    "B": 0x02,
    "SELECT": 0x04,
    "SEL": 0x04,
    "S_SEL": 0x04,
    "START": 0x08,
    "ST": 0x08,
    "T": 0x08,
    "UP": 0x10,
    "U": 0x10,
    "DOWN": 0x20,
    "D": 0x20,
    "LEFT": 0x40,
    "L": 0x40,
    "RIGHT": 0x80,
    "R": 0x80,
}


class _ControllerAstValidator(ast.NodeVisitor):
    """Ensure agent controller scripts are pure deterministic Python without imports or I/O."""

    def visit_Import(self, node: ast.Import) -> None:
        raise ValueError("imports are not allowed inside AutoPILOT controller scripts")

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        raise ValueError("imports are not allowed inside AutoPILOT controller scripts")

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if node.attr.startswith("__"):
            raise ValueError(f"dunder attribute access not allowed: {node.attr}")
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if node.id.startswith("__") or node.id in _FORBIDDEN_BUILTIN_CALLS:
            raise ValueError(f"restricted symbol not allowed: {node.id}")
        self.generic_visit(node)


class _WakeSignal(Exception):
    """Internal control-flow signal raised cleanly when a wake event fires mid-run."""

    def __init__(self, reason: str, details: dict[str, Any]) -> None:
        super().__init__(reason)
        self.reason = reason
        self.details = details


def _parse_buttons_spec(
    buttons: int | str | list[str] | tuple[str, ...],
    *,
    allowed_buttons: int = 0xFF,
    allow_socd: bool = False,
) -> tuple[str, bool]:
    """Normalize flexible button specifications into a legal Chimera input line + `socd_conflict` flag."""
    if isinstance(buttons, int):
        bits = buttons & 0xFF
    elif isinstance(buttons, str):
        raw = buttons.strip()
        if raw.startswith("|") and len(raw) >= 10:
            bits = parse_nes_line(raw)
        elif not raw or raw.lower() in ("none", "idle", "wait", "."):
            bits = 0
        else:
            bits = 0
            tokens = [tok.strip() for tok in raw.replace(",", "+").replace("|", "+").split("+") if tok.strip()]
            for tok in tokens:
                up = tok.upper()
                if up in _BUTTON_TOKEN_BITS:
                    bits |= _BUTTON_TOKEN_BITS[up]
                elif tok in NES_BUTTON_CHARS:
                    bits |= 1 << NES_BUTTON_CHARS.index(tok)
                else:
                    # Handle compact strings like "AB" or "BR" or "sR"
                    for ch in tok:
                        if ch in NES_BUTTON_CHARS:
                            bits |= 1 << NES_BUTTON_CHARS.index(ch)
                        else:
                            raise ValueError(f"unrecognized NES button token {tok!r}")
    else:
        bits = 0
        for item in buttons:
            sub_line, _ = _parse_buttons_spec(str(item), allowed_buttons=0xFF, allow_socd=True)
            bits |= parse_nes_line(sub_line)

    bits &= allowed_buttons
    had_socd = (bits & 0xC0) == 0xC0 or (bits & 0x30) == 0x30
    if not allow_socd:
        bits = sanitize_socd_bits(bits)
    return make_nes_line(bits), had_socd


def _compile_controller_code(code: str) -> Callable[[Any], Any]:
    """Compile and validate an agent Python controller defining `run(api)` or `policy(obs)` / `step(obs)`."""
    tree = ast.parse(code, mode="exec")
    _ControllerAstValidator().visit(tree)
    code_obj = compile(tree, "<autopilot_controller>", "exec")
    env: dict[str, Any] = {"__builtins__": _SAFE_BUILTINS, "math": math}
    exec(code_obj, env, env)

    if callable(env.get("run")):
        return env["run"]  # type: ignore[no-any-return]
    policy_cand = env.get("policy") or env.get("step")
    if callable(policy_cand):
        policy_fn: Callable[[dict[str, Any]], Any] = policy_cand

        def _wrapped_policy(api: ControllerApi) -> None:
            while not api.done:
                obs = api.observe()
                act = policy_fn(obs)
                if isinstance(act, dict):
                    if act.get("handoff"):
                        api.request_handoff(str(act["handoff"]))
                        return
                    btns = act.get("buttons", 0)
                    n_frames = max(1, int(act.get("frames", 1)))
                elif isinstance(act, tuple) and len(act) == 2:
                    btns, n_frames = act[0], max(1, int(act[1]))
                else:
                    btns, n_frames = act, 1
                wake = api.act(btns, frames=n_frames)
                if wake is not None:
                    return

        return _wrapped_policy
    raise ValueError("controller script must define callable `run(api)` or `policy(obs)` / `step(obs)`")


@dataclass
class ControllerConfig:
    max_frames: int = 1200
    reanchor_every: int = 96
    stagnation_frames: int = 60
    allow_socd: bool = False
    allowed_buttons: int = 0xFF
    goal_ram_addr: int | None = None
    goal_ram_val: int = 1
    goal_rooms: tuple[tuple[int, ...], ...] = ()
    room_addrs: tuple[int, ...] = ()
    progress_addrs: tuple[int, ...] = ()
    reset_ram_addrs: tuple[int, ...] = ()
    watch_addrs: tuple[int, ...] = ()
    detect_scene_change: bool = True
    scene_ciram_threshold: int = 5
    scene_palram_threshold: int = 2
    scene_stabilize_frames: int = 1
    export_fm2_path: Path | None = None


@dataclass
class ControllerRunResult:
    wake_reason: str  # "goal" | "scene_change" | "stagnation" | "reset" | "handoff" | "max_frames" | "script_done"
    wake_frame: int
    abs_frame: int
    wake_details: dict[str, Any]
    chimera_entries: list[str]
    full_movie_lines: list[str]
    fm2_text: str
    fm2_path: str | None
    socd_used: bool
    final_observation: dict[str, Any]
    events: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # Keep serialized payload JSON-friendly and concise on large RAM blobs
        obs = d.get("final_observation", {})
        if isinstance(obs, dict) and isinstance(obs.get("ram"), (bytes, bytearray)):
            obs["ram_hex_sample"] = bytes(obs.pop("ram")[:64]).hex()
        if isinstance(obs, dict) and isinstance(obs.get("wram"), (bytes, bytearray)):
            obs.pop("wram", None)
        if isinstance(obs, dict) and isinstance(obs.get("oam_raw"), (bytes, bytearray)):
            obs.pop("oam_raw", None)
        if isinstance(obs, dict) and isinstance(obs.get("ciram_raw"), (bytes, bytearray)):
            obs.pop("ciram_raw", None)
        return d


def _try_input_all_watches(
    client: Any,
    entries: list[str],
    watches: list[ProbeWatch],
    *,
    each_frame: bool = True,
) -> tuple[list[dict[str, int]], dict[str, int], Any]:
    """Execute `entries` over `client`, automatically splitting >32 watches into chunks."""
    if not watches:
        res = client.try_input(entries, [], frames=len(entries), each_frame=each_frame)
        return [{} for _ in res.get("each_frame", [])], {}, res.get("core_stopped")

    chunks = [watches[i : i + 32] for i in range(0, len(watches), 32)]
    rows: list[dict[str, int]] = []
    final: dict[str, int] = {}
    core_stopped: Any = None
    for idx, wchunk in enumerate(chunks):
        res = client.try_input(entries, wchunk, frames=len(entries), each_frame=each_frame)
        if idx == 0:
            core_stopped = res.get("core_stopped")
            rows = [{it["name"]: int(it["value"]) for it in r.get("values", []) if "value" in it} for r in res.get("each_frame", [])]
        else:
            for r_idx, r in enumerate(res.get("each_frame", [])):
                if r_idx < len(rows):
                    for it in r.get("values", []):
                        if "value" in it:
                            rows[r_idx][it["name"]] = int(it["value"])
        for it in res.get("values", []):
            if "value" in it:
                final[it["name"]] = int(it["value"])
    return rows, final, core_stopped


def _read_u32_domain_snapshot(client: Any, domain: str, size: int, entries: list[str]) -> bytes:
    """Snapshot an entire memory domain at the end of `entries` using fast 32x u32 try_input slices."""
    if size <= 0:
        return b""
    if not entries:
        return bytes(client.read_memory(domain, 0, size))
    buf = bytearray(size)
    for base in range(0, size, 128):
        ws = [
            ProbeWatch(name=f"d{a}", domain=domain, address=a, width=4, signed=False)
            for a in range(base, min(size, base + 128), 4)
        ]
        res = client.try_input(entries, ws, frames=len(entries), each_frame=False)
        for it in res.get("values", []):
            if "value" in it:
                a = int(it["name"][1:])
                packed = struct.pack("<I", int(it["value"]) & 0xFFFFFFFF)
                end = min(size, a + 4)
                buf[a:end] = packed[: end - a]
    return bytes(buf)


class ControllerApi:
    """Agent-facing closed-loop API (`observe`, `act`, `ram`, `oam_sprites`, `request_handoff`)."""

    def __init__(
        self,
        adapter: ChimeraAdapter,
        root_ckpt: Checkpoint,
        cfg: ControllerConfig,
    ) -> None:
        self._adapter = adapter
        self._root_ckpt = root_ckpt
        self._cfg = cfg
        self._cur_ckpt = root_ckpt
        self._owns_cur_ckpt = False
        self._client = adapter.open_client(root_ckpt, frames=0, allow_changes=True)
        self._client.start()

        self._dom_sizes = {d.name: d.size for d in self._client.list_memory()}
        self._wram_size = self._dom_sizes.get("WRAM", 0)

        self._watches, self._meta = self._build_watches()
        self._live_handle: QuickerNesHandle | None = (
            self._client._need_handle() if isinstance(self._client, QuickerNesClient) else None
        )
        self._c_watches, self._kept_watches = encode_watches(self._watches)
        self._n_kept_watches = len(self._kept_watches)
        self._watch_i64_buf = (ctypes.c_int64 * max(1, self._n_kept_watches))()
        self._local_entries: list[str] = []
        self._committed_entries: list[str] = []
        self._snapshot_key: tuple[int, int] | None = None
        self._snapshot_cache: tuple[bytes, bytes, bytes, bytes] | None = None

        self.done = False
        self.socd_used = False
        self.wake_reason = "script_done"
        self.wake_details: dict[str, Any] = {}
        self.events: list[dict[str, Any]] = []

        # Frame-0 baseline watch state for scene/stagnation/reset monitors
        self._init_row = self._read_frame0_watches()
        self._prev_row = dict(self._init_row)
        self._last_sig = self._stagnation_signature(self._init_row)
        self._stagnant_run = 0
        self._prog_ever_changed = False
        self._oam_ever_visible = self._is_oam0_visible(self._init_row)
        self._oam_missing_streak = 0 if self._oam_ever_visible else 1
        self._pending_scene: tuple[int, dict[str, Any], int] | None = None
        self._pending_quiet_run = 0
        self._last_watch_row = dict(self._init_row)

    def _build_watches(self) -> tuple[list[ProbeWatch], dict[str, Any]]:
        ws: list[ProbeWatch] = []
        used_names: set[str] = set()

        def _add_addr(name: str, addr: int) -> str | None:
            w = normalize_nes_watch(addr, name=name, wram_size=max(self._wram_size, 8192))
            if w is None or (w.domain == "WRAM" and self._wram_size <= 0):
                return None
            ws.append(w)
            used_names.add(w.name)
            return w.name

        goal_name = _add_addr("goal", self._cfg.goal_ram_addr) if self._cfg.goal_ram_addr is not None else None
        room_names = [n for i, a in enumerate(self._cfg.room_addrs[:4]) if (n := _add_addr(f"rm_{i}", a)) is not None]
        prog_names = [n for i, a in enumerate(self._cfg.progress_addrs[:4]) if (n := _add_addr(f"pr_{i}", a)) is not None]
        rst_names = [n for i, a in enumerate(self._cfg.reset_ram_addrs[:3]) if (n := _add_addr(f"rs_{i}", a)) is not None]
        usr_names: list[tuple[int, str]] = []
        for a in self._cfg.watch_addrs[:6]:
            uname = _add_addr(f"u_{a:04x}", a)
            if uname is not None:
                usr_names.append((a, uname))

        # Pack OAM slots 0..1 (4 bytes each = 2 watches) + PALRAM (2 watches) + 12 strided CIRAM u32 watches
        oam_names = ["oam0", "oam1"]
        ws.append(ProbeWatch("oam0", "OAM", 0, 4, signed=False))
        ws.append(ProbeWatch("oam1", "OAM", 4, 4, signed=False))

        pal_names: list[str] = []
        pal_sz = self._dom_sizes.get("PALRAM", 0)
        if pal_sz >= 24:
            for idx, off in enumerate((0, 4, 16, 20)):
                pn = f"pal{idx}"
                ws.append(ProbeWatch(pn, "PALRAM", off, 4, signed=False))
                pal_names.append(pn)

        ciram_names: list[str] = []
        ciram_sz = self._dom_sizes.get("CIRAM (nametables)", 0)
        if ciram_sz >= 1024:
            # Keep total watch count <= 32 when possible by fitting CIRAM watches into remaining slots
            rem = max(6, 32 - len(ws))
            stride = max(64, ((min(ciram_sz, 2048) // rem) // 4) * 4)
            for idx, off in enumerate(range(0, min(ciram_sz, 2048), stride)):
                if len(ciram_names) >= rem:
                    break
                cname = f"c_{idx}"
                ws.append(ProbeWatch(cname, "CIRAM (nametables)", off, 4, signed=False))
                ciram_names.append(cname)

        return ws, {
            "goal": goal_name,
            "rooms": room_names,
            "progs": prog_names,
            "resets": rst_names,
            "users": usr_names,
            "oam": oam_names,
            "pal": pal_names,
            "ciram": ciram_names,
        }

    def _read_frame0_watches(self) -> dict[str, int]:
        out: dict[str, int] = {}
        # Read domain snapshots once at frame 0 to avoid extra RPC per watch
        ram0 = self._cur_ckpt.ram
        wram0 = self._client.read_memory("WRAM", 0, self._wram_size) if self._wram_size > 0 else b""
        oam0 = self._client.read_memory("OAM", 0, min(256, self._dom_sizes.get("OAM", 256)))
        pal0 = self._client.read_memory("PALRAM", 0, min(32, self._dom_sizes.get("PALRAM", 0)))
        ciram0 = self._client.read_memory("CIRAM (nametables)", 0, min(2048, self._dom_sizes.get("CIRAM (nametables)", 0)))
        dom_bufs = {"RAM": ram0, "WRAM": wram0, "OAM": oam0, "PALRAM": pal0, "CIRAM (nametables)": ciram0}
        for w in self._watches:
            buf = dom_bufs.get(w.domain, b"")
            if w.address + w.width <= len(buf):
                if w.width == 1:
                    val = buf[w.address]
                elif w.width == 2:
                    val = int.from_bytes(buf[w.address : w.address + 2], "little", signed=w.signed)
                else:
                    val = int.from_bytes(buf[w.address : w.address + 4], "little", signed=w.signed)
                out[w.name] = val
        return out

    def close(self) -> None:
        try:
            self._client.close()
        finally:
            if self._owns_cur_ckpt:
                self._cur_ckpt.close()
                self._owns_cur_ckpt = False

    @property
    def frame(self) -> int:
        return len(self._committed_entries) + len(self._local_entries)

    @property
    def abs_frame(self) -> int:
        return self._root_ckpt.frame + self.frame

    def _progress_signature(self, row: dict[str, int]) -> tuple[int, ...]:
        rooms = tuple(row.get(n, 0) for n in self._meta["rooms"])
        progs = tuple(row.get(n, 0) for n in self._meta["progs"])
        if progs:
            return rooms + progs + (row.get("oam0", 0), row.get("oam1", 0))
        return rooms + (row.get("oam0", 0), row.get("oam1", 0))

    def _stagnation_signature(self, row: dict[str, int]) -> tuple[int, ...]:
        rooms = tuple(row.get(n, 0) for n in self._meta["rooms"])
        progs = tuple(row.get(n, 0) for n in self._meta["progs"])
        if progs:
            # Ignore noisy enemy/HUD OAM slots when explicit X/Y progress watches exist
            return rooms + progs
        return rooms + (row.get("oam0", 0), row.get("oam1", 0))

    @staticmethod
    def _is_oam0_visible(row: dict[str, int]) -> bool:
        word = row.get("oam0", 0)
        y_byte = word & 0xFF
        x_byte = (word >> 24) & 0xFF
        return word != 0 and y_byte < 0xEF and x_byte > 0

    def _reanchor(self) -> None:
        if not self._local_entries:
            return
        self._client.close()
        next_ckpt = self._adapter.advance_checkpoint(self._cur_ckpt, self._local_entries, diskless=True)
        if self._owns_cur_ckpt:
            self._cur_ckpt.close()
        self._cur_ckpt = next_ckpt
        self._owns_cur_ckpt = True
        self._committed_entries.extend(self._local_entries)
        self._local_entries.clear()
        self._snapshot_key = None
        self._snapshot_cache = None
        self._client = self._adapter.open_client(self._cur_ckpt, frames=0, allow_changes=True)
        self._client.start()

    def _ensure_snapshot(self, include_ciram: bool = False) -> tuple[bytes, bytes, bytes, bytes]:
        key = (len(self._committed_entries), len(self._local_entries))
        if self._snapshot_key == key and self._snapshot_cache is not None:
            ram, wram, oam, ciram = self._snapshot_cache
            if (not include_ciram) or len(ciram) > 0:
                return self._snapshot_cache
        ciram_sz = self._dom_sizes.get("CIRAM (nametables)", 0)
        if self._live_handle is not None:
            ram = self._live_handle.ram_bytes()
            wram = self._live_handle.read_domain("WRAM", 0, self._wram_size) if self._wram_size > 0 else b""
            oam = self._live_handle.read_domain("OAM", 0, 256)
            ciram = (
                self._live_handle.read_domain("CIRAM (nametables)", 0, ciram_sz)
                if (include_ciram and ciram_sz > 0)
                else b""
            )
            self._snapshot_key = key
            self._snapshot_cache = (ram, wram, oam, ciram)
            return self._snapshot_cache
        if not self._local_entries:
            ram = self._cur_ckpt.ram
        else:
            ram = _read_u32_domain_snapshot(self._client, "RAM", 2048, self._local_entries)
        wram = _read_u32_domain_snapshot(self._client, "WRAM", self._wram_size, self._local_entries) if self._wram_size > 0 else b""
        oam = _read_u32_domain_snapshot(self._client, "OAM", 256, self._local_entries)
        ciram = _read_u32_domain_snapshot(self._client, "CIRAM (nametables)", ciram_sz, self._local_entries) if (include_ciram and ciram_sz > 0) else b""
        self._snapshot_key = key
        self._snapshot_cache = (ram, wram, oam, ciram)
        return self._snapshot_cache

    def ram(self, address: int) -> int:
        ram_b, wram_b, _, _ = self._ensure_snapshot(include_ciram=False)
        val = read_nes_address_safe(ram_b, address, wram=wram_b)
        return 0 if val is None else val

    def ram16(self, lo_addr: int, hi_addr: int | None = None) -> int:
        hi = (lo_addr + 1) if hi_addr is None else hi_addr
        return (self.ram(hi) << 8) | self.ram(lo_addr)

    def oam_sprites(self) -> list[dict[str, Any]]:
        _, _, oam_b, _ = self._ensure_snapshot(include_ciram=False)
        return decode_oam(oam_b, only_visible=True)

    def observe(self, *, include_ram: bool = True, include_oam: bool = True, include_ciram: bool = False) -> dict[str, Any]:
        """Inspect live RAM, OAM, watched registers/rooms, and CIRAM/PALRAM telemetry at current frame."""
        ram_b = b""
        wram_b = b""
        oam_list: list[dict[str, Any]] = []
        oam_raw = b""
        ciram_raw = b""
        if include_ram or include_oam or include_ciram:
            ram_b, wram_b, oam_raw, ciram_raw = self._ensure_snapshot(include_ciram=include_ciram)
            if include_oam:
                oam_list = decode_oam(oam_raw, only_visible=True)

        row = self._last_watch_row
        watched = {f"0x{addr:04X}": row.get(name, 0) for addr, name in self._meta["users"]}
        for a, name in zip(self._cfg.progress_addrs, self._meta["progs"]):
            watched[f"0x{a:04X}"] = row.get(name, 0)
        room = tuple(row.get(n, 0) for n in self._meta["rooms"])
        return {
            "frame": self.frame,
            "abs_frame": self.abs_frame,
            "watched": watched,
            "room": room,
            "ram": ram_b if include_ram else b"",
            "wram": wram_b if include_ram else b"",
            "oam": oam_list,
            "oam_raw": oam_raw,
            "ciram_raw": ciram_raw,
            "ciram_signatures": [row.get(n, 0) for n in self._meta["ciram"]],
            "palram_signatures": [row.get(n, 0) for n in self._meta["pal"]],
        }

    def request_handoff(self, reason: str = "agent_handoff") -> None:
        self.done = True
        self.wake_reason = "handoff"
        self.wake_details = {"reason": reason, "frame": self.frame}
        raise _WakeSignal("handoff", self.wake_details)

    def _trigger_wake(self, reason: str, details: dict[str, Any], keep_local_count: int) -> str:
        if keep_local_count < len(self._local_entries):
            self._local_entries = self._local_entries[:keep_local_count]
            self._snapshot_key = None
            self._snapshot_cache = None
        self.done = True
        self.wake_reason = reason
        self.wake_details = details
        self.events.append({"frame": self.frame, "reason": reason, **details})
        raise _WakeSignal(reason, details)

    def _process_watch_row(
        self,
        row: dict[str, int],
        *,
        local_k: int,
        rel_f: int,
        core_stopped: Any = None,
    ) -> str | None:
        self._last_watch_row = row

        # 1. Goal reached check
        goal_key = self._meta["goal"]
        cur_room = tuple(row.get(n, 0) for n in self._meta["rooms"])
        if goal_key is not None and row.get(goal_key) == self._cfg.goal_ram_val:
            return self._trigger_wake(
                "goal",
                {"goal_addr": f"0x{self._cfg.goal_ram_addr:04X}", "value": self._cfg.goal_ram_val},
                local_k,
            )
        if self._cfg.goal_rooms and cur_room in self._cfg.goal_rooms:
            return self._trigger_wake("goal", {"room": list(cur_room)}, local_k)

        # 2. Track progress/OAM activity + Reset check
        cur_sig = self._progress_signature(row)
        init_sig = self._progress_signature(self._init_row)
        if cur_sig != init_sig:
            self._prog_ever_changed = True
        vis_now = self._is_oam0_visible(row)
        if vis_now:
            self._oam_ever_visible = True
            self._oam_missing_streak = 0
        else:
            self._oam_missing_streak += 1

        rst_names: list[str] = self._meta["resets"]
        rst_changed_back = bool(
            rst_names
            and self._prog_ever_changed
            and all(row.get(n) == self._init_row.get(n) for n in rst_names)
        )
        oam_wiped_to_init = bool(
            self._oam_ever_visible
            and self._oam_missing_streak >= 10
            and cur_sig == init_sig
            and rel_f > 12
        )
        if core_stopped or rst_changed_back or oam_wiped_to_init:
            return self._trigger_wake(
                "reset",
                {
                    "core_stopped": core_stopped,
                    "reset_ram_reverted": rst_changed_back,
                    "oam_wiped_to_init": oam_wiped_to_init,
                },
                local_k,
            )

        # 3. Scene change check (room_addrs, CIRAM nametable shift, PALRAM shift)
        if self._cfg.detect_scene_change:
            cd = sum(1 for n in self._meta["ciram"] if row.get(n) != self._prev_row.get(n))
            pd = sum(1 for n in self._meta["pal"] if row.get(n) != self._prev_row.get(n))
            prev_room = tuple(self._prev_row.get(n, 0) for n in self._meta["rooms"])
            room_flipped = bool(cur_room and cur_room != prev_room)
            is_burst = room_flipped or cd >= self._cfg.scene_ciram_threshold or pd >= self._cfg.scene_palram_threshold
            if is_burst:
                det = {"ciram_diffs": cd, "palram_diffs": pd, "room": list(cur_room)}
                if self._cfg.scene_stabilize_frames <= 0:
                    self._prev_row = row
                    return self._trigger_wake("scene_change", det, local_k)
                self._pending_scene = (rel_f, det, local_k)
                self._pending_quiet_run = 0
            elif self._pending_scene is not None:
                if cd <= 1 and pd == 0:
                    self._pending_quiet_run += 1
                    if self._pending_quiet_run >= self._cfg.scene_stabilize_frames:
                        tf, det, _ = self._pending_scene
                        self._pending_scene = None
                        self._prev_row = row
                        return self._trigger_wake(
                            "scene_change",
                            {**det, "transition_frame": tf, "settled_frame": rel_f},
                            local_k,
                        )
                else:
                    self._pending_quiet_run = 0

        # 4. Stagnation check
        stag_sig = self._stagnation_signature(row)
        if stag_sig == self._last_sig:
            self._stagnant_run += 1
        else:
            self._stagnant_run = 0
            self._last_sig = stag_sig
        if self._stagnant_run >= self._cfg.stagnation_frames:
            return self._trigger_wake(
                "stagnation",
                {"stagnant_frames": self._stagnant_run, "signature": list(stag_sig)},
                local_k,
            )

        self._prev_row = row
        return None

    def act(
        self,
        buttons: int | str | list[str] | tuple[str, ...] = 0,
        frames: int = 1,
    ) -> str | None:
        """Execute `frames` controller frames while monitoring goal, reset, scene_change, and stagnation every frame."""
        if self.done:
            return self.wake_reason
        rem = min(max(1, frames), max(0, self._cfg.max_frames - self.frame))
        if rem <= 0:
            return self._trigger_wake("max_frames", {"limit": self._cfg.max_frames}, len(self._local_entries))

        line, had_socd = _parse_buttons_spec(
            buttons,
            allowed_buttons=self._cfg.allowed_buttons,
            allow_socd=self._cfg.allow_socd,
        )
        if had_socd and self._cfg.allow_socd:
            self.socd_used = True

        # Fast O(N) incremental in-process path on live QuickerNesHandle
        if self._live_handle is not None:
            pad_byte = _parse_nes_line_bits(line)
            kept = self._kept_watches
            nw = self._n_kept_watches
            i64_buf = self._watch_i64_buf
            for _ in range(rem):
                self._live_handle.step_watches_raw(pad_byte, self._c_watches, nw, i64_buf)
                self._committed_entries.append(line)
                self._snapshot_key = None
                self._snapshot_cache = None
                row = {kept[wi].name: int(i64_buf[wi]) for wi in range(nw)}
                woke = self._process_watch_row(
                    row,
                    local_k=0,
                    rel_f=len(self._committed_entries),
                    core_stopped=None,
                )
                if woke is not None:
                    return woke
                if self.frame >= self._cfg.max_frames:
                    return self._trigger_wake("max_frames", {"limit": self._cfg.max_frames}, 0)
            return None

        while rem > 0:
            chunk = min(rem, max(1, self._cfg.reanchor_every - len(self._local_entries)))
            prev_local_len = len(self._local_entries)
            self._local_entries.extend([line] * chunk)
            self._snapshot_key = None
            self._snapshot_cache = None

            rows, _, core_stopped = _try_input_all_watches(
                self._client,
                self._local_entries,
                self._watches,
                each_frame=True,
            )
            new_rows = rows[prev_local_len:]
            if core_stopped and not new_rows:
                return self._trigger_wake("reset", {"core_stopped": core_stopped}, prev_local_len + 1)

            for offset, row in enumerate(new_rows, start=1):
                local_k = prev_local_len + offset
                rel_f = len(self._committed_entries) + local_k
                woke = self._process_watch_row(
                    row,
                    local_k=local_k,
                    rel_f=rel_f,
                    core_stopped=core_stopped,
                )
                if woke is not None:
                    return woke

            rem -= chunk
            if self.frame >= self._cfg.max_frames:
                return self._trigger_wake("max_frames", {"limit": self._cfg.max_frames}, len(self._local_entries))
            if len(self._local_entries) >= self._cfg.reanchor_every:
                self._reanchor()

        return None


def run_nes_controller(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    code: str,
    *,
    cfg: ControllerConfig | None = None,
    ram_map: NesRamMap | None = None,
) -> ControllerRunResult:
    """Execute a sandboxed closed-loop Python controller (`run(api)` or `policy(obs)`) over Chimera with wake events & .fm2 export."""
    ccfg = cfg or ControllerConfig()
    if ram_map is not None:
        if not ccfg.room_addrs and ram_map.room_addrs:
            ccfg.room_addrs = ram_map.room_addrs
        if not ccfg.progress_addrs:
            paddrs = [a for a in (ram_map.player_x_addr, ram_map.player_x_hi_addr, ram_map.player_y_addr) if a is not None]
            ccfg.progress_addrs = tuple(paddrs)

    runner_fn = _compile_controller_code(code)
    api = ControllerApi(adapter, checkpoint, ccfg)
    try:
        try:
            runner_fn(api)
        except _WakeSignal:
            pass
        finally:
            if not api.done and api.frame >= ccfg.max_frames:
                api.wake_reason = "max_frames"
                api.wake_details = {"limit": ccfg.max_frames}

        entries = list(api._committed_entries) + list(api._local_entries)
        obs = api.observe(include_ram=True, include_oam=True, include_ciram=False)
        full_movie = list(checkpoint.movie_prefix) + entries
        fm2_text, fm2_socd = nes_entries_to_fm2(
            full_movie,
            rom_name=adapter.game.name,
            allow_socd=ccfg.allow_socd,
        )
        fm2_out: str | None = None
        if ccfg.export_fm2_path is not None:
            ccfg.export_fm2_path.parent.mkdir(parents=True, exist_ok=True)
            ccfg.export_fm2_path.write_text(fm2_text, encoding="utf-8")
            fm2_out = str(ccfg.export_fm2_path)
        return ControllerRunResult(
            wake_reason=api.wake_reason,
            wake_frame=len(entries),
            abs_frame=checkpoint.frame + len(entries),
            wake_details=api.wake_details,
            chimera_entries=entries,
            full_movie_lines=full_movie,
            fm2_text=fm2_text,
            fm2_path=fm2_out,
            socd_used=api.socd_used or fm2_socd,
            final_observation=obs,
            events=list(api.events),
        )
    finally:
        api.close()


class RomAutoresearchCache:
    """Per-ROM mute-signature & best-route cache unified under `.retrotas/memory/<rom_sha256[:16]>/`."""

    def __init__(self, rom_path: Path, cache_dir: Path | None = None) -> None:
        self.rom_path = rom_path
        self.memory: GameMemory | None = None
        if cache_dir is None or cache_dir == DEFAULT_CACHE_DIR:
            self.memory = GameMemory.for_rom(rom_path)
            self.cache_dir = self.memory.memory_dir
            self.file_path = self.cache_dir / "autoresearch_cache.json"
        else:
            self.cache_dir = cache_dir
            digest = (
                sha256(rom_path.read_bytes()).hexdigest()[:16]
                if rom_path.exists()
                else sha256(str(rom_path).encode()).hexdigest()[:16]
            )
            self.file_path = self.cache_dir / f"{digest}.json"
        self.mute_signatures: dict[str, set[str]] = {}
        self.kept_history: list[dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        if self.file_path.exists():
            try:
                raw = json.loads(self.file_path.read_text(encoding="utf-8"))
            except Exception:
                raw = None
            if isinstance(raw, dict):
                ms = raw.get("mute_signatures", {})
                if isinstance(ms, dict):
                    self.mute_signatures = {str(k): {str(x) for x in v} for k, v in ms.items() if isinstance(v, list)}
                kh = raw.get("kept_history", [])
                if isinstance(kh, list):
                    self.kept_history = [dict(x) for x in kh if isinstance(x, dict)]
        if self.memory is not None:
            for msig in self.memory.load_muted_signatures():
                if msig.kind == "autoresearch" and msig.signature.startswith("autoresearch|"):
                    parts = msig.signature.split("|", 2)
                    if len(parts) == 3:
                        self.mute_signatures.setdefault(parts[1], set()).add(parts[2])

    def save(self) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "rom_name": self.rom_path.name,
            "mute_signatures": {k: sorted(v) for k, v in self.mute_signatures.items()},
            "kept_history": self.kept_history[-64:],
        }
        self.file_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    def muted_for(self, seg_key: str) -> set[str]:
        return set(self.mute_signatures.get(seg_key, set()))

    def mark_muted(self, seg_key: str, tag: str) -> None:
        self.mute_signatures.setdefault(seg_key, set()).add(tag)
        if self.memory is not None:
            self.memory.mute_signature(
                f"autoresearch|{seg_key}|{tag}",
                kind="autoresearch",
                reason=f"no timesave for {seg_key}",
            )

    def record_keep(self, item: dict[str, Any]) -> None:
        self.kept_history.append(item)


@dataclass
class AutoresearchConfig:
    start_frame: int = 0
    max_segments: int = 12
    min_timesave: int = 1
    min_rta_width: int = 3
    allow_socd: bool = False
    route_variants: int = 48
    flaw_trials: int = 24
    workers: int = 4
    seed: int = 1337
    allowed_buttons: int = 0xF3
    verify_runs: int = 10
    ram_x_addr: int | None = None
    ram_y_addr: int | None = None
    room_addrs: tuple[int, ...] = ()
    controller_code: str | None = None
    controller_cfg: ControllerConfig | None = None
    export_fm2_path: Path | None = None
    cache_dir: Path | None = None
    use_cache: bool = True
    scene_transitions: tuple[int, ...] = ()
    extra_macros: Sequence[Sequence[str]] = ()
    optimize_waypoints: bool = True
    baseline_source: str = "autopilot_blind_loop"
    level_clear_detected: bool = False
    level_clear_frame: int | None = None
    level_clear_detail: dict[str, Any] = field(default_factory=dict)


def _clean_socd_list(entries: list[str], allow_socd: bool) -> list[str]:
    if allow_socd:
        return list(entries)
    return [make_nes_line(sanitize_socd_bits(parse_nes_line(e))) for e in entries]


def run_autoresearch_segments(
    adapter: ChimeraAdapter,
    movie_lines: list[str] | None = None,
    *,
    cfg: AutoresearchConfig | None = None,
) -> dict[str, Any]:
    """Run stitched segmented AutoPILOT + keep/discard AutoResearch WR optimization with 10/10 cold check and .fm2 export."""
    from retrotas.analysis.ram_tracker import (
        RoomSegment,
        WaypointSegment,
        auto_reach_gameplay,
        refine_ram_map_from_timeline,
        segment_nes_movie_rooms,
        segment_nes_movie_waypoints,
    )
    from retrotas.fuzz.hunter import (
        PlaythroughHuntConfig,
        _generate_route_opt_variants,
        _optimize_room_route,
        _optimize_waypoint_route,
    )
    from retrotas.probes.oracles import DiscoveryReport, build_discovery_report, WrOracleReport

    acfg = cfg or AutoresearchConfig()
    rng = random.Random(acfg.seed)
    cache = RomAutoresearchCache(adapter.game, acfg.cache_dir) if acfg.use_cache else None

    controller_res: ControllerRunResult | None = None
    base_lines: list[str]
    start_f = acfg.start_frame

    if movie_lines is None:
        if acfg.controller_code is not None:
            intro_f, intro_lines = auto_reach_gameplay(adapter)
            ck_ctrl = adapter.create_checkpoint(intro_lines, intro_f)
            try:
                ram_map0 = auto_discover_nes_ram(adapter, ck_ctrl)
                controller_res = run_nes_controller(
                    adapter,
                    ck_ctrl,
                    acfg.controller_code,
                    cfg=acfg.controller_cfg or ControllerConfig(allow_socd=acfg.allow_socd),
                    ram_map=ram_map0,
                )
                base_lines = controller_res.full_movie_lines
                start_f = intro_f
            finally:
                ck_ctrl.close()
        else:
            raise ValueError("movie_lines or cfg.controller_code is required for run_autoresearch_segments")
    else:
        base_lines = list(movie_lines)
        if acfg.controller_code is not None:
            ck_ctrl = adapter.create_checkpoint(base_lines, start_f)
            try:
                controller_res = run_nes_controller(
                    adapter,
                    ck_ctrl,
                    acfg.controller_code,
                    cfg=acfg.controller_cfg or ControllerConfig(allow_socd=acfg.allow_socd),
                )
                hdr = [l for l in base_lines if not l.startswith("|")]
                rows = [l for l in base_lines if l.startswith("|")]
                base_lines = hdr + rows[:start_f] + controller_res.chimera_entries
            finally:
                ck_ctrl.close()

    header = [l for l in base_lines if not l.startswith("|")]
    all_rows = [l for l in base_lines if l.startswith("|")]
    if not header:
        header = ["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"]

    start_f = max(0, min(start_f, max(0, len(all_rows) - 8)))
    ckpt0 = adapter.create_checkpoint(header + all_rows, start_f)
    tail_rows = all_rows[start_f:]
    timeline = adapter.capture_full_ram_timeline(ckpt0, tail_rows)
    ram_map = auto_discover_nes_ram(
        adapter,
        ckpt0,
        movie_entries=tail_rows[:160],
        ram_timeline=timeline if len(timeline) >= 32 else None,
    )
    if not acfg.room_addrs and len(timeline) >= 32:
        ram_map = refine_ram_map_from_timeline(
            ram_map,
            timeline,
            scene_transitions=set(acfg.scene_transitions) if acfg.scene_transitions else None,
        )
    if acfg.ram_x_addr is not None or acfg.ram_y_addr is not None or acfg.room_addrs:
        ram_map = NesRamMap(
            controller_addr=ram_map.controller_addr,
            player_oam_slot=ram_map.player_oam_slot,
            player_x_addr=acfg.ram_x_addr if acfg.ram_x_addr is not None else ram_map.player_x_addr,
            player_x_hi_addr=ram_map.player_x_hi_addr,
            player_y_addr=acfg.ram_y_addr if acfg.ram_y_addr is not None else ram_map.player_y_addr,
            x_vel_addr=ram_map.x_vel_addr,
            y_vel_addr=ram_map.y_vel_addr,
            room_addrs=acfg.room_addrs if acfg.room_addrs else ram_map.room_addrs,
            normal_max_dx=ram_map.normal_max_dx,
            normal_max_dy=ram_map.normal_max_dy,
            ppu_stack_pcs=ram_map.ppu_stack_pcs,
        )

    temp_ckpts: list[Checkpoint] = []
    autoresearch_log: list[dict[str, Any]] = []
    kept_discoveries: list[DiscoveryReport] = []
    kept_prefix: list[str] = list(all_rows[:start_f])
    cur_ckpt = ckpt0
    total_timesave = 0
    kept_count = 0
    discarded_count = 0

    def _apply_segment_decision(
        *,
        seg_index: int,
        seg_label: str,
        room_list: list[int],
        next_room_list: list[int] | None,
        target_kind: str,
        seg_key: str,
        seg_raw: list[str],
        seg_movie: list[str],
        all_variants: list[tuple[str, list[str]]],
        disc: DiscoveryReport | None,
        rmeta: dict[str, Any],
    ) -> None:
        nonlocal cur_ckpt, total_timesave, kept_count, discarded_count
        base_finish = int(rmeta.get("baseline_finish", len(seg_raw)))
        cand_entries: list[str] = list(rmeta.get("candidate_entries", []))
        cand_finish = int(rmeta.get("candidate_finish", base_finish))
        rta_win = list(rmeta.get("rta_window", []))
        rta_width = int(rmeta.get("rta_width", (rta_win[1] - rta_win[0] + 1) if len(rta_win) == 2 else 0))
        timesave = base_finish - cand_finish if cand_entries else 0
        socd_hit = any(has_socd_conflict(line) for line in cand_entries)
        cold_ok = bool(rmeta.get("cold_verified", False))

        if (
            disc is not None
            and cand_entries
            and timesave >= acfg.min_timesave
            and rta_width >= acfg.min_rta_width
            and not socd_hit
            and cold_ok
        ):
            kept_prefix.extend(cand_entries[:cand_finish])
            cur_ckpt = adapter.advance_checkpoint(cur_ckpt, cand_entries[:cand_finish])
            temp_ckpts.append(cur_ckpt)
            total_timesave += timesave
            kept_count += 1
            wr_obj = WrOracleReport(
                target_kind=target_kind,
                goal_reached=True,
                baseline_finish_frame=base_finish,
                candidate_finish_frame=cand_finish,
                net_timesave_frames=timesave,
                rta_window=rta_win,
                rta_window_width=rta_width,
                rta_tier=str(rmeta.get("rta_tier", "")),
                passing_offsets=[],
                cold_verified=True,
                cold_detail=disc.cold_detail,
            )
            disc_k = build_discovery_report(
                flaw=None,
                candidate_entries=cand_entries[:cand_finish],
                ace_report=None,
                wr_report=wr_obj,
                progress_res=None,
                cold_verified=True,
                cold_detail=disc.cold_detail,
                ram_diffs_sample=[f"autoresearch kept seg {seg_index} ({seg_label}): +{timesave}f"],
            )
            disc_k.evidence["strategy"] = rmeta.get("strategy")
            disc_k.evidence["socd_used"] = False
            kept_discoveries.append(disc_k)
            log_item: dict[str, Any] = {
                "segment_index": seg_index,
                "room": room_list,
                "segment_label": seg_label,
                "decision": "keep",
                "strategy": rmeta.get("strategy"),
                "baseline_finish": base_finish,
                "candidate_finish": cand_finish,
                "timesave_frames": timesave,
                "cumulative_timesave": total_timesave,
                "rta_window": rta_win,
                "rta_width": rta_width,
                "socd_used": False,
                "cold_verified": True,
                "cold_detail": disc.cold_detail,
            }
            if next_room_list is not None:
                log_item["next_room"] = next_room_list
            autoresearch_log.append(log_item)
            if cache is not None:
                cache.record_keep(log_item)
            return

        discarded_count += 1
        reason = "no_timesave"
        if socd_hit:
            reason = "socd_rejected"
        elif timesave >= acfg.min_timesave and rta_width < acfg.min_rta_width:
            reason = "rta_too_narrow"
        elif timesave >= acfg.min_timesave and not cold_ok:
            reason = "cold_verify_failed"
        seg_keep = seg_raw if seg_raw else seg_movie[:base_finish]
        kept_prefix.extend(seg_keep)
        cur_ckpt = adapter.advance_checkpoint(cur_ckpt, seg_keep)
        temp_ckpts.append(cur_ckpt)
        if cache is not None and reason == "no_timesave":
            for tag, _ in all_variants[:6]:
                cache.mark_muted(seg_key, tag)
        autoresearch_log.append(
            {
                "segment_index": seg_index,
                "room": room_list,
                "segment_label": seg_label,
                "decision": "discard",
                "reason": reason,
                "timesave_frames": max(0, timesave),
                "rta_width": rta_width,
                "cumulative_timesave": total_timesave,
            }
        )

    try:
        segments = segment_nes_movie_rooms(timeline, ram_map.room_addrs, offset_frame=0, min_duration=16)
        waypoints: list[WaypointSegment] = []
        if acfg.optimize_waypoints and (not ram_map.room_addrs or len(segments) <= 1):
            waypoints = segment_nes_movie_waypoints(
                timeline,
                ram_map,
                scene_transitions=set(acfg.scene_transitions) if acfg.scene_transitions else None,
                offset_frame=0,
                min_duration=16,
                step_px=96,
                min_progress_px=32,
            )

        last_end = 0
        if waypoints and (not ram_map.room_addrs or len(segments) <= 1):
            for idx, wp in enumerate(waypoints[: acfg.max_segments]):
                if wp.start_frame > last_end:
                    gap = _clean_socd_list(tail_rows[last_end : wp.start_frame], acfg.allow_socd)
                    kept_prefix.extend(gap)
                    cur_ckpt = adapter.advance_checkpoint(cur_ckpt, gap)
                    temp_ckpts.append(cur_ckpt)

                seg_slice_end = min(len(tail_rows), wp.exit_frame + 12)
                seg_movie = _clean_socd_list(tail_rows[wp.start_frame : seg_slice_end], acfg.allow_socd)
                seg_raw = _clean_socd_list(tail_rows[wp.start_frame : wp.exit_frame], acfg.allow_socd)
                seg_hash = sha256("\n".join(seg_raw).encode("ascii")).hexdigest()[:8]
                seg_key = f"wp_{wp.segment_index}_{wp.target_kind}_{wp.target_span}_{seg_hash}"
                muted = cache.muted_for(seg_key) if cache is not None else set()
                all_variants = _generate_route_opt_variants(
                    seg_movie,
                    allow_socd=acfg.allow_socd,
                    allowed_buttons=acfg.allowed_buttons & 0xF3,
                    rng=rng,
                    max_variants=acfg.route_variants,
                    skip_tags=muted if len(muted) < acfg.route_variants else None,
                    extra_macros=acfg.extra_macros,
                )
                pcfg = PlaythroughHuntConfig(
                    start_frame=start_f,
                    allow_socd=acfg.allow_socd,
                    route_variants=acfg.route_variants,
                    flaw_trials=acfg.flaw_trials,
                    workers=acfg.workers,
                    seed=acfg.seed + idx,
                    allowed_buttons=acfg.allowed_buttons,
                    verify_runs=acfg.verify_runs,
                )
                disc, rmeta = _optimize_waypoint_route(
                    adapter,
                    cur_ckpt,
                    wp,
                    seg_movie,
                    ram_map,
                    pcfg,
                    rng,
                    skip_tags=muted if all_variants else None,
                    extra_macros=acfg.extra_macros,
                )
                _apply_segment_decision(
                    seg_index=wp.segment_index,
                    seg_label=f"{wp.target_kind}:{wp.target_span}px",
                    room_list=[],
                    next_room_list=None,
                    target_kind="nes_waypoint_goal",
                    seg_key=seg_key,
                    seg_raw=seg_raw,
                    seg_movie=seg_movie,
                    all_variants=all_variants,
                    disc=disc,
                    rmeta=rmeta,
                )
                last_end = wp.exit_frame
        else:
            if not segments and tail_rows:
                segments = [
                    RoomSegment(
                        segment_index=0,
                        room_tuple=(),
                        next_room_tuple=None,
                        start_frame=0,
                        exit_frame=len(tail_rows) - 1,
                        duration_frames=max(1, len(tail_rows) - 1),
                    )
                ]
            chosen = segments[: acfg.max_segments]

            for idx, seg in enumerate(chosen):
                if seg.start_frame > last_end:
                    gap = _clean_socd_list(tail_rows[last_end : seg.start_frame], acfg.allow_socd)
                    kept_prefix.extend(gap)
                    cur_ckpt = adapter.advance_checkpoint(cur_ckpt, gap)
                    temp_ckpts.append(cur_ckpt)

                seg_slice_end = min(len(tail_rows), seg.exit_frame + 12)
                seg_movie = _clean_socd_list(tail_rows[seg.start_frame : seg_slice_end], acfg.allow_socd)
                seg_raw = _clean_socd_list(tail_rows[seg.start_frame : seg.exit_frame], acfg.allow_socd)
                seg_key = f"{seg.room_tuple}->{seg.next_room_tuple}"
                muted = cache.muted_for(seg_key) if cache is not None else set()

                if seg.next_room_tuple is None or not ram_map.room_addrs:
                    seg_keep = seg_movie if idx == len(chosen) - 1 else seg_raw
                    kept_prefix.extend(seg_keep)
                    cur_ckpt = adapter.advance_checkpoint(cur_ckpt, seg_keep)
                    temp_ckpts.append(cur_ckpt)
                    autoresearch_log.append(
                        {
                            "segment_index": seg.segment_index,
                            "room": list(seg.room_tuple),
                            "decision": "discard",
                            "reason": "terminal_or_no_room_vars",
                            "timesave_frames": 0,
                            "cumulative_timesave": total_timesave,
                        }
                    )
                    discarded_count += 1
                    last_end = len(tail_rows) if idx == len(chosen) - 1 else seg.exit_frame
                    continue

                later_rooms = {s.room_tuple for s in chosen[idx + 1 :]} | (
                    {s.next_room_tuple for s in chosen[idx + 1 :] if s.next_room_tuple is not None}
                )
                earlier_rooms = {s.room_tuple for s in chosen[:idx]}

                all_variants = _generate_route_opt_variants(
                    seg_movie,
                    allow_socd=acfg.allow_socd,
                    allowed_buttons=acfg.allowed_buttons & 0xF3,
                    rng=rng,
                    max_variants=acfg.route_variants,
                    skip_tags=muted if len(muted) < acfg.route_variants else None,
                    extra_macros=acfg.extra_macros,
                )

                pcfg = PlaythroughHuntConfig(
                    start_frame=start_f,
                    allow_socd=acfg.allow_socd,
                    route_variants=acfg.route_variants,
                    flaw_trials=acfg.flaw_trials,
                    workers=acfg.workers,
                    seed=acfg.seed + idx,
                    allowed_buttons=acfg.allowed_buttons,
                    verify_runs=acfg.verify_runs,
                )
                disc, rmeta = _optimize_room_route(
                    adapter,
                    cur_ckpt,
                    seg,
                    seg_movie,
                    ram_map,
                    later_rooms,
                    earlier_rooms,
                    pcfg,
                    rng,
                    skip_tags=muted if all_variants else None,
                    extra_macros=acfg.extra_macros,
                )
                _apply_segment_decision(
                    seg_index=seg.segment_index,
                    seg_label=f"{seg.room_tuple}->{seg.next_room_tuple}",
                    room_list=list(seg.room_tuple),
                    next_room_list=list(seg.next_room_tuple),
                    target_kind="nes_room_goal",
                    seg_key=seg_key,
                    seg_raw=seg_raw,
                    seg_movie=seg_movie,
                    all_variants=all_variants,
                    disc=disc,
                    rmeta=rmeta,
                )
                last_end = seg.exit_frame

        if last_end < len(tail_rows):
            kept_prefix.extend(_clean_socd_list(tail_rows[last_end:], acfg.allow_socd))

        if cache is not None:
            cache.save()

        stitched_movie = header + kept_prefix
        fm2_text, fm2_socd = nes_entries_to_fm2(
            stitched_movie,
            rom_name=adapter.game.name,
            allow_socd=acfg.allow_socd,
        )
        fm2_out: str | None = None
        if acfg.export_fm2_path is not None:
            acfg.export_fm2_path.parent.mkdir(parents=True, exist_ok=True)
            acfg.export_fm2_path.write_text(fm2_text, encoding="utf-8")
            fm2_out = str(acfg.export_fm2_path)

        has_real_route = (
            acfg.baseline_source in ("baseline_fm2", "autopilot_level_clear")
            or acfg.level_clear_detected
            or acfg.level_clear_frame is not None
        )
        level_route_ts = int(total_timesave) if has_real_route else 0
        loop_trim_ts = 0 if has_real_route else int(total_timesave)

        return {
            "controller_result": controller_res.to_dict() if controller_res is not None else None,
            "ram_map": ram_map.to_dict(),
            "baseline_source": acfg.baseline_source,
            "level_clear_detected": bool(acfg.level_clear_detected),
            "level_clear_frame": acfg.level_clear_frame,
            "level_clear": dict(acfg.level_clear_detail),
            "segments_evaluated": len(autoresearch_log),
            "kept_segments": kept_count,
            "discarded_segments": discarded_count,
            "total_timesave_frames": total_timesave,
            "autopilot_loop_trim_frames": loop_trim_ts,
            "level_route_timesave_frames": level_route_ts,
            "stitched_frames": len(kept_prefix),
            "stitched_movie_lines": stitched_movie,
            "fm2_text": fm2_text,
            "fm2_path": fm2_out,
            "socd_used": fm2_socd,
            "cache_file": str(cache.file_path) if cache is not None else None,
            "autoresearch_log": autoresearch_log,
            "discoveries": [d.to_dict() for d in kept_discoveries],
        }
    finally:
        for tc in temp_ckpts:
            tc.close()
        ckpt0.close()
        adapter.close()


@dataclass
class FullLevelAutopilotResult:
    total_frames: int
    abs_frame: int
    segments_run: int
    scene_changes: int
    stalls_encountered: int
    stalls_bridged: int
    rooms_visited: list[list[int]]
    checkpoints_saved: int
    chimera_entries: list[str]
    full_movie_lines: list[str]
    fm2_text: str
    socd_used: bool
    wake_reason: str
    events: list[dict[str, Any]]
    seed_entries_offsets: list[int]
    final_ram: bytes
    scene_transitions: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_frames": self.total_frames,
            "abs_frame": self.abs_frame,
            "segments_run": self.segments_run,
            "scene_changes": self.scene_changes,
            "stalls_encountered": self.stalls_encountered,
            "stalls_bridged": self.stalls_bridged,
            "rooms_visited": self.rooms_visited,
            "checkpoints_saved": self.checkpoints_saved,
            "chimera_entries_count": len(self.chimera_entries),
            "socd_used": self.socd_used,
            "wake_reason": self.wake_reason,
            "events": self.events,
            "seed_entries_offsets": self.seed_entries_offsets,
            "scene_transitions": list(self.scene_transitions),
        }


def build_universal_explorer_code(
    ram_map: NesRamMap,
    *,
    cycle_frames: int = 44,
    max_steps: int = 120,
    reverse_bias: bool = False,
) -> str:
    """Build deterministic universal closed-loop Python controller navigating ledges, rooms, doors, and obstacles."""
    x_lo = ram_map.player_x_addr
    x_hi = ram_map.player_x_hi_addr
    y_lo = ram_map.player_y_addr
    room_addrs = tuple(int(a) for a in ram_map.room_addrs[:4])
    fwd = "L" if reverse_bias else "R"
    rev = "R" if reverse_bias else "L"
    c_len = max(16, int(cycle_frames))
    return (
        f"_X_LO = {x_lo!r}\n"
        f"_X_HI = {x_hi!r}\n"
        f"_Y_LO = {y_lo!r}\n"
        f"_ROOMS = {room_addrs!r}\n"
        f"_FWD = {fwd!r}\n"
        f"_REV = {rev!r}\n"
        f"_MAX_STEPS = {max(1, int(max_steps))}\n"
        f"_CYC = {c_len}\n"
        "\n"
        "def _read_wx(api):\n"
        "    if _X_LO is None:\n"
        "        return 0\n"
        "    lo = api.ram(_X_LO)\n"
        "    hi = api.ram(_X_HI) if _X_HI is not None else 0\n"
        "    return (hi << 8) | lo\n"
        "\n"
        "def _read_py(api):\n"
        "    return api.ram(_Y_LO) if _Y_LO is not None else 0\n"
        "\n"
        "def _read_room(api):\n"
        "    return tuple(api.ram(a) for a in _ROOMS)\n"
        "\n"
        "def run(api):\n"
        "    stuck = 0\n"
        "    osc_cnt = 0\n"
        "    rel_x = 0\n"
        "    origin_y = _read_py(api)\n"
        "    best_rel = 0\n"
        "    best_y_span = 0\n"
        "    best_room = _read_room(api)\n"
        "    for step in range(_MAX_STEPS):\n"
        "        x0 = _read_wx(api)\n"
        "        rm0 = _read_room(api)\n"
        "        if stuck == 0:\n"
        "            mode = step % 3\n"
        "            if mode == 0:\n"
        "                if api.act('B+' + _FWD, min(22, _CYC)): return\n"
        "                if api.act('A+B+' + _FWD, 14): return\n"
        "            elif mode == 1:\n"
        "                if api.act('B+' + _FWD, 16): return\n"
        "                if api.act('A+B+' + _FWD, 18): return\n"
        "            else:\n"
        "                if api.act(_FWD, 14): return\n"
        "                if api.act('A+' + _FWD, 14): return\n"
        "        elif stuck == 1:\n"
        "            if api.act('A+B+' + _FWD, 24): return\n"
        "            if api.act(_FWD, 10): return\n"
        "            if api.act('B+' + _FWD, 12): return\n"
        "        elif stuck == 2:\n"
        "            # Door / ladder / crouch-slot probe\n"
        "            if api.act('U+' + _FWD, 12): return\n"
        "            if api.act('U', 8): return\n"
        "            if api.act('D', 10): return\n"
        "            if api.act('A', 6): return\n"
        "        elif stuck == 3:\n"
        "            # Backup run-up and long jump\n"
        "            if api.act('B+' + _REV, 16): return\n"
        "            if api.act('B+' + _FWD, 18): return\n"
        "            if api.act('A+B+' + _FWD, 22): return\n"
        "        else:\n"
        "            if api.act('U+' + _REV, 14): return\n"
        "            if api.act('D+' + _FWD, 12): return\n"
        "            if api.act('B+' + _REV, 14): return\n"
        "        x1 = _read_wx(api)\n"
        "        y1 = _read_py(api)\n"
        "        rm1 = _read_room(api)\n"
        "        step_dx = (x1 - x0) if _X_HI is not None else (((x1 - x0 + 128) & 0xFF) - 128)\n"
        "        rel_x += step_dx\n"
        "        y_span = abs(y1 - origin_y)\n"
        "        if rm1 != rm0 or rm1 != best_room:\n"
        "            best_room = rm1\n"
        "            rel_x = 0\n"
        "            origin_y = y1\n"
        "            best_rel = 0\n"
        "            best_y_span = 0\n"
        "            stuck = 0\n"
        "            osc_cnt = 0\n"
        "        elif abs(rel_x) >= best_rel + 4 or y_span >= best_y_span + 16:\n"
        "            best_rel = max(best_rel, abs(rel_x))\n"
        "            best_y_span = max(best_y_span, y_span)\n"
        "            stuck = 0\n"
        "            osc_cnt = 0\n"
        "        else:\n"
        "            stuck += 1\n"
        "            osc_cnt += 1\n"
        "            if osc_cnt >= 4:\n"
        "                api.request_handoff('obstacle_oscillation')\n"
        "                return\n"
    )


def run_full_level_autopilot(
    adapter: ChimeraAdapter,
    start_ckpt: Checkpoint,
    ram_map: NesRamMap,
    *,
    max_frames: int = 2400,
    segment_max_frames: int = 400,
    stagnation_frames: int = 72,
    go_explore_burst_waves: int = 6,
    go_explore_horizon: int = 28,
    workers: int = 8,
    allow_socd: bool = False,
    allowed_buttons: int = 0xF3,
    save_memory: bool = True,
    goal_ram_addr: int | None = None,
    goal_ram_val: int = 1,
    goal_rooms: tuple[tuple[int, ...], ...] = (),
    seed: int = 20261204,
) -> FullLevelAutopilotResult:
    """Drive long-horizon (`1,500-6,000+` frame) AutoPILOT traversal using Go-Explore bursts to bridge stalls."""
    from retrotas.fuzz.go_explore import GoExploreConfig, run_go_explore_nes

    def _obs_room(ram: bytes, wram: bytes) -> tuple[int, ...]:
        return tuple(
            int(v)
            for a in ram_map.room_addrs[:4]
            if (v := read_nes_address_safe(ram, a, wram=wram)) is not None
        )

    def _obs_wx(ram: bytes, wram: bytes) -> int:
        if ram_map.player_x_addr is None:
            return 0
        lo = read_nes_address_safe(ram, ram_map.player_x_addr, wram=wram) or 0
        hi = (
            read_nes_address_safe(ram, ram_map.player_x_hi_addr, wram=wram) or 0
            if ram_map.player_x_hi_addr is not None
            else 0
        )
        return (hi << 8) | lo

    memory: GameMemory | None = GameMemory.for_rom(adapter.game) if save_memory else None
    cur_ckpt = start_ckpt
    temp_ckpts: list[Checkpoint] = []
    collected: list[str] = []
    events: list[dict[str, Any]] = []
    seed_offsets: list[int] = [0]
    seen_rooms: set[tuple[int, ...]] = set()
    bridged_spots: set[tuple[tuple[int, ...], int]] = set()

    cur_wram0 = adapter.read_domains_at(cur_ckpt, None, domains=("WRAM",))[0].get("WRAM", b"")
    init_room = _obs_room(cur_ckpt.ram, cur_wram0)
    if init_room:
        seen_rooms.add(init_room)

    horizon_budget = max(64, int(max_frames))
    scene_changes = 0
    stalls_encountered = 0
    stalls_bridged = 0
    segments_run = 0
    consecutive_unbridged = 0
    reverse_next = False
    last_wake_reason = "max_frames"
    any_socd = False
    max_segments = 48
    rapid_scene_streak = 0
    cooldown_no_scene_segs = 0
    scene_frames: list[int] = []

    def _ciram_digest(c_bytes: bytes) -> int:
        # Coarse nametable signature matching Go-Explore ciram_sig sense for overworld/door detection
        if len(c_bytes) < 960:
            return 0
        h = 2166136261
        for b in c_bytes[:960:8]:
            h = ((h ^ int(b)) * 16777619) & 0xFFFFFFFF
        return h

    try:
        while len(collected) < horizon_budget and segments_run < max_segments:
            remaining = horizon_budget - len(collected)
            seg_budget = min(max(32, int(segment_max_frames)), remaining)
            use_scene_watch = cooldown_no_scene_segs <= 0
            if cooldown_no_scene_segs > 0:
                seg_budget = min(seg_budget, 240)
                cooldown_no_scene_segs -= 1
            code = build_universal_explorer_code(
                ram_map,
                reverse_bias=reverse_next,
            )
            reverse_next = False
            ctrl = run_nes_controller(
                adapter,
                cur_ckpt,
                code,
                cfg=ControllerConfig(
                    max_frames=seg_budget,
                    stagnation_frames=stagnation_frames,
                    allow_socd=allow_socd,
                    allowed_buttons=allowed_buttons,
                    goal_ram_addr=goal_ram_addr,
                    goal_ram_val=goal_ram_val,
                    goal_rooms=goal_rooms,
                    detect_scene_change=use_scene_watch,
                    scene_ciram_threshold=8,
                    scene_palram_threshold=5,
                ),
                ram_map=ram_map,
            )
            segments_run += 1
            last_wake_reason = ctrl.wake_reason
            any_socd = any_socd or ctrl.socd_used

            if ctrl.wake_reason == "reset":
                events.append(
                    {
                        "segment": segments_run,
                        "frame": len(collected),
                        "event": "reset",
                        "details": ctrl.wake_details,
                    }
                )
                break

            seg_entries = ctrl.chimera_entries[:remaining]
            if seg_entries:
                collected.extend(seg_entries)
                cur_ckpt = adapter.advance_checkpoint(cur_ckpt, seg_entries)
                temp_ckpts.append(cur_ckpt)
                seed_offsets.append(len(collected))

            obs = ctrl.final_observation
            obs_ram = bytes(obs.get("ram", b"")) or cur_ckpt.ram
            obs_wram = bytes(obs.get("wram", b""))
            cur_room = tuple(int(v) for v in obs.get("room", ())) or _obs_room(obs_ram, obs_wram)
            cur_wx = _obs_wx(obs_ram, obs_wram)
            if cur_room:
                seen_rooms.add(cur_room)

            events.append(
                {
                    "segment": segments_run,
                    "frame": len(collected),
                    "wake_reason": ctrl.wake_reason,
                    "room": list(cur_room),
                    "world_x": cur_wx,
                    "details": ctrl.wake_details,
                }
            )

            if ctrl.wake_reason == "goal":
                break

            if ctrl.wake_reason == "scene_change":
                scene_changes += 1
                tf_rel = int(ctrl.wake_details.get("transition_frame", len(seg_entries)))
                tf_abs = max(0, (len(collected) - len(seg_entries)) + tf_rel)
                scene_frames.append(tf_abs)
                consecutive_unbridged = 0
                c_diffs = int(ctrl.wake_details.get("ciram_diffs", 0))
                if len(seg_entries) <= 12 and c_diffs < 4:
                    rapid_scene_streak += 1
                    if rapid_scene_streak >= 3:
                        cooldown_no_scene_segs = 1
                        rapid_scene_streak = 0
                else:
                    rapid_scene_streak = 0
                continue
            rapid_scene_streak = 0

            if ctrl.wake_reason in ("stagnation", "handoff"):
                stalls_encountered += 1
                spot = (cur_room, cur_wx // 16)
                rem_after = horizon_budget - len(collected)
                if spot not in bridged_spots and go_explore_burst_waves > 0 and rem_after >= 16:
                    bridged_spots.add(spot)
                    cur_ciram = _ciram_digest(
                        adapter.read_domains_at(cur_ckpt, None, domains=("CIRAM (nametables)",))[0].get("CIRAM (nametables)", b"")
                    )
                    ge_res = run_go_explore_nes(
                        adapter,
                        cur_ckpt,
                        ram_map,
                        cfg=GoExploreConfig(
                            waves=go_explore_burst_waves,
                            cells_per_wave=2,
                            trials_per_cell=16,
                            horizon_frames=min(go_explore_horizon, rem_after),
                            workers=workers,
                            allow_socd=allow_socd,
                            verify_runs=0,
                            verify_top_k=0,
                            save_memory=save_memory,
                            track_pc_novelty=True,
                            seed=seed + stalls_encountered * 17,
                        ),
                    )
                    ckpt_pfx_n = sum(1 for line in cur_ckpt.movie_prefix if line.startswith("|"))
                    best_delta = ge_res.furthest_path[ckpt_pfx_n : ckpt_pfx_n + rem_after]
                    new_room = tuple(int(v) for v in ge_res.furthest_cell.get("room", ()))
                    new_wx = int(ge_res.furthest_cell.get("world_x", cur_wx))
                    new_ciram = cur_ciram
                    if best_delta:
                        post_ciram = _ciram_digest(
                            adapter.read_domains_at(cur_ckpt, best_delta, domains=("CIRAM (nametables)",))[0].get(
                                "CIRAM (nametables)", b""
                            )
                        )
                        new_ciram = post_ciram
                    for d in ge_res.discoveries:
                        if d.room != cur_room and len(d.entries) > ckpt_pfx_n:
                            cand_d = d.entries[ckpt_pfx_n : ckpt_pfx_n + rem_after]
                            if cand_d:
                                best_delta = cand_d
                                new_room = d.room
                                new_wx = d.world_x
                                break
                    progressed = bool(
                        best_delta
                        and (new_room != cur_room or abs(new_wx - cur_wx) >= 16 or (cur_ciram != 0 and new_ciram != cur_ciram))
                    )
                    if progressed:
                        stalls_bridged += 1
                        consecutive_unbridged = 0
                        if cur_ciram != 0 and new_ciram != cur_ciram:
                            scene_changes += 1
                            scene_frames.append(len(collected) + len(best_delta))
                        collected.extend(best_delta)
                        cur_ckpt = adapter.advance_checkpoint(cur_ckpt, best_delta)
                        temp_ckpts.append(cur_ckpt)
                        seed_offsets.append(len(collected))
                        if new_room:
                            seen_rooms.add(new_room)
                        if memory is not None:
                            memory.save_skill(
                                f"stall_bridge_{stalls_encountered}",
                                code,
                                macro_entries=best_delta[:go_explore_horizon],
                            )
                        events.append(
                            {
                                "segment": segments_run,
                                "frame": len(collected),
                                "event": "go_explore_stall_bridge",
                                "frames_added": len(best_delta),
                                "new_room": list(new_room),
                                "new_world_x": new_wx,
                            }
                        )
                        continue
                consecutive_unbridged += 1
                if consecutive_unbridged == 1:
                    reverse_next = True
                elif consecutive_unbridged >= 2:
                    break
            elif not seg_entries:
                break

        full_movie = list(start_ckpt.movie_prefix) + collected
        fm2_text, fm2_socd = nes_entries_to_fm2(
            full_movie,
            rom_name=adapter.game.name,
            allow_socd=allow_socd,
            comment=(
                f"AutoPILOT full-level frames={len(collected)} rooms={len(seen_rooms)} "
                f"stalls_bridged={stalls_bridged}/{stalls_encountered}"
            ),
        )
        if memory is not None and collected:
            memory.append_finding_note(
                "Full-level AutoPILOT",
                f"frames={len(collected)}, rooms={len(seen_rooms)}, "
                f"scene_changes={scene_changes}, stalls_bridged={stalls_bridged}/{stalls_encountered}",
            )
            memory.save_regression_fm2("full_level_autopilot", collected, allow_socd=allow_socd)

        return FullLevelAutopilotResult(
            total_frames=len(collected),
            abs_frame=start_ckpt.frame + len(collected),
            segments_run=segments_run,
            scene_changes=scene_changes,
            stalls_encountered=stalls_encountered,
            stalls_bridged=stalls_bridged,
            rooms_visited=[list(r) for r in sorted(seen_rooms)],
            checkpoints_saved=len(temp_ckpts),
            chimera_entries=collected,
            full_movie_lines=full_movie,
            fm2_text=fm2_text,
            socd_used=any_socd or fm2_socd,
            wake_reason=last_wake_reason,
            events=events,
            seed_entries_offsets=seed_offsets,
            final_ram=cur_ckpt.ram,
            scene_transitions=tuple(sorted(set(scene_frames))),
        )
    finally:
        for tc in temp_ckpts:
            tc.close()


@dataclass
class Phase4eCampaignConfig:
    """Configuration for closed-loop AutoPILOT -> Concolic v2 -> Go-Explore -> AutoResearch -> .fm2 chaining."""

    max_intro_frames: int = 1800
    autopilot_frames: int = 2400
    segment_max_frames: int = 400
    go_explore_waves: int = 100
    go_explore_cells_per_wave: int = 4
    go_explore_trials_per_cell: int = 24
    go_explore_horizon: int = 24
    autoresearch_max_segments: int = 12
    autoresearch_route_variants: int = 32
    min_timesave: int = 1
    min_rta_width: int = 2
    workers: int = 8
    verify_runs: int = 10
    allow_socd: bool = False
    allowed_buttons: int = 0xF3
    save_memory: bool = True
    export_fm2_path: Path | None = None
    baseline_fm2_path: Path | None = None
    cycle_accurate_check: bool = True
    mesen_bin: Path | str | None = None
    seed: int = 20261204


@dataclass
class Phase4eCampaignResult:
    """Full end-to-end report with honest cold proof and cycle-accurate status."""

    intro_frames: int
    intro_fallback: bool
    ram_map: dict[str, Any]
    autopilot: dict[str, Any]
    concolic_targets_solved: int
    concolic_flips: list[dict[str, Any]]
    go_explore_cells: int
    go_explore_frames_emulated: int
    go_explore_emu_fps: float
    go_explore_verified_anomalies: list[dict[str, Any]]
    go_explore_local_shortcuts: int
    autoresearch_segments: int
    autoresearch_kept: int
    autoresearch_timesave_frames: int
    autoresearch_log: list[dict[str, Any]]
    stitched_frames: int
    full_cold_verified: bool | None
    full_cold_detail: str
    socd_used: bool
    cycle_accurate_check: dict[str, Any]
    fm2_path: str | None
    elapsed_sec: float
    baseline_source: str = "autopilot_blind_loop"
    level_clear_detected: bool = False
    level_clear_frame: int | None = None
    level_clear: dict[str, Any] = field(default_factory=dict)
    autopilot_loop_trim_frames: int = 0
    level_route_timesave_frames: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _find_gameplay_start_in_movie(
    adapter: ChimeraAdapter,
    rows: Sequence[str],
) -> int:
    """Locate earliest frame along a recorded NES movie where pad input controls OAM/RAM."""
    from retrotas.adapters.quickernes_native import entries_to_pad_bytes, quickernes_native_available
    from retrotas.probes.oracles import _probe_pad_oam_responsive

    seq = [l for l in rows if l.startswith("|")]
    if len(seq) < 16 or not quickernes_native_available():
        return 0
    rom_bytes = adapter.game.read_bytes()
    pad_bytes = entries_to_pad_bytes(seq)
    limit = min(len(pad_bytes) - 12, 900)
    with QuickerNesHandle(rom_bytes) as h:
        st0 = h.save_state()
        if _probe_pad_oam_responsive(h, st0):
            return 0
        h.load_state(st0)
        for idx in range(limit):
            h.step(pad_bytes[idx], render=False)
            f = idx + 1
            if f % 16 == 0 or (idx > 0 and pad_bytes[idx - 1] != 0 and pad_bytes[idx] == 0):
                st = h.save_state()
                if _probe_pad_oam_responsive(h, st):
                    return f
                h.load_state(st)
    return 0


def run_phase4e_campaign(
    adapter: ChimeraAdapter,
    cfg: Phase4eCampaignConfig | None = None,
) -> Phase4eCampaignResult:
    """Execute end-to-end closed-loop NES campaign connecting AutoPILOT, Concolic Z3 v2, Go-Explore, and AutoResearch."""
    import time

    from retrotas.analysis.concolic_z3 import solve_concolic_branch_flip
    from retrotas.analysis.disasm6502 import disassemble_all_banks
    from retrotas.analysis.ram_tracker import (
        IntroReachResult,
        auto_reach_gameplay_with_status,
        capture_timeline_and_ciram_transitions,
        refine_ram_map_from_timeline,
    )
    from retrotas.analysis.static_flaws import scan_static_flaws
    from retrotas.fuzz.go_explore import (
        GoExploreConfig,
        build_go_explore_seeds_from_entries,
        run_go_explore_nes,
    )
    from retrotas.fuzz.hunter import _find_reachable_flaws_in_window, _ram_map_to_known_vars, probe_wall_barriers
    from retrotas.probes.detectors import WallBarrier
    from retrotas.probes.oracles import detect_level_clear
    from retrotas.verify.mesen_cross_check import verify_nes_with_mesen2
    from retrotas.verify.verifier import verify_chimera_cold

    t0 = time.perf_counter()
    ccfg = cfg or Phase4eCampaignConfig()
    if ccfg.baseline_fm2_path is not None:
        base_fm2_lines = load_nes_movie_lines(ccfg.baseline_fm2_path, allow_socd=ccfg.allow_socd)
        hdr_b = [l for l in base_fm2_lines if not l.startswith("|")]
        rows_b = [l for l in base_fm2_lines if l.startswith("|")]
        if not rows_b:
            raise ValueError(f"--baseline-fm2 has zero input frames: {ccfg.baseline_fm2_path}")
        start_f_b = _find_gameplay_start_in_movie(adapter, rows_b)
        eff_hdr = hdr_b or ["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"]
        intro = IntroReachResult(
            frame=start_f_b,
            movie_lines=eff_hdr + rows_b[:start_f_b],
            used_fallback=False,
            tier=3,
            pattern_name="baseline_fm2",
            scene_transitions=(),
        )
        baseline_tail_from_fm2: list[str] | None = rows_b[start_f_b:]
    else:
        intro = auto_reach_gameplay_with_status(adapter, max_intro_frames=ccfg.max_intro_frames)
        baseline_tail_from_fm2 = None

    ckpt0 = adapter.create_checkpoint(intro.movie_lines, intro.frame, diskless=True)
    seeds: list[Checkpoint] = []

    try:
        rollout = (["|.......R|"] * 24) + (["|A......R|"] * 8) + (["|.B.....R|"] * 24) + (["|A......R|"] * 8)
        tl_init = adapter.capture_full_ram_timeline(ckpt0, rollout)
        ram_map_init = auto_discover_nes_ram(adapter, ckpt0, movie_entries=rollout, ram_timeline=tl_init)
        bmap0, _, _, _ = adapter.run_pc_probe(ckpt0, rollout)

        if baseline_tail_from_fm2 is None:
            ap_res = run_full_level_autopilot(
                adapter,
                ckpt0,
                ram_map_init,
                max_frames=ccfg.autopilot_frames,
                segment_max_frames=ccfg.segment_max_frames,
                stagnation_frames=72,
                go_explore_burst_waves=6,
                go_explore_horizon=ccfg.go_explore_horizon,
                workers=ccfg.workers,
                allow_socd=ccfg.allow_socd,
                allowed_buttons=ccfg.allowed_buttons,
                save_memory=ccfg.save_memory,
                seed=ccfg.seed,
            )
            route_entries = list(ap_res.chimera_entries)
            ap_scene_hints = ap_res.scene_transitions
            ap_dict = ap_res.to_dict()
        else:
            route_entries = list(baseline_tail_from_fm2)
            ap_scene_hints = ()
            ap_dict = {
                "total_frames": len(route_entries),
                "abs_frame": intro.frame + len(route_entries),
                "segments_run": 1,
                "scene_changes": 0,
                "stalls_encountered": 0,
                "stalls_bridged": 0,
                "rooms_visited": [],
                "checkpoints_saved": 0,
                "socd_used": False,
                "wake_reason": "baseline_fm2",
                "baseline_fm2": str(ccfg.baseline_fm2_path),
                "scene_transitions": (),
            }

        long_limit = min(
            len(route_entries),
            max(600, min(1500, max(ap_scene_hints, default=0) + 64)),
        )
        long_seq = route_entries[: max(long_limit, min(len(route_entries), 1500))] if route_entries else rollout
        tl_long, wram_long, ciram_windows = capture_timeline_and_ciram_transitions(adapter, ckpt0, long_seq)
        # Trust native HUD-masked CIRAM/PALRAM screen-load clusters directly when available;
        # pass empty set() when ciram_windows is empty so coordinator doesn't hallucinate room IDs on pure scrolling stages.
        eff_scene_pts: set[int] = (
            {(lo + hi) // 2 for lo, hi in ciram_windows}
            if ciram_windows
            else set()
        )
        ram_map = refine_ram_map_from_timeline(
            ram_map_init,
            tl_long,
            scene_transitions=eff_scene_pts,
            transition_windows=ciram_windows or None,
            frames_wram=wram_long or None,
        )
        lc_res = detect_level_clear(adapter, ckpt0, route_entries, ram_map=ram_map)
        if baseline_tail_from_fm2 is not None:
            baseline_source = "baseline_fm2"
            ap_dict["scene_changes"] = len(ciram_windows)
            ap_dict["scene_transitions"] = tuple((lo + hi) // 2 for lo, hi in ciram_windows)
        elif lc_res.level_clear_detected:
            baseline_source = "autopilot_level_clear"
        else:
            baseline_source = "autopilot_blind_loop"

        all_banks = disassemble_all_banks(
            ckpt0.prg_rom,
            mapper_id=ckpt0.mapper_id,
            ines_header=ckpt0.ines_header or None,
        )
        static_flaws = scan_static_flaws(
            all_banks,
            oracle_filter="all",
            filter_noise=True,
            use_z3=True,
            max_findings=60,
            known_vars=_ram_map_to_known_vars(ram_map),
            visited_pc_bitmap=bmap0,
        )
        reach_flaws = _find_reachable_flaws_in_window(
            adapter,
            ckpt0,
            static_flaws,
            48,
            ppu_stack_pcs=ram_map.ppu_stack_pcs,
            max_to_check=24,
            limit=8,
            allowed_buttons=ccfg.allowed_buttons,
        )
        target_pcs = [f.pc for f in (reach_flaws or static_flaws[:8])]

        seeds_all = build_go_explore_seeds_from_entries(
            adapter,
            ckpt0,
            route_entries,
            ram_map,
            stride_frames=48,
        )
        if len(seeds_all) > 24:
            step = max(1, len(seeds_all) // 24)
            seeds = seeds_all[::step][:24]
            for s in seeds_all:
                if s not in seeds:
                    s.close()
        else:
            seeds = seeds_all

        all_barriers: list[WallBarrier] = []
        seen_w: set[tuple[str, int]] = set()
        for pt in [ckpt0] + [seeds[i] for i in (len(seeds) // 3, (2 * len(seeds)) // 3) if 0 <= i < len(seeds)]:
            for wb, _ in probe_wall_barriers(
                adapter,
                pt,
                x_addr=ram_map.player_x_addr,
                x_hi_addr=ram_map.player_x_hi_addr,
                y_addr=ram_map.player_y_addr,
                horizon=32,
            ):
                wk = (wb.direction, wb.wall_x // 8)
                if wk not in seen_w:
                    seen_w.add(wk)
                    all_barriers.append(wb)

        concolic_flips: list[dict[str, Any]] = []
        concolic_macros: list[list[str]] = []
        seen_macro_tuples: set[tuple[str, ...]] = set()
        anchor_pts: list[tuple[str, Checkpoint]] = [("gameplay_start", ckpt0)]
        if seeds:
            anchor_pts.append(("frontier_mid", seeds[len(seeds) // 2]))
        for tag, anc in anchor_pts:
            try:
                cres = solve_concolic_branch_flip(
                    adapter,
                    anc,
                    seed_entries=["|........|"] * 4,
                    target_pcs=target_pcs,
                    controller_addr=ram_map.controller_addr,
                    allowed_buttons=ccfg.allowed_buttons,
                    allow_socd=ccfg.allow_socd,
                    verify_runs=min(ccfg.verify_runs, 10),
                    max_candidates=6,
                    max_frames=8,
                    unroll_schedule=(4, 8),
                )
                if cres.solved and cres.candidate_entries and (ccfg.allow_socd or not cres.socd_used):
                    mt = tuple(cres.candidate_entries)
                    if mt not in seen_macro_tuples:
                        seen_macro_tuples.add(mt)
                        pad_tail = cres.candidate_entries + ["|.......R|"] * max(0, 16 - len(cres.candidate_entries))
                        concolic_macros.append(pad_tail[:24])
                concolic_flips.append(
                    {
                        "anchor": tag,
                        "anchor_frame": anc.frame,
                        "solved": cres.solved,
                        "branch_pc": f"0x{cres.branch_pc:04X}" if cres.branch_pc is not None else None,
                        "alt_pc": f"0x{cres.alt_pc:04X}" if cres.alt_pc is not None else None,
                        "target_pc": f"0x{cres.target_pc:04X}" if cres.target_pc is not None else None,
                        "horizon_frames": cres.horizon_frames,
                        "taint_branches_seen": cres.taint_branches_seen,
                        "branch_flipped_in_emu": cres.branch_flipped_in_emu,
                        "target_reached_in_emu": cres.target_reached_in_emu,
                        "cold_verified": cres.cold_verified,
                        "socd_used": cres.socd_used,
                    }
                )
            except Exception as exc:
                concolic_flips.append({"anchor": tag, "solved": False, "error": f"{type(exc).__name__}: {exc}"})

        # Escalate up to 2 distinct physics/gate flaw PCs directly into multi-frame macros
        extra_attempts = 0
        for extra_fl in static_flaws[:6]:
            if len(concolic_macros) >= 4 or extra_attempts >= 2:
                break
            if extra_fl.kind not in ("subpixel_zipping_candidate", "unclamped_coord_or_speed_math", "gate_flag_bypass"):
                continue
            extra_attempts += 1
            try:
                ex_res = solve_concolic_branch_flip(
                    adapter,
                    ckpt0,
                    seed_entries=["|........|"] * 4,
                    target_pc=extra_fl.pc,
                    controller_addr=ram_map.controller_addr,
                    allowed_buttons=ccfg.allowed_buttons,
                    allow_socd=ccfg.allow_socd,
                    verify_runs=0,
                    max_candidates=4,
                    max_frames=4,
                    unroll_schedule=(2, 4),
                )
                if ex_res.solved and ex_res.candidate_entries and (ccfg.allow_socd or not ex_res.socd_used):
                    mt = tuple(ex_res.candidate_entries)
                    if mt not in seen_macro_tuples:
                        seen_macro_tuples.add(mt)
                        pad_tail = ex_res.candidate_entries + ["|.......R|"] * max(0, 16 - len(ex_res.candidate_entries))
                        concolic_macros.append(pad_tail[:24])
                        concolic_flips.append(
                            {
                                "anchor": f"static_flaw_{extra_fl.flaw_id}",
                                "anchor_frame": ckpt0.frame,
                                "solved": ex_res.solved,
                                "branch_pc": f"0x{ex_res.branch_pc:04X}" if ex_res.branch_pc is not None else None,
                                "alt_pc": f"0x{ex_res.alt_pc:04X}" if ex_res.alt_pc is not None else None,
                                "target_pc": f"0x{ex_res.target_pc:04X}" if ex_res.target_pc is not None else None,
                                "horizon_frames": ex_res.horizon_frames,
                                "taint_branches_seen": ex_res.taint_branches_seen,
                                "branch_flipped_in_emu": ex_res.branch_flipped_in_emu,
                                "target_reached_in_emu": ex_res.target_reached_in_emu,
                                "cold_verified": ex_res.cold_verified,
                                "socd_used": ex_res.socd_used,
                            }
                        )
            except Exception:
                pass

        ge_res = run_go_explore_nes(
            adapter,
            ckpt0,
            ram_map,
            cfg=GoExploreConfig(
                waves=ccfg.go_explore_waves,
                cells_per_wave=ccfg.go_explore_cells_per_wave,
                trials_per_cell=ccfg.go_explore_trials_per_cell,
                horizon_frames=ccfg.go_explore_horizon,
                workers=ccfg.workers,
                allow_socd=ccfg.allow_socd,
                verify_runs=ccfg.verify_runs,
                verify_top_k=4,
                save_memory=ccfg.save_memory,
                use_concolic=True,
                concolic_budget=3,
                track_pc_novelty=True,
                wall_barriers=tuple(all_barriers),
                target_pcs=tuple(target_pcs[:12]),
                seed=ccfg.seed,
            ),
            seed_checkpoints=seeds,
            macro_library=concolic_macros,
        )

        header_lines = [l for l in intro.movie_lines if not l.startswith("|")] or [f"LogKey:{ckpt0.input_key}"]
        intro_rows = [l for l in intro.movie_lines if l.startswith("|")]
        verified_anomalies: list[dict[str, Any]] = []
        ge_macros: list[list[str]] = []
        local_shortcuts = 0
        for d in ge_res.discoveries:
            if d.classification == "local_cell_shortcut":
                local_shortcuts += 1
                if d.timesave_frames >= 4 and len(ge_macros) < 4 and len(d.entries) > len(intro_rows):
                    ge_macros.append(d.entries[-min(24, len(d.entries) - len(intro_rows)) :])
                continue
            if d.classification == "frontier_room_transition":
                continue
            socd_flag = d.socd_used or any(has_socd_conflict(line) for line in d.entries)
            if d.cold_verified is None and ccfg.verify_runs > 0 and len(verified_anomalies) < 8:
                v = adapter.cold_replay_verify(header_lines + d.entries, runs=ccfg.verify_runs)
                d.cold_verified = v.passed
                d.cold_detail = v.detail
            if d.cold_verified and not socd_flag:
                if len(ge_macros) < 6 and len(d.entries) > len(intro_rows):
                    ge_macros.append(d.entries[-min(24, len(d.entries) - len(intro_rows)) :])
                verified_anomalies.append(
                    {
                        "classification": d.classification,
                        "kind": d.kind,
                        "frame": d.frame,
                        "timesave_frames": d.timesave_frames,
                        "world_x": d.world_x,
                        "room": list(d.room),
                        "cold_verified": True,
                        "cold_detail": d.cold_detail,
                        "socd_used": False,
                        "requires_cycle_accurate_emu": d.requires_cycle_accurate_emu,
                    }
                )

        # Feed real route (--baseline-fm2 or level-clear-trimmed AutoPILOT) + Z3/GE macros into AutoResearch
        ge_tail = ge_res.furthest_path[len(intro_rows) :] if len(ge_res.furthest_path) > len(intro_rows) else []
        if baseline_tail_from_fm2 is not None:
            best_tail = list(baseline_tail_from_fm2)
        elif baseline_source == "autopilot_level_clear" and lc_res.clear_frame is not None:
            best_tail = route_entries[: min(len(route_entries), lc_res.clear_frame + 56)]
        else:
            best_tail = route_entries if len(route_entries) >= len(ge_tail) else ge_tail
        base_movie = header_lines + intro_rows + best_tail
        ar_res = run_autoresearch_segments(
            adapter,
            movie_lines=base_movie,
            cfg=AutoresearchConfig(
                start_frame=intro.frame,
                max_segments=ccfg.autoresearch_max_segments,
                min_timesave=ccfg.min_timesave,
                min_rta_width=ccfg.min_rta_width,
                allow_socd=ccfg.allow_socd,
                route_variants=ccfg.autoresearch_route_variants,
                flaw_trials=16,
                workers=ccfg.workers,
                allowed_buttons=ccfg.allowed_buttons,
                verify_runs=ccfg.verify_runs,
                room_addrs=ram_map.room_addrs,
                ram_x_addr=ram_map.player_x_addr,
                ram_y_addr=ram_map.player_y_addr,
                scene_transitions=tuple((lo + hi) // 2 for lo, hi in ciram_windows) or ap_scene_hints,
                extra_macros=concolic_macros + ge_macros,
                optimize_waypoints=True,
                use_cache=ccfg.save_memory,
                export_fm2_path=ccfg.export_fm2_path,
                seed=ccfg.seed,
                baseline_source=baseline_source,
                level_clear_detected=lc_res.level_clear_detected,
                level_clear_frame=lc_res.clear_frame,
                level_clear_detail=lc_res.to_dict(),
            ),
        )

        stitched_lines = list(ar_res["stitched_movie_lines"])
        socd_final = bool(ar_res["socd_used"]) or any(has_socd_conflict(l) for l in stitched_lines if l.startswith("|"))
        cold_ok: bool | None = None
        cold_det = ""
        final_ram_exp: bytes | None = None
        if ccfg.verify_runs > 0 and stitched_lines:
            vc = verify_chimera_cold(adapter, stitched_lines, runs=ccfg.verify_runs)
            cold_ok = vc.passed
            cold_det = vc.detail
            final_ram_exp = vc.final_ram

        mesen_dict: dict[str, Any] = {"available": False, "executed": False, "detail": "skipped"}
        if ccfg.cycle_accurate_check:
            chk_addrs = tuple(
                a
                for a in (
                    ram_map.player_x_addr,
                    ram_map.player_x_hi_addr,
                    ram_map.player_y_addr,
                    *ram_map.room_addrs,
                )
                if a is not None and 0 <= a < 2048
            )
            mres = verify_nes_with_mesen2(
                adapter.game,
                stitched_lines,
                expected_ram=final_ram_exp,
                check_addrs=chk_addrs or None,
                strict_full_ram=(len(chk_addrs) == 0),
                allow_socd=ccfg.allow_socd,
                mesen_bin=ccfg.mesen_bin,
            )
            mesen_dict = mres.to_dict()

        if ccfg.save_memory and stitched_lines:
            gm = GameMemory.for_rom(adapter.game)
            gm.save_regression_fm2(
                "phase4e_campaign",
                [l for l in stitched_lines if l.startswith("|")],
                allow_socd=ccfg.allow_socd,
            )
            gm.append_finding_note(
                "Phase 4E Campaign",
                f"kept={ar_res['kept_segments']}/{ar_res['segments_evaluated']} "
                f"(+{ar_res['total_timesave_frames']}f), cells={ge_res.cells_discovered}, "
                f"concolic_solved={sum(1 for c in concolic_flips if c.get('solved'))}/{len(concolic_flips)}, "
                f"cold={cold_ok}",
            )

        return Phase4eCampaignResult(
            intro_frames=intro.frame,
            intro_fallback=intro.used_fallback,
            ram_map=ram_map.to_dict(),
            autopilot=ap_dict,
            concolic_targets_solved=sum(1 for c in concolic_flips if c.get("solved") and c.get("cold_verified") is not False),
            concolic_flips=concolic_flips,
            go_explore_cells=ge_res.cells_discovered,
            go_explore_frames_emulated=ge_res.total_frames_emulated,
            go_explore_emu_fps=round(ge_res.emu_fps, 1),
            go_explore_verified_anomalies=verified_anomalies,
            go_explore_local_shortcuts=local_shortcuts,
            autoresearch_segments=int(ar_res["segments_evaluated"]),
            autoresearch_kept=int(ar_res["kept_segments"]),
            autoresearch_timesave_frames=int(ar_res["total_timesave_frames"]),
            autoresearch_log=list(ar_res["autoresearch_log"]),
            stitched_frames=int(ar_res["stitched_frames"]),
            full_cold_verified=cold_ok,
            full_cold_detail=cold_det,
            socd_used=socd_final,
            cycle_accurate_check=mesen_dict,
            fm2_path=ar_res.get("fm2_path"),
            elapsed_sec=round(time.perf_counter() - t0, 3),
            baseline_source=baseline_source,
            level_clear_detected=lc_res.level_clear_detected,
            level_clear_frame=lc_res.clear_frame,
            level_clear=lc_res.to_dict(),
            autopilot_loop_trim_frames=int(ar_res["autopilot_loop_trim_frames"]),
            level_route_timesave_frames=int(ar_res["level_route_timesave_frames"]),
        )
    finally:
        for sc in seeds:
            sc.close()
        ckpt0.close()
