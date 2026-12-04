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
from typing import Any

from retrotas.adapters.base import ProbeWatch
from retrotas.adapters.chimera_client import (
    Checkpoint,
    ChimeraAdapter,
    ChimeraPipeClient,
    decode_oam,
    normalize_nes_watch,
    read_nes_address_safe,
)
from retrotas.adapters.fm2 import nes_entries_to_fm2
from retrotas.adapters.quickernes_native import (
    QuickerNesClient,
    QuickerNesHandle,
    _parse_nes_line_bits,
    encode_watches,
)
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
        self._last_sig = self._progress_signature(self._init_row)
        self._stagnant_run = 0
        self._prog_ever_changed = False
        self._oam_ever_visible = self._is_oam0_visible(self._init_row)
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

        rst_names: list[str] = self._meta["resets"]
        rst_changed_back = bool(
            rst_names
            and self._prog_ever_changed
            and all(row.get(n) == self._init_row.get(n) for n in rst_names)
        )
        oam_wiped_to_init = bool(
            self._oam_ever_visible
            and not vis_now
            and cur_sig == init_sig
            and rel_f > 4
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
        if cur_sig == self._last_sig:
            self._stagnant_run += 1
        else:
            self._stagnant_run = 0
            self._last_sig = cur_sig
        if self._stagnant_run >= self._cfg.stagnation_frames:
            return self._trigger_wake(
                "stagnation",
                {"stagnant_frames": self._stagnant_run, "signature": list(cur_sig)},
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
    """Per-ROM mute-signature & best-route cache under `.build/retrotas_cache/<rom_sha256[:16]>.json`."""

    def __init__(self, rom_path: Path, cache_dir: Path | None = None) -> None:
        self.rom_path = rom_path
        self.cache_dir = cache_dir if cache_dir is not None else DEFAULT_CACHE_DIR
        digest = sha256(rom_path.read_bytes()).hexdigest()[:16] if rom_path.exists() else sha256(str(rom_path).encode()).hexdigest()[:16]
        self.file_path = self.cache_dir / f"{digest}.json"
        self.mute_signatures: dict[str, set[str]] = {}
        self.kept_history: list[dict[str, Any]] = []
        self._load()

    def _load(self) -> None:
        if not self.file_path.exists():
            return
        try:
            raw = json.loads(self.file_path.read_text(encoding="utf-8"))
        except Exception:
            return
        if isinstance(raw, dict):
            ms = raw.get("mute_signatures", {})
            if isinstance(ms, dict):
                self.mute_signatures = {str(k): {str(x) for x in v} for k, v in ms.items() if isinstance(v, list)}
            kh = raw.get("kept_history", [])
            if isinstance(kh, list):
                self.kept_history = [dict(x) for x in kh if isinstance(x, dict)]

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
    cache_dir: Path | None = DEFAULT_CACHE_DIR
    use_cache: bool = True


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
    from retrotas.analysis.ram_tracker import RoomSegment, auto_reach_gameplay, segment_nes_movie_rooms
    from retrotas.fuzz.hunter import (
        PlaythroughHuntConfig,
        _generate_route_opt_variants,
        _optimize_room_route,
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

    try:
        segments = segment_nes_movie_rooms(timeline, ram_map.room_addrs, offset_frame=0, min_duration=16)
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

        last_end = 0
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
            )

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
                    target_kind="nes_room_goal",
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
                    ram_diffs_sample=[f"autoresearch kept seg {seg.segment_index}: {seg.room_tuple} -> +{timesave}f"],
                )
                disc_k.evidence["strategy"] = rmeta.get("strategy")
                disc_k.evidence["socd_used"] = False
                kept_discoveries.append(disc_k)
                log_item = {
                    "segment_index": seg.segment_index,
                    "room": list(seg.room_tuple),
                    "next_room": list(seg.next_room_tuple),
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
                autoresearch_log.append(log_item)
                if cache is not None:
                    cache.record_keep(log_item)
            else:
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
                        "segment_index": seg.segment_index,
                        "room": list(seg.room_tuple),
                        "decision": "discard",
                        "reason": reason,
                        "timesave_frames": max(0, timesave),
                        "rta_width": rta_width,
                        "cumulative_timesave": total_timesave,
                    }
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

        return {
            "controller_result": controller_res.to_dict() if controller_res is not None else None,
            "ram_map": ram_map.to_dict(),
            "segments_evaluated": len(autoresearch_log),
            "kept_segments": kept_count,
            "discarded_segments": discarded_count,
            "total_timesave_frames": total_timesave,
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
