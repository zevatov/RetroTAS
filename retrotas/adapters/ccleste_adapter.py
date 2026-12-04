"""High-speed in-memory savestate and fuzzing adapter for Celeste Classic (ccleste)."""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from retrotas.paths import resolve_ccleste_paths, resolve_celeste_host_c, resolve_retrotas_root

ROOT = resolve_retrotas_root()
DEFAULT_CELESTE_SRC, DEFAULT_CELESTE_LIB = resolve_ccleste_paths()
PINNED_COMMIT = "261d96f15af430b8111abc7a5250229246654f52"

BTN_LEFT = 1 << 0
BTN_RIGHT = 1 << 1
BTN_UP = 1 << 2
BTN_DOWN = 1 << 3
BTN_JUMP = 1 << 4
BTN_DASH = 1 << 5


@dataclass(frozen=True)
class CelesteObject:
    slot: int
    type_id: int
    type_name: str
    x: float
    y: float
    vx: float
    vy: float
    state: int
    hitbox_x: int
    hitbox_y: int
    hitbox_w: int


@dataclass(frozen=True)
class CelesteState:
    level_index: int
    room_x: int
    room_y: int
    deaths: int
    game_frames: int
    active_objects: int
    has_key: bool
    freeze: int
    visible: bool
    x: float
    y: float
    vx: float
    vy: float
    grounded: bool
    djump: int
    dash_time: int
    grace: int
    spike_overlap: bool
    solid_overlap: bool

    def digest(self) -> str:
        payload = (
            f"{self.level_index}:{self.deaths}:{self.visible}:{self.x:.4f}:{self.y:.4f}:"
            f"{self.vx:.4f}:{self.vy:.4f}:{self.djump}:{self.spike_overlap}:{self.solid_overlap}"
        )
        return sha256(payload.encode()).hexdigest()[:16]


def _shared_lib_flags() -> list[str]:
    return ["-dynamiclib"] if sys.platform == "darwin" else ["-shared", "-fPIC"]


def ensure_celeste_built(source: Path | None = None, lib: Path | None = None) -> Path:
    def_src, def_lib = resolve_ccleste_paths()
    src_p = source if source is not None else def_src
    lib_p = lib if lib is not None else def_lib
    if not (src_p / "celeste.c").exists():
        raise FileNotFoundError(f"ccleste source not found at {src_p}")
    lib_p.parent.mkdir(parents=True, exist_ok=True)
    host_c = resolve_celeste_host_c()
    subprocess.run(
        [
            "cc",
            "-O2",
            "-std=c99",
            "-Wall",
            "-Wextra",
            "-Wno-unused-parameter",
            "-I",
            str(src_p),
            *_shared_lib_flags(),
            "-o",
            str(lib_p),
            str(host_c),
            "-lm",
        ],
        check=True,
    )
    return lib_p


class CelesteAdapter:
    """In-memory savestate runner and cold-replay verifier for ccleste."""

    def __init__(self, source: Path | None = None, lib: Path | None = None) -> None:
        def_src, def_lib = resolve_ccleste_paths()
        self.source = (source if source is not None else def_src).resolve()
        self.lib_path = (lib if lib is not None else def_lib).resolve()
        host_c = resolve_celeste_host_c()
        if not self.lib_path.exists() or (host_c.exists() and host_c.stat().st_mtime > self.lib_path.stat().st_mtime):
            ensure_celeste_built(self.source, self.lib_path)
        self._lib = self._load_lib(self.lib_path)
        self._state_size = int(self._lib.game_state_size())

    @staticmethod
    def _load_lib(path: Path) -> ctypes.CDLL:
        lib = ctypes.CDLL(str(path))
        lib.game_init.argtypes = (ctypes.c_uint,)
        lib.game_init.restype = None
        lib.game_step.argtypes = (ctypes.c_uint,)
        lib.game_step.restype = None
        lib.game_tile.argtypes = (ctypes.c_int, ctypes.c_int)
        lib.game_tile.restype = ctypes.c_int
        lib.game_raw_tile.argtypes = (ctypes.c_int, ctypes.c_int)
        lib.game_raw_tile.restype = ctypes.c_int
        lib.game_tile_flags.argtypes = (ctypes.c_int,)
        lib.game_tile_flags.restype = ctypes.c_int
        lib.game_objects.argtypes = (ctypes.POINTER(ctypes.c_double), ctypes.c_int)
        lib.game_objects.restype = ctypes.c_int
        lib.game_object_type_name.argtypes = (ctypes.c_int,)
        lib.game_object_type_name.restype = ctypes.c_char_p
        lib.game_state_size.argtypes = ()
        lib.game_state_size.restype = ctypes.c_size_t
        lib.game_save_state.argtypes = (ctypes.c_void_p,)
        lib.game_save_state.restype = None
        lib.game_load_state.argtypes = (ctypes.c_void_p,)
        lib.game_load_state.restype = None
        lib.game_extended_state.argtypes = (ctypes.POINTER(ctypes.c_double),)
        lib.game_extended_state.restype = ctypes.c_int
        lib.game_load_room.argtypes = (ctypes.c_int, ctypes.c_uint)
        lib.game_load_room.restype = None
        lib.game_room_has_key_or_chest.argtypes = ()
        lib.game_room_has_key_or_chest.restype = ctypes.c_int
        return lib

    def load_tas_inputs(self) -> list[int]:
        raw = (self.source / "test-tas.txt").read_text(encoding="utf-8").strip()
        return [int(tok) for tok in raw.split(",") if tok.strip()]

    def reset_with_prefix(self, prefix_inputs: list[int], *, seed: int = 1234) -> None:
        self._lib.game_init(seed)
        for btn in prefix_inputs:
            self._lib.game_step(btn)

    def reset_with_room(self, level_index: int, *, seed: int = 1234) -> None:
        self._lib.game_load_room(int(level_index), seed)

    def room_has_key_or_chest(self) -> bool:
        return bool(self._lib.game_room_has_key_or_chest())

    def step(self, buttons: int) -> CelesteState:
        self._lib.game_step(buttons)
        return self.observe()

    def observe(self) -> CelesteState:
        arr = (ctypes.c_double * 18)()
        vis = bool(self._lib.game_extended_state(arr))
        return CelesteState(
            level_index=int(arr[0]),
            room_x=int(arr[1]),
            room_y=int(arr[2]),
            deaths=int(arr[3]),
            game_frames=int(arr[4]),
            active_objects=int(arr[5]),
            has_key=bool(arr[6]),
            freeze=int(arr[7]),
            visible=vis,
            x=float(arr[8]),
            y=float(arr[9]),
            vx=float(arr[10]),
            vy=float(arr[11]),
            grounded=bool(arr[12]),
            djump=int(arr[13]),
            dash_time=int(arr[14]),
            grace=int(arr[15]),
            spike_overlap=bool(arr[16]),
            solid_overlap=bool(arr[17]),
        )

    def tilemap(self) -> list[str]:
        return ["".join(".#^"[self._lib.game_tile(x, y)] for x in range(16)) for y in range(16)]

    def raw_tilemap(self) -> list[list[int]]:
        return [[int(self._lib.game_raw_tile(x, y)) for x in range(16)] for y in range(16)]

    def objects(self) -> list[CelesteObject]:
        max_objs = 32
        arr = (ctypes.c_double * (max_objs * 10))()
        count = int(self._lib.game_objects(arr, max_objs))
        out: list[CelesteObject] = []
        for idx in range(count):
            base = idx * 10
            tid = int(arr[base + 1])
            raw_name = self._lib.game_object_type_name(tid)
            tname = raw_name.decode("utf-8", errors="replace") if raw_name else f"TYPE_{tid}"
            out.append(
                CelesteObject(
                    slot=int(arr[base + 0]),
                    type_id=tid,
                    type_name=tname,
                    x=float(arr[base + 2]),
                    y=float(arr[base + 3]),
                    vx=float(arr[base + 4]),
                    vy=float(arr[base + 5]),
                    state=int(arr[base + 6]),
                    hitbox_x=int(arr[base + 7]),
                    hitbox_y=int(arr[base + 8]),
                    hitbox_w=int(arr[base + 9]),
                )
            )
        return out

    def rich_tilemap(self) -> list[str]:
        """Render 16x16 room grid showing spikes (^v<>), ice (=), solid (#), and special object tiles."""
        special = {
            17: "^",  # up spike
            27: "v",  # down spike
            43: "<",  # right-facing/left-wall spike
            59: ">",  # left-facing/right-wall spike
            8: "K",   # key
            18: "S",  # spring
            20: "C",  # chest
            22: "B",  # balloon
            23: "F",  # fall floor
            26: "f",  # fruit
            28: "f",  # fly fruit
            64: "W",  # fake wall
            86: "M",  # message
            96: "G",  # big chest
            118: "E", # flag
        }
        rows: list[str] = []
        for y in range(16):
            chars: list[str] = []
            for x in range(16):
                t = int(self._lib.game_raw_tile(x, y))
                if t in special:
                    chars.append(special[t])
                else:
                    flags = int(self._lib.game_tile_flags(t))
                    if flags & (1 << 4):
                        chars.append("=")
                    elif flags & 1:
                        chars.append("#")
                    else:
                        chars.append(".")
            rows.append("".join(chars))
        return rows

    def inspect_map(self) -> dict[str, object]:
        st = self.observe()
        objs = self.objects()
        return {
            "level_index": st.level_index,
            "meters": (st.level_index + 1) * 100,
            "room": {"x": st.room_x, "y": st.room_y},
            "player": {
                "x": round(st.x, 3),
                "y": round(st.y, 3),
                "vx": round(st.vx, 3),
                "vy": round(st.vy, 3),
                "grounded": st.grounded,
                "djump": st.djump,
                "has_key": st.has_key,
                "visible": st.visible,
                "deaths": st.deaths,
            },
            "rich_tilemap": self.rich_tilemap(),
            "objects": [
                {
                    "slot": o.slot,
                    "type": o.type_name,
                    "x": round(o.x, 2),
                    "y": round(o.y, 2),
                    "vx": round(o.vx, 2),
                    "vy": round(o.vy, 2),
                    "state": o.state,
                    "dx_from_player": round(o.x - st.x, 2),
                    "dy_from_player": round(o.y - st.y, 2),
                }
                for o in objs
            ],
            "raw_tiles": self.raw_tilemap(),
        }

    def save_state(self) -> bytes:
        buf = (ctypes.c_ubyte * self._state_size)()
        self._lib.game_save_state(buf)
        return bytes(buf)

    def load_state(self, state: bytes) -> None:
        if len(state) != self._state_size:
            raise ValueError(f"expected state size {self._state_size}, got {len(state)}")
        buf = (ctypes.c_ubyte * self._state_size).from_buffer_copy(state)
        self._lib.game_load_state(buf)

    def run_from_state(self, state: bytes, suffix_inputs: list[int]) -> list[CelesteState]:
        self.load_state(state)
        trace = [self.observe()]
        for btn in suffix_inputs:
            trace.append(self.step(btn))
        return trace

    def cold_verify(
        self,
        full_inputs: list[int],
        *,
        runs: int = 10,
        start_level: int | None = None,
    ) -> tuple[bool, CelesteState, list[str]]:
        """Run full input sequence in `runs` fresh Python subprocesses (from frame 0 or room entry)."""
        payload = json.dumps(full_inputs)
        if start_level is None:
            reset_call = "a.reset_with_prefix(inp); "
        else:
            reset_call = f"a.reset_with_room({int(start_level)}); " + (
                "for b in inp: a.step(b)\n" if False else "[a.step(b) for b in inp]; "
            )
        script = (
            "import json, sys; "
            "from pathlib import Path; "
            "from retrotas.adapters.ccleste_adapter import CelesteAdapter; "
            f"a = CelesteAdapter(Path({str(self.source)!r}), Path({str(self.lib_path)!r})); "
            "inp = json.loads(sys.stdin.read()); "
            + reset_call
            + "s = a.observe(); "
            "print(json.dumps(s.__dict__))"
        )
        digests: list[str] = []
        last_dict: dict[str, object] = {}
        for _ in range(runs):
            res = subprocess.run(
                [sys.executable, "-c", script],
                input=payload,
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            last_dict = json.loads(res.stdout.strip())
            st = CelesteState(**last_dict)  # type: ignore[arg-type]
            digests.append(st.digest())
        final_state = CelesteState(**last_dict)  # type: ignore[arg-type]
        return len(set(digests)) == 1, final_state, sorted(set(digests))
