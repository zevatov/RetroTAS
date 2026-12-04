"""Concolic Z3 Bridge v2: trace-guided 6502 concolic execution (Main+NMI, JSR/RTS, PHA/PLA, indexed arrays, ROM LUTs, V-flag, branch flip)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

from retrotas.adapters.base import CpuStep
from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter
from retrotas.adapters.quickernes_native import (
    FrameTraceCapture,
    FrameTraceStepRecord,
    pc_bitmap_has,
)
from retrotas.analysis.disasm6502 import (
    _MODE_SIZE,
    _OPCODES,
    AllBankDisassembly,
    DisassembledInsn,
    EIGHT_KB_MAPPERS,
    disassemble_all_banks,
    resolve_active_cpu_rom,
)
from retrotas.fuzz.mutators import make_nes_line, sanitize_socd_bits


@dataclass
class ConcolicSolveResult:
    solved: bool
    controller_addr: int
    target_desc: str
    horizon_frames: int
    candidate_entries: list[str]
    socd_used: bool
    z3_model: dict[str, int]
    actual_ram: bytes = b""
    condition_met_in_emu: bool = False
    cold_verified: bool | None = None
    cold_detail: str = ""
    notes: list[str] = field(default_factory=list)


@dataclass
class TaintBranchInfo:
    """Single controller-tainted conditional branch observed along a live 6502 trace."""

    frame: int
    step_idx: int
    pc: int
    mnemonic: str
    taken_in_baseline: bool
    alt_pc: int
    target_pc: int
    fallthrough_pc: int
    reach_pcs: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "frame": self.frame,
            "step_idx": self.step_idx,
            "pc": f"0x{self.pc:04X}",
            "mnemonic": self.mnemonic,
            "taken_in_baseline": self.taken_in_baseline,
            "alt_pc": f"0x{self.alt_pc:04X}",
            "target_pc": f"0x{self.target_pc:04X}",
            "fallthrough_pc": f"0x{self.fallthrough_pc:04X}",
            "reach_sample": [f"0x{p:04X}" for p in self.reach_pcs[:8]],
        }


@dataclass
class ConcolicBranchFlipResult:
    """Result of flipping a controller-tainted conditional branch toward a target or barrier escape."""

    solved: bool
    branch_pc: int | None
    alt_pc: int | None
    target_pc: int | None
    mnemonic: str
    horizon_frames: int
    candidate_entries: list[str]
    socd_used: bool
    z3_model: dict[str, int]
    branch_flipped_in_emu: bool = False
    target_reached_in_emu: bool = False
    taint_branches_seen: int = 0
    cold_verified: bool | None = None
    cold_detail: str = ""
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "solved": self.solved,
            "branch_pc": f"0x{self.branch_pc:04X}" if self.branch_pc is not None else None,
            "alt_pc": f"0x{self.alt_pc:04X}" if self.alt_pc is not None else None,
            "target_pc": f"0x{self.target_pc:04X}" if self.target_pc is not None else None,
            "mnemonic": self.mnemonic,
            "horizon_frames": self.horizon_frames,
            "candidate_entries": list(self.candidate_entries),
            "socd_used": self.socd_used,
            "z3_model": dict(self.z3_model),
            "branch_flipped_in_emu": self.branch_flipped_in_emu,
            "target_reached_in_emu": self.target_reached_in_emu,
            "taint_branches_seen": self.taint_branches_seen,
            "cold_verified": self.cold_verified,
            "cold_detail": self.cold_detail,
            "notes": list(self.notes),
        }


def _reverse_byte(val: int) -> int:
    """Reverse 8 bits (maps MSB-first `$4016` ROL shift byte <-> LSB `.fm2` bitmask)."""
    v = val & 0xFF
    out = 0
    for i in range(8):
        if v & (1 << i):
            out |= 1 << (7 - i)
    return out


def _find_joypad_info(all_banks: AllBankDisassembly) -> tuple[int, bool] | None:
    """Locate primary controller mirror RAM address and whether `$4016` shifts MSB-first (`ROL`)."""
    for bank in all_banks.banks:
        insns = bank.instructions
        for i, ins in enumerate(insns):
            if ins.mnemonic in ("LDA", "LDX", "LDY", "BIT") and ins.memory_address == 0x4016:
                win = insns[i + 1 : i + 16]
                for nxt in win:
                    if nxt.mnemonic == "ROL" and nxt.memory_address is not None and nxt.memory_address < 0x0800:
                        return int(nxt.memory_address), True
                    if nxt.mnemonic == "ROR" and nxt.memory_address is not None and nxt.memory_address < 0x0800:
                        return int(nxt.memory_address), False
                for nxt in win:
                    if nxt.mnemonic in ("STA", "STX", "STY") and nxt.memory_address is not None:
                        if nxt.memory_address < 0x0800 and nxt.mode in ("zp", "abs"):
                            uses_rol = any(w.mnemonic == "ROL" for w in win)
                            return int(nxt.memory_address), uses_rol
    return None


def _find_joypad_var_addr(all_banks: AllBankDisassembly) -> int | None:
    """Locate primary controller mirror ZP variable written after LDA $4016."""
    info = _find_joypad_info(all_banks)
    return info[0] if info is not None else None


def _extract_routine_insns(
    all_banks: AllBankDisassembly,
    entry_pc: int | None = None,
    *,
    limit: int = 160,
) -> list[DisassembledInsn]:
    """Collect ordered 6502 instructions from `entry_pc` (default: NMI handler)."""
    target_pc = entry_pc if entry_pc is not None else all_banks.vectors.get("NMI", all_banks.vectors.get("RESET", 0x8000))
    chosen_bank = all_banks.banks[-1] if all_banks.banks else None
    if chosen_bank is None:
        return []
    for b in reversed(all_banks.banks):
        if any(ins.address == target_pc for ins in b.instructions):
            chosen_bank = b
            break
    out: list[DisassembledInsn] = []
    started = False
    for ins in chosen_bank.instructions:
        if ins.address == target_pc:
            started = True
        if not started:
            continue
        out.append(ins)
        if len(out) >= limit or ins.mnemonic in ("RTI", "RTS"):
            break
    return out


def _infer_prev_pad_addr(insns: list[DisassembledInsn], pad_addr: int) -> int | None:
    """Detect `prev_pad` ZP shadow used in edge-triggered `new_pad = (pad ^ prev) & pad` idioms."""
    for i, ins in enumerate(insns[:-3]):
        if ins.memory_address == pad_addr and ins.mnemonic == "LDA":
            win = insns[i + 1 : i + 5]
            eor = next(
                (w for w in win if w.mnemonic == "EOR" and w.memory_address is not None and w.memory_address != pad_addr),
                None,
            )
            if eor is not None and any(w.mnemonic == "AND" and w.memory_address == pad_addr for w in win):
                return eor.memory_address
    return None


class _RomBusView:
    """Resolves CPU addresses `$8000-$FFFF` against active 8KB/16KB PRG windows & live trace opcodes."""

    def __init__(
        self,
        prg_rom: bytes,
        *,
        mapper_id: int = 0,
        steps: list[FrameTraceStepRecord] | None = None,
    ) -> None:
        self._live_bytes: dict[int, int] = {}
        for st in steps or ():
            sz = _MODE_SIZE.get(_OPCODES.get(st.raw_op, (".BYTE", "imp"))[1], 1)
            self._live_bytes[st.pc] = st.raw_op
            if sz >= 2:
                self._live_bytes[(st.pc + 1) & 0xFFFF] = st.raw_b1
            if sz >= 3:
                self._live_bytes[(st.pc + 2) & 0xFFFF] = st.raw_b2

        cpu_steps = [
            CpuStep(frame=s.frame, pc=s.pc, opcode=s.raw_op, a=s.a, x=s.x, y=s.y, sp=s.sp, p=s.p_latch)
            for s in (steps or ())[:400]
        ]
        n = len(prg_rom)
        if n <= 32768:
            self._base = 0xC000 if n <= 16384 else 0x8000
            self._win = prg_rom
        elif mapper_id in EIGHT_KB_MAPPERS and n >= 8192 * 4:
            banks8 = [prg_rom[i : i + 8192] for i in range(0, n, 8192) if i + 8192 <= n]
            num = len(banks8)
            windows = (0x8000, 0xA000, 0xC000, 0xE000)
            defaults = (0, min(1, num - 1), max(0, num - 2), num - 1)
            parts: list[bytes] = []
            for wi, wbase in enumerate(windows):
                samples = [(s.pc - wbase, s.opcode) for s in cpu_steps if wbase <= s.pc < wbase + 8192]
                best = defaults[wi]
                if samples:
                    best_sc = sum(1 for off, op in samples if 0 <= off < 8192 and banks8[best][off] == op)
                    for bi in range(num - 1, -1, -1):
                        sc = sum(1 for off, op in samples if 0 <= off < 8192 and banks8[bi][off] == op)
                        if sc > best_sc:
                            best_sc = sc
                            best = bi
                parts.append(banks8[best])
            self._base = 0x8000
            self._win = b"".join(parts)
        else:
            win, base, _ = resolve_active_cpu_rom(prg_rom, visited_steps=cpu_steps)
            self._base = base
            self._win = win

    def read_byte(self, addr: int) -> int:
        a = addr & 0xFFFF
        if self._base <= a < self._base + len(self._win):
            return self._win[a - self._base]
        if a in self._live_bytes:
            return self._live_bytes[a]
        return 0

    def decode_at(self, pc: int) -> tuple[str, str, int, int, int]:
        op = self.read_byte(pc)
        mnem, mode = _OPCODES.get(op, (".BYTE", "imp"))
        sz = _MODE_SIZE.get(mode, 1)
        b1 = self.read_byte(pc + 1) if sz >= 2 else 0
        b2 = self.read_byte(pc + 2) if sz >= 3 else 0
        return mnem, mode, sz, b1, b2

    def reachable_pcs_from(self, start_pc: int, *, max_insns: int = 64) -> tuple[int, ...]:
        visited: list[int] = []
        seen: set[int] = set()
        queue: list[tuple[int, list[int]]] = [(start_pc, [])]
        steps_used = 0
        while queue and steps_used < max_insns:
            pc, ret_stack = queue.pop(0)
            if pc < 0x8000 or pc in seen:
                continue
            seen.add(pc)
            visited.append(pc)
            steps_used += 1
            mnem, mode, sz, b1, b2 = self.decode_at(pc)
            if mnem in (".BYTE", "BRK", "RTI"):
                continue
            if mnem == "RTS":
                if ret_stack:
                    queue.append((ret_stack[-1], ret_stack[:-1]))
                continue
            if mnem == "JMP":
                if mode == "abs":
                    queue.append((b1 | (b2 << 8), ret_stack))
                continue
            if mnem == "JSR" and mode == "abs":
                sub_pc = b1 | (b2 << 8)
                queue.append((sub_pc, ret_stack + [(pc + 3) & 0xFFFF]))
                continue
            if mode == "rel":
                off = b1 - 256 if b1 >= 128 else b1
                queue.append(((pc + 2 + off) & 0xFFFF, ret_stack))
                queue.append(((pc + 2) & 0xFFFF, ret_stack))
                continue
            queue.append(((pc + sz) & 0xFFFF, ret_stack))
        return tuple(visited)


def _is_sym(z3_mod: Any, v: Any) -> bool:
    return not isinstance(v, int) and not z3_mod.is_bv_value(v) and not z3_mod.is_true(v) and not z3_mod.is_false(v)


def _to_int_if_concrete(z3_mod: Any, v: Any) -> int | Any:
    if isinstance(v, int):
        return v
    if z3_mod.is_bv_value(v):
        return int(v.as_long())
    return v


def _compress_trace_spinwaits(steps: list[FrameTraceStepRecord]) -> list[FrameTraceStepRecord]:
    """Keep full $4016 polls, logic, JSR/RTS, and RAM writes while collapsing repeated PPU/NMI wait spin-loops."""
    if len(steps) <= 64:
        return steps
    out: list[FrameTraceStepRecord] = []
    seen_wait_pcs: dict[int, int] = {}
    i = 0
    n = len(steps)
    while i < n:
        s = steps[i]
        mnem, mode = _OPCODES.get(s.raw_op, (".BYTE", "imp"))
        # Collapse tight backwards 2-4 instruction PPUSTATUS ($2002) or unchanged-variable wait loops (> 6 repeats)
        is_wait_head = (
            s.joypad_read_ordinal == 0
            and mnem in ("BIT", "LDA", "CMP", "NOP", "JMP")
            and mode in ("abs", "zp")
        )
        if is_wait_head:
            cnt = seen_wait_pcs.get(s.pc, 0) + 1
            seen_wait_pcs[s.pc] = cnt
            # Detect exact 2-step or 1-step spin loop repeating on consecutive steps
            if i + 2 < n and steps[i + 2].pc == s.pc and _OPCODES.get(steps[i + 1].raw_op, ("", ""))[0] in (
                "BPL", "BMI", "BEQ", "BNE", "BCC", "BCS", "BVC", "BVS", "JMP",
            ):
                k = i
                rep_pc = s.pc
                while k + 2 < n and steps[k].pc == rep_pc and steps[k + 2].pc == rep_pc:
                    k += 2
                if k - i >= 6:
                    # Retain the very first iteration (entering) + the final exiting iteration (2 steps)
                    out.append(steps[i])
                    out.append(steps[i + 1])
                    if k < n:
                        out.append(steps[k])
                    if k + 1 < n and k + 1 != i + 1:
                        out.append(steps[k + 1])
                    i = k + 2
                    continue
        if (s.raw_op & 0x1F) == 0x10 or mnem == "JMP":
            seen_wait_pcs.clear()
        out.append(s)
        i += 1
    return out


class _Sym6502Machine:
    """Lazy-symbolic 6502 executor over `int` + Z3 `BitVec` values supporting full NES instructions."""

    def __init__(
        self,
        z3_mod: Any,
        *,
        init_ram: bytes,
        init_wram: bytes,
        init_regs: dict[str, int],
        rom_view: _RomBusView,
        controller_addr: int | None = None,
        pad_expr: Any = None,
        allow_concrete_io_sync: bool = True,
    ) -> None:
        self.z3 = z3_mod
        self.rom = rom_view
        self.controller_addr = controller_addr
        self.pad_expr = pad_expr
        self.allow_io_sync = allow_concrete_io_sync
        self.ram_arr: list[Any] = [int(b) for b in init_ram[:2048]]
        if len(self.ram_arr) < 2048:
            self.ram_arr.extend([0] * (2048 - len(self.ram_arr)))
        self.wram_dict: dict[int, Any] = {}
        self.base_wram = init_wram
        self.A: Any = int(init_regs.get("A", 0)) & 0xFF
        self.X: Any = int(init_regs.get("X", 0)) & 0xFF
        self.Y: Any = int(init_regs.get("Y", 0)) & 0xFF
        self.SP: Any = int(init_regs.get("SP", 0xFD)) & 0xFF
        p_init = int(init_regs.get("P", 0)) & 0xFF
        self.C: Any = p_init & 0x01
        self.Z: Any = (p_init >> 1) & 0x01
        self.V: Any = (p_init >> 6) & 0x01
        self.N: Any = (p_init >> 7) & 0x01
        self.p1_shift: int = 0
        self.last_w4016: int = 0

    def clone(self) -> _Sym6502Machine:
        cp = object.__new__(_Sym6502Machine)
        cp.z3 = self.z3
        cp.rom = self.rom
        cp.controller_addr = self.controller_addr
        cp.pad_expr = self.pad_expr
        cp.allow_io_sync = self.allow_io_sync
        cp.ram_arr = list(self.ram_arr)
        cp.wram_dict = dict(self.wram_dict)
        cp.base_wram = self.base_wram
        cp.A = self.A
        cp.X = self.X
        cp.Y = self.Y
        cp.SP = self.SP
        cp.C = self.C
        cp.Z = self.Z
        cp.V = self.V
        cp.N = self.N
        cp.p1_shift = self.p1_shift
        cp.last_w4016 = self.last_w4016
        return cp

    def merge(self, cond: Any, other: _Sym6502Machine) -> None:
        """Merge `self` (when `cond` True) with `other` (when `cond` False) per SSA/DAG path."""
        z3 = self.z3

        def _mux(vt: Any, vf: Any, bits: int) -> Any:
            if vt is vf:
                return vt
            if isinstance(vt, int) and isinstance(vf, int) and vt == vf:
                return vt
            b_t = z3.BitVecVal(vt, bits) if isinstance(vt, int) else vt
            b_f = z3.BitVecVal(vf, bits) if isinstance(vf, int) else vf
            if z3.eq(b_t, b_f):
                return vt
            return z3.If(cond, b_t, b_f)

        self.A = _mux(self.A, other.A, 8)
        self.X = _mux(self.X, other.X, 8)
        self.Y = _mux(self.Y, other.Y, 8)
        self.SP = _mux(self.SP, other.SP, 8)
        self.C = _mux(self.C, other.C, 1)
        self.Z = _mux(self.Z, other.Z, 1)
        self.V = _mux(self.V, other.V, 1)
        self.N = _mux(self.N, other.N, 1)
        for addr in range(2048):
            if self.ram_arr[addr] is not other.ram_arr[addr]:
                self.ram_arr[addr] = _mux(self.ram_arr[addr], other.ram_arr[addr], 8)
        all_w = set(self.wram_dict) | set(other.wram_dict)
        for addr in all_w:
            vt = self.wram_dict[addr] if addr in self.wram_dict else self._base_wram_byte(addr)
            vf = other.wram_dict[addr] if addr in other.wram_dict else self._base_wram_byte(addr)
            if vt is not vf:
                self.wram_dict[addr] = _mux(vt, vf, 8)

    def _bv8(self, v: Any) -> Any:
        return v if not isinstance(v, int) else self.z3.BitVecVal(v & 0xFF, 8)

    def _bv1(self, v: Any) -> Any:
        return v if not isinstance(v, int) else self.z3.BitVecVal(v & 0x01, 1)

    def _base_wram_byte(self, addr: int) -> int:
        if self.base_wram and 0x6000 <= addr < 0x8000:
            off = addr - 0x6000
            if off < len(self.base_wram):
                return int(self.base_wram[off])
        return 0

    def read_mem(self, addr: int, *, next_step_val: int | None = None) -> Any:
        a = addr & 0xFFFF
        if a == 0x4016 and self.pad_expr is not None:
            bit_idx = self.p1_shift
            self.p1_shift += 1
            if bit_idx < 8:
                return self.z3.ZeroExt(7, self.z3.Extract(bit_idx, bit_idx, self.pad_expr))
            return 1 if bit_idx >= 8 else 0
        if a == 0x4017:
            return 0
        if a < 0x2000:
            pa = a & 0x07FF
            if self.controller_addr is not None and pa == (self.controller_addr & 0x07FF) and self.pad_expr is not None:
                # Only treat as synthetic fallback when $4016 was not directly polled by trace
                if isinstance(self.ram_arr[pa], int) and not _is_sym(self.z3, self.ram_arr[pa]):
                    return self.ram_arr[pa]
            return self.ram_arr[pa]
        if 0x6000 <= a < 0x8000:
            if a in self.wram_dict:
                return self.wram_dict[a]
            return self._base_wram_byte(a)
        if a >= 0x8000:
            return self.rom.read_byte(a)
        if self.allow_io_sync and next_step_val is not None:
            return next_step_val & 0xFF
        return 0

    def write_mem(self, addr: int, val: Any) -> None:
        a = addr & 0xFFFF
        if a == 0x4016:
            cval = val if isinstance(val, int) else 0
            if (self.last_w4016 & 1) != 0 and (cval & 1) == 0:
                self.p1_shift = 0
            elif (cval & 1) != 0:
                self.p1_shift = 0
            self.last_w4016 = cval
            return
        if a < 0x2000:
            self.ram_arr[a & 0x07FF] = val
        elif 0x6000 <= a < 0x8000:
            self.wram_dict[a] = val

    def _read_indexed(self, base: int, idx: Any, *, zp_wrap: bool, next_step_val: int | None = None, span: int = 16) -> Any:
        if isinstance(idx, int):
            ea = ((base + idx) & 0xFF) if zp_wrap else ((base + idx) & 0xFFFF)
            return self.read_mem(ea, next_step_val=next_step_val)
        z3 = self.z3
        idx_bv = self._bv8(idx)
        res = self._bv8(self.read_mem(((base + span - 1) & 0xFF) if zp_wrap else ((base + span - 1) & 0xFFFF)))
        for k in range(span - 2, -1, -1):
            ea = ((base + k) & 0xFF) if zp_wrap else ((base + k) & 0xFFFF)
            kv = self._bv8(self.read_mem(ea))
            res = z3.If(idx_bv == k, kv, res)
        return res

    def _write_indexed(self, base: int, idx: Any, val: Any, *, zp_wrap: bool, span: int = 16) -> None:
        if isinstance(idx, int):
            ea = ((base + idx) & 0xFF) if zp_wrap else ((base + idx) & 0xFFFF)
            self.write_mem(ea, val)
            return
        z3 = self.z3
        idx_bv = self._bv8(idx)
        val_bv = self._bv8(val)
        for k in range(span):
            ea = ((base + k) & 0xFF) if zp_wrap else ((base + k) & 0xFFFF)
            old_v = self._bv8(self.read_mem(ea))
            self.write_mem(ea, z3.If(idx_bv == k, val_bv, old_v))

    def _set_nz(self, val: Any) -> None:
        if isinstance(val, int):
            v = val & 0xFF
            self.N = (v >> 7) & 1
            self.Z = 1 if v == 0 else 0
            return
        z3 = self.z3
        self.N = z3.Extract(7, 7, val)
        self.Z = z3.If(val == 0, z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))

    def push_byte(self, val: Any) -> None:
        if isinstance(self.SP, int):
            self.ram_arr[0x0100 | (self.SP & 0xFF)] = val
            self.SP = (self.SP - 1) & 0xFF
        else:
            self._write_indexed(0x0100, self.SP, val, zp_wrap=False, span=16)
            self.SP = self.SP - 1

    def pull_byte(self) -> Any:
        if isinstance(self.SP, int):
            self.SP = (self.SP + 1) & 0xFF
            return self.ram_arr[0x0100 | (self.SP & 0xFF)]
        self.SP = self.SP + 1
        return self._read_indexed(0x0100, self.SP, zp_wrap=False, span=16)

    def _resolve_operand_read(self, mode: str, b1: int, b2: int, *, next_reg: int | None = None) -> Any:
        if mode == "imm":
            return b1 & 0xFF
        if mode == "zp":
            return self.read_mem(b1, next_step_val=next_reg)
        if mode == "zpx":
            return self._read_indexed(b1, self.X, zp_wrap=True, next_step_val=next_reg)
        if mode == "zpy":
            return self._read_indexed(b1, self.Y, zp_wrap=True, next_step_val=next_reg)
        if mode == "abs":
            return self.read_mem(b1 | (b2 << 8), next_step_val=next_reg)
        if mode == "abx":
            return self._read_indexed(b1 | (b2 << 8), self.X, zp_wrap=False, next_step_val=next_reg)
        if mode == "aby":
            return self._read_indexed(b1 | (b2 << 8), self.Y, zp_wrap=False, next_step_val=next_reg)
        if mode == "izx":
            zp_p = (b1 + self.X) & 0xFF if isinstance(self.X, int) else b1
            lo = self.read_mem(zp_p)
            hi = self.read_mem((zp_p + 1) & 0xFF)
            if isinstance(lo, int) and isinstance(hi, int):
                return self.read_mem(lo | (hi << 8), next_step_val=next_reg)
            return next_reg if next_reg is not None else 0
        if mode == "izy":
            lo = self.read_mem(b1)
            hi = self.read_mem((b1 + 1) & 0xFF)
            if isinstance(lo, int) and isinstance(hi, int):
                return self._read_indexed(lo | (hi << 8), self.Y, zp_wrap=False, next_step_val=next_reg)
            return next_reg if next_reg is not None else 0
        return 0

    def _write_operand(self, mode: str, b1: int, b2: int, val: Any) -> None:
        if mode == "zp":
            self.write_mem(b1, val)
        elif mode == "zpx":
            self._write_indexed(b1, self.X, val, zp_wrap=True)
        elif mode == "zpy":
            self._write_indexed(b1, self.Y, val, zp_wrap=True)
        elif mode == "abs":
            self.write_mem(b1 | (b2 << 8), val)
        elif mode == "abx":
            self._write_indexed(b1 | (b2 << 8), self.X, val, zp_wrap=False)
        elif mode == "aby":
            self._write_indexed(b1 | (b2 << 8), self.Y, val, zp_wrap=False)
        elif mode == "izx":
            zp_p = (b1 + self.X) & 0xFF if isinstance(self.X, int) else b1
            lo = self.read_mem(zp_p)
            hi = self.read_mem((zp_p + 1) & 0xFF)
            if isinstance(lo, int) and isinstance(hi, int):
                self.write_mem(lo | (hi << 8), val)
        elif mode == "izy":
            lo = self.read_mem(b1)
            hi = self.read_mem((b1 + 1) & 0xFF)
            if isinstance(lo, int) and isinstance(hi, int):
                self._write_indexed(lo | (hi << 8), self.Y, val, zp_wrap=False)

    def branch_cond(self, mnem: str) -> Any:
        z3 = self.z3
        if mnem == "BEQ":
            return (self.Z == 1) if isinstance(self.Z, int) else (self.Z == 1)
        if mnem == "BNE":
            return (self.Z == 0) if isinstance(self.Z, int) else (self.Z == 0)
        if mnem == "BCS":
            return (self.C == 1) if isinstance(self.C, int) else (self.C == 1)
        if mnem == "BCC":
            return (self.C == 0) if isinstance(self.C, int) else (self.C == 0)
        if mnem == "BMI":
            return (self.N == 1) if isinstance(self.N, int) else (self.N == 1)
        if mnem == "BPL":
            return (self.N == 0) if isinstance(self.N, int) else (self.N == 0)
        if mnem == "BVS":
            return (self.V == 1) if isinstance(self.V, int) else (self.V == 1)
        if mnem == "BVC":
            return (self.V == 0) if isinstance(self.V, int) else (self.V == 0)
        return z3.BoolVal(False)

    def step_insn(
        self,
        pc: int,
        mnem: str,
        mode: str,
        b1: int,
        b2: int,
        *,
        next_step: FrameTraceStepRecord | None = None,
        joy_ordinal: int = 0,
    ) -> None:
        z3 = self.z3
        next_a = next_step.a if next_step is not None else None
        next_x = next_step.x if next_step is not None else None
        next_y = next_step.y if next_step is not None else None

        if mnem == "LDA":
            ea_chk = (b1 | (b2 << 8)) if mode == "abs" else b1
            if joy_ordinal > 0 and self.pad_expr is not None and ea_chk not in (0x4016, 0x4017):
                # Indirect joypad poll fallback when effective address is non-trivial
                bit_idx = (joy_ordinal - 1) & 7
                self.A = z3.ZeroExt(7, z3.Extract(bit_idx, bit_idx, self.pad_expr))
                self._set_nz(self.A)
                return
            self.A = self._resolve_operand_read(mode, b1, b2, next_reg=next_a)
            self._set_nz(self.A)
        elif mnem == "LDX":
            self.X = self._resolve_operand_read(mode, b1, b2, next_reg=next_x)
            self._set_nz(self.X)
        elif mnem == "LDY":
            self.Y = self._resolve_operand_read(mode, b1, b2, next_reg=next_y)
            self._set_nz(self.Y)
        elif mnem == "STA":
            self._write_operand(mode, b1, b2, self.A)
        elif mnem == "STX":
            self._write_operand(mode, b1, b2, self.X)
        elif mnem == "STY":
            self._write_operand(mode, b1, b2, self.Y)
        elif mnem == "TAX":
            self.X = self.A
            self._set_nz(self.X)
        elif mnem == "TXA":
            self.A = self.X
            self._set_nz(self.A)
        elif mnem == "TAY":
            self.Y = self.A
            self._set_nz(self.Y)
        elif mnem == "TYA":
            self.A = self.Y
            self._set_nz(self.A)
        elif mnem == "TSX":
            self.X = self.SP
            self._set_nz(self.X)
        elif mnem == "TXS":
            self.SP = self.X
        elif mnem == "PHA":
            self.push_byte(self.A)
        elif mnem == "PLA":
            self.A = self.pull_byte()
            self._set_nz(self.A)
        elif mnem == "PHP":
            if isinstance(self.N, int) and isinstance(self.V, int) and isinstance(self.Z, int) and isinstance(self.C, int):
                pbyte = (self.N << 7) | (self.V << 6) | 0x30 | (self.Z << 1) | self.C
            else:
                pbyte = (
                    (z3.ZeroExt(7, self._bv1(self.N)) << 7)
                    | (z3.ZeroExt(7, self._bv1(self.V)) << 6)
                    | z3.BitVecVal(0x30, 8)
                    | (z3.ZeroExt(7, self._bv1(self.Z)) << 1)
                    | z3.ZeroExt(7, self._bv1(self.C))
                )
            self.push_byte(pbyte)
        elif mnem == "PLP":
            pv = self.pull_byte()
            if isinstance(pv, int):
                self.C = pv & 1
                self.Z = (pv >> 1) & 1
                self.V = (pv >> 6) & 1
                self.N = (pv >> 7) & 1
            else:
                self.C = z3.Extract(0, 0, pv)
                self.Z = z3.Extract(1, 1, pv)
                self.V = z3.Extract(6, 6, pv)
                self.N = z3.Extract(7, 7, pv)
        elif mnem == "CLC":
            self.C = 0
        elif mnem == "SEC":
            self.C = 1
        elif mnem == "CLV":
            self.V = 0
        elif mnem in ("AND", "ORA", "EOR"):
            opv = self._resolve_operand_read(mode, b1, b2, next_reg=next_a)
            if isinstance(self.A, int) and isinstance(opv, int):
                self.A = ((self.A & opv) if mnem == "AND" else ((self.A | opv) if mnem == "ORA" else (self.A ^ opv))) & 0xFF
            else:
                ab, ob = self._bv8(self.A), self._bv8(opv)
                self.A = (ab & ob) if mnem == "AND" else ((ab | ob) if mnem == "ORA" else (ab ^ ob))
            self._set_nz(self.A)
        elif mnem == "ADC":
            opv = self._resolve_operand_read(mode, b1, b2, next_reg=next_a)
            if isinstance(self.A, int) and isinstance(opv, int) and isinstance(self.C, int):
                r = self.A + opv + self.C
                res8 = r & 0xFF
                self.V = 1 if (((~(self.A ^ opv)) & (self.A ^ res8)) & 0x80) else 0
                self.C = 1 if r > 0xFF else 0
                self.A = res8
            else:
                ab, ob, cb = self._bv8(self.A), self._bv8(opv), self._bv1(self.C)
                res9 = z3.ZeroExt(1, ab) + z3.ZeroExt(1, ob) + z3.ZeroExt(8, cb)
                res8_bv = z3.Extract(7, 0, res9)
                self.V = z3.Extract(7, 7, (~(ab ^ ob)) & (ab ^ res8_bv))
                self.C = z3.Extract(8, 8, res9)
                self.A = res8_bv
            self._set_nz(self.A)
        elif mnem == "SBC":
            opv = self._resolve_operand_read(mode, b1, b2, next_reg=next_a)
            if isinstance(self.A, int) and isinstance(opv, int) and isinstance(self.C, int):
                r = self.A + (~opv & 0xFF) + self.C
                res8 = r & 0xFF
                self.V = 1 if (((self.A ^ opv) & (self.A ^ res8)) & 0x80) else 0
                self.C = 1 if r > 0xFF else 0
                self.A = res8
            else:
                ab, ob, cb = self._bv8(self.A), self._bv8(opv), self._bv1(self.C)
                inv_o = ob ^ 0xFF
                res9 = z3.ZeroExt(1, ab) + z3.ZeroExt(1, inv_o) + z3.ZeroExt(8, cb)
                res8_bv = z3.Extract(7, 0, res9)
                self.V = z3.Extract(7, 7, (ab ^ ob) & (ab ^ res8_bv))
                self.C = z3.Extract(8, 8, res9)
                self.A = res8_bv
            self._set_nz(self.A)
        elif mnem in ("CMP", "CPX", "CPY"):
            lhs = self.A if mnem == "CMP" else (self.X if mnem == "CPX" else self.Y)
            opv = self._resolve_operand_read(mode, b1, b2)
            if isinstance(lhs, int) and isinstance(opv, int):
                self.C = 1 if lhs >= opv else 0
                self._set_nz((lhs - opv) & 0xFF)
            else:
                lb, ob = self._bv8(lhs), self._bv8(opv)
                self.C = z3.If(z3.UGE(lb, ob), z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
                self._set_nz(lb - ob)
        elif mnem == "BIT":
            opv = self._resolve_operand_read(mode, b1, b2)
            if isinstance(opv, int):
                self.N = (opv >> 7) & 1
                self.V = (opv >> 6) & 1
                if isinstance(self.A, int):
                    self.Z = 1 if (self.A & opv) == 0 else 0
                else:
                    self.Z = z3.If((self.A & opv) == 0, z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
            else:
                self.N = z3.Extract(7, 7, opv)
                self.V = z3.Extract(6, 6, opv)
                self.Z = z3.If((self._bv8(self.A) & opv) == 0, z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
        elif mnem in ("INC", "DEC"):
            opv = self._resolve_operand_read(mode, b1, b2)
            if isinstance(opv, int):
                nv: Any = ((opv + 1) if mnem == "INC" else (opv - 1)) & 0xFF
            else:
                nv = (opv + 1) if mnem == "INC" else (opv - 1)
            self._write_operand(mode, b1, b2, nv)
            self._set_nz(nv)
        elif mnem == "INX":
            self.X = ((self.X + 1) & 0xFF) if isinstance(self.X, int) else (self.X + 1)
            self._set_nz(self.X)
        elif mnem == "DEX":
            self.X = ((self.X - 1) & 0xFF) if isinstance(self.X, int) else (self.X - 1)
            self._set_nz(self.X)
        elif mnem == "INY":
            self.Y = ((self.Y + 1) & 0xFF) if isinstance(self.Y, int) else (self.Y + 1)
            self._set_nz(self.Y)
        elif mnem == "DEY":
            self.Y = ((self.Y - 1) & 0xFF) if isinstance(self.Y, int) else (self.Y - 1)
            self._set_nz(self.Y)
        elif mnem in ("ASL", "LSR", "ROL", "ROR"):
            val = self.A if mode == "acc" else self._resolve_operand_read(mode, b1, b2)
            if isinstance(val, int) and isinstance(self.C, int):
                if mnem == "ASL":
                    self.C = (val >> 7) & 1
                    nval: Any = (val << 1) & 0xFF
                elif mnem == "LSR":
                    self.C = val & 1
                    nval = (val >> 1) & 0x7F
                elif mnem == "ROL":
                    nc = (val >> 7) & 1
                    nval = ((val << 1) | self.C) & 0xFF
                    self.C = nc
                else:
                    nc = val & 1
                    nval = ((val >> 1) | (self.C << 7)) & 0xFF
                    self.C = nc
            else:
                vb = self._bv8(val)
                cb = self._bv1(self.C)
                if mnem == "ASL":
                    self.C = z3.Extract(7, 7, vb)
                    nval = vb << 1
                elif mnem == "LSR":
                    self.C = z3.Extract(0, 0, vb)
                    nval = z3.LShR(vb, 1)
                elif mnem == "ROL":
                    nc_bv = z3.Extract(7, 7, vb)
                    nval = (vb << 1) | z3.ZeroExt(7, cb)
                    self.C = nc_bv
                else:
                    nc_bv = z3.Extract(0, 0, vb)
                    nval = z3.LShR(vb, 1) | (z3.ZeroExt(7, cb) << 7)
                    self.C = nc_bv
            if mode == "acc":
                self.A = nval
            else:
                self._write_operand(mode, b1, b2, nval)
            self._set_nz(nval)
        elif mnem == "JSR" and mode == "abs":
            ret_push = (pc + 2) & 0xFFFF
            self.push_byte((ret_push >> 8) & 0xFF)
            self.push_byte(ret_push & 0xFF)
        elif mnem == "RTS":
            self.pull_byte()
            self.pull_byte()


def _split_frames_steps(steps: list[FrameTraceStepRecord]) -> list[list[FrameTraceStepRecord]]:
    frames: dict[int, list[FrameTraceStepRecord]] = {}
    for s in steps:
        frames.setdefault(s.frame, []).append(s)
    return [_compress_trace_spinwaits(frames[k]) for k in sorted(frames)]


def _z3_and(z3_mod: Any, a: Any, b: Any) -> Any:
    if isinstance(a, bool):
        return b if a else z3_mod.BoolVal(False)
    if isinstance(b, bool):
        return a if b else z3_mod.BoolVal(False)
    if z3_mod.is_true(a):
        return b
    if z3_mod.is_true(b):
        return a
    return z3_mod.And(a, b)


def _explore_alt_branch_dag(
    vm: _Sym6502Machine,
    start_pc: int,
    backbone_pcs_after: dict[int, int],
    *,
    max_insns: int = 56,
    max_jsr_depth: int = 4,
    dag_branches: list[tuple[int, str, int, Any, int, int]] | None = None,
) -> tuple[list[tuple[int, Any, _Sym6502Machine]], list[tuple[Any, _Sym6502Machine]]]:
    """Symbolically execute the untaken side-branch until each sub-path reconverges onto `backbone_pcs_after` or exits."""
    z3 = vm.z3
    cur = vm.clone()
    block_states: dict[int, tuple[Any, _Sym6502Machine, list[int]]] = {start_pc: (z3.BoolVal(True), cur, [])}
    exits: list[tuple[Any, _Sym6502Machine]] = []
    reconverge_hits: list[tuple[int, Any, _Sym6502Machine]] = []
    order: list[int] = [start_pc]
    visit_counts: dict[int, int] = {}
    executed = 0

    def _enqueue_or_merge(tgt_pc: int, rc_val: Any, st_val: _Sym6502Machine, rstack_val: list[int]) -> None:
        if tgt_pc in backbone_pcs_after:
            reconverge_hits.append((backbone_pcs_after[tgt_pc], rc_val, st_val))
            return
        if tgt_pc in block_states:
            o_rc, o_st, o_rs = block_states[tgt_pc]
            m_st = st_val.clone()
            m_st.merge(rc_val, o_st)
            block_states[tgt_pc] = (z3.Or(o_rc, rc_val), m_st, o_rs)
        elif visit_counts.get(tgt_pc, 0) < 3:
            block_states[tgt_pc] = (rc_val, st_val, rstack_val)
            if tgt_pc not in order:
                order.append(tgt_pc)
        else:
            exits.append((rc_val, st_val))

    while order and executed < max_insns:
        # Execute deepest active JSR frame first and lower PCs before forward merge targets
        pc = min(order, key=lambda p: (-len(block_states[p][2]), p) if p in block_states else (99, p))
        order.remove(pc)
        entry = block_states.pop(pc, None)
        if entry is None:
            continue
        visit_counts[pc] = visit_counts.get(pc, 0) + 1
        rc, st, rstack = entry
        if pc in backbone_pcs_after and executed > 0:
            reconverge_hits.append((backbone_pcs_after[pc], rc, st))
            continue
        if pc < 0x8000:
            exits.append((rc, st))
            continue
        executed += 1
        mnem, mode, sz, b1, b2 = st.rom.decode_at(pc)
        if mnem in (".BYTE", "BRK", "RTI"):
            exits.append((rc, st))
            continue
        if mnem == "RTS":
            if rstack:
                nxt_pc = rstack[-1]
                st.step_insn(pc, mnem, mode, b1, b2)
                _enqueue_or_merge(nxt_pc, rc, st, rstack[:-1])
            else:
                exits.append((rc, st))
            continue
        if mnem == "JMP" and mode == "abs":
            tgt = b1 | (b2 << 8)
            _enqueue_or_merge(tgt, rc, st, rstack)
            continue
        if mnem == "JSR" and mode == "abs":
            if len(rstack) < max_jsr_depth:
                sub = b1 | (b2 << 8)
                ret = (pc + 3) & 0xFFFF
                st.step_insn(pc, mnem, mode, b1, b2)
                _enqueue_or_merge(sub, rc, st, rstack + [ret])
            else:
                exits.append((rc, st))
            continue
        if mode == "rel" and mnem in ("BEQ", "BNE", "BCC", "BCS", "BMI", "BPL", "BVS", "BVC"):
            off = b1 - 256 if b1 >= 128 else b1
            t_pc = (pc + 2 + off) & 0xFFFF
            f_pc = (pc + 2) & 0xFFFF
            cond = st.branch_cond(mnem)
            if isinstance(cond, bool):
                _enqueue_or_merge(t_pc if cond else f_pc, rc, st, rstack)
            else:
                t_cond = _z3_and(z3, rc, cond)
                f_cond = _z3_and(z3, rc, z3.Not(cond))
                if dag_branches is not None and len(dag_branches) < 24:
                    if t_pc not in backbone_pcs_after:
                        dag_branches.append((pc, mnem, t_pc, t_cond, t_pc, f_pc))
                    if f_pc not in backbone_pcs_after:
                        dag_branches.append((pc, mnem, f_pc, f_cond, t_pc, f_pc))
                _enqueue_or_merge(t_pc, t_cond, st.clone(), rstack)
                _enqueue_or_merge(f_pc, f_cond, st.clone(), rstack)
            continue

        st.step_insn(pc, mnem, mode, b1, b2)
        _enqueue_or_merge((pc + sz) & 0xFFFF, rc, st, rstack)

    # Flush any unexecuted frontier blocks as exits so symbolic writes aren't dropped
    for rc_rem, st_rem, _ in block_states.values():
        exits.append((rc_rem, st_rem))

    by_merge: dict[int, tuple[Any, _Sym6502Machine]] = {}
    for m_idx, rc_h, st_h in reconverge_hits:
        if m_idx not in by_merge:
            by_merge[m_idx] = (rc_h, st_h)
        else:
            prev_rc, prev_st = by_merge[m_idx]
            new_st = st_h.clone()
            new_st.merge(rc_h, prev_st)
            by_merge[m_idx] = (z3.Or(prev_rc, rc_h), new_st)

    merged_reconv = [(m_idx, rcv, stv) for m_idx, (rcv, stv) in sorted(by_merge.items())]
    return merged_reconv, exits


def _run_frame_hybrid_trace(
    vm: _Sym6502Machine,
    frame_steps: list[FrameTraceStepRecord],
    *,
    pad_expr: Any,
    explore_alt_sides: bool = True,
    max_forks: int = 20,
) -> tuple[_Sym6502Machine, list[tuple[int, int, str, int, Any, list[Any], int, int]]]:
    """Execute one traced frame in `_Sym6502Machine`, collecting symbolic branch flips & optionally unfolding side DAGs.

    Returns `(final_vm, branch_records)` where each branch record is:
    `(step_idx, pc, mnem, alt_pc, flip_cond, path_conds_snapshot, target_pc, fallthrough_pc)`.
    """
    z3 = vm.z3
    vm.pad_expr = pad_expr
    vm.p1_shift = 0
    branch_records: list[tuple[int, int, str, int, Any, list[Any], int, int]] = []
    seen_dag_keys: set[tuple[int, int]] = set()
    active_guards: dict[int, Any] = {}
    relax_at: dict[int, list[tuple[int, Any | None]]] = {}
    scheduled_merges: dict[int, list[tuple[Any, _Sym6502Machine]]] = {}
    forks_used = 0
    end_exits: list[tuple[Any, _Sym6502Machine]] = []

    n = len(frame_steps)
    for idx, step in enumerate(frame_steps):
        if idx in scheduled_merges:
            for c_alt, st_alt in scheduled_merges.pop(idx)[:4]:
                merged = st_alt.clone()
                merged.merge(c_alt, vm)
                vm = merged
        if idx in relax_at:
            for src_i, relaxed_c in relax_at.pop(idx):
                if relaxed_c is None:
                    active_guards.pop(src_i, None)
                else:
                    active_guards[src_i] = relaxed_c

        mnem, mode = _OPCODES.get(step.raw_op, (".BYTE", "imp"))
        b1, b2 = step.raw_b1, step.raw_b2
        nxt_step = frame_steps[idx + 1] if idx + 1 < n else None

        if mode == "rel" and mnem in ("BEQ", "BNE", "BCC", "BCS", "BMI", "BPL", "BVS", "BVC"):
            off = b1 - 256 if b1 >= 128 else b1
            target_pc = (step.pc + 2 + off) & 0xFFFF
            fall_pc = (step.pc + 2) & 0xFFFF
            taken_in_trace = nxt_step is not None and nxt_step.pc == target_pc
            alt_pc = fall_pc if taken_in_trace else target_pc
            cond = vm.branch_cond(mnem)
            if not isinstance(cond, bool) and _is_sym(z3, cond):
                cond_taken = cond
                cond_flip = z3.Not(cond_taken) if taken_in_trace else cond_taken
                trace_cond = cond_taken if taken_in_trace else z3.Not(cond_taken)
                pconds_snap = list(active_guards.values())
                branch_records.append(
                    (idx, step.pc, mnem, alt_pc, cond_flip, pconds_snap, target_pc, fall_pc)
                )
                reconv_list: list[tuple[int, Any, _Sym6502Machine]] = []
                if explore_alt_sides and forks_used < max_forks and step.joypad_read_ordinal == 0:
                    forks_used += 1
                    after_map: dict[int, int] = {}
                    for k in range(idx + 1, min(n, idx + 384)):
                        after_map.setdefault(frame_steps[k].pc, k)
                    sub_dag_branches: list[tuple[int, str, int, Any, int, int]] = []
                    reconv_list, alt_exits = _explore_alt_branch_dag(
                        vm,
                        alt_pc,
                        after_map,
                        dag_branches=sub_dag_branches,
                    )
                    for d_pc, d_mnem, d_alt, d_sub_c, d_tgt, d_fall in sub_dag_branches:
                        if (d_pc, d_alt) not in seen_dag_keys:
                            seen_dag_keys.add((d_pc, d_alt))
                            branch_records.append(
                                (
                                    idx,
                                    d_pc,
                                    d_mnem,
                                    d_alt,
                                    _z3_and(z3, cond_flip, d_sub_c),
                                    pconds_snap,
                                    d_tgt,
                                    d_fall,
                                )
                            )
                    for m_idx, rc_sub, alt_st in reconv_list[:4]:
                        full_c = cond_flip if (isinstance(rc_sub, bool) and rc_sub) else _z3_and(z3, cond_flip, rc_sub)
                        bucket = scheduled_merges.setdefault(m_idx, [])
                        if len(bucket) < 4:
                            bucket.append((full_c, alt_st))
                    if n <= 320:
                        for rc_e, alt_st in alt_exits[:2]:
                            full_c = cond_flip if (isinstance(rc_e, bool) and rc_e) else _z3_and(z3, cond_flip, rc_e)
                            if len(end_exits) < 4:
                                end_exits.append((full_c, alt_st))
                if reconv_list:
                    m_first = min(m for m, _, _ in reconv_list)
                    has_trivial = any((isinstance(rs, bool) and rs) or z3.is_true(rs) for _, rs, _ in reconv_list)
                    active_guards[idx] = trace_cond
                    if has_trivial:
                        relax_at.setdefault(m_first, []).append((idx, None))
                    else:
                        rc_any = z3.Or(*(rs for _, rs, _ in reconv_list))
                        relax_at.setdefault(m_first, []).append(
                            (idx, z3.Or(trace_cond, _z3_and(z3, cond_flip, rc_any)))
                        )
                else:
                    active_guards[idx] = trace_cond
            continue

        vm.step_insn(
            step.pc,
            mnem,
            mode,
            b1,
            b2,
            next_step=nxt_step,
            joy_ordinal=step.joypad_read_ordinal,
        )

    for c_alt, st_alt in end_exits:
        merged = st_alt.clone()
        merged.merge(c_alt, vm)
        vm = merged

    return vm, branch_records


def _execute_frame_symbolic(
    z3_mod: Any,
    insns: list[DisassembledInsn],
    state: dict[str, Any],
    *,
    pad_expr: Any,
    controller_addr: int,
    prev_pad_addr: int | None,
    rom_view: _RomBusView | None = None,
) -> dict[str, Any]:
    """Symbolically execute one static 6502 DAG routine (supports V-flag, ROL/ROR/ASL/LSR, PHA/PLA)."""

    def bv8(val: int) -> Any:
        return z3_mod.BitVecVal(val & 0xFF, 8)

    def read_mem(mem: dict[int, Any], addr: int) -> Any:
        a = addr & 0xFFFF
        if a == controller_addr:
            return pad_expr
        if a >= 0x8000 and rom_view is not None:
            return bv8(rom_view.read_byte(a))
        pa = a & 0x07FF if a < 0x2000 else a
        if pa not in mem:
            return bv8(0)
        return mem[pa]

    def set_nz(st: dict[str, Any], val: Any) -> None:
        st["N"] = z3_mod.Extract(7, 7, val)
        st["Z"] = z3_mod.If(val == 0, z3_mod.BitVecVal(1, 1), z3_mod.BitVecVal(0, 1))

    def clone_state(st: dict[str, Any]) -> dict[str, Any]:
        return {
            "A": st["A"],
            "X": st["X"],
            "Y": st["Y"],
            "C": st["C"],
            "V": st.get("V", z3_mod.BitVecVal(0, 1)),
            "N": st["N"],
            "Z": st["Z"],
            "stack": list(st.get("stack", [])),
            "mem": dict(st["mem"]),
        }

    def merge_states(cond: Any, s_true: dict[str, Any], s_false: dict[str, Any]) -> dict[str, Any]:
        merged_mem: dict[int, Any] = {}
        all_addrs = set(s_true["mem"]) | set(s_false["mem"])
        for a in all_addrs:
            vt = s_true["mem"].get(a, state["mem"].get(a, bv8(0)))
            vf = s_false["mem"].get(a, state["mem"].get(a, bv8(0)))
            merged_mem[a] = vt if vt is vf else z3_mod.If(cond, vt, vf)
        return {
            "A": s_true["A"] if s_true["A"] is s_false["A"] else z3_mod.If(cond, s_true["A"], s_false["A"]),
            "X": s_true["X"] if s_true["X"] is s_false["X"] else z3_mod.If(cond, s_true["X"], s_false["X"]),
            "Y": s_true["Y"] if s_true["Y"] is s_false["Y"] else z3_mod.If(cond, s_true["Y"], s_false["Y"]),
            "C": s_true["C"] if s_true["C"] is s_false["C"] else z3_mod.If(cond, s_true["C"], s_false["C"]),
            "V": (
                s_true.get("V", bv8(0))
                if s_true.get("V") is s_false.get("V")
                else z3_mod.If(cond, s_true.get("V", z3_mod.BitVecVal(0, 1)), s_false.get("V", z3_mod.BitVecVal(0, 1)))
            ),
            "N": s_true["N"] if s_true["N"] is s_false["N"] else z3_mod.If(cond, s_true["N"], s_false["N"]),
            "Z": s_true["Z"] if s_true["Z"] is s_false["Z"] else z3_mod.If(cond, s_true["Z"], s_false["Z"]),
            "stack": list(s_true.get("stack", [])),
            "mem": merged_mem,
        }

    start_idx = 0
    for i, ins in enumerate(insns):
        if ins.memory_address == controller_addr and ins.mnemonic in ("ROL", "ROR"):
            start_idx = i + 1
            for j in range(i + 1, min(len(insns), i + 5)):
                br = insns[j]
                if br.mnemonic in ("BNE", "BPL", "BCC") and br.target_address is not None and br.target_address <= ins.address:
                    start_idx = j + 1
                    break
            break
        if ins.memory_address == controller_addr and ins.mnemonic in ("STA", "STX", "STY"):
            start_idx = i + 1
            break

    by_addr = {ins.address: idx for idx, ins in enumerate(insns)}
    work = clone_state(state)
    work["mem"][controller_addr] = pad_expr

    reach: dict[int, Any] = {start_idx: z3_mod.BoolVal(True)}
    blocks: dict[int, dict[str, Any]] = {start_idx: work}
    exits: list[tuple[Any, dict[str, Any]]] = []

    def merge_into(tgt_idx: int, rc_new: Any, st_new: dict[str, Any]) -> None:
        if tgt_idx >= len(insns):
            exits.append((rc_new, clone_state(st_new)))
            return
        if tgt_idx not in reach:
            reach[tgt_idx] = rc_new
            blocks[tgt_idx] = clone_state(st_new)
        else:
            reach[tgt_idx] = z3_mod.Or(reach[tgt_idx], rc_new)
            blocks[tgt_idx] = merge_states(rc_new, clone_state(st_new), blocks[tgt_idx])

    for idx in range(start_idx, len(insns)):
        if idx not in blocks:
            continue
        st = blocks[idx]
        rc = reach[idx]
        ins = insns[idx]
        mn = ins.mnemonic
        mode = ins.mode
        maddr = ins.memory_address

        if mn in ("RTI", "RTS", "BRK"):
            exits.append((rc, st))
            continue
        if mn == "JMP" and mode == "abs" and ins.target_address is not None:
            tgt = by_addr.get(ins.target_address)
            if tgt is not None and tgt > idx:
                merge_into(tgt, rc, st)
            else:
                exits.append((rc, st))
            continue

        if mn in ("BEQ", "BNE", "BCC", "BCS", "BMI", "BPL", "BVS", "BVC") and ins.target_address is not None:
            tgt = by_addr.get(ins.target_address)
            if mn == "BEQ":
                cond = st["Z"] == 1
            elif mn == "BNE":
                cond = st["Z"] == 0
            elif mn == "BCS":
                cond = st["C"] == 1
            elif mn == "BCC":
                cond = st["C"] == 0
            elif mn == "BMI":
                cond = st["N"] == 1
            elif mn == "BPL":
                cond = st["N"] == 0
            elif mn == "BVS":
                cond = st["V"] == 1
            else:
                cond = st["V"] == 0
            if tgt is not None and tgt > idx:
                merge_into(tgt, z3_mod.And(rc, cond), st)
                merge_into(idx + 1, z3_mod.And(rc, z3_mod.Not(cond)), st)
            else:
                merge_into(idx + 1, rc, st)
            continue

        def _op_val() -> Any:
            if mode == "imm" and len(ins.raw) >= 2:
                return bv8(ins.raw[1])
            if maddr is not None:
                return read_mem(st["mem"], maddr)
            return bv8(0)

        if mn == "LDA" and maddr != 0x4016:
            st["A"] = _op_val()
            set_nz(st, st["A"])
        elif mn == "LDX":
            st["X"] = _op_val()
            set_nz(st, st["X"])
        elif mn == "LDY":
            st["Y"] = _op_val()
            set_nz(st, st["Y"])
        elif mn == "STA" and maddr is not None and (maddr < 0x2000 or 0x6000 <= maddr < 0x8000):
            pa = maddr & 0x07FF if maddr < 0x2000 else maddr
            st["mem"][pa] = st["A"]
        elif mn == "STX" and maddr is not None and (maddr < 0x2000 or 0x6000 <= maddr < 0x8000):
            pa = maddr & 0x07FF if maddr < 0x2000 else maddr
            st["mem"][pa] = st["X"]
        elif mn == "STY" and maddr is not None and (maddr < 0x2000 or 0x6000 <= maddr < 0x8000):
            pa = maddr & 0x07FF if maddr < 0x2000 else maddr
            st["mem"][pa] = st["Y"]
        elif mn == "CLC":
            st["C"] = z3_mod.BitVecVal(0, 1)
        elif mn == "SEC":
            st["C"] = z3_mod.BitVecVal(1, 1)
        elif mn == "CLV":
            st["V"] = z3_mod.BitVecVal(0, 1)
        elif mn == "PHA":
            st["stack"].append(st["A"])
        elif mn == "PLA" and st["stack"]:
            st["A"] = st["stack"].pop()
            set_nz(st, st["A"])
        elif mn == "AND":
            st["A"] = st["A"] & _op_val()
            set_nz(st, st["A"])
        elif mn == "ORA":
            st["A"] = st["A"] | _op_val()
            set_nz(st, st["A"])
        elif mn == "EOR":
            st["A"] = st["A"] ^ _op_val()
            set_nz(st, st["A"])
        elif mn == "ADC":
            opv = _op_val()
            res9 = z3_mod.ZeroExt(1, st["A"]) + z3_mod.ZeroExt(1, opv) + z3_mod.ZeroExt(8, st["C"])
            res8 = z3_mod.Extract(7, 0, res9)
            st["V"] = z3_mod.Extract(7, 7, (~(st["A"] ^ opv)) & (st["A"] ^ res8))
            st["C"] = z3_mod.Extract(8, 8, res9)
            st["A"] = res8
            set_nz(st, st["A"])
        elif mn == "SBC":
            opv = _op_val()
            inv_o = opv ^ 0xFF
            res9 = z3_mod.ZeroExt(1, st["A"]) + z3_mod.ZeroExt(1, inv_o) + z3_mod.ZeroExt(8, st["C"])
            res8 = z3_mod.Extract(7, 0, res9)
            st["V"] = z3_mod.Extract(7, 7, (st["A"] ^ opv) & (st["A"] ^ res8))
            st["C"] = z3_mod.Extract(8, 8, res9)
            st["A"] = res8
            set_nz(st, st["A"])
        elif mn in ("CMP", "CPX", "CPY"):
            lhs = st["A"] if mn == "CMP" else (st["X"] if mn == "CPX" else st["Y"])
            opv = _op_val()
            st["C"] = z3_mod.If(z3_mod.UGE(lhs, opv), z3_mod.BitVecVal(1, 1), z3_mod.BitVecVal(0, 1))
            set_nz(st, lhs - opv)
        elif mn == "BIT":
            opv = _op_val()
            st["N"] = z3_mod.Extract(7, 7, opv)
            st["V"] = z3_mod.Extract(6, 6, opv)
            st["Z"] = z3_mod.If((st["A"] & opv) == 0, z3_mod.BitVecVal(1, 1), z3_mod.BitVecVal(0, 1))
        elif mn in ("INC", "DEC") and maddr is not None and (maddr < 0x2000 or 0x6000 <= maddr < 0x8000):
            pa = maddr & 0x07FF if maddr < 0x2000 else maddr
            cur_v = read_mem(st["mem"], pa)
            nxt_v = cur_v + 1 if mn == "INC" else cur_v - 1
            st["mem"][pa] = nxt_v
            set_nz(st, nxt_v)
        elif mn == "INX":
            st["X"] = st["X"] + 1
            set_nz(st, st["X"])
        elif mn == "DEX":
            st["X"] = st["X"] - 1
            set_nz(st, st["X"])
        elif mn == "INY":
            st["Y"] = st["Y"] + 1
            set_nz(st, st["Y"])
        elif mn == "DEY":
            st["Y"] = st["Y"] - 1
            set_nz(st, st["Y"])
        elif mn == "TAX":
            st["X"] = st["A"]
            set_nz(st, st["X"])
        elif mn == "TXA":
            st["A"] = st["X"]
            set_nz(st, st["A"])
        elif mn == "TAY":
            st["Y"] = st["A"]
            set_nz(st, st["Y"])
        elif mn == "TYA":
            st["A"] = st["Y"]
            set_nz(st, st["A"])
        elif mn == "ASL" and mode == "acc":
            st["C"] = z3_mod.Extract(7, 7, st["A"])
            st["A"] = st["A"] << 1
            set_nz(st, st["A"])
        elif mn == "LSR" and mode == "acc":
            st["C"] = z3_mod.Extract(0, 0, st["A"])
            st["A"] = z3_mod.LShR(st["A"], 1)
            set_nz(st, st["A"])
        elif mn == "ROL" and mode == "acc":
            nc = z3_mod.Extract(7, 7, st["A"])
            st["A"] = (st["A"] << 1) | z3_mod.ZeroExt(7, st["C"])
            st["C"] = nc
            set_nz(st, st["A"])
        elif mn == "ROR" and mode == "acc":
            nc = z3_mod.Extract(0, 0, st["A"])
            st["A"] = z3_mod.LShR(st["A"], 1) | (z3_mod.ZeroExt(7, st["C"]) << 7)
            st["C"] = nc
            set_nz(st, st["A"])

        merge_into(idx + 1, rc, st)

    if exits:
        res_st = clone_state(exits[0][1])
        for rc_e, st_e in exits[1:]:
            res_st = merge_states(rc_e, clone_state(st_e), res_st)
    else:
        res_st = work
    if prev_pad_addr is not None and prev_pad_addr not in res_st["mem"]:
        res_st["mem"][prev_pad_addr] = pad_expr
    return res_st


def _eval_pad_vars_to_entries(
    z3_mod: Any,
    model: Any,
    pad_vars: list[Any],
    *,
    wire_order: bool,
    bits_reversed: bool = False,
    allow_socd: bool = False,
) -> tuple[dict[str, int], list[str], bool]:
    z3_dict: dict[str, int] = {}
    entries: list[str] = []
    socd_used = False
    for t, pv in enumerate(pad_vars):
        val = model.eval(pv, model_completion=True)
        bits = int(val.as_long()) & 0xFF if hasattr(val, "as_long") else 0
        if wire_order:
            fm2_bits = bits
        else:
            fm2_bits = _reverse_byte(bits) if bits_reversed else bits
        clean_bits = fm2_bits if allow_socd else sanitize_socd_bits(fm2_bits)
        if clean_bits != fm2_bits or ((clean_bits & 0xC0) == 0xC0 or (clean_bits & 0x30) == 0x30):
            socd_used = True
        z3_dict[f"pad_{t}"] = clean_bits
        entries.append(make_nes_line(clean_bits))
    return z3_dict, entries, socd_used


def _check_ram_goal(obs: int, op: str, target_val: int) -> bool:
    tval = target_val & 0xFF
    if op == "==":
        return obs == tval
    if op == "!=":
        return obs != tval
    if op == ">=":
        return obs >= tval
    if op == "<=":
        return obs <= tval
    if op == "bit":
        return (obs & tval) != 0
    return obs == tval


def _z3_goal_expr(z3_mod: Any, sym_val: Any, op: str, target_val: int) -> Any:
    tv = z3_mod.BitVecVal(sym_val, 8) if isinstance(sym_val, int) else sym_val
    tval = target_val & 0xFF
    if op == "==":
        return tv == tval
    if op == "!=":
        return tv != tval
    if op == ">=":
        return z3_mod.UGE(tv, tval)
    if op == "<=":
        return z3_mod.ULE(tv, tval)
    if op == "bit":
        return (tv & tval) != 0
    return tv == tval


def _try_import_z3() -> Any | None:
    try:
        import z3  # type: ignore[import-untyped]
        return z3
    except ImportError:
        return None


def solve_concolic_inputs(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    *,
    target_ram_addr: int,
    target_op: str = "==",
    target_val: int = 1,
    controller_addr: int | None = None,
    entry_pc: int | None = None,
    min_frames: int = 4,
    max_frames: int = 16,
    allowed_buttons: int = 0xFF,
    allow_socd: bool = False,
    verify_runs: int = 10,
    use_trace_v2: bool = True,
    seed_entries: list[str] | None = None,
) -> ConcolicSolveResult:
    """Solve multi-frame NES controller inputs via Trace-Guided Z3 v2 (fallback: static 6502 DAG) + 10/10 cold check."""
    z3 = _try_import_z3()
    if z3 is None:
        return ConcolicSolveResult(
            solved=False,
            controller_addr=controller_addr or 0,
            target_desc=f"${target_ram_addr:04X} {target_op} {target_val}",
            horizon_frames=0,
            candidate_entries=[],
            socd_used=False,
            z3_model={},
            notes=["z3-solver not installed"],
        )

    target_desc = f"${target_ram_addr:04X} {target_op} {target_val}"
    phys_target = target_ram_addr & 0x07FF if target_ram_addr < 0x2000 else target_ram_addr
    all_banks = disassemble_all_banks(
        checkpoint.prg_rom,
        mapper_id=checkpoint.mapper_id,
        ines_header=checkpoint.ines_header or None,
    )
    pad_info = _find_joypad_info(all_banks)
    eff_ctrl = controller_addr if controller_addr is not None else (pad_info[0] if pad_info is not None else 0x02)

    # Path A: Trace-Guided Concolic v2 (handles Main Loop + NMI, JSR/RTS, PHA/PLA, WRAM, ROM LUTs, ROR/ROL, V-flag)
    capture: FrameTraceCapture | None = None
    if use_trace_v2 and entry_pc is None:
        seed = list(seed_entries) if seed_entries else ["|........|", "|........|"]
        capture = adapter.capture_frame_trace(checkpoint, seed, max_steps=160000)

    if capture is not None and capture.steps:
        frames_steps = _split_frames_steps(capture.steps)
        has_polls = any(s.joypad_read_ordinal > 0 for s in capture.steps)
        if frames_steps and (has_polls or controller_addr is not None):
            rom_view = _RomBusView(checkpoint.prg_rom, mapper_id=checkpoint.mapper_id, steps=capture.steps)
            for horizon in range(max(1, min_frames), max(min_frames, max_frames) + 1):
                solver = z3.Solver()
                solver.set("timeout", 2500)
                pad_vars = [z3.BitVec(f"pad_{t}", 8) for t in range(horizon)]
                for pv in pad_vars:
                    if allowed_buttons != 0xFF:
                        solver.add((pv & (~allowed_buttons & 0xFF)) == 0)
                    if not allow_socd:
                        solver.add((pv & 0xC0) != 0xC0)  # L+R forbidden
                        solver.add((pv & 0x30) != 0x30)  # U+D forbidden

                vm = _Sym6502Machine(
                    z3,
                    init_ram=capture.init_ram,
                    init_wram=capture.init_wram,
                    init_regs=capture.init_regs,
                    rom_view=rom_view,
                    controller_addr=eff_ctrl,
                )
                goal_disjuncts: list[Any] = []
                for t in range(horizon):
                    fsteps = frames_steps[min(t, len(frames_steps) - 1)]
                    vm, _ = _run_frame_hybrid_trace(
                        vm,
                        fsteps,
                        pad_expr=pad_vars[t],
                        explore_alt_sides=True,
                    )
                    cur_target = vm.read_mem(phys_target)
                    goal_disjuncts.append(_z3_goal_expr(z3, cur_target, target_op, target_val))

                valid_disj = [g for g in goal_disjuncts if not isinstance(g, bool) or g]
                if not valid_disj:
                    continue
                if any(isinstance(g, bool) and g for g in valid_disj):
                    pass
                else:
                    solver.add(z3.Or(*valid_disj))
                if solver.check() != z3.sat:
                    continue

                model = solver.model()
                z3_dict, entries, socd_used = _eval_pad_vars_to_entries(
                    z3,
                    model,
                    pad_vars,
                    wire_order=True,
                    allow_socd=allow_socd,
                )
                if phys_target < 0x2000:
                    tl = adapter.capture_full_ram_timeline(checkpoint, entries)
                    actual_ram = tl[-1] if tl else checkpoint.ram
                    met_in_emu = any(
                        _check_ram_goal(int(rs[phys_target]), target_op, target_val)
                        for rs in tl
                        if phys_target < len(rs)
                    )
                else:
                    doms, _, _ = adapter.read_domains_at(checkpoint, entries, domains=("RAM", "WRAM"))
                    actual_ram = doms.get("RAM", checkpoint.ram)
                    wram_b = doms.get("WRAM", b"")
                    off = phys_target - 0x6000
                    obs_w = int(wram_b[off]) if (0 <= off < len(wram_b)) else 0
                    met_in_emu = _check_ram_goal(obs_w, target_op, target_val)

                cold_ver: bool | None = None
                cold_det = ""
                if met_in_emu and verify_runs > 0:
                    header = [l for l in checkpoint.movie_prefix if not l.startswith("|")]
                    body = [l for l in checkpoint.movie_prefix if l.startswith("|")]
                    v = adapter.cold_replay_verify(header + body + entries, expected_ram=actual_ram, runs=verify_runs)
                    cold_ver = v.passed
                    cold_det = v.detail

                if met_in_emu:
                    return ConcolicSolveResult(
                        solved=True,
                        controller_addr=eff_ctrl,
                        target_desc=target_desc,
                        horizon_frames=horizon,
                        candidate_entries=entries,
                        socd_used=socd_used,
                        z3_model=z3_dict,
                        actual_ram=actual_ram,
                        condition_met_in_emu=True,
                        cold_verified=cold_ver,
                        cold_detail=cold_det,
                        notes=[
                            f"Trace-guided Z3 v2 solved in {horizon}f ({cold_det or 'live verified'})"
                        ],
                    )

    # Path B: Static NMI / explicit `entry_pc` fallback DAG
    bits_reversed = pad_info[1] if (pad_info is not None and pad_info[0] == eff_ctrl) else False
    insns = _extract_routine_insns(all_banks, entry_pc=entry_pc)
    prev_pad = _infer_prev_pad_addr(insns, eff_ctrl)
    if not insns:
        return ConcolicSolveResult(
            solved=False,
            controller_addr=eff_ctrl,
            target_desc=target_desc,
            horizon_frames=0,
            candidate_entries=[],
            socd_used=False,
            z3_model={},
            notes=["Empty 6502 routine slice"],
        )

    referenced_ram = {
        ins.memory_address
        for ins in insns
        if ins.memory_address is not None and ins.memory_address < 0x0800
    }
    referenced_ram.add(phys_target & 0x07FF if phys_target < 0x2000 else phys_target)
    referenced_ram.add(eff_ctrl)
    if prev_pad is not None:
        referenced_ram.add(prev_pad)

    rom_view_static = _RomBusView(checkpoint.prg_rom, mapper_id=checkpoint.mapper_id)
    ram_allowed = _reverse_byte(allowed_buttons) if bits_reversed else (allowed_buttons & 0xFF)
    lr_mask = 0x03 if bits_reversed else 0xC0
    ud_mask = 0x0C if bits_reversed else 0x30

    for horizon in range(max(1, min_frames), max(min_frames, max_frames) + 1):
        solver = z3.Solver()
        solver.set("timeout", 1500)
        pad_vars = [z3.BitVec(f"pad_{t}", 8) for t in range(horizon)]
        for pv in pad_vars:
            if ram_allowed != 0xFF:
                solver.add((pv & (~ram_allowed & 0xFF)) == 0)
            if not allow_socd:
                solver.add((pv & lr_mask) != lr_mask)
                solver.add((pv & ud_mask) != ud_mask)

        init_mem: dict[int, Any] = {
            a: z3.BitVecVal(int(checkpoint.ram[a]), 8)
            for a in referenced_ram
            if 0 <= a < len(checkpoint.ram)
        }
        p_init = int(checkpoint.registers.get("P", 0))
        sym_state: dict[str, Any] = {
            "A": z3.BitVecVal(int(checkpoint.registers.get("A", 0)) & 0xFF, 8),
            "X": z3.BitVecVal(int(checkpoint.registers.get("X", 0)) & 0xFF, 8),
            "Y": z3.BitVecVal(int(checkpoint.registers.get("Y", 0)) & 0xFF, 8),
            "C": z3.BitVecVal(p_init & 0x01, 1),
            "V": z3.BitVecVal((p_init >> 6) & 0x01, 1),
            "N": z3.BitVecVal((p_init >> 7) & 0x01, 1),
            "Z": z3.BitVecVal((p_init >> 1) & 0x01, 1),
            "stack": [],
            "mem": init_mem,
        }

        goal_disjuncts_s: list[Any] = []
        for t in range(horizon):
            sym_state = _execute_frame_symbolic(
                z3,
                insns,
                sym_state,
                pad_expr=pad_vars[t],
                controller_addr=eff_ctrl,
                prev_pad_addr=prev_pad,
                rom_view=rom_view_static,
            )
            default_v = int(checkpoint.ram[phys_target]) if phys_target < len(checkpoint.ram) else 0
            tv = sym_state["mem"].get(phys_target, z3.BitVecVal(default_v, 8))
            goal_disjuncts_s.append(_z3_goal_expr(z3, tv, target_op, target_val))

        solver.add(z3.Or(*goal_disjuncts_s))
        if solver.check() != z3.sat:
            continue

        model = solver.model()
        z3_dict, entries, socd_used = _eval_pad_vars_to_entries(
            z3,
            model,
            pad_vars,
            wire_order=False,
            bits_reversed=bits_reversed,
            allow_socd=allow_socd,
        )
        tl = adapter.capture_full_ram_timeline(checkpoint, entries)
        met_in_emu = False
        actual_ram = tl[-1] if tl else checkpoint.ram
        for ram_snap in tl:
            obs = int(ram_snap[phys_target]) if phys_target < len(ram_snap) else 0
            if _check_ram_goal(obs, target_op, target_val):
                met_in_emu = True
                break

        cold_ver_s: bool | None = None
        cold_det_s = ""
        if met_in_emu and verify_runs > 0:
            header = [l for l in checkpoint.movie_prefix if not l.startswith("|")]
            body = [l for l in checkpoint.movie_prefix if l.startswith("|")]
            v = adapter.cold_replay_verify(header + body + entries, expected_ram=actual_ram, runs=verify_runs)
            cold_ver_s = v.passed
            cold_det_s = v.detail

        if met_in_emu:
            return ConcolicSolveResult(
                solved=True,
                controller_addr=eff_ctrl,
                target_desc=target_desc,
                horizon_frames=horizon,
                candidate_entries=entries,
                socd_used=socd_used,
                z3_model=z3_dict,
                actual_ram=actual_ram,
                condition_met_in_emu=True,
                cold_verified=cold_ver_s,
                cold_detail=cold_det_s,
                notes=[f"Synthesized {horizon}f controller input verified live ({cold_det_s or 'no cold check'})"],
            )

    return ConcolicSolveResult(
        solved=False,
        controller_addr=eff_ctrl,
        target_desc=target_desc,
        horizon_frames=max_frames,
        candidate_entries=[],
        socd_used=False,
        z3_model={},
        notes=["Unsatisfiable or unconfirmed within frame horizon"],
    )


def extract_taint_branches_from_trace(
    capture: FrameTraceCapture,
    prg_rom: bytes,
    *,
    mapper_id: int = 0,
    controller_addr: int | None = None,
) -> list[TaintBranchInfo]:
    """Identify all controller-tainted conditional branches observed inside a live `FrameTraceCapture`."""
    z3 = _try_import_z3()
    if z3 is None:
        return []

    frames_steps = _split_frames_steps(capture.steps)
    if not frames_steps:
        return []
    rom_view = _RomBusView(prg_rom, mapper_id=mapper_id, steps=capture.steps)
    vm = _Sym6502Machine(
        z3,
        init_ram=capture.init_ram,
        init_wram=capture.init_wram,
        init_regs=capture.init_regs,
        rom_view=rom_view,
        controller_addr=controller_addr,
    )
    out: list[TaintBranchInfo] = []
    seen_pcs: set[tuple[int, int]] = set()
    for f_idx, fsteps in enumerate(frames_steps):
        pv = z3.BitVec(f"pad_{f_idx}", 8)
        vm, brecs = _run_frame_hybrid_trace(vm, fsteps, pad_expr=pv, explore_alt_sides=False)
        for s_idx, pc, mnem, alt_pc, _flip, _pconds, tgt_pc, fall_pc in brecs:
            if (pc, alt_pc) in seen_pcs:
                continue
            seen_pcs.add((pc, alt_pc))
            reach = rom_view.reachable_pcs_from(alt_pc, max_insns=48)
            out.append(
                TaintBranchInfo(
                    frame=fsteps[s_idx].frame,
                    step_idx=s_idx,
                    pc=pc,
                    mnemonic=mnem,
                    taken_in_baseline=(alt_pc == fall_pc),
                    alt_pc=alt_pc,
                    target_pc=tgt_pc,
                    fallthrough_pc=fall_pc,
                    reach_pcs=reach,
                )
            )
    return out


def _select_mainloop_slice(frames_steps: list[list[FrameTraceStepRecord]]) -> list[FrameTraceStepRecord]:
    """Select the cleanest complete gameplay frame trace slice (with $4016 polling) for multi-frame unrolling."""
    with_polls = [fs for fs in frames_steps if any(s.joypad_read_ordinal > 0 for s in fs)]
    pool = with_polls if with_polls else frames_steps
    if not pool:
        return []
    if len(pool) >= 2 and len(pool[-1]) < len(pool[-2]) // 2:
        pool = pool[:-1]
    return max(pool, key=len)


def _solve_branch_candidates(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    *,
    z3: Any,
    pad_vars: list[Any],
    candidates: list[tuple[int, int, str, int, Any, list[Any], int, int, tuple[int, ...], int]],
    target_set: set[int],
    target_pc: int | None,
    allowed_buttons: int,
    allow_socd: bool,
    verify_runs: int,
    max_candidates: int,
    min_frames: int,
    require_target_hit: bool,
    seen_solved_pairs: set[tuple[int, int, int]],
) -> tuple[ConcolicBranchFlipResult | None, ConcolicBranchFlipResult | None]:
    """Rank, Z3-solve (preferring pause-free inputs), and live/cold-verify candidate branch flips."""
    if min_frames <= 1 and not seen_solved_pairs:
        indexed = sorted(
            enumerate(candidates),
            key=lambda it: (
                -it[1][0],
                it[1][9],
                -len(it[1][8]),
            ),
        )
    else:
        indexed = sorted(
            enumerate(candidates),
            key=lambda it: (
                0 if it[1][9] + 1 >= min_frames else 1,
                -it[1][0],
                -it[1][9],
                -len(it[1][8]),
            ),
        )

    if target_set:
        matching = [it for it in indexed if it[1][0] > 0]
        others = [it for it in indexed if it[1][0] <= 0]
        ordered = matching + (others[:3] if not require_target_hit else others[:2])
    else:
        ordered = indexed

    # Skip already-evaluated `(b_pc, alt_pc, frame_idx)` triples before picking `max_candidates` fresh ones
    deduped: list[tuple[int, int, str, int, Any, list[Any], int, int, tuple[int, ...], int]] = []
    seen_pc_pairs: set[tuple[int, int]] = set()
    for _, cand in ordered:
        if (cand[1], cand[3], cand[9]) in seen_solved_pairs:
            continue
        key = (cand[1], cand[3])
        if key in seen_pc_pairs:
            continue
        seen_pc_pairs.add(key)
        deduped.append(cand)
        if len(deduped) >= max_candidates:
            break

    header = [l for l in checkpoint.movie_prefix if not l.startswith("|")]
    body = [l for l in checkpoint.movie_prefix if l.startswith("|")]
    n_taint = len(candidates)
    best_fallback: ConcolicBranchFlipResult | None = None

    for prio, b_pc, mnem, alt_pc, cond_flip, pconds, _tgt, _fall, _reach, frame_idx in deduped:
        sol_key = (b_pc, alt_pc, frame_idx)
        if sol_key in seen_solved_pairs:
            continue
        seen_solved_pairs.add(sol_key)
        h_slice = max(min_frames, frame_idx + 1)
        if h_slice > len(pad_vars):
            h_slice = len(pad_vars)
        pv_slice = pad_vars[:h_slice]

        solver = z3.Solver()
        solver.set("timeout", 400 if len(pad_vars) >= 4 else 1200)
        for pv in pv_slice:
            if allowed_buttons != 0xFF:
                solver.add((pv & (~allowed_buttons & 0xFF)) == 0)
            if not allow_socd:
                solver.add((pv & 0xC0) != 0xC0)
                solver.add((pv & 0x30) != 0x30)
        for pc_cond in pconds:
            solver.add(pc_cond)
        solver.add(cond_flip)

        # Prefer pause-free inputs (Start=0x08, Select=0x04 off) unless branch specifically needs Start/Select
        attempts_no_pause = (allowed_buttons & 0xF3) != 0
        solved_model: Any | None = None
        if attempts_no_pause:
            solver.push()
            for pv in pv_slice:
                solver.add((pv & 0x0C) == 0)
            if solver.check() == z3.sat:
                solved_model = solver.model()
            else:
                solver.pop()
                if h_slice <= 4 and solver.check() == z3.sat:
                    solved_model = solver.model()
        elif solver.check() == z3.sat:
            solved_model = solver.model()

        if solved_model is None:
            continue

        z3_dict, entries, socd_used = _eval_pad_vars_to_entries(
            z3,
            solved_model,
            pv_slice,
            wire_order=True,
            allow_socd=allow_socd,
        )
        bmap, _, end_pc, _ = adapter.run_pc_probe(checkpoint, entries)
        flipped_in_emu = pc_bitmap_has(bmap, alt_pc) or end_pc == alt_pc
        matched_target = next(
            (tp for tp in target_set if pc_bitmap_has(bmap, tp) or end_pc == tp),
            None,
        )
        reached_target = (matched_target is not None) if target_set else flipped_in_emu
        if not flipped_in_emu and not (target_set and reached_target):
            # If pause-free failed live verification, retry once without pause restriction
            if attempts_no_pause:
                try:
                    solver.pop()
                    if solver.check() == z3.sat:
                        m2 = solver.model()
                        z2, e2, s2 = _eval_pad_vars_to_entries(
                            z3, m2, pv_slice, wire_order=True, allow_socd=allow_socd
                        )
                        b2, _, ep2, _ = adapter.run_pc_probe(checkpoint, e2)
                        f2 = pc_bitmap_has(b2, alt_pc) or ep2 == alt_pc
                        mt2 = next((tp for tp in target_set if pc_bitmap_has(b2, tp) or ep2 == tp), None)
                        rt2 = (mt2 is not None) if target_set else f2
                        if f2 or (target_set and rt2):
                            z3_dict, entries, socd_used = z2, e2, s2
                            flipped_in_emu, matched_target, reached_target = f2, mt2, rt2
                        else:
                            continue
                    else:
                        continue
                except Exception:
                    continue
            else:
                continue

        if target_set and not reached_target and require_target_hit:
            if best_fallback is None:
                best_fallback = ConcolicBranchFlipResult(
                    solved=True,
                    branch_pc=b_pc,
                    alt_pc=alt_pc,
                    target_pc=target_pc,
                    mnemonic=mnem,
                    horizon_frames=len(entries),
                    candidate_entries=entries,
                    socd_used=socd_used,
                    z3_model=z3_dict,
                    branch_flipped_in_emu=flipped_in_emu,
                    target_reached_in_emu=False,
                    taint_branches_seen=n_taint,
                    notes=[f"Intermediate flip {mnem} @ ${b_pc:04X} -> ${alt_pc:04X} in {len(entries)}f"],
                )
            continue

        eff_target = matched_target if matched_target is not None else target_pc
        cold_ok: bool | None = None
        cold_det = ""
        if verify_runs > 0:
            doms, _, _ = adapter.read_domains_at(checkpoint, entries, domains=("RAM",))
            exp_ram = doms.get("RAM", b"")
            v = adapter.cold_replay_verify(header + body + entries, expected_ram=exp_ram or None, runs=verify_runs)
            cold_ok = v.passed
            cold_det = v.detail

        return (
            ConcolicBranchFlipResult(
                solved=True,
                branch_pc=b_pc,
                alt_pc=alt_pc,
                target_pc=eff_target,
                mnemonic=mnem,
                horizon_frames=len(entries),
                candidate_entries=entries,
                socd_used=socd_used,
                z3_model=z3_dict,
                branch_flipped_in_emu=flipped_in_emu,
                target_reached_in_emu=reached_target,
                taint_branches_seen=n_taint,
                cold_verified=cold_ok,
                cold_detail=cold_det,
                notes=[
                    f"Flipped {mnem} @ ${b_pc:04X} -> ${alt_pc:04X} in {len(entries)}f ({cold_det or 'live verified'})"
                ],
            ),
            best_fallback,
        )

    return None, best_fallback


def solve_concolic_branch_flip(
    adapter: ChimeraAdapter,
    checkpoint: Checkpoint,
    *,
    seed_entries: list[str] | None = None,
    target_pc: int | None = None,
    target_pcs: Sequence[int] = (),
    controller_addr: int | None = None,
    allowed_buttons: int = 0xFF,
    allow_socd: bool = False,
    verify_runs: int = 10,
    max_candidates: int = 8,
    min_frames: int = 1,
    max_frames: int = 12,
    unroll_schedule: Sequence[int] = (4, 6, 8, 12),
) -> ConcolicBranchFlipResult:
    """Invert controller-tainted conditional branches with Concolic Z3 v2.5 (`K=4..12` main-loop unrolling)."""
    target_set: set[int] = {int(p) for p in target_pcs}
    if target_pc is not None:
        target_set.add(int(target_pc))
    z3 = _try_import_z3()
    if z3 is None:
        return ConcolicBranchFlipResult(
            solved=False,
            branch_pc=None,
            alt_pc=None,
            target_pc=target_pc,
            mnemonic="",
            horizon_frames=0,
            candidate_entries=[],
            socd_used=False,
            z3_model={},
            notes=["z3-solver not installed"],
        )

    eff_max = max(max(1, min_frames), min(12, max_frames))
    seed = list(seed_entries) if seed_entries else ["|........|", "|........|"]
    capture = adapter.capture_frame_trace(checkpoint, seed, max_steps=160000)
    if capture is None or not capture.steps:
        return ConcolicBranchFlipResult(
            solved=False,
            branch_pc=None,
            alt_pc=None,
            target_pc=target_pc,
            mnemonic="",
            horizon_frames=0,
            candidate_entries=[],
            socd_used=False,
            z3_model={},
            notes=["Native FrameTraceCapture unavailable or empty"],
        )

    frames_steps = _split_frames_steps(capture.steps)
    if not frames_steps:
        return ConcolicBranchFlipResult(
            solved=False,
            branch_pc=None,
            alt_pc=None,
            target_pc=target_pc,
            mnemonic="",
            horizon_frames=0,
            candidate_entries=[],
            socd_used=False,
            z3_model={},
            notes=["No decoded frame steps in capture"],
        )

    base_h = max(min_frames, min(len(frames_steps), len(seed), eff_max))
    eval_horizons = sorted({k for k in (base_h, *unroll_schedule, eff_max) if min_frames <= k <= eff_max})
    if not eval_horizons:
        eval_horizons = [eff_max]

    def _run_unroll_on_capture(
        cap_obj: FrameTraceCapture,
        *,
        horizons: list[int],
        max_k: int,
    ) -> tuple[ConcolicBranchFlipResult | None, ConcolicBranchFlipResult | None, int, tuple[int | None, int | None, str]]:
        fs_list = _split_frames_steps(cap_obj.steps)
        if not fs_list:
            return None, None, 0, (None, None, "")
        l_slice = _select_mainloop_slice(fs_list)
        rom_view = _RomBusView(checkpoint.prg_rom, mapper_id=checkpoint.mapper_id, steps=cap_obj.steps)
        pad_vars = [z3.BitVec(f"pad_{t}", 8) for t in range(max_k)]
        vm = _Sym6502Machine(
            z3,
            init_ram=cap_obj.init_ram,
            init_wram=cap_obj.init_wram,
            init_regs=cap_obj.init_regs,
            rom_view=rom_view,
            controller_addr=controller_addr,
        )
        all_candidates: list[tuple[int, int, str, int, Any, list[Any], int, int, tuple[int, ...], int]] = []
        seen_pairs: set[tuple[int, int, int]] = set()
        fallback_keep: ConcolicBranchFlipResult | None = None
        h_set = set(horizons)

        for t in range(max_k):
            fsteps = fs_list[t] if t < len(fs_list) else l_slice
            short_trace = len(fsteps) <= 320
            do_alt_dag = short_trace or t < 2
            forks_cap = (12 if t < 2 else 6) if short_trace else (8 if t == 0 else (3 if t == 1 else 0))
            vm, brecs = _run_frame_hybrid_trace(
                vm,
                fsteps,
                pad_expr=pad_vars[t],
                explore_alt_sides=do_alt_dag,
                max_forks=forks_cap,
            )
            for s_idx, pc, mnem, alt_pc, cond_flip, pconds, tgt_pc, fall_pc in brecs:
                if s_idx < len(fsteps) and fsteps[s_idx].joypad_read_ordinal > 0 and not target_set:
                    continue
                reach = rom_view.reachable_pcs_from(alt_pc, max_insns=160)
                if target_set:
                    if alt_pc in target_set:
                        prio = 1000
                    elif any(tp in reach for tp in target_set):
                        prio = 500
                    elif pc in target_set or any(abs(alt_pc - tp) <= 0x40 for tp in target_set):
                        prio = 250
                    else:
                        prio = -100
                else:
                    prio = min(len(reach), 32)
                all_candidates.append((prio, pc, mnem, alt_pc, cond_flip, pconds, tgt_pc, fall_pc, reach, t))

            if (t + 1) in h_set and all_candidates:
                hit, fb = _solve_branch_candidates(
                    adapter,
                    checkpoint,
                    z3=z3,
                    pad_vars=pad_vars,
                    candidates=all_candidates,
                    target_set=target_set,
                    target_pc=target_pc,
                    allowed_buttons=allowed_buttons,
                    allow_socd=allow_socd,
                    verify_runs=verify_runs,
                    max_candidates=max_candidates,
                    min_frames=min_frames,
                    require_target_hit=bool(target_set),
                    seen_solved_pairs=seen_pairs,
                )
                if fallback_keep is None and fb is not None:
                    fallback_keep = fb
                if hit is not None:
                    return hit, fallback_keep, len(all_candidates), (hit.branch_pc, hit.alt_pc, hit.mnemonic)

        head_info = (
            (all_candidates[0][1], all_candidates[0][3], all_candidates[0][2])
            if all_candidates
            else (None, None, "")
        )
        return None, fallback_keep, len(all_candidates), head_info

    hit, fallback, n_taint, head_info = _run_unroll_on_capture(
        capture,
        horizons=eval_horizons,
        max_k=eval_horizons[-1],
    )
    if hit is not None:
        return hit

    # Stage 2b: If neutral trace failed to solve/reach target, retry once from an active movement seed
    if any(seed_row == "|........|" for seed_row in seed) and (allowed_buttons & 0x80):
        act_seed = ["|.......R|"] * max(min_frames, min(4, eff_max))
        cap_act = adapter.capture_frame_trace(checkpoint, act_seed, max_steps=160000)
        if cap_act is not None and cap_act.steps:
            act_horizons = sorted({k for k in (len(act_seed), 4, 8, eff_max) if min_frames <= k <= eff_max}) or [eff_max]
            hit2, fb2, n2, _ = _run_unroll_on_capture(cap_act, horizons=act_horizons, max_k=act_horizons[-1])
            n_taint = max(n_taint, n2)
            if hit2 is not None:
                return hit2
            if fallback is None:
                fallback = fb2

    if fallback is not None:
        if verify_runs > 0 and fallback.cold_verified is None:
            header = [l for l in checkpoint.movie_prefix if not l.startswith("|")]
            body = [l for l in checkpoint.movie_prefix if l.startswith("|")]
            doms, _, _ = adapter.read_domains_at(checkpoint, fallback.candidate_entries, domains=("RAM",))
            exp_ram = doms.get("RAM", b"")
            v = adapter.cold_replay_verify(
                header + body + fallback.candidate_entries,
                expected_ram=exp_ram or None,
                runs=verify_runs,
            )
            fallback.cold_verified = v.passed
            fallback.cold_detail = v.detail
        return fallback

    return ConcolicBranchFlipResult(
        solved=False,
        branch_pc=head_info[0],
        alt_pc=head_info[1],
        target_pc=target_pc,
        mnemonic=head_info[2],
        horizon_frames=eval_horizons[-1],
        candidate_entries=[],
        socd_used=False,
        z3_model={},
        taint_branches_seen=n_taint,
        notes=[
            f"Observed {n_taint} tainted branches across {eval_horizons[-1]}f unroll; none yielded a live-verified flip for target={target_pc}"
        ],
    )
