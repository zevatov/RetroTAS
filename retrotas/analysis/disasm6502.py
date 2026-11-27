"""Complete 6502 disassembler for NES PRG ROM / CPU bus analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
import struct
from typing import Iterable

from retrotas.adapters.base import CpuStep

# Addressing modes:
# imp, acc, imm, zp, zpx, zpy, izx, izy, abs, abx, aby, ind, rel
_MODE_SIZE: dict[str, int] = {
    "imp": 1,
    "acc": 1,
    "imm": 2,
    "zp": 2,
    "zpx": 2,
    "zpy": 2,
    "izx": 2,
    "izy": 2,
    "rel": 2,
    "abs": 3,
    "abx": 3,
    "aby": 3,
    "ind": 3,
}

# All 151 official MOS 6502 opcodes mapped by byte value.
_OPCODES: dict[int, tuple[str, str]] = {
    0x00: ("BRK", "imp"), 0x01: ("ORA", "izx"), 0x05: ("ORA", "zp"), 0x06: ("ASL", "zp"),
    0x08: ("PHP", "imp"), 0x09: ("ORA", "imm"), 0x0A: ("ASL", "acc"), 0x0D: ("ORA", "abs"),
    0x0E: ("ASL", "abs"), 0x10: ("BPL", "rel"), 0x11: ("ORA", "izy"), 0x15: ("ORA", "zpx"),
    0x16: ("ASL", "zpx"), 0x18: ("CLC", "imp"), 0x19: ("ORA", "aby"), 0x1D: ("ORA", "abx"),
    0x1E: ("ASL", "abx"),
    0x20: ("JSR", "abs"), 0x21: ("AND", "izx"), 0x24: ("BIT", "zp"), 0x25: ("AND", "zp"),
    0x26: ("ROL", "zp"), 0x28: ("PLP", "imp"), 0x29: ("AND", "imm"), 0x2A: ("ROL", "acc"),
    0x2C: ("BIT", "abs"), 0x2D: ("AND", "abs"), 0x2E: ("ROL", "abs"), 0x30: ("BMI", "rel"),
    0x31: ("AND", "izy"), 0x35: ("AND", "zpx"), 0x36: ("ROL", "zpx"), 0x38: ("SEC", "imp"),
    0x39: ("AND", "aby"), 0x3D: ("AND", "abx"), 0x3E: ("ROL", "abx"),
    0x40: ("RTI", "imp"), 0x41: ("EOR", "izx"), 0x45: ("EOR", "zp"), 0x46: ("LSR", "zp"),
    0x48: ("PHA", "imp"), 0x49: ("EOR", "imm"), 0x4A: ("LSR", "acc"), 0x4C: ("JMP", "abs"),
    0x4D: ("EOR", "abs"), 0x4E: ("LSR", "abs"), 0x50: ("BVC", "rel"), 0x51: ("EOR", "izy"),
    0x55: ("EOR", "zpx"), 0x56: ("LSR", "zpx"), 0x58: ("CLI", "imp"), 0x59: ("EOR", "aby"),
    0x5D: ("EOR", "abx"), 0x5E: ("LSR", "abx"),
    0x60: ("RTS", "imp"), 0x61: ("ADC", "izx"), 0x65: ("ADC", "zp"), 0x66: ("ROR", "zp"),
    0x68: ("PLA", "imp"), 0x69: ("ADC", "imm"), 0x6A: ("ROR", "acc"), 0x6C: ("JMP", "ind"),
    0x6D: ("ADC", "abs"), 0x6E: ("ROR", "abs"), 0x70: ("BVS", "rel"), 0x71: ("ADC", "izy"),
    0x75: ("ADC", "zpx"), 0x76: ("ROR", "zpx"), 0x78: ("SEI", "imp"), 0x79: ("ADC", "aby"),
    0x7D: ("ADC", "abx"), 0x7E: ("ROR", "abx"),
    0x81: ("STA", "izx"), 0x84: ("STY", "zp"), 0x85: ("STA", "zp"), 0x86: ("STX", "zp"),
    0x88: ("DEY", "imp"), 0x8A: ("TXA", "imp"), 0x8C: ("STY", "abs"), 0x8D: ("STA", "abs"),
    0x8E: ("STX", "abs"), 0x90: ("BCC", "rel"), 0x91: ("STA", "izy"), 0x94: ("STY", "zpx"),
    0x95: ("STA", "zpx"), 0x96: ("STX", "zpy"), 0x98: ("TYA", "imp"), 0x99: ("STA", "aby"),
    0x9A: ("TXS", "imp"), 0x9D: ("STA", "abx"),
    0xA0: ("LDY", "imm"), 0xA1: ("LDA", "izx"), 0xA2: ("LDX", "imm"), 0xA4: ("LDY", "zp"),
    0xA5: ("LDA", "zp"), 0xA6: ("LDX", "zp"), 0xA8: ("TAY", "imp"), 0xA9: ("LDA", "imm"),
    0xAA: ("TAX", "imp"), 0xAC: ("LDY", "abs"), 0xAD: ("LDA", "abs"), 0xAE: ("LDX", "abs"),
    0xB0: ("BCS", "rel"), 0xB1: ("LDA", "izy"), 0xB4: ("LDY", "zpx"), 0xB5: ("LDA", "zpx"),
    0xB6: ("LDX", "zpy"), 0xB8: ("CLV", "imp"), 0xB9: ("LDA", "aby"), 0xBA: ("TSX", "imp"),
    0xBC: ("LDY", "abx"), 0xBD: ("LDA", "abx"), 0xBE: ("LDX", "aby"),
    0xC0: ("CPY", "imm"), 0xC1: ("CMP", "izx"), 0xC4: ("CPY", "zp"), 0xC5: ("CMP", "zp"),
    0xC6: ("DEC", "zp"), 0xC8: ("INY", "imp"), 0xC9: ("CMP", "imm"), 0xCA: ("DEX", "imp"),
    0xCC: ("CPY", "abs"), 0xCD: ("CMP", "abs"), 0xCE: ("DEC", "abs"), 0xD0: ("BNE", "rel"),
    0xD1: ("CMP", "izy"), 0xD5: ("CMP", "zpx"), 0xD6: ("DEC", "zpx"), 0xD8: ("CLD", "imp"),
    0xD9: ("CMP", "aby"), 0xDD: ("CMP", "abx"), 0xDE: ("DEC", "abx"),
    0xE0: ("CPX", "imm"), 0xE1: ("SBC", "izx"), 0xE4: ("CPX", "zp"), 0xE5: ("SBC", "zp"),
    0xE6: ("INC", "zp"), 0xE8: ("INX", "imp"), 0xE9: ("SBC", "imm"), 0xEA: ("NOP", "imp"),
    0xEC: ("CPX", "abs"), 0xED: ("SBC", "abs"), 0xEE: ("INC", "abs"), 0xF0: ("BEQ", "rel"),
    0xF1: ("SBC", "izy"), 0xF5: ("SBC", "zpx"), 0xF6: ("INC", "zpx"), 0xF8: ("SED", "imp"),
    0xF9: ("SBC", "aby"), 0xFD: ("SBC", "abx"), 0xFE: ("INC", "abx"),
}

_NES_HW_LABELS: dict[int, str] = {
    0x2000: "PPUCTRL",
    0x2001: "PPUMASK",
    0x2002: "PPUSTATUS",
    0x2003: "OAMADDR",
    0x2004: "OAMDATA",
    0x2005: "PPUSCROLL",
    0x2006: "PPUADDR",
    0x2007: "PPUDATA",
    0x4014: "OAMDMA",
    0x4015: "APU_STATUS",
    0x4016: "JOY1",
    0x4017: "JOY2_FRAME",
}


@dataclass(frozen=True)
class DisassembledInsn:
    address: int
    raw: bytes
    mnemonic: str
    mode: str
    operand_text: str
    target_address: int | None
    memory_address: int | None
    hazard_tags: tuple[str, ...] = ()
    bank_index: int | None = None
    confidence: str = "cfg"

    @property
    def access_kind(self) -> str | None:
        if self.memory_address is None:
            return None
        if self.mnemonic == "JMP" and self.mode == "ind":
            return "jmp_ind"
        if self.mnemonic in ("STA", "STX", "STY"):
            return "write"
        if self.mnemonic in ("INC", "DEC", "ASL", "LSR", "ROL", "ROR") and self.mode != "acc":
            return "rmw"
        if self.mnemonic in ("CMP", "CPX", "CPY", "BIT"):
            return "cmp"
        if self.mnemonic in ("LDA", "LDX", "LDY", "ADC", "SBC", "AND", "ORA", "EOR"):
            return "read"
        return "other"

    def format_line(self, visited: bool | None = None) -> str:
        hex_bytes = " ".join(f"{b:02X}" for b in self.raw).ljust(8)
        mark = "*" if visited is True else ("." if visited is False else " ")
        hw = _NES_HW_LABELS.get(self.memory_address, "") if self.memory_address is not None else ""
        comment_parts: list[str] = []
        if self.bank_index is not None:
            comment_parts.append(f"B{self.bank_index:02d}")
        if hw:
            comment_parts.append(hw)
        if self.hazard_tags:
            comment_parts.append(",".join(self.hazard_tags))
        comment = f" ; {' | '.join(comment_parts)}" if comment_parts else ""
        op_str = f"{self.mnemonic} {self.operand_text}".rstrip()
        return f"{mark} ${self.address:04X}: {hex_bytes}  {op_str:<16}{comment}"


@dataclass
class DisassemblyReport:
    base_address: int
    vectors: dict[str, int]
    instructions: list[DisassembledInsn]
    hazard_sites: list[DisassembledInsn] = field(default_factory=list)
    memory_xrefs: dict[int, list[int]] = field(default_factory=dict)
    mapping_note: str = ""
    active_lo_idx: int = 0
    active_hi_idx: int = 0

    def format_text(self, *, visited_pcs: set[int] | None = None, limit: int = 200) -> str:
        header = (
            f"Vectors: NMI=${self.vectors.get('NMI', 0):04X} RESET=${self.vectors.get('RESET', 0):04X} IRQ=${self.vectors.get('IRQ', 0):04X}"
        )
        if self.mapping_note:
            header += f"  [{self.mapping_note}]"
        lines = [header]
        for insn in self.instructions[:limit]:
            vis = (insn.address in visited_pcs) if visited_pcs is not None else None
            lines.append(insn.format_line(visited=vis))
        return "\n".join(lines)


@dataclass
class BankDisassembly:
    bank_index: int
    cpu_base: int
    size: int
    instructions: list[DisassembledInsn]
    vectors: dict[str, int] = field(default_factory=dict)
    cfg_count: int = 0
    island_count: int = 0

    @property
    def by_address(self) -> dict[int, DisassembledInsn]:
        return {i.address: i for i in self.instructions}


@dataclass
class AllBankDisassembly:
    total_prg_bytes: int
    bank_size: int
    num_banks: int
    vectors: dict[str, int]
    active_lo_idx: int
    active_hi_idx: int
    mapping_note: str
    banks: list[BankDisassembly]


def _format_insn(
    addr: int,
    data: bytes,
    offset: int,
    *,
    bank_index: int | None = None,
    confidence: str = "cfg",
) -> DisassembledInsn:
    op = data[offset]
    entry = _OPCODES.get(op)
    if entry is None:
        return DisassembledInsn(
            address=addr,
            raw=data[offset : offset + 1],
            mnemonic=".BYTE",
            mode="imp",
            operand_text=f"${op:02X}",
            target_address=None,
            memory_address=None,
            hazard_tags=("illegal_opcode",),
        )
    mnem, mode = entry
    size = _MODE_SIZE[mode]
    if offset + size > len(data):
        return DisassembledInsn(
            address=addr,
            raw=data[offset : offset + 1],
            mnemonic=".BYTE",
            mode="imp",
            operand_text=f"${op:02X}",
            target_address=None,
            memory_address=None,
            hazard_tags=("truncated",),
        )
    raw = data[offset : offset + size]
    target: int | None = None
    mem_addr: int | None = None
    hazards: list[str] = []

    if mode in ("imp", "acc"):
        operand = "A" if mode == "acc" else ""
    elif mode == "imm":
        operand = f"#${raw[1]:02X}"
    elif mode == "zp":
        mem_addr = raw[1]
        operand = f"${mem_addr:02X}"
    elif mode == "zpx":
        mem_addr = raw[1]
        operand = f"${mem_addr:02X},X"
    elif mode == "zpy":
        mem_addr = raw[1]
        operand = f"${mem_addr:02X},Y"
    elif mode == "izx":
        mem_addr = raw[1]
        operand = f"(${mem_addr:02X},X)"
    elif mode == "izy":
        mem_addr = raw[1]
        operand = f"(${mem_addr:02X}),Y"
    elif mode == "rel":
        delta = struct.unpack("b", bytes([raw[1]]))[0]
        target = (addr + 2 + delta) & 0xFFFF
        operand = f"${target:04X}"
    elif mode == "abs":
        val = raw[1] | (raw[2] << 8)
        operand = f"${val:04X}"
        if mnem in ("JMP", "JSR"):
            target = val
        else:
            mem_addr = val
    elif mode == "abx":
        mem_addr = raw[1] | (raw[2] << 8)
        operand = f"${mem_addr:04X},X"
    elif mode == "aby":
        mem_addr = raw[1] | (raw[2] << 8)
        operand = f"${mem_addr:04X},Y"
    elif mode == "ind":
        mem_addr = raw[1] | (raw[2] << 8)
        operand = f"(${mem_addr:04X})"
    else:
        operand = ""

    # Tag code patterns commonly involved in OOB writes, corruption, and ACE:
    if mnem == "JMP" and mode == "ind":
        hazards.append("indirect_jmp")
    if mnem in ("STA", "STX", "STY", "INC", "DEC", "ASL", "LSR", "ROL", "ROR") and mode in (
        "zpx",
        "zpy",
        "abx",
        "aby",
        "izx",
        "izy",
    ):
        hazards.append("indexed_write")
    if mnem in ("JMP", "JSR") and target is not None and target < 0x8000:
        hazards.append("ram_exec_target")
    if mnem in ("TXS", "TSX", "PHA", "PLA", "RTI"):
        hazards.append("stack_op")

    return DisassembledInsn(
        address=addr,
        raw=raw,
        mnemonic=mnem,
        mode=mode,
        operand_text=operand,
        target_address=target,
        memory_address=mem_addr,
        hazard_tags=tuple(hazards),
        bank_index=bank_index,
        confidence=confidence,
    )


def resolve_active_bank_indices(
    prg_bytes: bytes,
    visited_steps: Iterable[CpuStep] | None = None,
) -> tuple[int, int, str]:
    """Resolve active 16KB bank indices (lo_idx at $8000, hi_idx at $C000) from CPU trace steps."""
    n = len(prg_bytes)
    if n <= 16384:
        return 0, 0, "nrom-128 (16KB)"
    if n <= 32768:
        return 0, 1, "nrom-256 (32KB)"

    banks16 = [prg_bytes[i : i + 16384] for i in range(0, n, 16384) if i + 16384 <= n]
    steps = list(visited_steps or [])
    lo_samples = [(s.pc - 0x8000, s.opcode) for s in steps if 0x8000 <= s.pc < 0xC000]
    hi_samples = [(s.pc - 0xC000, s.opcode) for s in steps if 0xC000 <= s.pc <= 0xFFFF]

    def match_score(bank: bytes, samples: list[tuple[int, int]]) -> int:
        return sum(1 for off, op in samples if 0 <= off < len(bank) and bank[off] == op)

    hi_idx = len(banks16) - 1
    if hi_samples:
        best_hi_score = match_score(banks16[hi_idx], hi_samples)
        for idx in range(len(banks16) - 1, -1, -1):
            sc = match_score(banks16[idx], hi_samples)
            if sc > best_hi_score:
                best_hi_score = sc
                hi_idx = idx

    lo_idx = max(0, hi_idx - 1) if hi_idx > 0 else 0
    if lo_samples:
        best_lo_score = -1
        for idx, b in enumerate(banks16):
            sc = match_score(b, lo_samples)
            if sc > best_lo_score:
                best_lo_score = sc
                lo_idx = idx

    total = len(lo_samples) + len(hi_samples)
    matched = match_score(banks16[lo_idx], lo_samples) + match_score(banks16[hi_idx], hi_samples)
    note = f"bank16_lo={lo_idx} bank16_hi={hi_idx} of {len(banks16)}"
    if total:
        note += f" ({matched}/{total} trace ops matched)"
    return lo_idx, hi_idx, note


def resolve_active_cpu_rom(
    prg_bytes: bytes,
    visited_steps: Iterable[CpuStep] | None = None,
) -> tuple[bytes, int, str]:
    """Resolve multi-bank NES PRG ROM (>32KB MMC1/UxROM/BNROM) into the active CPU $8000..$FFFF view."""
    n = len(prg_bytes)
    if n <= 16384:
        return prg_bytes, 0xC000, "nrom-128 (16KB)"
    if n <= 32768:
        return prg_bytes, 0x8000, "nrom-256 (32KB)"
    lo_idx, hi_idx, note = resolve_active_bank_indices(prg_bytes, visited_steps)
    banks16 = [prg_bytes[i : i + 16384] for i in range(0, n, 16384) if i + 16384 <= n]
    return banks16[lo_idx] + banks16[hi_idx], 0x8000, note


def disassemble_prg(
    prg_bytes: bytes,
    *,
    base_address: int | None = None,
    entry_points: Iterable[int] | None = None,
    visited_steps: Iterable[CpuStep] | None = None,
    max_instructions: int = 8000,
) -> DisassemblyReport:
    """Recursive-descent 6502 disassembly of PRG ROM or active bank window."""
    steps_list = list(visited_steps or [])
    lo_idx, hi_idx = 0, 0
    if base_address is None:
        lo_idx, hi_idx, _ = resolve_active_bank_indices(prg_bytes, steps_list)
        active_bytes, base_address, mapping_note = resolve_active_cpu_rom(prg_bytes, steps_list)
    else:
        active_bytes, mapping_note = prg_bytes, f"fixed-base=${base_address:04X}"

    vectors: dict[str, int] = {}
    if len(active_bytes) >= 6:
        nmi, reset, irq = struct.unpack_from("<HHH", active_bytes, len(active_bytes) - 6)
        vectors = {"NMI": nmi, "RESET": reset, "IRQ": irq}

    seeds: list[int] = []
    for key in ("RESET", "NMI", "IRQ"):
        v = vectors.get(key)
        if v is not None and base_address <= v < base_address + len(active_bytes):
            seeds.append(v)
    for ep in entry_points or []:
        if base_address <= ep < base_address + len(active_bytes):
            seeds.append(ep)
    for s in steps_list:
        if base_address <= s.pc < base_address + len(active_bytes):
            seeds.append(s.pc)

    decoded: dict[int, DisassembledInsn] = {}
    queue = list(dict.fromkeys(seeds))
    while queue and len(decoded) < max_instructions:
        pc = queue.pop(0)
        if pc in decoded or not (base_address <= pc < base_address + len(active_bytes)):
            continue
        b_idx: int | None = None
        if len(prg_bytes) > 32768 and base_address == 0x8000:
            b_idx = lo_idx if pc < 0xC000 else hi_idx
        insn = _format_insn(pc, active_bytes, pc - base_address, bank_index=b_idx, confidence="cfg")
        decoded[pc] = insn
        if insn.target_address is not None:
            queue.append(insn.target_address)
        if insn.mnemonic not in ("JMP", "RTS", "RTI", "BRK", ".BYTE"):
            queue.append(pc + len(insn.raw))

    instructions = [decoded[addr] for addr in sorted(decoded)]
    hazards = [i for i in instructions if i.hazard_tags]
    xrefs: dict[int, list[int]] = {}
    for insn in instructions:
        if insn.memory_address is not None:
            xrefs.setdefault(insn.memory_address, []).append(insn.address)

    return DisassemblyReport(
        base_address=base_address,
        vectors=vectors,
        instructions=instructions,
        hazard_sites=hazards,
        memory_xrefs=xrefs,
        mapping_note=mapping_note,
        active_lo_idx=lo_idx,
        active_hi_idx=hi_idx,
    )


def _probe_subroutine_island(
    bank_bytes: bytes,
    start_off: int,
    cpu_base: int,
    occupied: set[int],
    *,
    bank_index: int,
    max_insns: int = 256,
) -> list[DisassembledInsn] | None:
    """Validate whether undecoded `start_off` forms a clean 6502 routine terminated by RTS/RTI/JMP."""
    first_op = bank_bytes[start_off]
    if first_op in (0x00, 0x40, 0x60) or first_op not in _OPCODES:
        return None
    local: dict[int, DisassembledInsn] = {}
    queue = [cpu_base + start_off]
    end_addr = cpu_base + len(bank_bytes)
    clean_terminators = 0
    control_ops = 0
    zp_or_abs_ops = 0

    while queue and len(local) < max_insns:
        pc = queue.pop(0)
        off = pc - cpu_base
        if pc in local or off in occupied:
            continue
        if not (cpu_base <= pc < end_addr):
            continue
        insn = _format_insn(pc, bank_bytes, off, bank_index=bank_index, confidence="island")
        # Real code islands never rely on BRK ($00) or illegal opcodes or jumping below $8000.
        if insn.mnemonic in (".BYTE", "BRK"):
            return None
        if insn.mnemonic in ("JMP", "JSR") and insn.target_address is not None and insn.target_address < 0x8000:
            return None
        local[pc] = insn
        if insn.mnemonic in ("RTS", "RTI", "JMP"):
            clean_terminators += 1
            if insn.mnemonic in ("JMP",) and insn.target_address is not None and cpu_base <= insn.target_address < end_addr:
                queue.append(insn.target_address)
            continue
        if insn.target_address is not None:
            control_ops += 1
            if cpu_base <= insn.target_address < end_addr:
                queue.append(insn.target_address)
        if insn.mnemonic in ("JSR", "LDA", "STA", "LDX", "STX", "LDY", "STY", "CMP", "CPX", "CPY"):
            zp_or_abs_ops += 1
        queue.append(pc + len(insn.raw))

    if len(local) < 5 or clean_terminators == 0:
        return None
    # Require either a real branch/JSR or typical 6502 load/store structure so data runs aren't misread.
    if zp_or_abs_ops < 2 and control_ops == 0:
        return None
    return [local[addr] for addr in sorted(local)]


def _validate_entry_cfg(
    bank_bytes: bytes,
    entry_pc: int,
    cpu_base: int,
    *,
    bank_index: int,
    max_insns: int = 256,
) -> bool:
    """Verify that a speculative cross-bank entry point decodes into clean 6502 code, not data bytes."""
    end_addr = cpu_base + len(bank_bytes)
    if not (cpu_base <= entry_pc < end_addr):
        return False
    first_op = bank_bytes[entry_pc - cpu_base]
    if first_op in (0x00,) or first_op not in _OPCODES:
        return False
    local: dict[int, DisassembledInsn] = {}
    queue = [entry_pc]
    terminators = 0
    while queue and len(local) < max_insns:
        pc = queue.pop(0)
        if pc in local or not (cpu_base <= pc < end_addr):
            continue
        insn = _format_insn(pc, bank_bytes, pc - cpu_base, bank_index=bank_index, confidence="cfg")
        if insn.mnemonic in (".BYTE", "BRK"):
            return False
        if insn.mnemonic in ("JMP", "JSR") and insn.target_address is not None:
            if insn.target_address < 0x8000 or insn.target_address >= end_addr:
                return False
        local[pc] = insn
        if insn.mnemonic in ("RTS", "RTI", "JMP"):
            terminators += 1
            if insn.mnemonic == "JMP" and insn.target_address is not None and cpu_base <= insn.target_address < end_addr:
                queue.append(insn.target_address)
            continue
        if insn.target_address is not None and cpu_base <= insn.target_address < end_addr:
            queue.append(insn.target_address)
        queue.append(pc + len(insn.raw))
    return len(local) >= 2 and terminators >= 1


def disassemble_bank(
    bank_bytes: bytes,
    *,
    bank_index: int,
    cpu_base: int,
    entry_points: Iterable[int] | None = None,
    speculative_entries: Iterable[int] | None = None,
    visited_steps: Iterable[CpuStep] | None = None,
    max_instructions: int = 8000,
    recover_islands: bool = True,
) -> BankDisassembly:
    """Disassemble a single 16KB/32KB PRG bank via CFG seeds + optional validated subroutine island sweep."""
    end_addr = cpu_base + len(bank_bytes)
    vectors: dict[str, int] = {}
    if cpu_base + len(bank_bytes) == 0x10000 and len(bank_bytes) >= 6:
        nmi, reset, irq = struct.unpack_from("<HHH", bank_bytes, len(bank_bytes) - 6)
        vectors = {"NMI": nmi, "RESET": reset, "IRQ": irq}

    seeds: list[int] = []
    for key in ("RESET", "NMI", "IRQ"):
        v = vectors.get(key)
        if v is not None and cpu_base <= v < end_addr:
            seeds.append(v)
    for ep in entry_points or []:
        if cpu_base <= ep < end_addr:
            seeds.append(ep)
    for ep in speculative_entries or []:
        if _validate_entry_cfg(bank_bytes, ep, cpu_base, bank_index=bank_index):
            seeds.append(ep)
    for s in visited_steps or []:
        if cpu_base <= s.pc < end_addr and bank_bytes[s.pc - cpu_base] == s.opcode:
            seeds.append(s.pc)

    # Detect leading JMP table at $8000 / $C000 (very common bank entry pattern on NES).
    if len(bank_bytes) >= 3 and bank_bytes[0] == 0x4C:
        off = 0
        while off + 3 <= min(len(bank_bytes), 96) and bank_bytes[off] == 0x4C:
            seeds.append(cpu_base + off)
            off += 3
    elif len(bank_bytes) >= 6 and bank_bytes[0] in _OPCODES and _MODE_SIZE[_OPCODES[bank_bytes[0]][1]] > 0:
        # Also try bank start if it looks like a valid prologue (e.g. SEI/LDA/LDX/PHA/JSR/CLC/SEC).
        if bank_bytes[0] in (0x18, 0x38, 0x48, 0x78, 0xA0, 0xA2, 0xA9, 0xA5, 0xAD, 0x20, 0x4C):
            seeds.append(cpu_base)

    decoded: dict[int, DisassembledInsn] = {}
    queue = list(dict.fromkeys(seeds))
    while queue and len(decoded) < max_instructions:
        pc = queue.pop(0)
        if pc in decoded or not (cpu_base <= pc < end_addr):
            continue
        insn = _format_insn(pc, bank_bytes, pc - cpu_base, bank_index=bank_index, confidence="cfg")
        decoded[pc] = insn
        if insn.target_address is not None:
            queue.append(insn.target_address)
        if insn.mnemonic not in ("JMP", "RTS", "RTI", "BRK", ".BYTE"):
            queue.append(pc + len(insn.raw))

    cfg_count = len(decoded)
    island_count = 0
    if recover_islands and len(decoded) < max_instructions:
        occupied: set[int] = set()
        for insn in decoded.values():
            base_off = insn.address - cpu_base
            for k in range(len(insn.raw)):
                occupied.add(base_off + k)

        # Avoid scanning the last 6 vector bytes on fixed top bank.
        limit_off = len(bank_bytes) - (6 if cpu_base + len(bank_bytes) == 0x10000 else 0)
        off = 0
        while off < limit_off and len(decoded) < max_instructions:
            if off in occupied:
                off += 1
                continue
            island = _probe_subroutine_island(
                bank_bytes,
                off,
                cpu_base,
                occupied,
                bank_index=bank_index,
            )
            if island:
                for insn in island:
                    if insn.address not in decoded:
                        decoded[insn.address] = insn
                        island_count += 1
                        base_off = insn.address - cpu_base
                        for k in range(len(insn.raw)):
                            occupied.add(base_off + k)
                off += max(1, len(island[0].raw))
            else:
                off += 1

    instructions = [decoded[addr] for addr in sorted(decoded)]
    return BankDisassembly(
        bank_index=bank_index,
        cpu_base=cpu_base,
        size=len(bank_bytes),
        instructions=instructions,
        vectors=vectors,
        cfg_count=cfg_count,
        island_count=island_count,
    )


def disassemble_all_banks(
    prg_bytes: bytes,
    *,
    visited_steps: Iterable[CpuStep] | None = None,
    bank_size: int = 16384,
    max_instructions_per_bank: int = 8000,
    recover_islands: bool = True,
) -> AllBankDisassembly:
    """Disassemble every PRG bank in a NES ROM (NROM or multi-bank MMC1/UxROM/MMC3)."""
    steps_list = list(visited_steps or [])
    n = len(prg_bytes)
    if n <= 16384:
        b = disassemble_bank(
            prg_bytes,
            bank_index=0,
            cpu_base=0xC000,
            visited_steps=steps_list,
            max_instructions=max_instructions_per_bank,
            recover_islands=recover_islands,
        )
        return AllBankDisassembly(
            total_prg_bytes=n,
            bank_size=n,
            num_banks=1,
            vectors=b.vectors,
            active_lo_idx=0,
            active_hi_idx=0,
            mapping_note="nrom-128 (16KB)",
            banks=[b],
        )
    if n <= 32768:
        b = disassemble_bank(
            prg_bytes,
            bank_index=0,
            cpu_base=0x8000,
            visited_steps=steps_list,
            max_instructions=max_instructions_per_bank,
            recover_islands=recover_islands,
        )
        return AllBankDisassembly(
            total_prg_bytes=n,
            bank_size=n,
            num_banks=1,
            vectors=b.vectors,
            active_lo_idx=0,
            active_hi_idx=0,
            mapping_note="nrom-256 (32KB)",
            banks=[b],
        )

    raw_banks = [prg_bytes[i : i + bank_size] for i in range(0, n, bank_size) if i + bank_size <= n]
    lo_idx, hi_idx, mapping_note = resolve_active_bank_indices(prg_bytes, steps_list)

    # First pass: disassemble fixed top bank (or detected hi bank) to harvest cross-bank $8000..$BFFF call targets.
    hi_bank = disassemble_bank(
        raw_banks[hi_idx],
        bank_index=hi_idx,
        cpu_base=0xC000,
        visited_steps=steps_list,
        max_instructions=max_instructions_per_bank,
        recover_islands=recover_islands,
    )
    cross_targets = [
        insn.target_address
        for insn in hi_bank.instructions
        if insn.target_address is not None and 0x8000 <= insn.target_address < 0xC000
    ]

    banks_out: list[BankDisassembly] = []
    for idx, chunk in enumerate(raw_banks):
        if idx == hi_idx:
            banks_out.append(hi_bank)
            continue
        b = disassemble_bank(
            chunk,
            bank_index=idx,
            cpu_base=0x8000,
            speculative_entries=cross_targets,
            visited_steps=steps_list,
            max_instructions=max_instructions_per_bank,
            recover_islands=recover_islands,
        )
        banks_out.append(b)

    return AllBankDisassembly(
        total_prg_bytes=n,
        bank_size=bank_size,
        num_banks=len(raw_banks),
        vectors=hi_bank.vectors,
        active_lo_idx=lo_idx,
        active_hi_idx=hi_idx,
        mapping_note=mapping_note,
        banks=banks_out,
    )


def disassemble_nes_bus(bus_bytes: bytes, start_addr: int, count_insns: int = 80) -> list[DisassembledInsn]:
    """Linearly disassemble a window from the 6502 CPU bus (e.g. around a crash or PC)."""
    insns: list[DisassembledInsn] = []
    offset = 0
    while offset < len(bus_bytes) and len(insns) < count_insns:
        insn = _format_insn((start_addr + offset) & 0xFFFF, bus_bytes, offset)
        insns.append(insn)
        offset += len(insn.raw)
    return insns
