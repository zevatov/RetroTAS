"""All-bank 6502 static flaw finder, typed RAM xrefs, C-source scanner, and optional Z3/r2 bridges."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
import shutil
from tempfile import NamedTemporaryFile
from typing import Any

from retrotas.analysis.disasm6502 import (
    AllBankDisassembly,
    BankDisassembly,
    DisassembledInsn,
)

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "info": 1}


@dataclass(frozen=True)
class RamCodeRef:
    bank_index: int
    cpu_base: int
    pc: int
    access_kind: str
    insn: str
    mode: str
    memory_address: int
    indexed_match: bool
    confidence: str
    context: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "bank": self.bank_index,
            "cpu_base": f"0x{self.cpu_base:04X}",
            "pc": f"0x{self.pc:04X}",
            "access": self.access_kind,
            "insn": self.insn,
            "mode": self.mode,
            "target_addr": f"0x{self.memory_address:04X}",
            "indexed_match": self.indexed_match,
            "confidence": self.confidence,
            "context": self.context,
        }


@dataclass
class StaticFlaw:
    flaw_id: str
    kind: str
    oracle_track: str  # "WR", "ACE", "WR+ACE"
    severity: str
    bank_index: int
    cpu_base: int
    pc: int
    target_ram: int | None
    confidence: str
    title: str
    rationale: str
    context: list[str] = field(default_factory=list)
    z3_witness: dict[str, int] | None = None
    taint_sources: list[str] = field(default_factory=list)
    noise_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["cpu_base"] = f"0x{self.cpu_base:04X}"
        d["pc"] = f"0x{self.pc:04X}"
        d["target_ram"] = f"0x{self.target_ram:04X}" if self.target_ram is not None else None
        return d


@dataclass(frozen=True)
class TaintFlow:
    source_kind: str
    source_label: str
    sink_kind: str
    sink_bank: int
    sink_pc: int
    sink_ram: int | None
    insn: str
    path_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_kind": self.source_kind,
            "source": self.source_label,
            "sink_kind": self.sink_kind,
            "bank": self.sink_bank,
            "pc": f"0x{self.sink_pc:04X}",
            "target_ram": f"0x{self.sink_ram:04X}" if self.sink_ram is not None else None,
            "insn": self.insn,
            "path": self.path_summary,
        }


def _is_writable_ram(addr: int | None) -> bool:
    if addr is None:
        return False
    return addr < 0x2000 or (0x6000 <= addr < 0x8000)


def _format_window(insns: list[DisassembledInsn], idx: int, radius: int) -> list[str]:
    lo = max(0, idx - radius)
    hi = min(len(insns), idx + radius + 1)
    out: list[str] = []
    for j in range(lo, hi):
        marker = ">>" if j == idx else "  "
        out.append(f"{marker} {insns[j].format_line()}")
    return out


def find_code_for_ram(
    all_banks: AllBankDisassembly,
    ram_address: int,
    *,
    access_kind: str = "all",
    bank_index: int | None = None,
    include_indexed_base: bool = True,
    context_radius: int = 3,
    limit: int = 80,
) -> list[RamCodeRef]:
    """Search all PRG banks for reads, writes, RMW, or comparisons touching `ram_address`."""
    refs: list[RamCodeRef] = []
    for bank in all_banks.banks:
        if bank_index is not None and bank.bank_index != bank_index:
            continue
        insns = bank.instructions
        for idx, insn in enumerate(insns):
            maddr = insn.memory_address
            if maddr is None:
                continue
            exact = maddr == ram_address
            indexed = (
                not exact
                and include_indexed_base
                and insn.mode in ("zpx", "zpy", "abx", "aby", "izx", "izy")
                and 0 <= (ram_address - maddr) <= 32
            )
            if not exact and not indexed:
                continue
            kind = insn.access_kind or "other"
            if access_kind != "all" and kind != access_kind:
                continue
            refs.append(
                RamCodeRef(
                    bank_index=bank.bank_index,
                    cpu_base=bank.cpu_base,
                    pc=insn.address,
                    access_kind=kind,
                    insn=f"{insn.mnemonic} {insn.operand_text}".strip(),
                    mode=insn.mode,
                    memory_address=maddr,
                    indexed_match=indexed,
                    confidence=insn.confidence,
                    context=_format_window(insns, idx, context_radius),
                )
            )

    kind_prio = {"write": 0, "rmw": 1, "jmp_ind": 2, "cmp": 3, "read": 4, "other": 5}
    refs.sort(
        key=lambda r: (
            0 if r.confidence == "cfg" else 1,
            1 if r.indexed_match else 0,
            kind_prio.get(r.access_kind, 9),
            r.bank_index,
            r.pc,
        )
    )
    return refs[:limit]


def _has_bounds_guard(window: list[DisassembledInsn], index_reg: str) -> bool:
    """Check if `window` prior to an indexed write validates X/Y/A via CMP/CPX/CPY/AND."""
    cmp_mnem = {"X": ("CPX", "CMP", "AND"), "Y": ("CPY", "CMP", "AND")}.get(index_reg, ("CMP", "AND"))
    for insn in window:
        if insn.mnemonic in cmp_mnem:
            return True
    return False


def _has_following_clamp(insns: list[DisassembledInsn], start_idx: int, target_addr: int) -> bool:
    """Detect whether a store to `target_addr` is followed closely by a clamp/branch check on that value."""
    hi = min(len(insns), start_idx + 6)
    for j in range(start_idx + 1, hi):
        cur = insns[j]
        if cur.mnemonic in ("RTS", "RTI", "JMP"):
            break
        if cur.mnemonic in ("LDA", "LDX", "LDY") and cur.memory_address != target_addr:
            break
        if cur.mnemonic in ("CMP", "CPX", "CPY", "BIT"):
            return True
        if cur.mnemonic in ("BCC", "BCS", "BMI", "BPL") and j <= start_idx + 3:
            return True
        if cur.memory_address == target_addr and cur.mnemonic == "STA":
            return True
    return False


def _split_contiguous_blocks(bank: BankDisassembly) -> list[list[DisassembledInsn]]:
    blocks: list[list[DisassembledInsn]] = []
    cur: list[DisassembledInsn] = []
    prev_end: int | None = None
    for insn in bank.instructions:
        if prev_end is not None and insn.address != prev_end:
            if cur:
                blocks.append(cur)
                cur = []
        cur.append(insn)
        prev_end = insn.address + len(insn.raw)
        if insn.mnemonic in ("JMP", "RTS", "RTI", "BRK", ".BYTE"):
            blocks.append(cur)
            cur = []
            prev_end = None
    if cur:
        blocks.append(cur)
    return blocks


def _is_ppu_buffer_noise(block: list[DisassembledInsn], idx: int) -> bool:
    """Detect legal NES PPU stack/VRAM unrolling loops ($0100,X paired with $2006/$2007 PPUDATA)."""
    insn = block[idx]
    maddr = insn.memory_address
    if maddr is None or not (0x0100 <= maddr <= 0x01FF):
        return False
    win = block[max(0, idx - 8) : min(len(block), idx + 9)]
    return any(w.memory_address in (0x2006, 0x2007) for w in win)


def _is_repeated_data_table(block: list[DisassembledInsn]) -> bool:
    """Detect data tables misdecoded as identical repeated instruction patterns (e.g. 4C 8D 07 x N)."""
    if not block or block[0].confidence == "cfg":
        return False
    if len(block) < 3:
        return False
    raws = [bytes(ins.raw) for ins in block]
    most_common = max(raws.count(r) for r in set(raws))
    return most_common >= 3 and (most_common / len(raws)) >= 0.6


def analyze_taint_flows(
    all_banks: AllBankDisassembly,
    *,
    known_vars: dict[int, str] | None = None,
    max_flows: int = 120,
) -> list[TaintFlow]:
    """Interprocedural static taint propagation from $4016/$4017/coords/timers to WR & ACE sinks."""
    ram_taint: dict[int, set[str]] = {}
    for addr, label in (known_vars or {}).items():
        ram_taint.setdefault(addr, set()).add(f"var:{label}(${addr:04X})")

    # Build quick lookup of bank CFG instructions by start address for JSR propagation
    bank_by_addr: dict[int, list[DisassembledInsn]] = {}
    for b in all_banks.banks:
        for ins in b.instructions:
            bank_by_addr.setdefault(ins.address, []).append(ins)

    flows: list[TaintFlow] = []
    seen_flow_keys: set[tuple[str, int, int, str]] = set()

    def record(src: str, sink_kind: str, bank_idx: int, pc: int, ram: int | None, insn_txt: str, path: str) -> None:
        skind = src.split(":", 1)[0]
        key = (sink_kind, bank_idx, pc, src)
        if key not in seen_flow_keys and len(flows) < max_flows:
            seen_flow_keys.add(key)
            flows.append(
                TaintFlow(
                    source_kind=skind,
                    source_label=src,
                    sink_kind=sink_kind,
                    sink_bank=bank_idx,
                    sink_pc=pc,
                    sink_ram=ram,
                    insn=insn_txt,
                    path_summary=path,
                )
            )

    def run_pass(collect: bool) -> None:
        for bank in all_banks.banks:
            for block in _split_contiguous_blocks(bank):
                if _is_repeated_data_table(block):
                    continue
                reg_a: set[str] = set()
                reg_x: set[str] = set()
                reg_y: set[str] = set()
                stack_taint: list[set[str]] = []

                for idx, insn in enumerate(block):
                    mn = insn.mnemonic
                    maddr = insn.memory_address
                    insn_txt = f"{mn} {insn.operand_text}".strip()

                    # Sources
                    if mn in ("LDA", "LDX", "LDY") and maddr in (0x4016, 0x4017):
                        src = f"joypad:${maddr:04X}"
                        if mn == "LDA":
                            reg_a = {src}
                        elif mn == "LDX":
                            reg_x = {src}
                        else:
                            reg_y = {src}
                        continue

                    if mn in ("INC", "DEC") and maddr is not None and _is_writable_ram(maddr):
                        if insn.mode == "zp":
                            ram_taint.setdefault(maddr, set()).add(f"counter:${maddr:04X}")
                        elif insn.mode in ("zpx", "abx", "zpy", "aby"):
                            idx_t = reg_y if insn.mode in ("zpy", "aby") else reg_x
                            if idx_t and collect:
                                for s in sorted(idx_t):
                                    record(s, "indexed_ram_write", bank.bank_index, insn.address, maddr, insn_txt, f"{s} -> {insn_txt}")
                        continue

                    # Loads
                    if mn == "LDA":
                        if insn.mode == "imm":
                            reg_a = set()
                        elif maddr is not None:
                            t = set(ram_taint.get(maddr, set()))
                            if insn.mode in ("abx", "zpx", "izx"):
                                t |= reg_x
                            elif insn.mode in ("aby", "zpy", "izy"):
                                t |= reg_y
                            reg_a = t
                    elif mn == "LDX":
                        reg_x = set() if insn.mode == "imm" else set(ram_taint.get(maddr, set())) if maddr is not None else set()
                    elif mn == "LDY":
                        reg_y = set() if insn.mode == "imm" else set(ram_taint.get(maddr, set())) if maddr is not None else set()

                    # Arithmetic / ALU propagation
                    elif mn in ("ADC", "SBC", "AND", "ORA", "EOR"):
                        if maddr is not None:
                            reg_a |= ram_taint.get(maddr, set())
                        if insn.mode in ("zpx", "abx", "izx"):
                            reg_a |= reg_x
                        elif insn.mode in ("zpy", "aby", "izy"):
                            reg_a |= reg_y
                    elif mn in ("INX", "DEX") and not reg_x:
                        pass
                    elif mn in ("INY", "DEY") and not reg_y:
                        pass
                    elif mn == "TAX":
                        reg_x = set(reg_a)
                    elif mn == "TXA":
                        reg_a = set(reg_x)
                    elif mn == "TAY":
                        reg_y = set(reg_a)
                    elif mn == "TYA":
                        reg_a = set(reg_y)
                    elif mn == "PHA":
                        stack_taint.append(set(reg_a))
                        if collect and reg_a:
                            for s in sorted(reg_a):
                                record(s, "stack_manipulation", bank.bank_index, insn.address, 0x0100, insn_txt, f"{s} -> PHA")
                    elif mn == "PLA":
                        reg_a = stack_taint.pop() if stack_taint else set()
                    elif mn == "TXS":
                        if collect and reg_x:
                            for s in sorted(reg_x):
                                record(s, "stack_manipulation", bank.bank_index, insn.address, 0x0100, insn_txt, f"{s} -> TXS")

                    # Stores + RAM sinks
                    elif mn in ("STA", "STX", "STY") and maddr is not None and _is_writable_ram(maddr):
                        val_t = reg_a if mn == "STA" else (reg_x if mn == "STX" else reg_y)
                        if val_t:
                            ram_taint.setdefault(maddr, set()).update(val_t)
                        if insn.mode in ("izx", "izy"):
                            ptr_t = ram_taint.get(maddr, set()) | ram_taint.get((maddr + 1) & 0xFF, set())
                            idx_t = reg_y if insn.mode == "izy" else reg_x
                            if collect and (ptr_t or idx_t):
                                for s in sorted(ptr_t | idx_t):
                                    record(s, "indirect_ptr_write", bank.bank_index, insn.address, maddr, insn_txt, f"{s} -> {insn_txt}")
                        elif insn.mode in ("zpx", "abx", "zpy", "aby"):
                            idx_t = reg_y if insn.mode in ("zpy", "aby") else reg_x
                            if collect and idx_t and not _is_ppu_buffer_noise(block, idx):
                                for s in sorted(idx_t):
                                    record(s, "indexed_ram_write", bank.bank_index, insn.address, maddr, insn_txt, f"{s} -> {insn_txt}")

                    # Indirect JMP sink
                    elif mn == "JMP" and insn.mode == "ind" and maddr is not None:
                        ptr_t = ram_taint.get(maddr, set()) | ram_taint.get((maddr + 1) & 0xFFFF, set())
                        if collect and ptr_t:
                            for s in sorted(ptr_t):
                                record(s, "indirect_jmp", bank.bank_index, insn.address, maddr, insn_txt, f"{s} -> JMP (${maddr:04X})")

                    # Conditional gate branch sink
                    elif mn in ("CMP", "CPX", "CPY", "BIT") and idx + 1 < len(block):
                        nxt = block[idx + 1]
                        if nxt.mnemonic in ("BEQ", "BNE", "BCC", "BCS", "BMI", "BPL"):
                            lhs_t = reg_a if mn in ("CMP", "BIT") else (reg_x if mn == "CPX" else reg_y)
                            rhs_t = ram_taint.get(maddr, set()) if maddr is not None else set()
                            comb = lhs_t | rhs_t
                            if collect and comb:
                                for s in sorted(comb):
                                    record(s, "room_or_gate_branch", bank.bank_index, nxt.address, maddr, f"{insn_txt}; {nxt.mnemonic}", f"{s} -> {nxt.mnemonic}")

    # Fixed-point: pass 1 propagates RAM taint interprocedurally across banks; pass 2 collects all Sink flows.
    run_pass(collect=False)
    run_pass(collect=True)
    return flows


def _collect_reachable_pcs(all_banks: AllBankDisassembly, entry_pc: int | None) -> set[int]:
    """Collect instruction PCs reachable from `entry_pc` across banks via intra-bank and cross-bank JSR/JMP."""
    if entry_pc is None:
        return set()
    by_pc: dict[int, list[DisassembledInsn]] = {}
    blocks_by_start: dict[int, list[DisassembledInsn]] = {}
    for b in all_banks.banks:
        for blk in _split_contiguous_blocks(b):
            if blk:
                blocks_by_start.setdefault(blk[0].address, blk)
        for ins in b.instructions:
            by_pc.setdefault(ins.address, []).append(ins)

    visited: set[int] = set()
    queue: list[int] = [entry_pc]
    while queue and len(visited) < 4000:
        pc = queue.pop(0)
        if pc in visited or pc not in by_pc:
            continue
        for ins in by_pc[pc]:
            visited.add(ins.address)
            if ins.target_address is not None and ins.target_address >= 0x8000:
                queue.append(ins.target_address)
            if ins.mnemonic not in ("JMP", "RTS", "RTI", "BRK", ".BYTE"):
                queue.append(ins.address + len(ins.raw))
    return visited


def scan_static_flaws(
    all_banks: AllBankDisassembly,
    *,
    bank_index: int | None = None,
    oracle_filter: str = "all",  # "all", "WR", "ACE"
    include_islands: bool = True,
    max_findings: int = 120,
    use_z3: bool = False,
    filter_noise: bool = True,
    known_vars: dict[int, str] | None = None,
) -> list[StaticFlaw]:
    """Scan all PRG banks for 6502 WR/speedrun, ACE, and v3 zero-day logic flaw patterns."""
    flaws: list[StaticFlaw] = []
    seen_keys: set[tuple[int, int, str]] = set()
    taint_flows = analyze_taint_flows(all_banks, known_vars=known_vars)
    taint_by_pc: dict[int, list[str]] = {}
    taint_by_ram: dict[int, list[str]] = {}
    for tf in taint_flows:
        taint_by_pc.setdefault(tf.sink_pc, []).append(tf.source_label)
        if tf.sink_ram is not None:
            taint_by_ram.setdefault(tf.sink_ram, []).append(tf.source_label)

    def add_flaw(flaw: StaticFlaw) -> None:
        if oracle_filter != "all" and oracle_filter not in flaw.oracle_track:
            return
        if not flaw.taint_sources:
            srcs = list(dict.fromkeys(
                taint_by_pc.get(flaw.pc, []) + (taint_by_ram.get(flaw.target_ram, []) if flaw.target_ram is not None else [])
            ))
            flaw.taint_sources = srcs[:6]
        key = (flaw.bank_index, flaw.pc, flaw.kind)
        if key not in seen_keys:
            seen_keys.add(key)
            flaws.append(flaw)

    # Precompute NMI vs Main reachability for nmi_main_desync detection
    nmi_pcs = _collect_reachable_pcs(all_banks, all_banks.vectors.get("NMI"))
    rom_writes_dmc = any(
        "dmc_dma_register" in bi.hazard_tags
        for b in all_banks.banks
        for bi in b.instructions
    )
    reset_pcs = _collect_reachable_pcs(all_banks, all_banks.vectors.get("RESET")) - nmi_pcs
    main_writes: dict[int, tuple[int, int]] = {}  # ram_addr -> (bank_idx, pc)
    for bank in all_banks.banks:
        for ins in bank.instructions:
            if ins.address in reset_pcs and ins.mnemonic in ("STA", "STX", "STY") and _is_writable_ram(ins.memory_address):
                if ins.memory_address is not None:
                    main_writes.setdefault(ins.memory_address, (bank.bank_index, ins.address))

    nmi_entry = all_banks.vectors.get("NMI")
    nmi_has_lock = False
    if nmi_entry is not None:
        for bank in all_banks.banks:
            entry_insns = [i for i in bank.instructions if nmi_entry <= i.address <= nmi_entry + 24]
            if any(i.mnemonic in ("BIT", "LDA") for i in entry_insns) and any(
                i.mnemonic in ("BEQ", "BNE", "BPL", "BMI") for i in entry_insns
            ):
                nmi_has_lock = True
                break

    for bank in all_banks.banks:
        if bank_index is not None and bank.bank_index != bank_index:
            continue
        for block in _split_contiguous_blocks(bank):
            if filter_noise and _is_repeated_data_table(block):
                continue
            for i, insn in enumerate(block):
                if not include_islands and insn.confidence != "cfg":
                    continue
                prev_win = block[max(0, i - 7) : i]

                # 1. Indirect JMP through RAM/WRAM pointer -> prime ACE vector
                if insn.mnemonic == "JMP" and insn.mode == "ind" and _is_writable_ram(insn.memory_address):
                    guarded = _has_bounds_guard(prev_win, "X") or _has_bounds_guard(prev_win, "Y")
                    sev = "critical" if not guarded else "high"
                    witness = solve_slice_with_z3(block[max(0, i - 8) : i + 1], insn.address) if use_z3 else None
                    add_flaw(
                        StaticFlaw(
                            flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_indjmp",
                            kind="unbounded_indirect_jmp",
                            oracle_track="ACE",
                            severity=sev,
                            bank_index=bank.bank_index,
                            cpu_base=bank.cpu_base,
                            pc=insn.address,
                            target_ram=insn.memory_address,
                            confidence=insn.confidence,
                            title=f"Indirect JMP (${insn.memory_address:04X}) in RAM",
                            rationale=(
                                f"JMP (${insn.memory_address:04X}) dispatches from writable memory"
                                + (" with no preceding CMP/CPX/CPY guard." if not guarded else " (check table bounds).")
                            ),
                            context=_format_window(block, i, 3),
                            z3_witness=witness,
                        )
                    )

                # 2. Direct jump/call below PRG ROM (< $8000) in CFG-reachable code
                if (
                    insn.confidence == "cfg"
                    and insn.mnemonic in ("JMP", "JSR")
                    and insn.target_address is not None
                    and insn.target_address < 0x2000
                ):
                    add_flaw(
                        StaticFlaw(
                            flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_ramexec",
                            kind="ram_exec_target",
                            oracle_track="ACE",
                            severity="critical",
                            bank_index=bank.bank_index,
                            cpu_base=bank.cpu_base,
                            pc=insn.address,
                            target_ram=insn.target_address,
                            confidence=insn.confidence,
                            title=f"{insn.mnemonic} ${insn.target_address:04X} executes non-ROM memory",
                            rationale="Control flow transfers directly into RAM/WRAM/IO address space.",
                            context=_format_window(block, i, 3),
                        )
                    )

                # 3. Unbounded indexed write into RAM/OAM/ZP
                if (
                    insn.mnemonic in ("STA", "STX", "STY", "INC", "DEC", "ASL", "LSR", "ROL", "ROR")
                    and insn.mode in ("zpx", "zpy", "abx", "aby", "izx", "izy")
                    and _is_writable_ram(insn.memory_address)
                ):
                    reg = "Y" if insn.mode in ("zpy", "aby", "izy") else "X"
                    # Skip trivial zero-init/clear loops like LDA #0; STA $0200,X; INX; BNE
                    is_zero_clear = (
                        any(p.mnemonic == "LDA" and p.operand_text == "#$00" for p in prev_win[-3:])
                        and i + 2 < len(block)
                        and block[i + 1].mnemonic in ("INX", "DEX", "INY", "DEY")
                    )
                    if not is_zero_clear and not _has_bounds_guard(prev_win, reg):
                        maddr = insn.memory_address or 0
                        ppu_noise = _is_ppu_buffer_noise(block, i)
                        if filter_noise and ppu_noise:
                            continue
                        near_oam = 0x0200 <= maddr <= 0x02FF
                        near_stack = 0x0100 <= maddr <= 0x01FF
                        sev = (
                            "info"
                            if ppu_noise
                            else (
                                "critical"
                                if (near_stack or insn.mode in ("izx", "izy"))
                                else ("high" if near_oam or maddr < 0x100 else "medium")
                            )
                        )
                        witness = solve_slice_with_z3(block[max(0, i - 6) : i + 1], insn.address) if use_z3 else None
                        add_flaw(
                            StaticFlaw(
                                flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_idxwr",
                                kind="unbounded_indexed_write",
                                oracle_track="ACE",
                                severity=sev,
                                bank_index=bank.bank_index,
                                cpu_base=bank.cpu_base,
                                pc=insn.address,
                                target_ram=maddr,
                                confidence=insn.confidence,
                                title=f"Unchecked {insn.mnemonic} {insn.operand_text} ({reg}-indexed)",
                                rationale=(
                                    f"Indexed memory write to ${maddr:04X} without preceding {reg}/A bounds check in basic block"
                                    + (" (targets OAM page)." if near_oam else ".")
                                ),
                                context=_format_window(block, i, 3),
                                z3_witness=witness,
                                noise_reason="ppu_buffer_unroll" if ppu_noise else "",
                            )
                        )

                # 4. Signed/unsigned branch confusion (CMP/SBC followed by BMI/BPL)
                if insn.mnemonic in ("CMP", "CPX", "CPY", "SBC") and i + 1 < len(block):
                    nxt = block[i + 1]
                    if nxt.mnemonic in ("BMI", "BPL"):
                        witness = solve_slice_with_z3(block[max(0, i - 3) : i + 2], nxt.address) if use_z3 else None
                        add_flaw(
                            StaticFlaw(
                                flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_signcmp",
                                kind="signed_unsigned_branch_confusion",
                                oracle_track="WR",
                                severity="high",
                                bank_index=bank.bank_index,
                                cpu_base=bank.cpu_base,
                                pc=insn.address,
                                target_ram=insn.memory_address,
                                confidence=insn.confidence,
                                title=f"{insn.mnemonic} {insn.operand_text} -> {nxt.mnemonic} signed branch",
                                rationale=(
                                    "Uses signed N flag (BMI/BPL) after subtraction/compare; values >= 128 or wraparound flip branch polarity."
                                ),
                                context=_format_window(block, i, 3),
                                z3_witness=witness,
                            )
                        )

                # 5. Unclamped ADC/SBC writeback to ZP/RAM coordinate/speed variable
                if insn.mnemonic in ("ADC", "SBC") and i >= 1 and i + 1 < len(block):
                    nxt = block[i + 1]
                    if nxt.mnemonic == "STA" and _is_writable_ram(nxt.memory_address):
                        target_ram = nxt.memory_address or 0
                        # Check if a matching LDA from same target_ram occurred recently (x = x + dx)
                        same_var = any(
                            p.mnemonic in ("LDA", "ADC", "SBC") and p.memory_address == target_ram
                            for p in block[max(0, i - 4) : i + 1]
                        )
                        if same_var and not _has_following_clamp(block, i + 1, target_ram):
                            witness = solve_slice_with_z3(block[max(0, i - 4) : i + 2], nxt.address) if use_z3 else None
                            add_flaw(
                                StaticFlaw(
                                    flaw_id=f"flaw_b{bank.bank_index}_{nxt.address:04x}_unclamp",
                                    kind="unclamped_coord_or_speed_math",
                                    oracle_track="WR",
                                    severity="medium" if target_ram >= 0x200 else "high",
                                    bank_index=bank.bank_index,
                                    cpu_base=bank.cpu_base,
                                    pc=nxt.address,
                                    target_ram=target_ram,
                                    confidence=insn.confidence,
                                    title=f"Unclamped {insn.mnemonic} -> STA ${target_ram:04X}",
                                    rationale=(
                                        f"Updates RAM ${target_ram:04X} via {insn.mnemonic} without immediate bounds/overflow clamp."
                                    ),
                                    context=_format_window(block, i + 1, 3),
                                    z3_witness=witness,
                                )
                            )

                # 6. Stack pointer manipulation / RTS jump trampoline
                if insn.mnemonic == "TXS" and not any(
                    p.mnemonic == "LDX" and p.operand_text == "#$FF" for p in prev_win[-2:]
                ):
                    add_flaw(
                        StaticFlaw(
                            flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_txs",
                            kind="oam_or_stack_risk",
                            oracle_track="ACE",
                            severity="high",
                            bank_index=bank.bank_index,
                            cpu_base=bank.cpu_base,
                            pc=insn.address,
                            target_ram=0x0100,
                            confidence=insn.confidence,
                            title="Non-init TXS stack pointer write",
                            rationale="Modifies 6502 SP outside standard #$FF reset prologue.",
                            context=_format_window(block, i, 3),
                        )
                    )
                elif (
                    insn.mnemonic == "RTS"
                    and i >= 2
                    and block[i - 1].mnemonic == "PHA"
                    and block[i - 2].mnemonic in ("PHA", "LDA", "ADC", "ORA", "TAX")
                ):
                    add_flaw(
                        StaticFlaw(
                            flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_rtstramp",
                            kind="oam_or_stack_risk",
                            oracle_track="ACE",
                            severity="high",
                            bank_index=bank.bank_index,
                            cpu_base=bank.cpu_base,
                            pc=insn.address,
                            target_ram=0x0100,
                            confidence=insn.confidence,
                            title="PHA-RTS computed dispatch trampoline",
                            rationale="Pushes computed return address to stack before RTS; index overflow redirects execution.",
                            context=_format_window(block, i, 3),
                        )
                    )

                # 7. v3 detector: NMI / main-thread desync on shared multi-byte pointers or coords
                if (
                    insn.address in nmi_pcs
                    and insn.memory_address is not None
                    and _is_writable_ram(insn.memory_address)
                    and insn.mnemonic in ("JMP", "LDA", "ADC", "SBC")
                    and (insn.mode in ("ind", "izy", "izx") or (insn.memory_address + 1) in main_writes)
                    and insn.memory_address in main_writes
                    and not nmi_has_lock
                ):
                    maddr = insn.memory_address
                    add_flaw(
                        StaticFlaw(
                            flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_nmidesync",
                            kind="nmi_main_desync",
                            oracle_track="WR+ACE",
                            severity="critical" if insn.mode in ("ind", "izy") else "high",
                            bank_index=bank.bank_index,
                            cpu_base=bank.cpu_base,
                            pc=insn.address,
                            target_ram=maddr,
                            confidence=insn.confidence,
                            title=f"NMI reads main-written ${maddr:04X} without NMI lock guard",
                            rationale=(
                                f"Main thread writes ${maddr:04X}/${maddr + 1:04X} while NMI reads it ({insn.mnemonic} {insn.operand_text}) "
                                "without an entry lock semaphore; lag-frame interrupts can tear multi-byte pointers/coords."
                            ),
                            context=_format_window(block, i, 3),
                        )
                    )

                # 8. v3 detector: Gate flag bypass (transition branch without checking/enforcing gate condition)
                if (
                    insn.mnemonic in ("BEQ", "BNE", "BCC", "BCS")
                    and insn.target_address is not None
                    and i >= 1
                    and block[i - 1].mnemonic in ("LDA", "BIT", "CMP")
                    and block[i - 1].memory_address is not None
                    and _is_writable_ram(block[i - 1].memory_address)
                ):
                    # Check if a conditional gate skips a check or jumps straight into a state/room write
                    tgt_insns = [b_i for b_i in bank.instructions if insn.target_address <= b_i.address <= insn.target_address + 10]
                    bypass_writes = [
                        ti for ti in tgt_insns[:4]
                        if ti.mnemonic == "STA" and _is_writable_ram(ti.memory_address) and ti.memory_address != block[i - 1].memory_address
                    ]
                    # Also detect alternate adjacent branch jumping around a CMP gate
                    has_preceding_gate = any(p.mnemonic in ("CMP", "BIT") for p in prev_win[-3:])
                    if bypass_writes and not has_preceding_gate and block[i - 1].memory_address != bypass_writes[0].memory_address:
                        # Only flag if the branch bypasses a local store/JSR between insn and target
                        skipped = [s for s in block[i + 1 : i + 6] if s.mnemonic in ("CMP", "BIT", "JSR")]
                        if skipped:
                            target_state = bypass_writes[0].memory_address
                            add_flaw(
                                StaticFlaw(
                                    flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_gatebypass",
                                    kind="gate_flag_bypass",
                                    oracle_track="WR",
                                    severity="high",
                                    bank_index=bank.bank_index,
                                    cpu_base=bank.cpu_base,
                                    pc=insn.address,
                                    target_ram=target_state,
                                    confidence=insn.confidence,
                                    title=f"{insn.mnemonic} ${insn.target_address:04X} bypasses gate before STA ${target_state:04X}",
                                    rationale=(
                                        f"Branch {insn.mnemonic} jumps over intermediate gate/subroutine check directly into state transition STA ${target_state:04X}."
                                    ),
                                    context=_format_window(block, i, 3),
                                )
                            )

                # 9. v3 detector: Slot use-after-despawn (clearing slot to #00/#FF then reusing X/Y without re-check)
                if (
                    insn.mnemonic == "STA"
                    and insn.mode in ("zpx", "abx", "zpy", "aby")
                    and _is_writable_ram(insn.memory_address)
                    and i >= 1
                    and block[i - 1].mnemonic == "LDA"
                    and block[i - 1].operand_text in ("#$00", "#$FF")
                ):
                    reg = "Y" if insn.mode in ("zpy", "aby") else "X"
                    span = 16 if (insn.memory_address is not None and 0x0300 <= insn.memory_address < 0x0800) else 8
                    tail = block[i + 1 : min(len(block), i + span)]
                    reused = next(
                        (
                            t for t in tail
                            if t.mnemonic in ("STA", "LDA", "INC", "DEC")
                            and t.mode in ("zpx", "abx", "zpy", "aby")
                            and t.memory_address != insn.memory_address
                            and (("Y" if t.mode in ("zpy", "aby") else "X") == reg)
                        ),
                        None,
                    )
                    rechecked = any(t.mnemonic in ("BEQ", "BNE", "BMI", "BPL") for t in tail[:3])
                    if reused is not None and not rechecked:
                        add_flaw(
                            StaticFlaw(
                                flaw_id=f"flaw_b{bank.bank_index}_{reused.address:04x}_uafslot",
                                kind="slot_use_after_despawn",
                                oracle_track="WR+ACE",
                                severity="high",
                                bank_index=bank.bank_index,
                                cpu_base=bank.cpu_base,
                                pc=reused.address,
                                target_ram=reused.memory_address,
                                confidence=insn.confidence,
                                title=f"Slot {reg} reused at {reused.mnemonic} {reused.operand_text} after despawn store",
                                rationale=(
                                    f"Despawns slot via {block[i - 1].operand_text} -> STA ${insn.memory_address or 0:04X},{reg} and continues indexing {reg} without an alive check."
                                ),
                                context=_format_window(block, i, 4),
                            )
                        )

                # 10. v3 detector: Subpixel / 16-bit shift collision asymmetry
                if (
                    insn.mnemonic in ("LSR", "ASL")
                    and insn.mode == "acc"
                    and i + 3 < len(block)
                    and any(b.mnemonic in ("CMP", "SBC") for b in block[i + 1 : i + 5])
                    and any(b.mnemonic in ("BMI", "BPL") for b in block[i + 1 : i + 6])
                ):
                    sub_cmp = next(b for b in block[i + 1 : i + 5] if b.mnemonic in ("CMP", "SBC"))
                    add_flaw(
                        StaticFlaw(
                            flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_subpx",
                            kind="subpixel_collision_asymmetry",
                            oracle_track="WR",
                            severity="high",
                            bank_index=bank.bank_index,
                            cpu_base=bank.cpu_base,
                            pc=insn.address,
                            target_ram=sub_cmp.memory_address,
                            confidence=insn.confidence,
                            title=f"Subpixel shift {insn.mnemonic} A -> {sub_cmp.mnemonic} -> signed branch",
                            rationale=(
                                "Downscales/shifts subpixel coordinate before a signed comparison (BMI/BPL); truncation/sign boundary creates directional wall-clip asymmetry."
                            ),
                            context=_format_window(block, i, 4),
                        )
                    )

                # 11. v4c detector: 6502 JMP ($xxFF) page-crossing high-byte wrap errata
                if "jmp_indirect_page_wrap" in insn.hazard_tags and insn.memory_address is not None:
                    ptr = insn.memory_address
                    wrapped_hi = ptr & 0xFF00
                    add_flaw(
                        StaticFlaw(
                            flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_jmpxxff",
                            kind="jmp_indirect_page_wrap",
                            oracle_track="ACE",
                            severity="critical",
                            bank_index=bank.bank_index,
                            cpu_base=bank.cpu_base,
                            pc=insn.address,
                            target_ram=ptr,
                            confidence=insn.confidence,
                            title=f"6502 page-wrap errata at JMP (${ptr:04X})",
                            rationale=(
                                f"NMOS 6502 JMP (${ptr:04X}) fetches high byte from ${wrapped_hi:04X} instead of ${(ptr + 1) & 0xFFFF:04X}, enabling page-wrap control-flow hijack."
                            ),
                            context=_format_window(block, i, 3),
                        )
                    )

                # 12. v4c detector: Zero-page pointer / indexed wraparound ($FE/$FF modulo $100)
                if "zp_index_wrap" in insn.hazard_tags and insn.memory_address is not None:
                    zptr = insn.memory_address
                    add_flaw(
                        StaticFlaw(
                            flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_zpwrap",
                            kind="zp_index_wrap_risk",
                            oracle_track="WR+ACE",
                            severity="high",
                            bank_index=bank.bank_index,
                            cpu_base=bank.cpu_base,
                            pc=insn.address,
                            target_ram=zptr,
                            confidence=insn.confidence,
                            title=f"Zero-page boundary wrap at {insn.mnemonic} {insn.operand_text}",
                            rationale=(
                                f"Indexed ZP access near ${zptr:02X} wraps inside $0000-$00FF instead of crossing to $0100, corrupting high pointer bytes or stack base."
                            ),
                            context=_format_window(block, i, 3),
                        )
                    )

                # 13. v4c detector: DPCM DMA ($4010-$4015) + unsafe $4016 single-pass joypad read
                if (
                    rom_writes_dmc
                    and insn.mnemonic in ("LDA", "LDX", "LDY")
                    and insn.memory_address == 0x4016
                ):
                    win_ctrl = block[i + 1 : min(len(block), i + 28)]
                    has_reread_cmp = (
                        any(w.memory_address == 0x4016 for w in win_ctrl)
                        and any(w.mnemonic in ("CMP", "EOR", "CPX", "CPY") for w in win_ctrl)
                    )
                    first_ctrl = not any(p.memory_address == 0x4016 for p in block[max(0, i - 16) : i])
                    if first_ctrl and not has_reread_cmp:
                        add_flaw(
                            StaticFlaw(
                                flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_dpcmjoy",
                                kind="dpcm_controller_glitch",
                                oracle_track="WR",
                                severity="high",
                                bank_index=bank.bank_index,
                                cpu_base=bank.cpu_base,
                                pc=insn.address,
                                target_ram=0x4016,
                                confidence=insn.confidence,
                                title="Single-pass $4016 joypad read with active DMC DMA registers",
                                rationale=(
                                    "ROM writes DMC channel ($4010-$4015) while reading $4016 without double-read verification; DMC cycle steals inject ghost Right/Start controller bits."
                                ),
                                context=_format_window(block, i, 4),
                            )
                        )

                # 14. v4c detector: 16-bit subpixel carry chain (ADC/SBC lo -> ADC/SBC hi) for zipping candidates
                if (
                    insn.mnemonic in ("ADC", "SBC")
                    and i + 3 < len(block)
                    and block[i + 1].mnemonic == "STA"
                    and block[i + 1].memory_address is not None
                    and _is_writable_ram(block[i + 1].memory_address)
                    and block[i + 2].mnemonic == "LDA"
                    and block[i + 3].mnemonic in ("ADC", "SBC")
                    and i + 4 < len(block)
                    and block[i + 4].mnemonic == "STA"
                    and block[i + 4].memory_address is not None
                    and block[i + 4].memory_address != block[i + 1].memory_address
                    and abs((block[i + 4].memory_address or 0) - (block[i + 1].memory_address or 0)) <= 4
                    and not _has_following_clamp(block, i + 4, block[i + 4].memory_address or 0)
                ):
                    lo_ram = block[i + 1].memory_address or 0
                    hi_ram = block[i + 4].memory_address or 0
                    add_flaw(
                        StaticFlaw(
                            flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_subpxzip",
                            kind="subpixel_zipping_candidate",
                            oracle_track="WR",
                            severity="medium",
                            bank_index=bank.bank_index,
                            cpu_base=bank.cpu_base,
                            pc=insn.address,
                            target_ram=hi_ram,
                            confidence=insn.confidence,
                            title=f"Unclamped 16-bit subpixel math (${lo_ram:04X}/${hi_ram:04X})",
                            rationale=(
                                f"16-bit fixed-point coordinate update (${lo_ram:04X} carry into ${hi_ram:04X}) lacks post-update overflow clamp; subpixel pumping/velocity carry can zip past thin tile edges."
                            ),
                            context=_format_window(block, i + 4, 4),
                        )
                    )

                # 15. v4c detector: Lag-frame wait loop / Start-pause gating window
                if (
                    insn.mnemonic == "AND"
                    and insn.operand_text == "#$10"
                    and i + 1 < len(block)
                    and block[i + 1].mnemonic in ("BEQ", "BNE")
                    and i >= 1
                    and block[i - 1].mnemonic in ("LDA", "BIT")
                    and _is_writable_ram(block[i - 1].memory_address)
                ):
                    win_nmi = block[max(0, i - 10) : min(len(block), i + 10)]
                    if any(w.address in nmi_pcs or w.memory_address == 0x2002 for w in win_nmi):
                        add_flaw(
                            StaticFlaw(
                                flaw_id=f"flaw_b{bank.bank_index}_{insn.address:04x}_lagpause",
                                kind="lag_pause_window",
                                oracle_track="WR",
                                severity="medium",
                                bank_index=bank.bank_index,
                                cpu_base=bank.cpu_base,
                                pc=insn.address,
                                target_ram=block[i - 1].memory_address,
                                confidence=insn.confidence,
                                title="Start-button pause/lag-buffer gate adjacent to frame wait/NMI",
                                rationale=(
                                    "Gates #$10 (Start) inside frame-sync logic; 1-frame pause buffering or sprite-overload lag can advance timers/RNG without advancing physics ticks."
                                ),
                                context=_format_window(block, i, 3),
                            )
                        )

    kind_priority = {
        "unbounded_indirect_jmp": 0,
        "jmp_indirect_page_wrap": 0,
        "ram_exec_target": 1,
        "zp_index_wrap_risk": 2,
        "nmi_main_desync": 2,
        "dpcm_controller_glitch": 3,
        "gate_flag_bypass": 4,
        "slot_use_after_despawn": 5,
        "signed_unsigned_branch_confusion": 6,
        "subpixel_collision_asymmetry": 7,
        "subpixel_zipping_candidate": 8,
        "lag_pause_window": 9,
        "unclamped_coord_or_speed_math": 10,
        "unbounded_indexed_write": 11,
        "oam_or_stack_risk": 12,
    }
    flaws.sort(
        key=lambda f: (
            0 if f.confidence == "cfg" else 1,
            0 if f.taint_sources else 1,
            -_SEVERITY_RANK.get(f.severity, 0),
            kind_priority.get(f.kind, 12),
            f.bank_index,
            f.pc,
        )
    )
    if oracle_filter == "all" and len(flaws) > max_findings:
        # Balance WR and ACE findings so neither track starves the other.
        half = max_findings // 2
        wr_items = [f for f in flaws if "WR" in f.oracle_track][:half]
        ace_items = [f for f in flaws if "ACE" in f.oracle_track][: max_findings - len(wr_items)]
        merged = wr_items + ace_items
        seen_ids = {f.flaw_id for f in merged}
        for f in flaws:
            if len(merged) >= max_findings:
                break
            if f.flaw_id not in seen_ids:
                merged.append(f)
                seen_ids.add(f.flaw_id)
        return merged[:max_findings]
    return flaws[:max_findings]


def solve_slice_with_z3(insns: list[DisassembledInsn], target_pc: int) -> dict[str, int] | None:
    """Symbolically solve 8-bit 6502 register/memory inputs reaching a flaw or wrap condition via Z3."""
    try:
        import z3  # type: ignore[import-untyped]
    except ImportError:
        return None

    solver = z3.Solver()
    solver.set("timeout", 150)

    a = z3.BitVec("A0", 8)
    x = z3.BitVec("X0", 8)
    y = z3.BitVec("Y0", 8)
    c = z3.BitVec("C0", 1)
    n_flag = z3.Extract(7, 7, a)
    z_flag = z3.If(a == 0, z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
    mem: dict[int, Any] = {}

    def sym_mem(addr: int) -> Any:
        if addr not in mem:
            mem[addr] = z3.BitVec(f"M_{addr:04X}", 8)
        return mem[addr]

    def read_operand(insn: DisassembledInsn) -> Any:
        if insn.mode == "imm":
            return z3.BitVecVal(insn.raw[1], 8)
        if insn.memory_address is not None:
            return sym_mem(insn.memory_address)
        return z3.BitVec(f"V_{insn.address:04X}", 8)

    def set_nz(val: Any) -> tuple[Any, Any]:
        return z3.Extract(7, 7, val), z3.If(val == 0, z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))

    overflow_or_wrap: Any = z3.BoolVal(False)

    for insn in insns:
        mn = insn.mnemonic
        if mn == "LDA":
            a = read_operand(insn)
            n_flag, z_flag = set_nz(a)
        elif mn == "LDX":
            x = read_operand(insn)
            n_flag, z_flag = set_nz(x)
        elif mn == "LDY":
            y = read_operand(insn)
            n_flag, z_flag = set_nz(y)
        elif mn == "STA" and insn.memory_address is not None:
            mem[insn.memory_address] = a
            if insn.address == target_pc and insn.mode in ("zpx", "abx", "izx"):
                solver.add(z3.UGE(x, 4))
            elif insn.address == target_pc and insn.mode in ("zpy", "aby", "izy"):
                solver.add(z3.UGE(y, 4))
        elif mn == "CLC":
            c = z3.BitVecVal(0, 1)
        elif mn == "SEC":
            c = z3.BitVecVal(1, 1)
        elif mn == "AND":
            a = a & read_operand(insn)
            n_flag, z_flag = set_nz(a)
        elif mn == "ORA":
            a = a | read_operand(insn)
            n_flag, z_flag = set_nz(a)
        elif mn == "EOR":
            a = a ^ read_operand(insn)
            n_flag, z_flag = set_nz(a)
        elif mn == "ADC":
            opv = read_operand(insn)
            res9 = z3.ZeroExt(1, a) + z3.ZeroExt(1, opv) + z3.ZeroExt(8, c)
            c = z3.Extract(8, 8, res9)
            a = z3.Extract(7, 0, res9)
            n_flag, z_flag = set_nz(a)
            overflow_or_wrap = z3.Or(overflow_or_wrap, c == 1)
        elif mn == "SBC":
            opv = read_operand(insn)
            res9 = z3.ZeroExt(1, a) - z3.ZeroExt(1, opv) - z3.ZeroExt(8, z3.BitVecVal(1, 1) ^ c)
            borrow = z3.Extract(8, 8, res9)
            c = z3.BitVecVal(1, 1) ^ borrow
            a = z3.Extract(7, 0, res9)
            n_flag, z_flag = set_nz(a)
            overflow_or_wrap = z3.Or(overflow_or_wrap, borrow == 1)
        elif mn in ("CMP", "CPX", "CPY"):
            lhs = a if mn == "CMP" else (x if mn == "CPX" else y)
            opv = read_operand(insn)
            diff = lhs - opv
            c = z3.If(z3.UGE(lhs, opv), z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
            n_flag, z_flag = set_nz(diff)
        elif mn == "INX":
            x = x + 1
            n_flag, z_flag = set_nz(x)
        elif mn == "DEX":
            x = x - 1
            n_flag, z_flag = set_nz(x)
        elif mn == "INY":
            y = y + 1
            n_flag, z_flag = set_nz(y)
        elif mn == "DEY":
            y = y - 1
            n_flag, z_flag = set_nz(y)
        elif insn.address == target_pc and mn in ("BMI", "BPL", "BCC", "BCS", "BEQ", "BNE"):
            if mn == "BMI":
                solver.add(n_flag == 1)
            elif mn == "BPL":
                solver.add(n_flag == 0)
            elif mn == "BCC":
                solver.add(c == 0)
            elif mn == "BCS":
                solver.add(c == 1)
            elif mn == "BEQ":
                solver.add(z_flag == 1)
            elif mn == "BNE":
                solver.add(z_flag == 0)

    if any(i.address == target_pc and i.mnemonic == "STA" and i.mode == "zp" for i in insns):
        solver.add(overflow_or_wrap)

    if solver.check() != z3.sat:
        return None
    model = solver.model()
    witness: dict[str, int] = {}
    for decl in model.decls():
        val = model[decl]
        if hasattr(val, "as_long"):
            witness[decl.name()] = int(val.as_long())
    return witness


def scan_c_source_flaws(source_path: Path) -> list[dict[str, Any]]:
    """Scan C game source (e.g. ccleste celeste.c) for speedrun glitch primitives."""
    text = source_path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    findings: list[dict[str, Any]] = []

    def add(kind: str, line_no: int, title: str, rationale: str, snippet: list[str]) -> None:
        findings.append(
            {
                "kind": kind,
                "file": str(source_path),
                "line": line_no,
                "title": title,
                "rationale": rationale,
                "snippet": snippet,
            }
        )

    for idx, line in enumerate(lines, start=1):
        # 1. Wraparound assignment followed by delta (`x - last`)
        if re.search(r"this->x\s*=\s*128\b|this->x\s*=\s*-16\b", line):
            win = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 10)])
            if "this->last" in win and "OBJ_move_x" in win:
                add(
                    "wrap_delta_teleport",
                    idx,
                    "Platform wraparound transfers ~144px delta via OBJ_move_x",
                    "Wrapping `this->x` between -16 and 128 leaves `this->last` unwrapped, injecting `this->x - this->last` into carried player.",
                    lines[max(0, idx - 3) : min(len(lines), idx + 9)],
                )
        # 2. Directional velocity checks on hazards (`spikes_at`)
        if "spikes_at(" in line and "{" in line:
            block_end = min(len(lines), idx + 20)
            block_txt = "\n".join(lines[idx - 1 : block_end])
            if "yspd" in block_txt and "xspd" in block_txt:
                add(
                    "directional_hazard_gate",
                    idx,
                    "Directional spike hitbox ignores opposing/zero-crossing velocity",
                    "Spikes only kill when velocity sign and modulo edge condition both match, permitting spike clips/jumps.",
                    lines[idx - 1 : block_end],
                )
        # 3. Float-to-int truncation in collision queries
        if "solid_at(float" in line and "int(x)" in line:
            add(
                "float_truncation_cast",
                idx,
                "solid_at(float) truncates toward zero instead of floor()",
                "Negative coordinates between (-1, 0) truncate to 0 in C float->int cast, subtly shifting edge solidity.",
                lines[max(0, idx - 1) : min(len(lines), idx + 3)],
            )
    return findings


def analyze_with_radare2(prg_bytes: bytes, *, bank_index: int = 0, bank_size: int = 16384, cpu_base: int = 0x8000) -> dict[str, Any]:
    """Optional radare2 / r2pipe 6502 cross-check for a single PRG bank (returns availability if missing)."""
    if shutil.which("r2") is None:
        return {"available": False, "reason": "radare2 (r2) not installed"}
    try:
        import r2pipe  # type: ignore[import-untyped]
    except ImportError:
        return {"available": False, "reason": "r2pipe not installed"}

    start = bank_index * bank_size
    chunk = prg_bytes[start : start + bank_size]
    if not chunk:
        return {"available": True, "bank_index": bank_index, "error": "empty bank slice"}

    with NamedTemporaryFile(suffix=".bin") as tmp:
        tmp.write(chunk)
        tmp.flush()
        r2 = r2pipe.open(tmp.name, flags=["-a", "6502", "-b", "16", "-m", f"0x{cpu_base:x}", "-2"])
        try:
            r2.cmd("aaa")
            funcs = r2.cmdj("aflj") or []
            sample_pd = ""
            if funcs:
                first_addr = int(funcs[0].get("addr", funcs[0].get("offset", cpu_base)))
                sample_pd = r2.cmd(f"pd 20 @ 0x{first_addr:x}")
            return {
                "available": True,
                "bank_index": bank_index,
                "cpu_base": f"0x{cpu_base:04X}",
                "functions_found": len(funcs),
                "top_functions": [
                    {"name": f.get("name"), "addr": f"0x{int(f.get('addr', f.get('offset', 0))):04X}", "size": f.get("size")}
                    for f in funcs[:15]
                ],
                "sample_disasm": sample_pd.strip(),
            }
        finally:
            r2.quit()
