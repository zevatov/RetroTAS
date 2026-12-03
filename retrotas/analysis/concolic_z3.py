"""Concolic Z3 Bridge: live NES RAM snapshot + 6502 NMI/PRG slice -> multi-frame Z3 bitvector solver -> 10/10 cold inputs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from retrotas.adapters.chimera_client import Checkpoint, ChimeraAdapter
from retrotas.analysis.disasm6502 import AllBankDisassembly, DisassembledInsn, disassemble_all_banks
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
            if ins.mnemonic == "LDA" and ins.memory_address == 0x4016:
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


def _extract_routine_insns(all_banks: AllBankDisassembly, entry_pc: int | None = None, *, limit: int = 160) -> list[DisassembledInsn]:
    """Collect ordered 6502 instructions from `entry_pc` (default: NMI handler) following intra-bank branches."""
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
            eor = next((w for w in win if w.mnemonic == "EOR" and w.memory_address is not None and w.memory_address != pad_addr), None)
            if eor is not None and any(w.mnemonic == "AND" and w.memory_address == pad_addr for w in win):
                return eor.memory_address
    return None


def _find_pad_read_end_idx(insns: list[DisassembledInsn], controller_addr: int) -> int:
    """Locate the first instruction right after the `$4016` controller poll/shift loop."""
    for i, ins in enumerate(insns):
        if ins.memory_address == controller_addr and ins.mnemonic in ("ROL", "ROR"):
            for j in range(i + 1, min(len(insns), i + 5)):
                br = insns[j]
                if br.mnemonic in ("BNE", "BPL", "BCC") and br.target_address is not None and br.target_address <= ins.address:
                    return j + 1
            return i + 1
        if ins.memory_address == controller_addr and ins.mnemonic in ("STA", "STX", "STY"):
            return i + 1
    return 0


def _execute_frame_symbolic(
    z3_mod: Any,
    insns: list[DisassembledInsn],
    state: dict[str, Any],
    *,
    pad_expr: Any,
    controller_addr: int,
    prev_pad_addr: int | None,
) -> dict[str, Any]:
    """Symbolically execute one NMI/main 6502 routine with topological forward-DAG path merging."""
    by_addr = {ins.address: idx for idx, ins in enumerate(insns)}

    def bv8(val: int) -> Any:
        return z3_mod.BitVecVal(val & 0xFF, 8)

    def read_mem(mem: dict[int, Any], addr: int) -> Any:
        if addr == controller_addr:
            return pad_expr
        if addr not in mem:
            return bv8(0)
        return mem[addr]

    def set_nz(st: dict[str, Any], val: Any) -> None:
        st["N"] = z3_mod.Extract(7, 7, val)
        st["Z"] = z3_mod.If(val == 0, z3_mod.BitVecVal(1, 1), z3_mod.BitVecVal(0, 1))

    def clone_state(st: dict[str, Any]) -> dict[str, Any]:
        return {
            "A": st["A"],
            "X": st["X"],
            "Y": st["Y"],
            "C": st["C"],
            "N": st["N"],
            "Z": st["Z"],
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
            "N": s_true["N"] if s_true["N"] is s_false["N"] else z3_mod.If(cond, s_true["N"], s_false["N"]),
            "Z": s_true["Z"] if s_true["Z"] is s_false["Z"] else z3_mod.If(cond, s_true["Z"], s_false["Z"]),
            "mem": merged_mem,
        }

    start_idx = _find_pad_read_end_idx(insns, controller_addr)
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

        if mn in ("BEQ", "BNE", "BCC", "BCS", "BMI", "BPL") and ins.target_address is not None:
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
            else:
                cond = st["N"] == 0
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

        if mn == "LDA":
            if maddr != 0x4016:
                st["A"] = _op_val()
                set_nz(st, st["A"])
        elif mn == "LDX":
            st["X"] = _op_val()
            set_nz(st, st["X"])
        elif mn == "LDY":
            st["Y"] = _op_val()
            set_nz(st, st["Y"])
        elif mn == "STA" and maddr is not None and maddr < 0x2000:
            st["mem"][maddr] = st["A"]
        elif mn == "STX" and maddr is not None and maddr < 0x2000:
            st["mem"][maddr] = st["X"]
        elif mn == "STY" and maddr is not None and maddr < 0x2000:
            st["mem"][maddr] = st["Y"]
        elif mn == "CLC":
            st["C"] = z3_mod.BitVecVal(0, 1)
        elif mn == "SEC":
            st["C"] = z3_mod.BitVecVal(1, 1)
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
            st["C"] = z3_mod.Extract(8, 8, res9)
            st["A"] = z3_mod.Extract(7, 0, res9)
            set_nz(st, st["A"])
        elif mn == "SBC":
            opv = _op_val()
            res9 = z3_mod.ZeroExt(1, st["A"]) - z3_mod.ZeroExt(1, opv) - z3_mod.ZeroExt(8, z3_mod.BitVecVal(1, 1) ^ st["C"])
            borrow = z3_mod.Extract(8, 8, res9)
            st["C"] = z3_mod.BitVecVal(1, 1) ^ borrow
            st["A"] = z3_mod.Extract(7, 0, res9)
            set_nz(st, st["A"])
        elif mn in ("CMP", "CPX", "CPY"):
            lhs = st["A"] if mn == "CMP" else (st["X"] if mn == "CPX" else st["Y"])
            opv = _op_val()
            st["C"] = z3_mod.If(z3_mod.UGE(lhs, opv), z3_mod.BitVecVal(1, 1), z3_mod.BitVecVal(0, 1))
            set_nz(st, lhs - opv)
        elif mn == "BIT":
            opv = _op_val()
            st["N"] = z3_mod.Extract(7, 7, opv)
            st["Z"] = z3_mod.If((st["A"] & opv) == 0, z3_mod.BitVecVal(1, 1), z3_mod.BitVecVal(0, 1))
        elif mn in ("INC", "DEC") and maddr is not None and maddr < 0x2000:
            cur_v = read_mem(st["mem"], maddr)
            nxt_v = cur_v + 1 if mn == "INC" else cur_v - 1
            st["mem"][maddr] = nxt_v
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
) -> ConcolicSolveResult:
    """Solve multi-frame NES controller inputs via Z3 from live RAM + 6502 slice, then verify 10/10 cold."""
    try:
        import z3  # type: ignore[import-untyped]
    except ImportError:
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

    all_banks = disassemble_all_banks(checkpoint.prg_rom, mapper_id=checkpoint.mapper_id)
    pad_info = _find_joypad_info(all_banks)
    eff_ctrl = controller_addr if controller_addr is not None else (pad_info[0] if pad_info is not None else 0x02)
    bits_reversed = pad_info[1] if (pad_info is not None and pad_info[0] == eff_ctrl) else False
    insns = _extract_routine_insns(all_banks, entry_pc=entry_pc)
    prev_pad = _infer_prev_pad_addr(insns, eff_ctrl)
    target_desc = f"${target_ram_addr:04X} {target_op} {target_val}"
    phys_target = target_ram_addr & 0x07FF if target_ram_addr < 0x2000 else target_ram_addr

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
    referenced_ram.add(phys_target)
    referenced_ram.add(eff_ctrl)
    if prev_pad is not None:
        referenced_ram.add(prev_pad)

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
                solver.add((pv & lr_mask) != lr_mask)  # L+R forbidden
                solver.add((pv & ud_mask) != ud_mask)  # U+D forbidden

        init_mem: dict[int, Any] = {
            a: z3.BitVecVal(int(checkpoint.ram[a]), 8)
            for a in referenced_ram
            if 0 <= a < len(checkpoint.ram)
        }
        sym_state: dict[str, Any] = {
            "A": z3.BitVecVal(int(checkpoint.registers.get("A", 0)) & 0xFF, 8),
            "X": z3.BitVecVal(int(checkpoint.registers.get("X", 0)) & 0xFF, 8),
            "Y": z3.BitVecVal(int(checkpoint.registers.get("Y", 0)) & 0xFF, 8),
            "C": z3.BitVecVal(int(checkpoint.registers.get("P", 0)) & 0x01, 1),
            "N": z3.BitVecVal((int(checkpoint.registers.get("P", 0)) >> 7) & 0x01, 1),
            "Z": z3.BitVecVal((int(checkpoint.registers.get("P", 0)) >> 1) & 0x01, 1),
            "mem": init_mem,
        }

        goal_disjuncts: list[Any] = []
        for t in range(horizon):
            sym_state = _execute_frame_symbolic(
                z3,
                insns,
                sym_state,
                pad_expr=pad_vars[t],
                controller_addr=eff_ctrl,
                prev_pad_addr=prev_pad,
            )
            tv = sym_state["mem"].get(phys_target, z3.BitVecVal(int(checkpoint.ram[phys_target]), 8))
            if target_op == "==":
                goal_disjuncts.append(tv == (target_val & 0xFF))
            elif target_op == "!=":
                goal_disjuncts.append(tv != (target_val & 0xFF))
            elif target_op == ">=":
                goal_disjuncts.append(z3.UGE(tv, target_val & 0xFF))
            elif target_op == "<=":
                goal_disjuncts.append(z3.ULE(tv, target_val & 0xFF))
            elif target_op == "bit":
                goal_disjuncts.append((tv & (target_val & 0xFF)) != 0)
            else:
                goal_disjuncts.append(tv == (target_val & 0xFF))

        solver.add(z3.Or(*goal_disjuncts))
        if solver.check() != z3.sat:
            continue

        model = solver.model()
        z3_dict: dict[str, int] = {}
        entries: list[str] = []
        socd_used = False
        for t, pv in enumerate(pad_vars):
            val = model.eval(pv, model_completion=True)
            bits = int(val.as_long()) & 0xFF if hasattr(val, "as_long") else 0
            fm2_bits = _reverse_byte(bits) if bits_reversed else bits
            clean_bits = fm2_bits if allow_socd else sanitize_socd_bits(fm2_bits)
            if clean_bits != fm2_bits or ((clean_bits & 0xC0) == 0xC0 or (clean_bits & 0x30) == 0x30):
                socd_used = True
            z3_dict[f"pad_{t}"] = clean_bits
            entries.append(make_nes_line(clean_bits))

        # Execute synthesized multi-frame sequence live on emulator + cold-verify 10/10
        tl = adapter.capture_full_ram_timeline(checkpoint, entries)
        met_in_emu = False
        actual_ram = tl[-1] if tl else checkpoint.ram
        for ram_snap in tl:
            obs = int(ram_snap[phys_target]) if phys_target < len(ram_snap) else 0
            if (
                (target_op == "==" and obs == (target_val & 0xFF))
                or (target_op == "!=" and obs != (target_val & 0xFF))
                or (target_op == ">=" and obs >= (target_val & 0xFF))
                or (target_op == "<=" and obs <= (target_val & 0xFF))
                or (target_op == "bit" and (obs & (target_val & 0xFF)) != 0)
            ):
                met_in_emu = True
                break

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
                notes=[f"Synthesized {horizon}f controller input verified live ({cold_det or 'no cold check'})"],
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
