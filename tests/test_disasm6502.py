"""Unit tests for the 6502 disassembler and hazard analyzer."""

from __future__ import annotations

import struct
import unittest

from retrotas.adapters.base import CpuStep
from retrotas.analysis.disasm6502 import (
    _MODE_SIZE,
    _OPCODES,
    disassemble_all_banks,
    disassemble_nes_bus,
    disassemble_prg,
    resolve_active_cpu_rom,
)
from retrotas.analysis.static_flaws import find_code_for_ram, scan_static_flaws


class Disasm6502Tests(unittest.TestCase):
    def test_official_opcode_count_and_valid_modes(self) -> None:
        self.assertEqual(len(_OPCODES), 151)
        for opcode, (mnem, mode) in _OPCODES.items():
            self.assertIn(mode, _MODE_SIZE, msg=f"bad mode on ${opcode:02X} ({mnem})")
            self.assertGreaterEqual(opcode, 0)
            self.assertLessEqual(opcode, 255)

    def test_vectors_hazards_and_hw_labels(self) -> None:
        prg = bytearray(16384)
        # RESET at $C000: LDA $2002 ; STA $2000 ; JSR $C020 ; JMP ($0025)
        code_reset = bytes(
            [
                0xAD, 0x02, 0x20,  # LDA $2002 (PPUSTATUS)
                0x8D, 0x00, 0x20,  # STA $2000 (PPUCTRL)
                0x20, 0x20, 0xC0,  # JSR $C020
                0x6C, 0x25, 0x00,  # JMP ($0025) [indirect_jmp]
            ]
        )
        prg[0 : len(code_reset)] = code_reset
        # Sub at $C020: STA $0030,X ; JSR $0050 ; PHA ; RTS
        code_sub = bytes(
            [
                0x95, 0x30,        # STA $30,X [indexed_write]
                0x20, 0x50, 0x00,  # JSR $0050 [ram_exec_target]
                0x48,              # PHA [stack_op]
                0x60,              # RTS
            ]
        )
        prg[0x20 : 0x20 + len(code_sub)] = code_sub
        # NMI at $C040: RTI
        prg[0x40] = 0x40
        struct.pack_into("<HHH", prg, 16384 - 6, 0xC040, 0xC000, 0xC040)

        rep = disassemble_prg(bytes(prg), base_address=0xC000)
        self.assertEqual(rep.vectors, {"NMI": 0xC040, "RESET": 0xC000, "IRQ": 0xC040})
        by_addr = {i.address: i for i in rep.instructions}

        self.assertIn("PPUSTATUS", by_addr[0xC000].format_line())
        self.assertIn("PPUCTRL", by_addr[0xC003].format_line())
        self.assertIn("indirect_jmp", by_addr[0xC009].hazard_tags)
        self.assertIn("indexed_write", by_addr[0xC020].hazard_tags)
        self.assertIn("ram_exec_target", by_addr[0xC022].hazard_tags)
        self.assertIn("stack_op", by_addr[0xC025].hazard_tags)
        self.assertIn(0x2002, rep.memory_xrefs)
        self.assertIn(0xC000, rep.memory_xrefs[0x2002])

    def test_linear_bus_disassembly_relative_branch_and_unknown_opcode(self) -> None:
        # $0025: LDA #$A5 ; STA $40 ; BNE -7 ; .BYTE $02 ; RTS
        bus = bytes([0xA9, 0xA5, 0x85, 0x40, 0xD0, 0xFA, 0x02, 0x60])
        insns = disassemble_nes_bus(bus, 0x0025, count_insns=10)
        self.assertEqual([i.mnemonic for i in insns], ["LDA", "STA", "BNE", ".BYTE", "RTS"])
        self.assertEqual(insns[2].target_address, (0x002B - 6) & 0xFFFF)
        self.assertIn(".BYTE $02", insns[3].format_line())

    def test_multibank_prg_resolution_matches_trace_opcodes(self) -> None:
        # 4x 16KB banks (64KB): bank 1 mapped at $8000, bank 3 fixed at $C000.
        prg = bytearray(65536)
        # Put JMP $8000 at bank 3 ($C000) and RESET vector -> $C000
        prg[3 * 16384 + 0 : 3 * 16384 + 3] = bytes([0x4C, 0x00, 0x80])
        struct.pack_into("<HHH", prg, 4 * 16384 - 6, 0xC000, 0xC000, 0xC000)
        # Put real routine only in bank 1 at $8000: LDA #$42 ; STA $12 ; RTS
        prg[1 * 16384 + 0 : 1 * 16384 + 5] = bytes([0xA9, 0x42, 0x85, 0x12, 0x60])

        steps = [
            CpuStep(frame=1, pc=0xC000, opcode=0x4C, a=0, x=0, y=0, sp=0xFD, p=0x24),
            CpuStep(frame=1, pc=0x8000, opcode=0xA9, a=0, x=0, y=0, sp=0xFD, p=0x24),
            CpuStep(frame=1, pc=0x8002, opcode=0x85, a=0x42, x=0, y=0, sp=0xFD, p=0x24),
        ]
        win, base, note = resolve_active_cpu_rom(bytes(prg), steps)
        self.assertEqual(base, 0x8000)
        self.assertEqual(len(win), 32768)
        self.assertIn("bank16_lo=1 bank16_hi=3 of 4", note)
        self.assertIn("(3/3 trace ops matched)", note)

        rep = disassemble_prg(bytes(prg), visited_steps=steps)
        by_addr = {i.address: i for i in rep.instructions}
        self.assertEqual(by_addr[0x8000].mnemonic, "LDA")
        self.assertIn(0x0012, rep.memory_xrefs)

    def test_all_bank_xref_and_static_flaw_patterns(self) -> None:
        # 4x 16KB PRG banks: bank 0 holds unclamped ADC & signed compare; bank 2 holds indirect JMP; bank 3 fixed.
        prg = bytearray(65536)
        # Bank 0 ($8000): LDA $2B ; CLC ; ADC #$05 ; STA $2B ; LDA $30 ; SBC #$10 ; BPL -2 ; RTS
        b0 = bytes(
            [
                0xA5, 0x2B,        # LDA $2B
                0x18,              # CLC
                0x69, 0x05,        # ADC #$05
                0x85, 0x2B,        # STA $2B  [unclamped_coord_or_speed_math]
                0xA5, 0x30,        # LDA $30
                0xE9, 0x10,        # SBC #$10
                0x10, 0xFE,        # BPL -2   [signed_unsigned_branch_confusion]
                0x60,              # RTS
            ]
        )
        prg[0 : len(b0)] = b0
        # Bank 2 ($8000): STA $40,X ; JMP ($0050) ; RTS
        b2 = bytes(
            [
                0x95, 0x40,        # STA $40,X [unbounded_indexed_write]
                0x6C, 0x50, 0x00,  # JMP ($0050) [unbounded_indirect_jmp]
                0x60,
            ]
        )
        prg[2 * 16384 : 2 * 16384 + len(b2)] = b2
        # Bank 3 ($C000): RESET -> JSR $8000 ; JMP $C003
        b3 = bytes([0x20, 0x00, 0x80, 0x4C, 0x03, 0xC0])
        prg[3 * 16384 : 3 * 16384 + len(b3)] = b3
        struct.pack_into("<HHH", prg, 4 * 16384 - 6, 0xC003, 0xC000, 0xC003)

        ab = disassemble_all_banks(bytes(prg))
        self.assertEqual(ab.num_banks, 4)

        refs_2b = find_code_for_ram(ab, 0x002B)
        self.assertTrue(any(r.bank_index == 0 and r.access_kind == "write" for r in refs_2b))
        self.assertTrue(any(r.bank_index == 0 and r.access_kind == "read" for r in refs_2b))

        refs_42 = find_code_for_ram(ab, 0x0042, include_indexed_base=True)
        self.assertTrue(any(r.bank_index == 2 and r.indexed_match for r in refs_42))

        flaws = scan_static_flaws(ab, use_z3=True, max_findings=50)
        kinds = {f.kind for f in flaws}
        self.assertIn("unclamped_coord_or_speed_math", kinds)
        self.assertIn("signed_unsigned_branch_confusion", kinds)
        self.assertIn("unbounded_indirect_jmp", kinds)
        self.assertIn("unbounded_indexed_write", kinds)


if __name__ == "__main__":
    unittest.main()
