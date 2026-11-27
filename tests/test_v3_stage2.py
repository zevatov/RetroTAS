"""Tests for RetroTAS v3-2: 8KB MMC3 banks, pointer tables, noise filter, taint graph, and zero-day detectors."""

from __future__ import annotations

import struct
import unittest

from retrotas.adapters.base import CpuStep
from retrotas.analysis.disasm6502 import disassemble_all_banks, parse_ines_header
from retrotas.analysis.static_flaws import analyze_taint_flows, scan_static_flaws


class RetroTasV3Stage2Tests(unittest.TestCase):
    def test_mmc3_8kb_banks_and_pointer_tables(self) -> None:
        # Build synthetic 64KB PRG (8 x 8KB banks) with iNES Mapper 4 (MMC3: flags6=0x40)
        hdr = bytes([0x4E, 0x45, 0x53, 0x1A, 0x04, 0x00, 0x40, 0x00]) + b"\x00" * 8
        parsed = parse_ines_header(hdr)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.mapper_id, 4)
        self.assertEqual(parsed.prg_bank_size, 8192)

        prg = bytearray([0xEA] * 65536)
        # Fixed bank 7 ($E000..$FFFF):
        # Reset at $E000: reads $4016 -> $20, JSR $E040, JMP $E000
        b7 = 7 * 8192
        reset_seq = bytes(
            [
                0xAD, 0x16, 0x40,  # $E000: LDA $4016
                0x85, 0x20,        # $E003: STA $20
                0x20, 0x40, 0xE0,  # $E005: JSR $E040
                0x4C, 0x00, 0xE0,  # $E008: JMP $E000
            ]
        )
        prg[b7 : b7 + len(reset_seq)] = reset_seq

        # $E040: split .lobytes/.hibytes jump table -> JMP ($30)
        # lo_tbl at $E080, hi_tbl at $E084; handlers at $E0A0 and $E0B0
        split_seq = bytes(
            [
                0xA6, 0x20,        # $E040: LDX $20
                0xBD, 0x80, 0xE0,  # $E042: LDA $E080,X
                0x85, 0x30,        # $E045: STA $30
                0xBD, 0x84, 0xE0,  # $E047: LDA $E084,X
                0x85, 0x31,        # $E04A: STA $31
                0x6C, 0x30, 0x00,  # $E04C: JMP ($0030)
            ]
        )
        prg[b7 + 0x40 : b7 + 0x40 + len(split_seq)] = split_seq
        prg[b7 + 0x80 : b7 + 0x82] = bytes([0xA0, 0xB0])  # lo
        prg[b7 + 0x84 : b7 + 0x86] = bytes([0xE0, 0xE0])  # hi
        # Handlers at $E0A0, $E0B0
        prg[b7 + 0xA0 : b7 + 0xA5] = bytes([0xA9, 0x01, 0x85, 0x40, 0x60])  # LDA #1; STA $40; RTS
        prg[b7 + 0xB0 : b7 + 0xB5] = bytes([0xA9, 0x02, 0x85, 0x41, 0x60])  # LDA #2; STA $41; RTS

        # RTS trampoline table at $E0D0: lo_tbl at $E0F0, hi_tbl at $E0F4 -> handler $E110 (stored as $E10F)
        rts_seq = bytes(
            [
                0xBD, 0xF4, 0xE0,  # LDA $E0F4,X (hi)
                0x48,              # PHA
                0xBD, 0xF0, 0xE0,  # LDA $E0F0,X (lo)
                0x48,              # PHA
                0x60,              # RTS
            ]
        )
        prg[b7 + 0xD0 : b7 + 0xD0 + len(rts_seq)] = rts_seq
        # Entry $E04F -> JSR $E0D0? Put JSR $E0D0 inside $E0A0 so CFG reaches $E0D0!
        prg[b7 + 0xA0 : b7 + 0xA8] = bytes([0xA9, 0x01, 0x85, 0x40, 0x20, 0xD0, 0xE0, 0x60])
        prg[b7 + 0xF0 : b7 + 0xF2] = bytes([0x0F, 0x1F])  # (target - 1) lo -> $E110, $E120
        prg[b7 + 0xF4 : b7 + 0xF6] = bytes([0xE1, 0xE1])  # (target - 1) hi
        prg[b7 + 0x110 : b7 + 0x114] = bytes([0xE6, 0x42, 0x60, 0xEA])
        prg[b7 + 0x120 : b7 + 0x124] = bytes([0xE6, 0x43, 0x60, 0xEA])

        # NMI vector at $E200 (also tests vectors on fixed bank 7)
        prg[b7 + 0x200 : b7 + 0x206] = bytes([0xA5, 0x30, 0x85, 0x50, 0x40, 0xEA])
        struct.pack_into("<HHH", prg, len(prg) - 6, 0xE200, 0xE000, 0xE200)

        # Put distinct code in bank 2 at $8000 so trace step matches 8KB slot 0 = bank 2
        b2 = 2 * 8192
        prg[b2 : b2 + 4] = bytes([0xA9, 0x55, 0x85, 0x60])
        steps = [CpuStep(frame=0, pc=0x8000, opcode=0xA9, a=0, x=0, y=0, sp=0xFF, p=0)]

        ab = disassemble_all_banks(bytes(prg), visited_steps=steps, ines_header=hdr)
        self.assertEqual(ab.bank_size, 8192)
        self.assertEqual(ab.num_banks, 8)
        self.assertEqual(ab.active_slots[0], 2)
        kinds = {t.kind for t in ab.pointer_tables}
        self.assertIn("split_lo_hi", kinds)
        self.assertIn("rts_trampoline", kinds)
        cfg_pcs_b7 = {i.address for i in ab.banks[7].instructions if i.confidence == "cfg"}
        self.assertIn(0xE0A0, cfg_pcs_b7)
        self.assertIn(0xE110, cfg_pcs_b7)

        # Taint graph must trace $4016 -> $20 -> X -> $30/$31 -> JMP ($0030)
        flows = analyze_taint_flows(ab)
        self.assertTrue(any(f.source_kind == "joypad" and f.sink_kind == "indirect_jmp" for f in flows), msg=flows)

    def test_noise_filter_and_four_v3_detectors(self) -> None:
        prg = bytearray([0xEA] * 16384)
        # $C000: Reset -> writes $20/$21 (shared with NMI!) + PPU buffer $0100,X -> $2007 (noise!)
        # + gate_flag_bypass + slot_use_after_despawn + subpixel_collision_asymmetry
        code = bytes(
            [
                # $C000: NMI-shared write ($20, $21)
                0xA9, 0x10, 0x85, 0x20,  # LDA #$10; STA $20
                0xA9, 0xC1, 0x85, 0x21,  # LDA #$C1; STA $21
                # Legal PPU buffer loop ($0100,X -> $2007): should be filtered when filter_noise=True
                0xBD, 0x00, 0x01,        # LDA $0100,X
                0x8D, 0x07, 0x20,        # STA $2007
                0x9D, 0x00, 0x01,        # STA $0100,X
                # Gate flag bypass: LDA $50; BEQ $C01A (skips JSR $C080, lands on STA $51)
                0xA5, 0x50,              # LDA $50
                0xF0, 0x05,              # BEQ +5 -> $C01A
                0x20, 0x80, 0xC0,        # JSR $C080
                0xC9, 0x01,              # CMP #$01
                0x85, 0x51,              # $C01A: STA $51
                # Slot use-after-despawn: LDA #$00; STA $0300,X; LDA #$05; STA $0320,X
                0xA9, 0x00,
                0x9D, 0x00, 0x03,
                0xA9, 0x05,
                0x9D, 0x20, 0x03,
                # Subpixel collision asymmetry: LSR A; CMP $60; BMI $C030
                0x4A,                    # LSR A
                0xC5, 0x60,              # CMP $60
                0x30, 0x03,              # BMI +3
                0xEA, 0xEA, 0xEA,
                0x4C, 0x00, 0xC0,        # JMP $C000
            ]
        )
        prg[0 : len(code)] = code
        prg[0x80:0x84] = bytes([0xA9, 0x01, 0x85, 0x52, 0x60][:4])
        prg[0x80:0x85] = bytes([0xA9, 0x01, 0x85, 0x52, 0x60])
        # NMI at $C090: no entry lock guard, reads ($20),Y!
        prg[0x90:0x96] = bytes([0xB1, 0x20, 0x85, 0x55, 0x40, 0xEA])
        struct.pack_into("<HHH", prg, 16384 - 6, 0xC090, 0xC000, 0xC090)

        ab = disassemble_all_banks(bytes(prg))
        flaws = scan_static_flaws(ab, oracle_filter="all", filter_noise=True, max_findings=60)
        kinds = {f.kind for f in flaws}
        self.assertIn("nmi_main_desync", kinds)
        self.assertIn("gate_flag_bypass", kinds)
        self.assertIn("slot_use_after_despawn", kinds)
        self.assertIn("subpixel_collision_asymmetry", kinds)
        # Legal $0100,X PPU unrolling must be suppressed when filter_noise=True
        self.assertFalse(any(f.kind == "unbounded_indexed_write" and f.target_ram == 0x0100 for f in flaws))


if __name__ == "__main__":
    unittest.main()
