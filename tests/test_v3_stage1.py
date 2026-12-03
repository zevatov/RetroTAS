"""Tests for RetroTAS v3-1: incremental --state-file checkpoints, oam_tile, 16-bit hi:lo, and Celeste 8/8."""

from __future__ import annotations

from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from retrotas.adapters.ccleste_adapter import CelesteAdapter
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.fuzz.navigator import (
    CelesteNavConfig,
    NesNavConfig,
    reach_celeste_target,
    reach_nes_target,
    solve_celeste_key_chest_baseline,
)

ROOT = Path(__file__).resolve().parents[1]
TIMING_ROM = ROOT / "results/timing-race/timing-race.nes"
TIMING_MOV = ROOT / "results/timing-race/baseline.txt"
CELESTE_SRC = ROOT / ".build/ccleste-src"


def _build_oam_cycle_and_16bit_rom() -> bytes:
    """Build a 16KB NROM-128 test ROM with 16-bit X ($10:$11 starting at 250) and cycling OAM tile $42."""
    prg = bytearray([0xEA] * 16384)
    # Reset at $C000: init $10=250, $11=0, $12=100 (OAM X), $13=0 (frame counter), enable NMI ($80 -> $2000).
    reset_code = bytes(
        [
            0x78,              # SEI
            0xD8,              # CLD
            0xA2, 0xFF, 0x9A,  # LDX #$FF; TXS
            0xA9, 0xFA, 0x85, 0x10,  # LDA #$FA; STA $10 (X_lo = 250)
            0xA9, 0x00, 0x85, 0x11,  # LDA #$00; STA $11 (X_hi = 0)
            0x85, 0x13,              # STA $13 (frame_cnt = 0)
            0xA9, 0x64, 0x85, 0x12,  # LDA #$64; STA $12 (sprite X = 100)
            0xA9, 0x80, 0x8D, 0x00, 0x20,  # LDA #$80; STA $2000 (enable NMI)
            0x4C, 0x17, 0xC0,        # JMP $C017 (idle loop)
        ]
    )
    prg[0 : len(reset_code)] = reset_code

    # NMI at $C040:
    # 1. Read JOY1 ($4016) 8 bits into $14 (bit 0 = Right)
    # 2. If Right pressed (bit 0), increment 16-bit $10:$11 by 1 and $12 by 1
    # 3. Clear $0200..$02FF Y=0xFF, then write tile $42 at cycling slot ((frame_cnt & 3) * 4 + 16)
    # 4. OAM DMA ($02 -> $4014), INC $13, RTI
    nmi_off = 0x40
    nmi_code = bytes(
        [
            0x48, 0x8A, 0x48,        # PHA; TXA; PHA
            # Strobe controller
            0xA9, 0x01, 0x8D, 0x16, 0x40,
            0xA9, 0x00, 0x8D, 0x16, 0x40,
            0xA2, 0x08,              # LDX #$08
            # $C04F: loop read 8 buttons -> $14 (Right ends up in bit 0)
            0xAD, 0x16, 0x40,        # LDA $4016
            0x4A,                    # LSR A
            0x26, 0x14,              # ROL $14
            0xCA,                    # DEX
            0xD0, 0xF7,              # BNE $C04F
            # Check Right (bit 0 of $14)
            0xA5, 0x14,
            0x29, 0x01,
            0xF0, 0x0A,              # BEQ skip_move (+10 bytes)
            0xE6, 0x10,              # INC $10
            0xD0, 0x02,              # BNE +2
            0xE6, 0x11,              # INC $11
            0xE6, 0x12,              # INC $12
            0xE6, 0x12,              # INC $12 (sprite X += 2)
            # Clear OAM shadow $0200..$02FF Y=0xFF
            0xA9, 0xFF,
            0xA2, 0x00,
            0x9D, 0x00, 0x02,        # STA $0200,X
            0xE8, 0xE8, 0xE8, 0xE8,  # INX x4
            0xD0, 0xF7,              # BNE -9
            # Compute cycling OAM slot: ((frame & 3) << 2) + 16
            0xA5, 0x13,
            0x29, 0x03,
            0x0A, 0x0A,              # ASL; ASL
            0x18, 0x69, 0x10,        # CLC; ADC #$10
            0xAA,                    # TAX
            0xA9, 0x50, 0x9D, 0x00, 0x02,  # Y = 0x50 (80)
            0xA9, 0x42, 0x9D, 0x01, 0x02,  # Tile = 0x42
            0xA9, 0x01, 0x9D, 0x02, 0x02,  # Attr = 0x01
            0xA5, 0x12, 0x9D, 0x03, 0x02,  # X = $12
            # OAM DMA
            0xA9, 0x02, 0x8D, 0x14, 0x40,
            0xE6, 0x13,              # INC $13
            0x68, 0xAA, 0x68,        # PLA; TAX; PLA
            0x40,                    # RTI
        ]
    )
    prg[nmi_off : nmi_off + len(nmi_code)] = nmi_code
    struct.pack_into("<HHH", prg, 16384 - 6, 0xC040, 0xC000, 0xC040)
    header = b"NES\x1a\x01\x00\x00\x00" + b"\x00" * 8
    return header + bytes(prg)


class RetroTasV3Stage1Tests(unittest.TestCase):
    @unittest.skipUnless(
        TIMING_ROM.exists() and TIMING_MOV.exists() and chimera_available(),
        "timing-race fixture or Chimera binary missing",
    )
    def test_advance_checkpoint_ram_parity(self) -> None:
        mov = TIMING_MOV.read_text(encoding="utf-8").splitlines()
        rows = [l for l in mov if l.startswith("|")]
        adapter = ChimeraAdapter(TIMING_ROM)
        ckpt10 = adapter.create_checkpoint(mov, 10)
        ckpt22_cold = adapter.create_checkpoint(mov, 22)
        ckpt22_inc = adapter.advance_checkpoint(ckpt10, rows[10:22])
        try:
            self.assertEqual(ckpt22_inc.frame, 22)
            self.assertEqual(ckpt22_inc.ram, ckpt22_cold.ram)
            self.assertEqual(ckpt22_inc.registers, ckpt22_cold.registers)
        finally:
            ckpt10.close()
            ckpt22_cold.close()
            ckpt22_inc.close()

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_nes_16bit_hi_lo_and_oam_tile_cycling_navigation(self) -> None:
        with TemporaryDirectory(prefix="retrotas-v3-nav-") as tmp:
            tpath = Path(tmp)
            rom_path = tpath / "oam_16bit.nes"
            mov_path = tpath / "base.txt"
            rom_path.write_bytes(_build_oam_cycle_and_16bit_rom())
            mov_rows = ["LogKey:#P1 A|P1 B|P1 Select|P1 Start|P1 Up|P1 Down|P1 Left|P1 Right|"] + ["|........|"] * 40
            mov_path.write_text("\n".join(mov_rows) + "\n", encoding="ascii")

            adapter = ChimeraAdapter(rom_path)
            ckpt = adapter.create_checkpoint(mov_rows, 5)
            try:
                # 16-bit X starts at 250 ($00FA); crossing 255 -> 266 ($010A) spans byte boundary using incremental stages
                res16 = reach_nes_target(
                    adapter,
                    ckpt,
                    NesNavConfig(
                        goal_kind="ram_coord",
                        ram_x_addr=0x10,
                        ram_x_hi_addr=0x11,
                        target_x=266,
                        target_y=128,
                        tolerance=2,
                        stage_frames=12,
                        chunk_frames=4,
                        max_stages=3,
                        beam_width=4,
                        workers=2,
                        allowed_buttons=0x80,
                    ),
                )
                self.assertTrue(res16.reached, msg=res16.detail)
                x16 = (res16.final_watches["nav_x_hi"] << 8) | res16.final_watches["nav_x"]
                self.assertGreaterEqual(x16, 264)

                # OAM cycling tile $42 moves across slots 4..7 each frame; oam_tile must track it to X=132
                res_oam = reach_nes_target(
                    adapter,
                    ckpt,
                    NesNavConfig(
                        goal_kind="oam_tile",
                        oam_tile_id=0x42,
                        target_x=132,
                        target_y=81,
                        tolerance=4,
                        stage_frames=12,
                        chunk_frames=4,
                        max_stages=3,
                        beam_width=4,
                        workers=2,
                        allowed_buttons=0x80,
                    ),
                )
                self.assertTrue(res_oam.reached, msg=res_oam.detail)
            finally:
                ckpt.close()

    @unittest.skipUnless((CELESTE_SRC / "celeste.c").exists(), "ccleste source missing")
    def test_celeste_500m_skip_and_two_phase_baseline(self) -> None:
        adapter = CelesteAdapter()
        adapter.reset_with_room(4)  # 500m (was unsolved in v2)
        st = adapter.save_state()
        skip = reach_celeste_target(
            adapter,
            st,
            CelesteNavConfig(
                goal_kind="next_room",
                forbid_key=True,
                beam_width=64,
                max_frames=300,
                chunk_frames=5,
                fallback_chunk_frames=4,
            ),
        )
        self.assertTrue(skip.reached, msg=skip.detail)
        self.assertFalse(skip.final_state.has_key)

        adapter.reset_with_room(12)  # 1300m honest KEY->exit baseline
        st12 = adapter.save_state()
        base = solve_celeste_key_chest_baseline(adapter, st12, max_frames=300, beam_width=48, chunk_frames=5)
        self.assertTrue(base.reached, msg=base.detail)


if __name__ == "__main__":
    unittest.main()
