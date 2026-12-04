"""Phase 4D P1 tests: 6502 static flaw accuracy, CFG data-table filtering, and 16-bit/CIRAM RAM auto-discovery."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import NesAsm, _emit_nes_warmup
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.analysis.disasm6502 import disassemble_all_banks
from retrotas.analysis.ram_tracker import (
    NesRamMap,
    _infer_hi_addr,
    _infer_room_addrs,
    _infer_subpixel_addr,
    auto_discover_nes_ram,
    auto_reach_gameplay_with_status,
    refine_ram_map_from_timeline,
)
from retrotas.analysis.static_flaws import scan_static_flaws
from retrotas.fuzz.hunter import _find_reachable_flaws_in_window

ROOT = Path(__file__).resolve().parents[1]


def _find_bobl_rom() -> Path:
    for cand in (
        ROOT / ".build/roms/böbl-1.1.nes",
        ROOT / ".build/roms/bobl/böbl-1.1.nes",
        ROOT / ".build/roms/blind/böbl-1.1.nes",
        Path.home() / "Downloads/böbl-1.1.nes",
    ):
        if cand.exists():
            return cand
    return ROOT / ".build/roms/böbl-1.1.nes"


NOVA_ROM = ROOT / ".build/roms/nova.nes"
SBP_ROM = ROOT / ".build/roms/sbp/Super Bat Puncher Demo.nes"
INDIVISIBLE_ROM = ROOT / ".build/roms/blind/indivisible.nes"
MIEDOW_ROM = ROOT / ".build/roms/blind/miedow.nes"
BOBL_ROM = _find_bobl_rom()


def _build_oamdma_and_famitone_rom(*, enable_dmc: bool) -> bytes:
    """Build synthetic NROM-128 ROM with OAMDMA ($4014), FamiTone2-style $4015 init & clear loop, and $4016 poll."""
    asm = NesAsm()
    _emit_nes_warmup(asm, [0x10, 0x11, 0x3F])
    # FamiTone2-style APU init: $0F (channels 1-4, NO DMC bit 4) vs $1F (with DMC bit 4)
    apu_mask = 0x1F if enable_dmc else 0x0F
    asm.emit(0xA9, apu_mask, 0x8D, 0x15, 0x40)  # LDA #apu_mask; STA $4015
    # FamiTone2-style indexed zero-clear loop (must NOT trigger slot_use_after_despawn)
    asm.emit(
        0xA2, 0x37,              # LDX #$37
        0xA9, 0x00,              # LDA #$00
    )
    asm.label("clear_loop")
    asm.emit(
        0x9D, 0x14, 0x07,        # STA $0714,X
        0x9D, 0x0F, 0x07,        # STA $070F,X
        0xCA,                    # DEX
    )
    asm.branch(0x10, "clear_loop")  # BPL clear_loop
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    # OAMDMA $4014 write (must NEVER be tagged dmc_dma_register!)
    asm.emit(0xA9, 0x02, 0x8D, 0x14, 0x40)  # LDA #$02; STA $4014
    # Single-pass ROR joypad poll -> Start bit is 0x08 (NOT 0x10!)
    asm.emit(
        0xA9, 0x01, 0x8D, 0x16, 0x40,
        0xA9, 0x00, 0x8D, 0x16, 0x40,
        0xA2, 0x08,
    )
    asm.label("poll_ror")
    asm.emit(
        0xAD, 0x16, 0x40,        # LDA $4016
        0x4A,                    # LSR A
        0x66, 0x10,              # ROR $10
        0xCA,                    # DEX
    )
    asm.branch(0xD0, "poll_ror")

    # False lag_pause_window trap 1: non-controller player_x ($3F) & #$10 near $2002
    asm.emit(0x2C, 0x02, 0x20)        # BIT $2002
    asm.emit(0xA5, 0x3F, 0x29, 0x10)  # LDA $3F; AND #$10
    asm.branch(0xF0, "skip_px_bit")
    asm.emit(0xEA)
    asm.label("skip_px_bit")

    # False lag_pause_window trap 2: ROR-polled controller ($10) checked against wrong mask #$10
    asm.emit(0x2C, 0x02, 0x20)        # BIT $2002
    asm.emit(0xA5, 0x10, 0x29, 0x10)  # LDA $10; AND #$10 (Select on ROR, NOT Start!)
    asm.branch(0xF0, "skip_wrong_mask")
    asm.emit(0xEA)
    asm.label("skip_wrong_mask")

    # True lag_pause_window: ROR-polled controller ($10) checked against Start mask #$08 near $2002
    asm.emit(0x2C, 0x02, 0x20)        # BIT $2002
    asm.emit(0xA5, 0x10, 0x29, 0x08)  # LDA $10; AND #$08
    asm.branch(0xF0, "skip_pause")
    asm.emit(0xEA)
    asm.label("skip_pause")

    # Dual WR+ACE flaw (`zp_index_wrap_risk`) to test zero duplicate flaw_ids
    asm.emit(0xB5, 0xFF)              # LDA $FF,X

    # Two 16-bit subpixel candidates: $60/$61 (generic pointer) vs $3E/$3F (player_x)
    asm.emit(0x18, 0xA5, 0x60, 0x69, 0x10, 0x85, 0x60, 0xA5, 0x61, 0x69, 0x00, 0x85, 0x61)
    asm.emit(0x18, 0xA5, 0x3E, 0x69, 0x40, 0x85, 0x3E, 0xA5, 0x3F, 0x69, 0x00, 0x85, 0x3F)

    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


def _build_multibank_data_table_rom() -> bytes:
    """UNROM 2-bank ROM where Bank 1 ($C000 fixed) has a jump table at $C100, and Bank 0 ($8000) has data at target PC."""
    # iNES: 2 x 16KB PRG, 0 CHR, Mapper 2 (UNROM: flags6 = 0x20)
    header = b"NES\x1a\x02\x00\x20\x00" + b"\x00" * 8
    bank0 = bytearray([0x02] * 0x4000)
    # Place fake "code" data table in Bank 0 at $84F0: INC $EAF6,X (FE F6 EA); DEC $E176,X (DE 76 E1); RTS (60)
    off = 0x04F0
    bank0[off : off + 7] = bytes([0xFE, 0xF6, 0xEA, 0xDE, 0x76, 0xE1, 0x60])

    bank1 = bytearray([0xEA] * 0x4000)
    # Reset at $C000: LDA $84F0,X (looks like pointer read or table ref in fixed bank) + JMP $C000
    # Also put a pointer table in Bank 1 pointing to $84F0 so cross-bank pointer scan sees $84F0
    bank1[0x0000:0x0006] = bytes([0xA2, 0x00, 0xBD, 0x20, 0xC0, 0x4C, 0x00, 0xC0][:6])
    bank1[0x0000:0x0010] = bytes(
        [
            0xBD, 0x20, 0xC0,  # LDA $C020,X
            0x85, 0x00,        # STA $00
            0xBD, 0x21, 0xC0,  # LDA $C021,X
            0x85, 0x01,        # STA $01
            0x6C, 0x00, 0x00,  # JMP ($0000)
            0x4C, 0x00, 0xC0,  # JMP $C000
        ]
    )
    # Pointer table at $C020 pointing to $84F0 three times
    bank1[0x0020:0x0026] = bytes([0xF0, 0x84, 0xF0, 0x84, 0xF0, 0x84])
    # NMI / IRQ at $C030: RTI
    bank1[0x0030] = 0x40
    # Vectors at $FFFA-$FFFF -> $3FFA-$3FFF in bank1
    bank1[0x3FFA:0x4000] = bytes([0x30, 0xC0, 0x00, 0xC0, 0x30, 0xC0])
    return header + bytes(bank0) + bytes(bank1)


def _build_active_input_flaw_rom() -> bytes:
    """NROM-128 ROM where a flawed `JMP ($00FF)` block executes ONLY when A+Right is pressed (skipped on empty `|........|`)."""
    asm = NesAsm()
    _emit_nes_warmup(asm, [0x10, 0xFE, 0xFF])
    # Point ($00FF) safely to `safe_ret` so executing it doesn't crash: $00FF = lo(safe_ret), $0000 = hi(safe_ret)
    # Note: 6502 page-wrap reads lo from $00FF and hi from $0000!
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    # Standard ROL poll into $10 (A=0x80, R=0x01 -> A+R = 0x81)
    asm.emit(
        0xA9, 0x01, 0x8D, 0x16, 0x40,
        0xA9, 0x00, 0x8D, 0x16, 0x40,
        0xA2, 0x08,
    )
    asm.label("poll")
    asm.emit(0xAD, 0x16, 0x40, 0x4A, 0x26, 0x10, 0xCA)
    asm.branch(0xD0, "poll")

    asm.emit(0xA5, 0x10, 0xC9, 0x81)  # LDA $10; CMP #$81 (A + Right)
    asm.branch(0xD0, "done_nmi")
    # Reachable only when A+Right is pressed: ZP wrap read LDA $FF,X
    asm.emit(0xA2, 0x01, 0xB5, 0xFF)
    asm.label("done_nmi")
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


class TestV4dStaticAndRamSynthetic(unittest.TestCase):
    def test_dmc_oamdma_clearloop_lagpause_dedup_and_subpixel_ranking(self) -> None:
        rom_no_dmc = _build_oamdma_and_famitone_rom(enable_dmc=False)
        dis_no_dmc = disassemble_all_banks(rom_no_dmc[16:], mapper_id=0, ines_header=rom_no_dmc[:16])

        # Verify $4014 OAMDMA is never tagged dmc_dma_register
        for ins in dis_no_dmc.banks[0].instructions:
            if ins.memory_address == 0x4014:
                self.assertNotIn("dmc_dma_register", ins.hazard_tags)
                self.assertIn("oam_dma_register", ins.hazard_tags)

        flaws_no_dmc = scan_static_flaws(
            dis_no_dmc,
            oracle_filter="all",
            known_vars={0x10: "controller", 0x3F: "player_x"},
        )
        flaw_ids = [f.flaw_id for f in flaws_no_dmc]
        # 1. Zero duplicate flaw_ids (even for WR+ACE zp_index_wrap_risk)
        self.assertEqual(len(flaw_ids), len(set(flaw_ids)))
        # 2. No false dpcm_controller_glitch when only $4014 and $4015=#$0F are written
        self.assertFalse(any(f.kind == "dpcm_controller_glitch" for f in flaws_no_dmc))
        # 3. FamiTone2-style DEX/BPL zero-clear loop does NOT trigger slot_use_after_despawn
        self.assertFalse(any(f.kind == "slot_use_after_despawn" for f in flaws_no_dmc))
        # 4. lag_pause_window fires ONLY on controller $10 with ROR Start mask #$08, NOT on $3F or wrong mask #$10
        lag_flaws = [f for f in flaws_no_dmc if f.kind == "lag_pause_window"]
        self.assertEqual(len(lag_flaws), 1)
        self.assertEqual(lag_flaws[0].target_ram, 0x10)
        self.assertIn("#$08", lag_flaws[0].title)
        # 5. Subpixel candidate touching player_x ($3E/$3F) ranks high above generic $60/$61 math
        subpx = [f for f in flaws_no_dmc if f.kind == "subpixel_zipping_candidate"]
        self.assertEqual(len(subpx), 2)
        self.assertEqual(subpx[0].target_ram, 0x3F)
        self.assertEqual(subpx[0].severity, "high")
        self.assertEqual(subpx[1].target_ram, 0x61)
        self.assertEqual(subpx[1].severity, "medium")

        # Now enable real DMC bit 4 ($4015 = #$1F) -> dpcm_controller_glitch MUST fire with requires_cycle_accurate_emu
        rom_dmc = _build_oamdma_and_famitone_rom(enable_dmc=True)
        dis_dmc = disassemble_all_banks(rom_dmc[16:], mapper_id=0, ines_header=rom_dmc[:16])
        flaws_dmc = scan_static_flaws(dis_dmc, oracle_filter="all")
        dpcm_flaws = [f for f in flaws_dmc if f.kind == "dpcm_controller_glitch"]
        self.assertEqual(len(dpcm_flaws), 1)
        self.assertTrue(dpcm_flaws[0].requires_cycle_accurate_emu)

    def test_cross_bank_rom_rmw_data_table_rejected_from_cfg(self) -> None:
        rom = _build_multibank_data_table_rom()
        dis = disassemble_all_banks(rom[16:], mapper_id=2, ines_header=rom[:16])
        b0_cfg_pcs = {i.address for i in dis.banks[0].instructions if i.confidence == "cfg"}
        self.assertNotIn(0x84F0, b0_cfg_pcs)
        flaws = scan_static_flaws(dis, oracle_filter="all", include_islands=False)
        self.assertFalse(any(f.bank_index == 0 and f.pc == 0x84F0 for f in flaws))

    def test_room_inference_ciram_gating_and_16bit_timeline_refinement(self) -> None:
        # 120 frames where OAM shadow ($0300-$0317, 24 bytes) churns every frame and a timer ($005C) increments every 20f,
        # while CIRAM/PALRAM never change -> _infer_room_addrs MUST return ()!
        tl_no_trans: list[bytes] = []
        for f in range(120):
            buf = bytearray(0x800)
            buf[0x005C] = f // 20  # fake step counter
            buf[0x0023] = (40 + f * 2) & 0xFF
            buf[0x0324] = (40 + f * 2) >> 8  # x_hi in BSS $0300-$07FF (outside ZP/stack/OAM)
            buf[0x0025] = (f * 96) & 0xFF    # subpixel byte
            for s in range(24):
                buf[0x0340 + s] = (f * 3 + s) & 0xFF
            tl_no_trans.append(bytes(buf))

        rooms_empty = _infer_room_addrs(
            tl_no_trans,
            exclude={0x0023, 0x0324},
            x_addr=0x0023,
            y_addr=0x0030,
            scene_transitions=set(),
        )
        self.assertEqual(rooms_empty, ())

        # Verify _infer_hi_addr finds $0324 outside zero page, and _infer_subpixel_addr finds $0025
        hi_addr = _infer_hi_addr(tl_no_trans, 0x0023, exclude={0x0023})
        self.assertEqual(hi_addr, 0x0324)
        sub_addr = _infer_subpixel_addr(tl_no_trans, 0x0023, exclude={0x0023, 0x0324})
        self.assertEqual(sub_addr, 0x0025)

        # Refine an initial 8-bit NesRamMap when screen wrap occurs later in timeline
        init_map = NesRamMap(
            controller_addr=0x10,
            player_oam_slot=0,
            player_x_addr=0x0023,
            player_y_addr=0x0030,
            x_vel_addr=None,
            y_vel_addr=None,
            room_addrs=(),
            normal_max_dx=4,
            normal_max_dy=4,
            ppu_stack_pcs=(),
            x_candidates=(),
            y_candidates=(),
            detail={"source": "initial"},
        )
        refined = refine_ram_map_from_timeline(init_map, tl_no_trans)
        self.assertEqual(refined.player_x_hi_addr, 0x0324)
        self.assertEqual(refined.x_subpixel_addr, 0x0025)

        # Now add a genuine room transition at frame 60 backed by CIRAM transition -> room addr $0003 IS detected
        tl_trans: list[bytes] = []
        for f in range(120):
            buf = bytearray(tl_no_trans[f])
            buf[0x0003] = 1 if f < 60 else 2
            tl_trans.append(bytes(buf))
        rooms_valid = _infer_room_addrs(
            tl_trans,
            exclude={0x0023, 0x0324},
            x_addr=0x0023,
            y_addr=0x0030,
            scene_transitions={60},
        )
        self.assertIn(0x0003, rooms_valid)

    @unittest.skipUnless(chimera_available(), "chimera-run / libquickerNES not built")
    def test_reachable_flaws_in_window_uses_active_pc_probe(self) -> None:
        rom = _build_active_input_flaw_rom()
        with TemporaryDirectory(prefix="retrotas_v4d_pcwin_") as tmp:
            rom_path = Path(tmp) / "active_flaw.nes"
            rom_path.write_bytes(rom)
            ad = ChimeraAdapter(rom_path)
            ckpt = ad.create_checkpoint(["|........|"] * 4, 4, diskless=True)
            try:
                dis = disassemble_all_banks(ckpt.prg_rom, mapper_id=0, ines_header=ckpt.ines_header)
                flaws = scan_static_flaws(dis, oracle_filter="all")
                zp_flaws = [f for f in flaws if f.kind == "zp_index_wrap_risk"]
                self.assertTrue(zp_flaws)
                # Empty idle sequence never hits the A+Right branch, whereas active probe DOES hit it!
                hits = _find_reachable_flaws_in_window(ad, ckpt, zp_flaws, 32, limit=4)
                self.assertEqual(len(hits), 1)
                self.assertTrue(hits[0].dynamic_pc_hit)
            finally:
                ckpt.close()
                ad.close()


@unittest.skipUnless(chimera_available(), "chimera-run / libquickerNES not built")
class TestV4dRealRomsRegression(unittest.TestCase):
    @unittest.skipUnless(NOVA_ROM.exists(), "local nova.nes not present")
    def test_nova_static_and_ram_accuracy(self) -> None:
        raw = NOVA_ROM.read_bytes()
        dis = disassemble_all_banks(raw[16:], mapper_id=1, ines_header=raw[:16])
        flaws = scan_static_flaws(dis, oracle_filter="all", filter_noise=True)
        # Nova never writes $4010/$4012/$4013 or $4015 bit 4 -> 0 dpcm_controller_glitch
        self.assertFalse(any(f.kind == "dpcm_controller_glitch" for f in flaws))
        # Bank 4 $8D0E (`DEC $E176,X`) is data, NOT CFG code
        b4_cfg = {i.address for i in dis.banks[4].instructions if i.confidence == "cfg"}
        self.assertNotIn(0x8D0E, b4_cfg)

        ad = ChimeraAdapter(NOVA_ROM)
        ckpt = None
        try:
            intro = auto_reach_gameplay_with_status(ad, max_intro_frames=1500)
            self.assertFalse(intro.used_fallback)
            ckpt = ad.create_checkpoint(intro.movie_lines, intro.frame, diskless=True)
            rollout = (["|.......R|"] * 36) + (["|A......R|"] * 12) + (["|.B.....R|"] * 36) + (["|A......R|"] * 12)
            rmap = auto_discover_nes_ram(ad, ckpt, movie_entries=rollout)
            self.assertEqual(rmap.player_x_addr, 0x0023)
            self.assertEqual(rmap.player_x_hi_addr, 0x0024)
            self.assertNotEqual(rmap.player_x_addr, 0x002A)
        finally:
            if ckpt is not None:
                ckpt.close()
            ad.close()

    @unittest.skipUnless(SBP_ROM.exists(), "local Super Bat Puncher Demo.nes not present")
    def test_sbp_dedup_intro_and_16bit_x(self) -> None:
        raw = SBP_ROM.read_bytes()
        dis = disassemble_all_banks(raw[16:], mapper_id=2, ines_header=raw[:16])
        flaws = scan_static_flaws(dis, oracle_filter="all", filter_noise=True)
        ids = [f.flaw_id for f in flaws]
        self.assertEqual(len(ids), len(set(ids)))
        # Bank 5 $84F0 (`INC $EAF6,X`) rejected from CFG
        b5_cfg = {i.address for i in dis.banks[5].instructions if i.confidence == "cfg"}
        self.assertNotIn(0x84F0, b5_cfg)

        ad = ChimeraAdapter(SBP_ROM)
        ckpt = None
        try:
            intro = auto_reach_gameplay_with_status(ad, max_intro_frames=1500)
            self.assertFalse(intro.used_fallback)
            self.assertLess(intro.frame, 1400)
            ckpt = ad.create_checkpoint(intro.movie_lines, intro.frame, diskless=True)
            rollout = (["|.......R|"] * 32) + (["|A......R|"] * 10) + (["|.B.....R|"] * 32)
            rmap = auto_discover_nes_ram(ad, ckpt, movie_entries=rollout)
            self.assertEqual(rmap.player_x_addr, 0x00C9)
            self.assertEqual(rmap.player_x_hi_addr, 0x00CA)
        finally:
            if ckpt is not None:
                ckpt.close()
            ad.close()

    @unittest.skipUnless(INDIVISIBLE_ROM.exists(), "local indivisible.nes not present")
    def test_indivisible_no_player_x_lag_pause_false_positive(self) -> None:
        raw = INDIVISIBLE_ROM.read_bytes()
        hdr = raw[:16]
        mapper = (hdr[6] >> 4) | (hdr[7] & 0xF0)
        dis = disassemble_all_banks(raw[16:], mapper_id=mapper, ines_header=hdr)
        flaws = scan_static_flaws(dis, oracle_filter="all", filter_noise=True)
        lag_targets = {f.target_ram for f in flaws if f.kind == "lag_pause_window"}
        self.assertNotIn(0x003F, lag_targets)

    @unittest.skipUnless(MIEDOW_ROM.exists() and BOBL_ROM.exists(), "local miedow.nes / böbl-1.1.nes not present")
    def test_miedow_and_bobl_clean_room_addrs_and_speed_caps(self) -> None:
        for rom_path, forbidden_rooms in ((MIEDOW_ROM, {0x0035, 0x00B5}), (BOBL_ROM, {0x005C, 0x0040})):
            ad = ChimeraAdapter(rom_path)
            ckpt = None
            try:
                intro = auto_reach_gameplay_with_status(ad, max_intro_frames=1500)
                self.assertFalse(intro.used_fallback)
                ckpt = ad.create_checkpoint(intro.movie_lines, intro.frame, diskless=True)
                rollout = (["|.......R|"] * 28) + (["|A......R|"] * 8) + (["|.B.....R|"] * 28) + (["|A......R|"] * 8)
                rmap = auto_discover_nes_ram(ad, ckpt, movie_entries=rollout)
                self.assertFalse(forbidden_rooms.intersection(rmap.room_addrs), f"{rom_path.name}: {rmap.room_addrs}")
                self.assertLessEqual(rmap.normal_max_dx, 12, f"{rom_path.name}: normal_max_dx={rmap.normal_max_dx}")
            finally:
                if ckpt is not None:
                    ckpt.close()
                ad.close()


if __name__ == "__main__":
    unittest.main()
