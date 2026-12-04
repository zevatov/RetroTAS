"""Phase 4F P1 tests: two-phase BSS/WRAM room_addrs refinement synced to CIRAM transitions."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import NesAsm, _emit_nes_warmup
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.adapters.quickernes_native import quickernes_native_available
from retrotas.analysis.ram_tracker import (
    NesRamMap,
    _infer_room_addrs,
    capture_timeline_and_ciram_transitions,
    refine_ram_map_from_timeline,
)
from retrotas.fuzz.autopilot import Phase4eCampaignConfig, run_phase4e_campaign

ROOT = Path(__file__).resolve().parents[1]
BOBL_ROM = next(
    (
        p
        for p in (
            ROOT / ".build/roms/böbl-1.1.nes",
            ROOT / ".build/roms/bobl/böbl-1.1.nes",
            ROOT / ".build/roms/blind/böbl-1.1.nes",
            Path.home() / "Downloads/böbl-1.1.nes",
        )
        if p.exists()
    ),
    Path("__missing_bobl__"),
)
ALTER_EGO_ROM = ROOT / ".build/roms/blind/Alter_Ego.nes"
SBP_ROM = ROOT / ".build/roms/sbp/Super Bat Puncher Demo.nes"
MIEDOW_ROM = ROOT / ".build/roms/blind/miedow.nes"


def _build_bss_multi_room_rom() -> bytes:
    """NROM-128 ROM whose room ID lives in BSS RAM ($0540) and changes only on playfield screen loads."""
    tick, pad1, px, py = 0x00, 0x02, 0x10, 0x11
    bss_room = 0x0540
    bss_fade = 0x0544
    asm = NesAsm()
    _emit_nes_warmup(asm, [tick, pad1, px, py])
    asm.emit(0xA9, 0x20, 0x85, px)
    asm.emit(0xA9, 0x80, 0x85, py)
    asm.emit(0xA9, 0x01, 0x8D, bss_room & 0xFF, bss_room >> 8)
    asm.emit(0xA9, 0x05, 0x8D, bss_fade & 0xFF, bss_fade >> 8)
    asm.emit(0xA9, 0x80, 0x8D, 0x00, 0x20)
    asm.label("idle")
    asm.jump("idle")

    asm.label("nmi")
    asm.emit(0xE6, tick)
    asm.emit_read_pad1(pad1)
    # Default restore fade sentinel outside transition
    asm.emit(0xA9, 0x05, 0x8D, bss_fade & 0xFF, bss_fade >> 8)
    # Walk right (+2 px), jump adjusts Y slightly
    asm.emit(0xA5, pad1, 0x29, 0x80)
    asm.branch(0xF0, "no_jump")
    asm.emit(0xA9, 0x70, 0x85, py)
    asm.jump("chk_r")
    asm.label("no_jump")
    asm.emit(0xA9, 0x80, 0x85, py)
    asm.label("chk_r")
    asm.emit(0xA5, pad1, 0x29, 0x01)
    asm.branch(0xF0, "chk_l")
    asm.emit(0xA5, px, 0x18, 0x69, 0x02, 0x85, px)
    asm.jump("chk_trans")
    asm.label("chk_l")
    asm.emit(0xA5, pad1, 0x29, 0x02)
    asm.branch(0xF0, "done")
    asm.emit(0xA5, px, 0x38, 0xE9, 0x02, 0x85, px)
    asm.jump("done")

    asm.label("chk_trans")
    # Screen transition when px >= 0xB0 (~72 frames): redraw 64 playfield tiles at $2100 + increment bss_room ($0540)
    asm.emit(0xA5, px, 0xC9, 0xB0)
    asm.branch(0x90, "done")
    asm.emit(0xA9, 0x20, 0x85, px)
    asm.emit(0xEE, bss_room & 0xFF, bss_room >> 8)
    asm.emit(0xA9, 0x00, 0x8D, bss_fade & 0xFF, bss_fade >> 8)  # 1-frame fade toggle noise (5 -> 0 -> 5 next frame)
    asm.emit(0x2C, 0x02, 0x20)
    asm.emit(0xA9, 0x21, 0x8D, 0x06, 0x20, 0xA9, 0x00, 0x8D, 0x06, 0x20)
    asm.emit(0xAD, bss_room & 0xFF, bss_room >> 8, 0x18, 0x69, 0x30)
    asm.emit(0xA2, 0x40)
    asm.label("nt_loop")
    asm.emit(0x8D, 0x07, 0x20, 0xCA)
    asm.branch(0xD0, "nt_loop")

    asm.label("done")
    asm.emit(0xA9, 0x00, 0x8D, 0x05, 0x20, 0x8D, 0x05, 0x20)
    asm.emit(0x40)
    asm.label("irq")
    asm.emit(0x40)
    return asm.build_rom()


class Phase4fP1RoomsTests(unittest.TestCase):
    def test_infer_room_addrs_correlates_bss_and_wram_rejects_toggles_and_scroll(self) -> None:
        n = 360
        rams = [bytearray(0x800) for _ in range(n)]
        wrams = [bytearray(0x2000) for _ in range(n)]
        # Populate transitions at f=120 and f=240:
        # - $0540 (BSS): 1 -> 2 -> 3 (true room ID!)
        # - $6310 (WRAM offset 0x0310): 10 -> 11 -> 12 (true WRAM stage ID!)
        # - $0050 (ZP timer): drifts every 10 frames (noise!)
        # - $0060 (fade toggle): pulses 5 -> 0 -> 5 during [119..121] and [239..241] (fade noise!)
        for f in range(n):
            rams[f][0x0050] = (f // 10) & 0xFF
            rams[f][0x0060] = 0 if f in (120, 240) else 5
            stage = 1 if f < 120 else (2 if f < 240 else 3)
            rams[f][0x05] = f & 0xFF  # fake moving px in ZP (excluded via x_addr=0x05)
            rams[f][0x06] = (f >> 8) & 0xFF  # x_hi
            rams[f][0x0540] = stage
            wrams[f][0x0310] = 9 + stage

        frames_ram = [bytes(b) for b in rams]
        frames_wram = [bytes(w) for w in wrams]
        found = _infer_room_addrs(
            frames_ram,
            exclude={0x0005, 0x0006},
            x_addr=0x0005,
            y_addr=None,
            x_hi_addr=0x0006,
            scene_transitions={120, 240},
            transition_windows=[(118, 122), (238, 242)],
            frames_wram=frames_wram,
        )
        self.assertIn(0x0540, found)
        self.assertIn(0x6310, found)
        self.assertNotIn(0x0050, found)
        self.assertNotIn(0x0060, found)

        # Pure horizontal scroll with empty transition_windows and scene_transitions=set() -> returns ()!
        empty = _infer_room_addrs(
            frames_ram,
            exclude={0x0005, 0x0006},
            x_addr=0x0005,
            y_addr=None,
            x_hi_addr=0x0006,
            scene_transitions=set(),
            transition_windows=[],
            frames_wram=frames_wram,
        )
        self.assertEqual(empty, ())

    @unittest.skipUnless(chimera_available() and quickernes_native_available(), "native core / chimera-run required")
    def test_post_autopilot_recovers_bss_room_addr_on_synthetic_rom(self) -> None:
        rom = _build_bss_multi_room_rom()
        with TemporaryDirectory(prefix="retrotas_p1_rooms_") as tmp:
            rom_path = Path(tmp) / "bss_room.nes"
            rom_path.write_bytes(rom)
            ad = ChimeraAdapter(rom_path)
            ckpt = ad.create_checkpoint(["|........|"] * 4, 4, diskless=True)
            try:
                # Phase 1: short 40f window stays inside room 1 -> room_addrs is empty.
                init_map = NesRamMap(
                    controller_addr=0x02,
                    player_oam_slot=None,
                    player_x_addr=0x10,
                    player_y_addr=0x11,
                    x_vel_addr=None,
                    y_vel_addr=None,
                    room_addrs=(),
                    normal_max_dx=2,
                    normal_max_dy=4,
                )
                # Phase 2: 260f AutoPILOT-style walk crosses 2 room transitions (~f72, ~f144, ~f216).
                long_walk = ["|.......R|"] * 260
                tl_long, wr_long, ciram_wins = capture_timeline_and_ciram_transitions(ad, ckpt, long_walk)
                self.assertGreaterEqual(len(ciram_wins), 2)
                refined = refine_ram_map_from_timeline(
                    init_map,
                    tl_long,
                    scene_transitions={(lo + hi) // 2 for lo, hi in ciram_wins},
                    transition_windows=ciram_wins,
                    frames_wram=wr_long or None,
                )
                self.assertIn(0x0540, refined.room_addrs)
                self.assertNotIn(0x0544, refined.room_addrs)
            finally:
                ckpt.close()
                ad.close()

    @unittest.skipUnless(
        chimera_available() and quickernes_native_available() and BOBL_ROM.exists() and ALTER_EGO_ROM.exists() and SBP_ROM.exists() and MIEDOW_ROM.exists(),
        "local homebrew ROMs and native build required",
    )
    def test_real_roms_recover_room_addrs_post_autopilot(self) -> None:
        for label, rom_path, expected_addrs in (
            ("bobl", BOBL_ROM, {0x004B, 0x004C, 0x044E}),
            ("alter_ego", ALTER_EGO_ROM, {0x06BB}),
            ("sbp", SBP_ROM, {0x0034, 0x00F8}),
            ("miedow", MIEDOW_ROM, {0x0008, 0x000A, 0x067B}),
        ):
            ad = ChimeraAdapter(rom_path)
            try:
                res = run_phase4e_campaign(
                    ad,
                    Phase4eCampaignConfig(
                        autopilot_frames=1500,
                        go_explore_waves=8,
                        autoresearch_max_segments=1,
                        autoresearch_route_variants=4,
                        verify_runs=0,
                        save_memory=False,
                        cycle_accurate_check=False,
                        seed=42,
                    ),
                )
                rms = set(res.ram_map.get("room_addrs", ()))
                self.assertTrue(
                    rms & expected_addrs,
                    f"{label}: expected intersection with {[hex(x) for x in expected_addrs]}, got {res.ram_map.get('room_addrs_hex')}",
                )
            finally:
                ad.close()

    def test_coord_wrap_ignores_transient_zero_spikes_during_room_inference(self) -> None:
        # Lag-frame transient zero glitches on player X (e.g. 75 -> 0 -> 77) must not invent fake
        # transition windows that crowd out real single-transition room variables ($008B).
        n = 64
        rams = [bytearray(0x800) for _ in range(n)]
        for f in range(n):
            rams[f][0x3F] = (64 + f) & 0xFF
            rams[f][0x8B] = 0 if f < 48 else 1
        rams[47][0x3F] = 250
        for f in range(48, n):
            rams[f][0x3F] = (f - 48) * 2
        # Inject 3 lag-frame transient zero glitches in the first 40 frames
        for lf in (10, 18, 28):
            rams[lf][0x3F] = 0
        found = _infer_room_addrs([bytes(b) for b in rams], exclude={0x3F}, x_addr=0x3F, y_addr=None)
        self.assertIn(0x8B, found)


if __name__ == "__main__":
    unittest.main()
