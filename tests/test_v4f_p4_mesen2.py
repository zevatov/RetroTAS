"""Phase 4F P4 tests: Real Mesen2 CLI/Lua discovery, 3-way determinism parity & live DPCM $4016 cross-check."""

from __future__ import annotations

from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import (
    LOG_KEY,
    build_clip_bounds_rom,
    build_dpcm_live_hazard_rom,
    clip_bounds_bug_movie,
)
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.adapters.quickernes_native import QuickerNesHandle, entries_to_pad_bytes, quickernes_native_available
from retrotas.verify.mesen_cross_check import (
    find_mesen2_binary,
    mesen_available,
    verify_dpcm_hazard_with_mesen2,
    verify_nes_with_mesen2,
)

ROOT = Path(__file__).resolve().parents[1]
SETUP_MESEN_SH = ROOT / "scripts/setup_mesen2.sh"


class Phase4fP4MesenTests(unittest.TestCase):
    def test_setup_mesen2_script_syntax_and_staged_discovery(self) -> None:
        self.assertTrue(SETUP_MESEN_SH.exists())
        proc = subprocess.run(["bash", "-n", str(SETUP_MESEN_SH)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # Missing override path still reports honest unavailability even if Mesen2 is staged locally
        with TemporaryDirectory() as tmp:
            missing = Path(tmp) / "no_mesen_here"
            self.assertIsNone(find_mesen2_binary(override_bin=missing))
            self.assertFalse(mesen_available(override_bin=missing))

    @unittest.skipUnless(
        mesen_available() and chimera_available() and quickernes_native_available(),
        "Real Mesen2 + Chimera + libquickerNES required",
    )
    def test_real_mesen2_3way_parity_libquickernes_chimera_mesen2(self) -> None:
        with TemporaryDirectory() as tmp:
            rom_p = Path(tmp) / "clip_parity.nes"
            rom_p.write_bytes(build_clip_bounds_rom())
            movie = list(clip_bounds_bug_movie())
            rows = [l for l in movie if l.startswith("|")]

            # 1. chimera-run cold replay
            ad = ChimeraAdapter(rom_p)
            try:
                cold = ad.cold_replay_verify(movie, runs=2)
                self.assertTrue(cold.passed, cold.detail)
                assert cold.final_ram is not None
                ch_ram = cold.final_ram[:2048]
            finally:
                ad.close()

            # 2. libquickerNES native handle
            with QuickerNesHandle(rom_p.read_bytes()) as qh:
                for pb in entries_to_pad_bytes(rows):
                    qh.step(pb, render=False)
                qn_ram = qh.read_domain("RAM")[:2048]

            self.assertEqual(ch_ram, qn_ram)

            # 3. Real Mesen2 headless --testRunner + Lua API
            mres = verify_nes_with_mesen2(
                rom_p,
                movie,
                expected_ram=qn_ram,
                check_addrs=(0x00, 0x02, 0x10, 0x11, 0x13, 0x14, 0x15),
                strict_full_ram=False,
                allow_socd=False,
            )
            self.assertTrue(mres.available)
            self.assertTrue(mres.executed)
            self.assertTrue(mres.passed, mres.detail)
            self.assertTrue(mres.active_addrs_match, mres.detail)
            self.assertIsNotNone(mres.ram_sha256)

    @unittest.skipUnless(
        mesen_available() and quickernes_native_available(),
        "Real Mesen2 + libquickerNES required for hardware DPCM $4016 check",
    )
    def test_real_mesen2_reproduces_dpcm_4016_controller_glitch(self) -> None:
        with TemporaryDirectory() as tmp:
            rom_p = Path(tmp) / "dpcm_live.nes"
            rom_p.write_bytes(build_dpcm_live_hazard_rom())
            rows = [LOG_KEY] + (["|........|"] * 4) + (["|.......R|"] * 120)
            dchk = verify_dpcm_hazard_with_mesen2(
                rom_p,
                rows,
                corrupt_count_addr=0x11,
                mismatch_pad_addr=0x12,
                allow_socd=False,
            )
            self.assertTrue(dchk.available)
            self.assertTrue(dchk.executed)
            self.assertEqual(dchk.quicker_corrupted_reads, 0)
            self.assertGreater(dchk.mesen_corrupted_reads, 0, dchk.detail)
            self.assertIs(dchk.dpcm_glitch_reproduced, True, dchk.detail)
