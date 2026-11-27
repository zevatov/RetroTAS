"""Unit tests for RAM tracking, coverage tracking, Layer 1 detectors, and probe calibration."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from retrotas.adapters.base import CpuStep, ProbeWatch
from retrotas.analysis.coverage import CoverageTracker
from retrotas.analysis.ram_tracker import (
    diff_bytes,
    pack_u32_watches,
    profile_ram_timeline,
    unpack_u32_watches,
)
from retrotas.probes.detectors import DetectorConfig, DetectorSuite, InvariantRule
from retrotas.probes.library import ProbeLibrary, ProbeSpec, calibrate_probe


class RamAndProbesTests(unittest.TestCase):
    def test_ram_profiling_classification_and_strides(self) -> None:
        frames: list[bytes] = []
        for t in range(10):
            buf = bytearray(256)
            buf[0x05] = 0xAA  # constant
            buf[0x10] = t     # counter (+1 per frame)
            buf[0x20] = (t * 7) % 13  # dynamic
            for slot in range(4):
                addr = 0x40 + slot * 4
                buf[addr] = ((t * (slot + 2)) % 17) & 0xFF
            frames.append(bytes(buf))

        prof = profile_ram_timeline(frames)
        self.assertIn(0x05, prof.constant_addresses)
        self.assertIn(0x10, prof.counter_addresses)
        self.assertIn(0x20, prof.dynamic_addresses)
        self.assertTrue(any(s == 4 and cnt >= 4 for s, _, cnt in prof.object_table_strides))

        diffs = diff_bytes(frames[0], frames[-1])
        self.assertEqual(len(diffs), 6)
        with self.assertRaises(ValueError):
            diff_bytes(b"\x00", b"\x00\x01")

        watches = prof.suggest_watches(limit=8)
        self.assertGreater(len(watches), 0)
        self.assertLessEqual(len(watches), 8)

        packed_w, plan = pack_u32_watches(prof, extra_addresses=[0x45], max_words=4)
        self.assertEqual(len(packed_w), 4)
        self.assertTrue(all(w.width == 4 and w.address % 4 == 0 for w in packed_w))
        raw_vals = {w.name: (0x11223344 + i) for i, w in enumerate(packed_w)}
        unpacked = unpack_u32_watches(raw_vals, plan)
        self.assertEqual(len(unpacked), 16)
        first_blk = plan[0][2]
        self.assertEqual(unpacked[f"ram_{first_blk[0]:04x}"], 0x44)
        self.assertEqual(unpacked[f"ram_{first_blk[3]:04x}"], 0x11)

    def test_coverage_tracker_new_and_non_rom_pcs(self) -> None:
        tr = CoverageTracker(prg_base=0x8000)
        tr.ingest_baseline(
            [CpuStep(frame=1, pc=0x8000, opcode=0xA9, a=0, x=0, y=0, sp=0xFD, p=0x24)]
        )
        rep = tr.evaluate_candidate(
            [
                CpuStep(frame=2, pc=0x8000, opcode=0xA9, a=0, x=0, y=0, sp=0xFD, p=0x24),
                CpuStep(frame=2, pc=0x8123, opcode=0x60, a=0, x=0, y=0, sp=0xFD, p=0x24),
                CpuStep(frame=2, pc=0x0027, opcode=0x85, a=0xA5, x=0, y=0, sp=0x30, p=0x24),
            ]
        )
        self.assertEqual(rep.new_prg_pcs, [0x8123])
        self.assertEqual(rep.non_rom_pcs, [0x0027])
        self.assertEqual(rep.stack_pointer_anomalies, [(2, 0x30)])

        # If baseline itself legitimately uses low SP (e.g. $12), $30 must NOT trigger a false stack anomaly.
        tr_low = CoverageTracker(prg_base=0x8000)
        tr_low.ingest_baseline([CpuStep(frame=1, pc=0x8000, opcode=0xA9, a=0, x=0, y=0, sp=0x12, p=0x24)])
        rep_low = tr_low.evaluate_candidate([CpuStep(frame=2, pc=0x8000, opcode=0xA9, a=0, x=0, y=0, sp=0x30, p=0x24)])
        self.assertEqual(rep_low.stack_pointer_anomalies, [])

    def test_detector_and_dual_control_calibration_and_library(self) -> None:
        frames = []
        for t in range(8):
            buf = bytearray(128)
            buf[0x10] = 60 + t  # steady +1 per frame, min=60, max=67
            buf[0x40] = 0       # constant
            frames.append(bytes(buf))
        prof = profile_ram_timeline(frames)
        base_ram = frames[-1]

        bug_ram = bytearray(base_ram)
        bug_ram[0x10] = 75  # jump +8 at end
        bug_ram[0x40] = 0xA5

        normal_tl = [{"ram_0010": 60 + t, "ram_0040": 0} for t in range(8)]
        bug_tl = [{"ram_0010": 60 + t, "ram_0040": 0} for t in range(7)] + [{"ram_0010": 75, "ram_0040": 0xA5}]

        probe = ProbeSpec(
            name="unit_velocity_probe",
            description="Catches velocity jump or $40 write",
            watches=[
                ProbeWatch("ram_0010", "RAM", 0x10, 1),
                ProbeWatch("ram_0040", "RAM", 0x40, 1),
            ],
            invariants=[InvariantRule(name="max_vx", watch="ram_0010", op="max_delta", value=2, severity="critical")],
        )
        ok_cal = calibrate_probe(
            probe,
            ram_profile=prof,
            baseline_ram=base_ram,
            normal_watch_timeline=normal_tl,
            bug_ram=bytes(bug_ram),
            bug_watch_timeline=bug_tl,
        )
        self.assertTrue(ok_cal.passed)
        self.assertTrue(ok_cal.silent_on_negative)
        self.assertTrue(ok_cal.fired_on_positive)

        # Dual gate MUST fail if negative baseline fires an alarm
        noisy_cal = calibrate_probe(
            probe,
            ram_profile=prof,
            baseline_ram=base_ram,
            normal_watch_timeline=bug_tl,
            bug_ram=bytes(bug_ram),
            bug_watch_timeline=bug_tl,
        )
        self.assertFalse(noisy_cal.passed)
        self.assertFalse(noisy_cal.silent_on_negative)

        # Dual gate MUST fail if bug does NOT trigger the probe
        miss_suite = DetectorSuite(config=DetectorConfig(), invariants=[InvariantRule("impossible", "ram_0010", "le", 999)])
        self.assertEqual(miss_suite.evaluate_watch_timeline(normal_tl, prof, trial_id=0), [])
        dead_probe = ProbeSpec(name="dead", description="Never fires", watches=probe.watches)
        dead_cal = calibrate_probe(
            dead_probe,
            ram_profile=prof,
            baseline_ram=base_ram,
            normal_watch_timeline=normal_tl,
            bug_ram=base_ram,
            bug_watch_timeline=normal_tl,
        )
        self.assertFalse(dead_cal.passed)

        with TemporaryDirectory() as tmp:
            lib = ProbeLibrary(Path(tmp))
            saved = lib.save(probe)
            self.assertTrue(saved.exists())
            self.assertEqual([p.name for p in lib.list_probes()], ["unit_velocity_probe"])
            loaded = lib.load("unit_velocity_probe")
            self.assertEqual(loaded.name, probe.name)
            self.assertEqual(len(loaded.invariants), 1)


if __name__ == "__main__":
    unittest.main()
