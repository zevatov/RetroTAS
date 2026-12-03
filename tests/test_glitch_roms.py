"""Integration tests for original NES glitch ROMs: blind rediscovery, Zero-Page ACE, and dual-control probes."""

from __future__ import annotations

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from benchmarks.nes_glitch_roms import (
    build_clip_bounds_rom,
    build_slot_dispatch_rom,
    clip_bounds_bug_movie,
    clip_bounds_normal_movie,
    slot_dispatch_ace_movie,
    slot_dispatch_normal_movie,
)
from retrotas.adapters.base import ProbeWatch
from retrotas.adapters.chimera_client import ChimeraAdapter, ChimeraPipeClient, chimera_available
from retrotas.analysis.coverage import CoverageTracker
from retrotas.analysis.ram_tracker import profile_ram_timeline
from retrotas.fuzz.amplifier import amplify_nes_finding
from retrotas.fuzz.findings import FindingGraph
from retrotas.fuzz.fuzzer import ChimeraFuzzConfig, ChimeraFuzzer
from retrotas.probes.detectors import DetectorConfig, DetectorSuite, InvariantRule
from retrotas.probes.library import ProbeSpec, calibrate_probe
from retrotas.verify.verifier import verify_chimera_cold


@unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
class GlitchRomsIntegrationTests(unittest.TestCase):
    def test_clip_bounds_blind_rediscovery_and_probe_calibration(self) -> None:
        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            rom_path = tdir / "clip-bounds.nes"
            rom_path.write_bytes(build_clip_bounds_rom())
            norm_lines = clip_bounds_normal_movie(frames=45)
            norm_rows = [l for l in norm_lines if l.startswith("|")][15:33]

            adapter = ChimeraAdapter(rom_path)
            ckpt15 = adapter.create_checkpoint(norm_lines, 15)
            try:
                ram_tl = adapter.capture_full_ram_timeline(ckpt15, norm_rows)
                prof = profile_ram_timeline(ram_tl)
                base_ram, base_trace, _ = adapter.inspect_sequence(ckpt15, norm_rows, trace_frames=10)
                cov = CoverageTracker()
                cov.ingest_baseline(base_trace)

                suite = DetectorSuite(config=DetectorConfig(), invariants=[])
                fuzzer = ChimeraFuzzer(
                    adapter,
                    ckpt15,
                    norm_rows,
                    prof,
                    detector_suite=suite,
                    coverage_tracker=cov,
                )
                hits, _ = fuzzer.run(
                    ChimeraFuzzConfig(trials=400, workers=4, seed=11, allowed_buttons=0x83)
                )
                px_jump_hits = [
                    h
                    for h in hits
                    if any(a.kind == "velocity_or_coord_jump" and a.address == 0x10 for a in h.anomalies)
                    or (h.final_ram is not None and h.final_ram[0x14] == 1)
                ]
                self.assertGreater(len(px_jump_hits), 0)
                final_ram = px_jump_hits[0].final_ram
                assert final_ram is not None
                self.assertGreater(final_ram[0x10], 69)

                # Dual-control calibration against negative and positive sequences
                bug_rows = [l for l in clip_bounds_bug_movie() if l.startswith("|")][15:33]
                bug_ram, _, _ = adapter.inspect_sequence(ckpt15, bug_rows, trace_frames=0)
                watches = [
                    ProbeWatch("ram_0010", "RAM", 0x10, 1),
                    ProbeWatch("ram_0013", "RAM", 0x13, 1),
                    ProbeWatch("ram_0014", "RAM", 0x14, 1),
                ]
                with ChimeraPipeClient(
                    adapter.runner, adapter.core, ckpt15.project, rom_path.parent, frames=0, state_file=ckpt15.state_file
                ) as cli:
                    n_tl = [
                        {v["name"]: int(v["value"]) for v in r["values"]}
                        for r in cli.try_input(norm_rows, watches, each_frame=True)["each_frame"]
                    ]
                    b_tl = [
                        {v["name"]: int(v["value"]) for v in r["values"]}
                        for r in cli.try_input(bug_rows, watches, each_frame=True)["each_frame"]
                    ]
                probe = ProbeSpec(
                    name="test_clip_probe",
                    description="Clip velocity invariant",
                    watches=watches,
                    invariants=[InvariantRule("px_step", "ram_0010", "max_delta", 3, severity="critical")],
                )
                cal = calibrate_probe(
                    probe,
                    ram_profile=prof,
                    baseline_ram=base_ram,
                    normal_watch_timeline=n_tl,
                    bug_ram=bug_ram,
                    bug_watch_timeline=b_tl,
                )
                self.assertTrue(cal.passed, msg=cal.detail)

                ver = verify_chimera_cold(
                    adapter,
                    [norm_lines[0], *[l for l in norm_lines if l.startswith("|")][:15], *px_jump_hits[0].entries],
                    expected_ram=px_jump_hits[0].final_ram,
                    runs=2,
                )
                self.assertTrue(ver.passed, msg=ver.detail)
            finally:
                ckpt15.close()

    def test_slot_dispatch_ace_amplification_and_cold_verify(self) -> None:
        with TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            rom_path = tdir / "slot-dispatch.nes"
            rom_path.write_bytes(build_slot_dispatch_rom())
            norm_lines = slot_dispatch_normal_movie(frames=30)
            norm_rows = [l for l in norm_lines if l.startswith("|")]

            adapter = ChimeraAdapter(rom_path)
            ckpt0 = adapter.create_checkpoint(norm_lines, 0)
            try:
                ram_tl = adapter.capture_full_ram_timeline(ckpt0, norm_rows)
                prof = profile_ram_timeline(ram_tl)
                base_ram, base_trace, _ = adapter.inspect_sequence(ckpt0, norm_rows, trace_frames=10)
                cov = CoverageTracker()
                cov.ingest_baseline(base_trace)

                # Seed after filling 3 slots -> bypass CMP #4 check on slot 4 with Select+A
                seed = ["|........|"] * 3 + ["|A.......|", "|........|"] * 3 + ["|A.s.....|", "|........|", "|A.......|", "|........|", "|...S....|", "|........|"]
                graph = FindingGraph()
                amp = amplify_nes_finding(
                    adapter,
                    ckpt0,
                    seed,
                    norm_rows,
                    prof,
                    cov,
                    graph,
                    generations=2,
                    trials_per_gen=20,
                    workers=2,
                    seed=7,
                    allowed_buttons=0xFF,
                )
                self.assertTrue(amp.escalated_to_ace)
                self.assertGreaterEqual(amp.chain_depth, 2)

                # Crafted controller-only payload must set RAM[$40] = 0xA5 via ZP PC $0027..$002B
                ace_lines = slot_dispatch_ace_movie()
                ace_rows = [l for l in ace_lines if l.startswith("|")]
                ace_ram, ace_trace, _ = adapter.inspect_sequence(ckpt0, ace_rows, trace_frames=0)
                self.assertEqual(ace_ram[0x40], 0xA5)
                non_rom = [s.pc for s in ace_trace if s.pc < 0x8000]
                self.assertIn(0x0027, non_rom)

                ver = verify_chimera_cold(adapter, ace_lines, expected_ram=ace_ram, runs=2)
                self.assertTrue(ver.passed, msg=ver.detail)
            finally:
                ckpt0.close()


if __name__ == "__main__":
    unittest.main()
