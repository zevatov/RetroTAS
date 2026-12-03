"""Unit & integration tests for mutators, FindingGraph, CelesteAdapter, Chimera checkpoints, and verifiers."""

from __future__ import annotations

from pathlib import Path
import random
from tempfile import TemporaryDirectory
import unittest

from retrotas.adapters.ccleste_adapter import BTN_DASH, BTN_JUMP, BTN_RIGHT, CelesteAdapter
from retrotas.adapters.chimera_client import ChimeraAdapter, chimera_available
from retrotas.fuzz.findings import FindingGraph, FindingNode
from retrotas.fuzz.fuzzer import CelesteFuzzer
from retrotas.fuzz.mutators import make_nes_line, mutate_celeste_inputs, mutate_nes_entries, parse_nes_line
from retrotas.verify.verifier import verify_celeste_cold, verify_chimera_cold

ROOT = Path(__file__).resolve().parents[1]
CELESTE_SRC = ROOT / ".build/ccleste-src"
TIMING_RACE_ROM = ROOT / "results/timing-race/timing-race.nes"
TIMING_RACE_MOVIE = ROOT / "results/timing-race/baseline.txt"


class FuzzerAndVerifierTests(unittest.TestCase):
    def test_nes_and_celeste_mutators_determinism_and_masks(self) -> None:
        line = make_nes_line(0b10000011)  # R, B, A -> wait bit0=A, bit1=B, bit7=R
        self.assertEqual(line, "|AB.....R|")
        self.assertEqual(parse_nes_line(line), 0b10000011)

        rng1 = random.Random(42)
        rng2 = random.Random(42)
        base = ["|........|"] * 24
        # Only A (bit0) and R (bit7) allowed => 0x81
        m1 = mutate_nes_entries(base, rng1, allowed_buttons=0x81)
        m2 = mutate_nes_entries(base, rng2, allowed_buttons=0x81)
        self.assertEqual(m1, m2)
        self.assertEqual(len(m1), 24)
        for row in m1:
            self.assertEqual(parse_nes_line(row) & ~0x81, 0)

        c1 = mutate_celeste_inputs([BTN_RIGHT] * 20, random.Random(7), allowed_mask=BTN_RIGHT | BTN_JUMP)
        self.assertEqual(len(c1), 20)
        for v in c1:
            self.assertEqual(v & ~(BTN_RIGHT | BTN_JUMP), 0)
        self.assertNotEqual(mutate_celeste_inputs([0] * 16, random.Random(3), allowed_mask=BTN_DASH), [])

    def test_finding_graph_deduplication_depth_and_persistence(self) -> None:
        g = FindingGraph()
        fp1 = FindingGraph.fingerprint_ram(b"\x01\x02", extra="oob")
        fp2 = FindingGraph.fingerprint_ram(b"\x01\x03", extra="ace")
        n1 = FindingNode("n1", "OOB", "primitive", fp1, ["$20+5"], 10, ["|A.......|"])
        n1_dup = FindingNode("n1_dup", "Dup", "primitive", fp1, ["$20+5"], 10, ["|A.......|"])
        n2 = FindingNode("n2", "ACE", "ace", fp2, ["PC=$0027"], 10, ["|A..S....|"])

        _, added1 = g.add_node(n1)
        _, added_dup = g.add_node(n1_dup)
        _, added2 = g.add_node(n2)
        self.assertTrue(added1)
        self.assertFalse(added_dup)
        self.assertTrue(added2)
        g.add_edge("n1", "n2", "payload")
        self.assertEqual(g.max_chain_depth(), 2)

        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "graph.json"
            g.save(p)
            g2 = FindingGraph.load(p)
            self.assertEqual(g2.max_chain_depth(), 2)
            self.assertEqual(len(g2.nodes), 2)

    @unittest.skipUnless((CELESTE_SRC / "celeste.c").exists(), "ccleste source not built in .build/ccleste-src")
    def test_celeste_savestate_roundtrip_fuzzer_and_cold_verify(self) -> None:
        adapter = CelesteAdapter()
        tas = adapter.load_tas_inputs()
        prefix = tas[:470] + [0] * 15
        adapter.reset_with_prefix(prefix)
        ckpt = adapter.save_state()
        trace_a = adapter.run_from_state(ckpt, [0] * 35)
        trace_b = adapter.run_from_state(ckpt, [0] * 35)
        self.assertEqual([s.digest() for s in trace_a], [s.digest() for s in trace_b])

        fuzzer = CelesteFuzzer(adapter, ckpt, [0] * 35)
        hits, stats = fuzzer.run(trials=1500, seed=123, allowed_mask=0x3F)
        self.assertEqual(stats["trials"], 1500)
        spike_hits = [h for h in hits if "spike_overlap_without_death" in h.anomaly_reasons]
        self.assertGreater(len(spike_hits), 0)

        top = spike_hits[0]
        ok, final_st, digests = verify_celeste_cold(
            adapter, prefix + top.suffix_inputs, expected_state=top.final_state, runs=3
        )
        self.assertTrue(ok, msg=f"Celeste cold digests mismatch: {digests}")
        self.assertEqual(final_st.digest(), top.final_state.digest())

    @unittest.skipUnless(chimera_available(), "Chimera runner/core missing in .build/local/")
    def test_chimera_checkpoint_ram_parity_and_cold_verifier(self) -> None:
        self.assertTrue(TIMING_RACE_ROM.exists(), "timing-race.nes missing in results/timing-race")
        adapter = ChimeraAdapter(TIMING_RACE_ROM)
        lines = TIMING_RACE_MOVIE.read_text(encoding="ascii").splitlines()
        hdr = [l for l in lines if not l.startswith("|")]
        rows = [l for l in lines if l.startswith("|")]
        split = 40
        ckpt = adapter.create_checkpoint(lines, split)
        try:
            ram_ckpt, _, _ = adapter.inspect_sequence(ckpt, rows[split:], trace_frames=0)
            ram0 = adapter.create_checkpoint(hdr + rows, 0)
            try:
                ram_cold, _, _ = adapter.inspect_sequence(ram0, rows, trace_frames=0)
            finally:
                ram0.close()
            self.assertEqual(ram_ckpt, ram_cold)
        finally:
            ckpt.close()

        ver = verify_chimera_cold(adapter, lines, expected_ram=ram_ckpt, runs=2)
        self.assertTrue(ver.passed, msg=ver.detail)
        self.assertEqual(len(ver.unique_ram_hashes), 1)


if __name__ == "__main__":
    unittest.main()
