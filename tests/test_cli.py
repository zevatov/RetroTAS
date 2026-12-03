"""CLI smoke tests for scan, reach, and disasm subcommands."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from retrotas.adapters.chimera_client import chimera_available

ROOT = Path(__file__).resolve().parents[1]
CELESTE_SRC = ROOT / ".build/ccleste-src"
TIMING_ROM = ROOT / "results/timing-race/timing-race.nes"
TIMING_MOVIE = ROOT / "results/timing-race/baseline.txt"


class CliTests(unittest.TestCase):
    @unittest.skipUnless(
        TIMING_ROM.exists() and TIMING_MOVIE.exists() and chimera_available(),
        "timing-race fixture or Chimera binary missing",
    )
    def test_cli_scan_and_disasm_all_banks(self) -> None:
        res_dis = subprocess.run(
            [sys.executable, "-m", "retrotas.cli", "disasm", "--game", str(TIMING_ROM), "--all-banks"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        dis_json = json.loads(res_dis.stdout)
        self.assertEqual(dis_json["num_banks"], 1)

        with TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "scan.json"
            res_scan = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "retrotas.cli",
                    "scan",
                    "--game",
                    str(TIMING_ROM),
                    "--movie",
                    str(TIMING_MOVIE),
                    "--out",
                    str(out_json),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            payload = json.loads(res_scan.stdout)
            self.assertEqual(payload["num_banks"], 1)
            self.assertTrue(out_json.exists())

    @unittest.skipUnless((CELESTE_SRC / "celeste.c").exists(), "ccleste source missing")
    def test_cli_reach_celeste(self) -> None:
        res = subprocess.run(
            [
                sys.executable,
                "-m",
                "retrotas.cli",
                "reach",
                "--celeste",
                "--level",
                "12",
                "--goal-kind",
                "next_room",
                "--forbid-key",
                "--max-frames",
                "220",
                "--beam-width",
                "48",
                "--chunk-frames",
                "6",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        payload = json.loads(res.stdout)
        self.assertTrue(payload["reached"], msg=payload)
        self.assertGreater(payload["frames_used"], 0)

    def test_cli_hunt_and_audit_help(self) -> None:
        for sub in ("hunt", "audit"):
            res = subprocess.run(
                [sys.executable, "-m", "retrotas.cli", sub, "--help"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn(sub, res.stdout)


if __name__ == "__main__":
    unittest.main()
