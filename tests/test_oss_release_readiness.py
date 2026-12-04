"""Open-source release readiness tests: version sync, portable paths, CLI doctor, and static fallback."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib
import unittest
from unittest.mock import patch

import retrotas
from retrotas.adapters import ccleste_adapter
from retrotas.adapters.chimera_client import chimera_available
from retrotas.paths import (
    resolve_ccleste_paths,
    resolve_default_core,
    resolve_default_runner,
    resolve_quickernes_lib,
    resolve_retrotas_root,
)

ROOT = Path(__file__).resolve().parents[1]
TIMING_ROM = ROOT / "results/timing-race/timing-race.nes"


class OssReleaseReadinessTests(unittest.TestCase):
    def test_version_matches_pyproject_and_cli_version(self) -> None:
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        pkg_version = str(pyproject["project"]["version"])
        self.assertEqual(retrotas.__version__, pkg_version)

        proc = subprocess.run(
            [sys.executable, "-m", "retrotas.cli", "--version"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn(pkg_version, proc.stdout)

    def test_doctor_and_pure_static_scan_disasm_work_without_chimera(self) -> None:
        self.assertTrue(TIMING_ROM.is_file())
        with TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["RETROTAS_HOME"] = tmp
            env["RETROTAS_RUNNER"] = str(Path(tmp) / "missing-runner")
            env["RETROTAS_CORE"] = str(Path(tmp) / "missing.chimeraCore")
            env["RETROTAS_QUICKERNES_LIB"] = str(Path(tmp) / "missing.so")

            doc_proc = subprocess.run(
                [sys.executable, "-m", "retrotas.cli", "doctor", "--json"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            doc = json.loads(doc_proc.stdout)
            self.assertEqual(doc["retrotas_version"], retrotas.__version__)
            self.assertFalse(doc["capabilities"]["live_nes_fuzz_and_10x_cold_proof"])
            self.assertTrue(doc["capabilities"]["static_nes_scan_and_disasm"])
            self.assertGreaterEqual(len(doc["recommended_setup_commands"]), 1)

            dis_proc = subprocess.run(
                [sys.executable, "-m", "retrotas.cli", "disasm", "--game", str(TIMING_ROM), "--all-banks"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            dis = json.loads(dis_proc.stdout)
            self.assertEqual(dis["num_banks"], 1)
            self.assertFalse(dis["runtime_trace_available"])

            scan_proc = subprocess.run(
                [sys.executable, "-m", "retrotas.cli", "scan", "--game", str(TIMING_ROM), "--oracle", "all"],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            scan = json.loads(scan_proc.stdout)
            self.assertEqual(scan["num_banks"], 1)
            self.assertFalse(scan["runtime_trace_available"])

    def test_portable_paths_env_arch_and_ccleste_linux_flags(self) -> None:
        with TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            local_dir = tpath / ".build/local"
            local_dir.mkdir(parents=True, exist_ok=True)
            fake_runner = local_dir / "chimera-run"
            fake_core_x86 = local_dir / "quickernes-x86_64.chimeraCore"
            fake_qlib = local_dir / "libquickerNES.so"
            fake_runner.write_text("#!/bin/sh\n", encoding="utf-8")
            fake_core_x86.write_bytes(b"core")
            fake_qlib.write_bytes(b"lib")

            with patch.dict(os.environ, {"RETROTAS_HOME": str(tpath)}, clear=False):
                with patch("platform.machine", return_value="x86_64"):
                    self.assertEqual(resolve_retrotas_root(), tpath.resolve())
                    self.assertEqual(resolve_default_runner(), fake_runner.resolve())
                    self.assertEqual(resolve_default_core(), fake_core_x86.resolve())
                    self.assertTrue(chimera_available())
                with patch("sys.platform", "linux"):
                    self.assertEqual(resolve_quickernes_lib(), fake_qlib.resolve())
                    src_p, lib_p = resolve_ccleste_paths()
                    self.assertEqual(src_p, tpath.resolve() / ".build/ccleste-src")
                    self.assertEqual(lib_p.name, "game.so")
                    self.assertEqual(ccleste_adapter._shared_lib_flags(), ["-shared", "-fPIC"])
                with patch("sys.platform", "darwin"):
                    self.assertEqual(ccleste_adapter._shared_lib_flags(), ["-dynamiclib"])


if __name__ == "__main__":
    unittest.main()