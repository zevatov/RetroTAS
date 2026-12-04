"""Integration tests for Track B config ScenarioRunner and retrotas-mcp stdio JSON-RPC server."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from typing import Any, cast
import unittest

from retrotas.adapters.chimera_client import chimera_available
from retrotas.timing.scenario import ScenarioConfig, hash_tga_region, run_scenario

ROOT = Path(__file__).resolve().parents[1]
TIMING_CFG = ROOT / "benchmarks/configs/timing_race.json"
CELESTE_SRC = ROOT / ".build/ccleste-src"


def _send_rpc(proc: subprocess.Popen[str], req_id: int | None, method: str, params: dict[str, object]) -> None:
    msg: dict[str, object] = {"jsonrpc": "2.0", "method": method, "params": params}
    if req_id is not None:
        msg["id"] = req_id
    assert proc.stdin is not None
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()


def _read_rpc(proc: subprocess.Popen[str]) -> dict[str, object]:
    assert proc.stdout is not None
    while True:
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("retrotas-mcp exited before answering")
        line = line.strip()
        if line:
            parsed = json.loads(line)
            assert isinstance(parsed, dict)
            return parsed


class ScenarioAndMcpTests(unittest.TestCase):
    @unittest.skipUnless(TIMING_CFG.exists() and chimera_available(), "timing_race.json or Chimera binary missing")
    def test_scenario_config_and_run_on_timing_race(self) -> None:
        cfg = ScenarioConfig.from_json(TIMING_CFG)
        self.assertEqual(cfg.target_kind, "ram_byte")
        with TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "race_out"
            res = run_scenario(cfg, out_dir, overwrite=True)
            rep = res.report
            self.assertEqual(rep["baseline_finish_frame"], 65)
            self.assertEqual(rep["selections"]["fastest"]["offset"], -2)
            self.assertEqual(rep["selections"]["fastest"]["finish_frame"], 48)
            self.assertEqual(rep["selections"]["most_forgiving"]["offset"], 2)
            self.assertEqual(rep["selections"]["most_forgiving"]["finish_frame"], 57)
            self.assertTrue((out_dir / "report.json").exists())
            self.assertTrue((out_dir / "fastest.chimeraProject").exists())

            # Test hash_tga_region bounds guard
            bad_tga = Path(tmp) / "bad.tga"
            bad_tga.write_bytes(b"\x00" * 32)
            with self.assertRaises(ValueError):
                hash_tga_region(bad_tga, (0, 0, 8, 8))

    def test_mcp_stdio_tools_list_and_sandbox_and_celeste_roundtrip(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-m", "retrotas.mcp_server"],
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            _send_rpc(
                proc,
                1,
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "retrotas-test", "version": "1.0"},
                },
            )
            init_resp = _read_rpc(proc)
            self.assertEqual(init_resp["id"], 1)
            _send_rpc(proc, None, "notifications/initialized", {})

            _send_rpc(proc, 2, "tools/list", {})
            tools_resp = _read_rpc(proc)
            tools = {t["name"] for t in tools_resp["result"]["tools"]}  # type: ignore[index]
            expected_tools = {
                "open_nes_session",
                "disassemble_6502",
                "find_hazards_and_xrefs",
                "find_code_for_ram",
                "scan_static_flaws",
                "scan_celeste_source_flaws",
                "step_nes_inputs",
                "find_ram_variables",
                "inspect_nes_oam_and_ram",
                "register_and_calibrate_probe",
                "fuzz_from_checkpoint",
                "inspect_hit",
                "amplify_finding",
                "reach_nes_target",
                "evaluate_wr_candidate",
                "evaluate_ace_candidate",
                "verify_cold_replay",
                "get_finding_graph",
                "close_nes_session",
                "open_celeste_session",
                "inspect_celeste_map",
                "step_celeste_inputs",
                "reach_celeste_target",
                "fuzz_celeste",
                "verify_celeste_cold_replay",
                "scan_celeste_levels",
                "find_seam_targets",
                "hunt_flaw",
                "solve_concolic_nes",
                "run_go_explore",
                "run_nes_controller",
                "run_timing_sweep_scenario",
                "run_campaign_nes",
                "verify_with_mesen2",
            }
            self.assertEqual(tools, expected_tools)
            self.assertEqual(len(tools), 34)

            # Verify sandbox path traversal rejection
            _send_rpc(
                proc,
                3,
                "tools/call",
                {
                    "name": "open_nes_session",
                    "arguments": {"rom_path": "/etc/passwd", "movie_path": "demo/fixtures/timing-race.txt"},
                },
            )
            err_resp = _read_rpc(proc)
            result = cast(dict[str, Any], err_resp["result"])
            self.assertTrue(bool(result.get("isError", False)))

            if (CELESTE_SRC / "celeste.c").exists():
                _send_rpc(
                    proc,
                    4,
                    "tools/call",
                    {
                        "name": "open_celeste_session",
                        "arguments": {"prefix_frames": 470, "settle_frames": 15, "horizon": 35},
                    },
                )
                c_resp = _read_rpc(proc)
                c_res = cast(dict[str, Any], c_resp["result"])
                c_text = str(c_res["content"][0]["text"])
                c_data = json.loads(c_text)
                sid = c_data["session_id"]

                _send_rpc(
                    proc,
                    5,
                    "tools/call",
                    {
                        "name": "fuzz_celeste",
                        "arguments": {"session_id": sid, "trials": 1500, "seed": 123, "allowed_mask": 63},
                    },
                )
                f_resp = _read_rpc(proc)
                f_res = cast(dict[str, Any], f_resp["result"])
                f_data = json.loads(str(f_res["content"][0]["text"]))
                self.assertEqual(f_data["stats"]["trials"], 1500)
                self.assertGreater(len(f_data["hits"]), 0)

                _send_rpc(
                    proc,
                    6,
                    "tools/call",
                    {
                        "name": "scan_celeste_levels",
                        "arguments": {"start_level": 0, "end_level": 1, "trials_per_level": 200, "horizon": 35, "seed": 7},
                    },
                )
                s_resp = _read_rpc(proc)
                s_res = cast(dict[str, Any], s_resp["result"])
                s_data = json.loads(str(s_res["content"][0]["text"]))
                self.assertEqual(s_data["levels_scanned"], 2)
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
