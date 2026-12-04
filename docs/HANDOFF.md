# Next Session Engineering Handoff (`v0.7.0`)

This document captures the verified state at `v0.7.0` (after completing **Phase 4D `P0–P4`** on local `main`) and outlines the next vertical priorities.

---

## 1. Current State Summary (`v0.7.0`)

- **All strict typing, full test suite (`ResourceWarning` clean), demo sweep, and hygiene checks pass:**
  - `mypy --strict retrotas timing_sweep.py benchmarks tests`: **`Success: no issues found in 69 source files`**
  - `python3 -W error::ResourceWarning -m unittest discover -s tests -v`: **`Ran 94 tests -> OK` (`0` ResourceWarning)**
  - `bash demo/check.sh`: **`Timing sweep and marker checks passed.`**
- **Phase 4D (`P0–P4`) — Architectural Audit Closure & Deep Live Verification:**
  - **P0 (`quickernes_bridge.cpp`, `quickernes_native.py`, `chimera_client.py`, `autopilot.py`)**: Persistent C++ `std::condition_variable` worker pool (`RtQuickerNesPool`), `WRAM` + hardware `OAM` included in `MetroHash128`, enforced `state_mask` initialization (`prime_base_state`), lossless per-frame `ROM PC` tracing (`run_pc_probe`, `capture_frame_trace`), zero-leak handle/pool reuse, and `O(1)` incremental `ControllerApi.act()`.
  - **P1 (`disasm6502.py`, `static_flaws.py`, `ram_tracker.py`, `navigator.py`, `hunter.py`)**: Separated `$4014` OAM DMA vs `$4010-$4013` DMC, filtered cross-bank PRG-ROM RMW tables and FamiTone2 init loops, deduplicated `WR+ACE`, calibrated `y_vel` rejection in `refined_y`, CIRAM/PALRAM-gated room tracking, and cached `QuickerNesHandle` intro bypass.
  - **P2 (`concolic_z3.py`, `mcp_server.py`)**: Trace-guided Concolic Z3 v2 supporting active PC traces, `JSR`/`RTS`, `PHA`/`PLA`, LUTs, `V`-flag, `solve_concolic_branch_flip`, and `solve_concolic_nes` MCP tool (`32` total MCP tools).
  - **P3 (`detectors.py`, `go_explore.py`, `autopilot.py`, `hunter.py`)**: Screen-seam clip preservation, `subpixel_zip_anomaly`, warm-start `120`-wave `Go-Explore` with honest `local_cell_shortcut` vs anomaly classification + `run_go_explore` MCP tool, unified `.retrotas/memory/` + `RomAutoresearchCache`, and `2,400f` full-level `AutoPILOT`.
  - **P4 (`coverage.py`, `benchmarks/run_v7_deep_hunt.py`, `tests/test_v4d_p4_calibration.py`)**: Eliminated remaining blind-suite FPs (`SBP` 4-step timer & 35px punch hitbox shift, *Indivisible* 1-frame transient zero glitch, *Miedow* `Start` menu trigger, *SBP* 1f OAM flicker reset).
- **Verified Benchmarks:**
  - `benchmarks/run_blind_9rom_v4.py` (`results/blind-9rom-v4d/cross_game_summary.json`): **`9/9` gameplay (`intro_fallback=false`), `0` crashes, `0/9` false positives** (`15.8s–46.9s` per ROM).
  - `benchmarks/run_v7_deep_hunt.py` (`results/v7-deep-hunt/deep_hunt_summary.json`): **`2,400f` AutoPILOT**, `120`-wave `Go-Explore` (`146,254–184,097 emu-fps`), `0` static DPCM FPs, and **`10/10` cold-verified Concolic Z3 v2 branch flips** in *Nova* (`0x9070 -> 0x9072`) and *SBP* (`0xC40D -> 0xC40F`).

---

## 2. Next Engineering Priorities (`v0.7.x -> v1.0.0`)

1. **P4E.1 — End-to-End Level Completion -> Segmented `AutoResearch`**: Feed discovered `Concolic v2` & `120`-wave `Go-Explore` states directly into goal-reaching room-segmented `AutoResearch` runs across full levels and save curated `.fm2` files in `.retrotas/memory/<sha16>/regress/`.
2. **P4E.2 — Cycle-Accurate DPCM Cross-Checker**: Keep `libquickerNES` byte-identical to `chimera-run` (all DPCM candidates remain flagged `requires_cycle_accurate_emu=True`), adding optional `Mesen2` headless verification when available.
3. **Phase 5 (`v1.0.0`) — Multi-Console Architecture**: Extract shared `ConsoleProfile` protocols for SNES (`65816`), GB/GBC, GBA, and Genesis.

---

## 3. Mandatory Verification Gates

```bash
mypy --strict retrotas timing_sweep.py benchmarks tests
python3 -W error::ResourceWarning -m unittest discover -s tests -v
bash demo/check.sh
git grep -E '/[U]sers/'
```
