# Next Session Engineering Handoff (`v0.8.0`)

This document captures the verified state at `v0.8.0` (after completing **Phase 4E** on local `main`) and outlines optional future directions.

---

## 1. Current State Summary (`v0.8.0`)

- **All strict typing, full test suite (`ResourceWarning` clean), demo sweep, and hygiene checks pass:**
  - `mypy --strict retrotas timing_sweep.py benchmarks tests`: **`Success: no issues found in 72 source files`**
  - `python3 -W error::ResourceWarning -m unittest discover -s tests -v`: **`Ran 99 tests in 59.873s -> OK` (`0` ResourceWarning)**
  - `bash demo/check.sh`: **`Timing sweep and marker checks passed.`**
- **Phase 4E (Closed-Loop `AutoPILOT -> Concolic v2 -> Go-Explore -> AutoResearch` & `Mesen2` Hook):**
  - **E1 (`autopilot.py`)**: Modular `rel_x` frontier tracking, door/ladder probes (`U`/`D`/`A`), noisy-OAM-ignoring `_stagnation_signature`, `osc_cnt >= 4 -> api.request_handoff('obstacle_oscillation')`, and `CIRAM` `scene_transitions` breakthrough checks.
  - **E2 (`ram_tracker.py`, `oracles.py`, `hunter.py`, `autopilot.py`, `cli.py`)**: Spatial/scene `WaypointSegment` segmentation (8/16-bit wrap), shared `_sweep_rta_window_nes` + WRAM-safe `evaluate_wr_nes_waypoint`, `extra_macros` / `_optimize_waypoint_route`, closed-loop `run_phase4e_campaign` (`--phase4e`, `--autopilot-frames`), and `.retrotas/memory/` output.
  - **E3 (`concolic_z3.py`, `mesen_cross_check.py`, `verifier.py`)**: Static-targeted `target_pcs` (`max_insns=160`) in `solve_concolic_branch_flip` + optional headless `Mesen2` verifier (`--mesen-bin`, `verify_nes_with_mesen2`, raw SOCD precheck, `mesen2_not_installed` when absent).
- **Verified Benchmarks (`v0.8.0`):**
  - `benchmarks/run_known_glitch_suite.py` ([`KNOWN_GLITCH_REPORT.md`](../results/v8-known-glitches/KNOWN_GLITCH_REPORT.md)):
    - Classic NES glitch archetypes: **`6/8 (75.0%)`** (`socd_used=False`; missed `signed_underflow_wrong_warp`, `oob_slot_zero_page_ace`).
    - Celeste Classic key-skips: **`8/8 (100.0%)`** (`10/10` cold).
    - Closed-loop homebrew campaigns (`verify=10`): *Böbl 1.1* (`1001f` AP, `124` cells @ `182.0k fps`, `+12f`), *Super Bat Puncher Demo* (`2132f` AP, `890` cells @ `143.9k fps`, `+12f`), *Miedow* (`2400f` AP, `429` cells @ `162.2k fps`, `+78f`), *Nova* (`1551f` AP, `780` cells @ `147.1k fps`, `+18f`) — all `10/10` cold, `socd_used=False`, `Mesen2`: `mesen2_not_installed`.
  - `benchmarks/run_blind_9rom_v4.py` ([`cross_game_summary.json`](../results/blind-9rom-v4e/cross_game_summary.json)): **`9/9` gameplay (`intro_fallback=false`), `0` crashes, `0/9` false positives** (`15.8s–47.6s` per ROM).

---

## 2. Next Engineering Priorities (`v0.8.x -> v1.0.0`, deferred until user instruction)

1. **Close Remaining `2/8` Known Glitch Archetypes**: Diagnose why `signed_underflow_wrong_warp` and `oob_slot_zero_page_ace` did not resolve inside the `run_known_glitch_suite.py` closed-loop harness (when both succeeded individually in `v2`) and wire the static-taint -> `AutoPILOT` bridge.
2. **Optional Local `Mesen2` Installation**: Install `Mesen2` locally when validating DPCM-dependent (`$4010-$4013`) commercial/homebrew speedrun glitches live via `--mesen-bin`.
3. **Phase 5 (`v1.0.0`) — Multi-Console Architecture *(explicitly paused until requested)***: Extract shared `ConsoleProfile` protocols for SNES (`65816`), GB/GBC, GBA, and Genesis.

---

## 3. Mandatory Verification Gates

```bash
mypy --strict retrotas timing_sweep.py benchmarks tests
python3 -W error::ResourceWarning -m unittest discover -s tests -v
bash demo/check.sh
git grep -E '/[U]sers/'
```
