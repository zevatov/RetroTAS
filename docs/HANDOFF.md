# Next Session Engineering Handoff (`v0.6.0`)

This document captures the verified state at `v0.6.0` (after completing Phases **4A `v0.4.1`**, **4B `v0.5.0`**, and **4C `v0.6.0`** on local `main`) and outlines the next vertical/scale priorities.

---

## 1. Current State Summary (`v0.6.0`)

- **All code, strict typing, unit/integration suites, and demo checks pass cleanly:**
  - `mypy --strict retrotas timing_sweep.py benchmarks tests`: **`Success: no issues found in 63 source files`**
  - `python3 -m unittest discover -s tests -v`: **`Ran 67 tests in 70.159s -> OK`**
  - `bash demo/check.sh`: **`Timing sweep and marker checks passed.`**
- **Phase 4A (`v0.4.1`) — `0/9` False Positives Across 9 Blind NES ROMs (`results/v4-blind-cross-test/cross_game_summary.json`):**
  - Tightened strict ACE checks (`touched_pc=False`, `both_const >= $8000`) in `retrotas/probes/oracles.py`, instant pit-respawn suppression in `retrotas/probes/detectors.py`, and adaptive fade/dwell menu clearing in `retrotas/analysis/ram_tracker.py`.
  - Achieved **`9/9` completed in gameplay (`intro_fallback=false` on all 9), `0` crashes, `0` false positives** (*GunTneR* `2 -> 0`, *Owlia* `5 -> 0`, *Alter Ego* `8 -> 0`, *Super Bat Puncher Demo* cleared at `1500f`).
- **Phase 4B (`v0.5.0`) — In-Process Native `libquickerNES.dylib` (`>250k fps`), `Go-Explore` & Persistent `GameMemory`:**
  - Compiled standalone C ABI shared library `.build/local/libquickerNES.dylib` (`380,928 bytes`, built by `scripts/build_quickernes.sh` + `retrotas/native/quickernes_bridge.cpp`, zero Waterbox `core.wbx`).
  - Raw throughput: **`251,799 emu-fps`** (`8` workers) and **`271,092 emu-fps`** (`12` workers) on *Böbl 1.1* (`flat_code_map=False`), with **`0` byte diffs** vs `chimera-run` reference RAM across tested ROMs.
  - Added `GoExploreArchive` (`retrotas/fuzz/go_explore.py`) with `MetroHash128` L1/L2 state dedup (`APUR`/`CHRR`/`NTAB` masking) and `.retrotas/memory/<sha16>/` `GameMemory` (`retrotas/analysis/game_memory.py`).
  - Executed `benchmarks/run_v5_autopilot_e2e.py --waves 8 --verify 10` (`results/v5-autopilot/e2e_summary.json`): all `4/4` homebrew titles (*Böbl 1.1*, *Super Bat Puncher Demo*, *Miedow*, *Nova the Squirrel v1.0.6a*) completed E2E `AutoPILOT -> Go-Explore -> AutoResearch -> .fm2` with **`10/10` cold verification** (`socd_used=false`).
- **Phase 4C (`v0.6.0`) — 6502 Errata, DPCM/Subpixel/Lag Modules & Concolic Z3 Bridge:**
  - Extended `retrotas/analysis/disasm6502.py` (`$4010-$4013` DMC labels, `jmp_indirect_page_wrap`, `zp_index_wrap`, `dmc_dma_register`) and `retrotas/analysis/static_flaws.py` (`jmp_indirect_page_wrap`, `zp_index_wrap_risk`, `dpcm_controller_glitch`, `subpixel_zipping_candidate`, `lag_pause_window`, extended `$0300-$07FF` UAF slot scan).
  - Added `detect_dpcm_ghost_input`, `detect_lag_frame_trigger`, `detect_subpixel_zip` (`retrotas/probes/detectors.py`) and hardware-legal mutators `mutate_dpcm_parity_alignment`, `mutate_subpixel_zip_osc`, `mutate_lag_pause_buffer`, `PHASE4C_EXPLOIT_STRATEGIES` (`retrotas/fuzz/mutators.py`).
  - Implemented [`retrotas/analysis/concolic_z3.py`](../retrotas/analysis/concolic_z3.py) (`solve_concolic_inputs`, `ConcolicSolveResult`): live RAM snapshot + forward-DAG 6502 Z3 synthesis (`ROL`/`ROR` `$4016` order + `allow_socd=False` legality constraints) -> live execution -> `10/10` cold replay proof (`tests/test_v4c_exploits_z3.py`).

---

## 2. Next Engineering Priorities

1. **Multi-Room `AutoResearch` Campaigns**: Run long-budget `Go-Explore -> Concolic Z3 -> AutoResearch` passes on *Owlia*, *Indivisible*, *GunTneR*, *Alter Ego*, and *Sgt. Helmet* while archiving discoveries to `.retrotas/memory/<sha16>/regress/`.
2. **Native Mapper Edge-Case Parity**: Audit additional mappers & IRQ edge cases in `libquickerNES.dylib` against `chimera-run`.
3. **Phase 5 (`v1.0.0`) Multi-Console Architecture**: Extract console-agnostic memory/OAM/disassembly protocols (`ConsoleProfile`) only after NES vertical depth stabilizes.

---

## 3. Mandatory Verification Gates

```bash
mypy --strict retrotas timing_sweep.py benchmarks tests
python3 -m unittest discover -s tests -v
bash demo/check.sh
```
