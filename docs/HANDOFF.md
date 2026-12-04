# Next Session Engineering Handoff (`v0.8.0`)

This document captures the verified state at `v0.8.0` (after completing **Phase 4E** on local `main`) and outlines optional future directions.

---

## 1. Current State Summary (`v0.8.0`)

- **All strict typing, full test suite (`ResourceWarning` clean), clean-clone CI simulation, demo sweep, and hygiene checks pass:**
  - `mypy --strict retrotas timing_sweep.py benchmarks tests`: **`Success: no issues found in 72 source files`**
  - `python3 -W error::ResourceWarning -m unittest discover -s tests -v`: **`Ran 99 tests -> OK` (`0` ResourceWarning)**
  - Clean `git archive` CI simulation (no `.build/`): **`Hygiene check passed cleanly`, `mypy --strict` pass, `unittest -W error::ResourceWarning` pass (`0` errors, `0` warnings)**
  - `bash demo/check.sh`: **`Timing sweep and marker checks passed.`**
- **Phase 4E (Closed-Loop `AutoPILOT -> Concolic v2 -> Go-Explore -> AutoResearch`, `Mesen2` Hook & Open-Source Hardening):**
  - **E1 (`autopilot.py`)**: Modular `rel_x` frontier tracking, door/ladder probes (`U`/`D`/`A`), noisy-OAM-ignoring `_stagnation_signature`, `osc_cnt >= 4 -> api.request_handoff('obstacle_oscillation')`, and `CIRAM` `scene_transitions` breakthrough checks.
  - **E2 (`ram_tracker.py`, `oracles.py`, `hunter.py`, `autopilot.py`, `cli.py`)**: Spatial/scene `WaypointSegment` segmentation (8/16-bit wrap), `sha256`-keyed waypoint mute cache + `use_cache=ccfg.save_memory`, shared `_sweep_rta_window_nes` + WRAM-safe `evaluate_wr_nes_waypoint`, `extra_macros` / `_optimize_waypoint_route`, closed-loop `run_phase4e_campaign` (`--phase4e`, `--autopilot-frames`), and `.retrotas/memory/` output.
  - **E3 (`concolic_z3.py`, `mesen_cross_check.py`, `verifier.py`)**: Static-targeted `target_pcs` (`max_insns=160`) in `solve_concolic_branch_flip` + optional headless `Mesen2` verifier (`--mesen-bin`, `verify_nes_with_mesen2`, raw SOCD precheck, `mesen2_not_installed` when absent).
  - **Open-Source Release Hardening (`.github/workflows/ci.yml`, `scripts/build_quickernes.sh`, `pyproject.toml`, `examples/autopilot_controller.py`, `tests/`)**: Added missing `chimera_available()`/`HAS_Z3` guards for clean CI, fixed `Hygiene check` literal in `test_v4b_go_explore.py`, added `-W error::ResourceWarning` to CI, added Linux `g++` fallback + pinned commit in `build_quickernes.sh`, added `retrotas.native` `package-data`, and closed adapter resources in `examples/autopilot_controller.py`.
- **Verified Benchmarks (`v0.8.0`):**
  - `benchmarks/run_known_glitch_suite.py` ([`KNOWN_GLITCH_REPORT.md`](../results/v8-known-glitches/KNOWN_GLITCH_REPORT.md)):
    - Classic NES glitch archetypes: **`8/8 (100.0%)`** (`7/7` dynamic `10/10` cold + `1/1` static DPCM flagged `requires_cycle_accurate_emu=True`, `socd_used=False`).
    - Celeste Classic key-skips: **`8/8 (100.0%)`** (`10/10` cold).
    - Closed-loop homebrew campaigns (`verify=10`, `save_memory=False`): *Böbl 1.1* (`2085f` AP, `120` cells @ `187.4k fps`, `+1120f` AP loop trim), *Super Bat Puncher Demo* (`2132f` AP, `949` cells @ `147.8k fps`, `+11f`), *Miedow* (`2400f` AP, `488` cells @ `159.8k fps`, `+162f`), *Nova* (`2400f` AP, `856` cells @ `145.8k fps`, `+71f`) — all `10/10` cold, `socd_used=False`, `Mesen2`: `mesen2_not_installed`.
  - `benchmarks/run_blind_9rom_v4.py` ([`cross_game_summary.json`](../results/blind-9rom-v4e/cross_game_summary.json)): **`9/9` gameplay (`intro_fallback=false`), `0` crashes, `0/9` false positives** (`15.8s–47.6s` per ROM).

---

## 2. Next Engineering Priorities (`v0.8.x -> v1.0.0`, derived from live tests)

1. **`CIRAM`-Gated `Go-Explore` Anomaly Filtering**: Filter unmapped screen scrolls/respawns when `room_addrs=[]` (*Nova*, *Böbl*) by checking `CIRAM` nametable diff on the exact anomaly frame inside `go_explore.py`.
2. **Goal-Oriented Level Completion & Human TAS Baselines**: Detect `stage_clear` / `boss_hp` endpoints automatically and benchmark `AutoResearch` on real speedrun `.fm2` routes (rather than only trimming blind `AutoPILOT` paths).
3. **Multi-Frame Concolic Chaining + Live `Mesen2` Run**: Chain multi-frame Z3 triggers for real physics clips and validate `$4010-$4013` DPCM exploits once `Mesen2` is installed locally (`--mesen-bin`).
4. **Phase 5 (`v1.0.0`) — Multi-Console Architecture *(paused until requested)***: Extract shared `ConsoleProfile` protocols for SNES (`65816`), GB/GBC, GBA, and Genesis.

---

## 3. Mandatory Verification Gates

```bash
mypy --strict retrotas timing_sweep.py benchmarks tests
python3 -W error::ResourceWarning -m unittest discover -s tests -v
bash demo/check.sh
git grep -E '/[U]sers/'
```
