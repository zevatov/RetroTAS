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

## 2. Next Engineering Priorities: Phase 4F (`v0.8.0 -> v0.9.0`, Vertical Algorithm Perfection)

> **Explicit Scope Rule:** Do **NOT** start multi-console Phase 5 (`SNES`/`GB`/`GBA`/`Genesis`) until all vertical NES/C algorithmic bottlenecks below (`P0–P5`) are solved and verified.

1. **P0 — `CIRAM`-Gated Long-Horizon `Go-Explore` Precision (`retrotas/probes/detectors.py:509-555`, `retrotas/fuzz/go_explore.py:558-612, 1045-1255`)**:
   - *Root cause seen in `results/v7-deep-hunt/deep_hunt_summary.json`:* When `room_keys == ()` (*Nova*, *Böbl*, *SBP*), `detect_nes_physics_clip_or_skip` uses `ciram_sigs` only to disable `edge_x`/`edge_y`, never to suppress genuine full-screen scrolls/respawns when `ciram_sigs[pos] != ciram_sigs[pos - 1]` (or `prev_hi != 0` in `detectors.py:524-525`), and `go_explore.py` always passes frame-0 `ciram0`.
   - *Fix:* Compute HUD-masked `CIRAM` nametable diff on jump frames, downgrade true screen-scroll/respawn transitions to `frontier_room_transition` instead of `coord_wrap_or_teleport`, and track per-cell `ciram_bytes`.
2. **P1 — Two-Phase Post-`AutoPILOT` `room_addrs` Discovery (`retrotas/analysis/ram_tracker.py:1204`, `retrotas/fuzz/autopilot.py:1895`)**:
   - *Observed gap:* `5/9` ROMs in `results/blind-9rom-v4e/cross_game_summary.json` (*Böbl*, *Nova*, *SBP*, *Alter Ego*, *Owlia*) still have `room_addrs_hex = []` because startup windows never cross a room boundary.
   - *Fix:* After `300–600f` of `AutoPILOT`, correlate stable RAM/WRAM bytes strictly with observed `CIRAM` `scene_transitions` to recover genuine room IDs without hardcoding.
3. **P2 — Automatic Stage-Clear / Boss-HP Detection & Real TAS Baselines (`retrotas/fuzz/autopilot.py`, `retrotas/probes/oracles.py`)**:
   - *Observed gap:* Current `AutoResearch` wins (*Böbl* `+1120f`, *Miedow* `+162f`, *Nova* `+71f`) optimize blind `AutoPILOT` paths rather than verified level clears or human/TAS `.fm2` routes.
   - *Fix:* Detect generic stage-clear / boss-defeat states, report `autopilot_loop_trim_frames` separately from `level_route_timesave_frames`, and benchmark against full-level baseline routes.
4. **P3 — Multi-Frame `Concolic Z3 v2.5` Unrolling (`retrotas/analysis/concolic_z3.py:1711`, `retrotas/fuzz/hunter.py`)**:
   - *Observed gap:* `Concolic Z3 v2` solves 1–2 frame flips (*Nova* `0x9070`, *SBP* `0xC40D`) but misses multi-frame momentum/subpixel triggers (*Böbl* `0xCF31`/`0xF4A1` `0/2`).
   - *Fix:* Unroll active 6502 main-loop slices across `K=4..12` frames carrying symbolic RAM state (`x`, `x_sub`, `vx`, timers) and feed synthesized multi-frame macros into `Go-Explore` and `AutoResearch`.
5. **P4 — Real Headless `Mesen2` Parity & Live DPCM Proof (`retrotas/verify/mesen_cross_check.py:94`)**:
   - *Observed gap:* `verify_nes_with_mesen2` is unit-tested via a mock CLI, while `Mesen2` is not installed (`mesen2_not_installed`) and `dpcm_dma_controller_hazard_static` remains static-only (`cold_verified=None`).
   - *Fix:* Add `scripts/setup_mesen2.sh` / auto-discovery, verify 3-way RAM parity (`libquickerNES == chimera-run == Mesen2`), and run a live `$4010/$4012/$4013` DPCM test on `Mesen2`.
6. **P5 — MCP Exposure (`34` Tools) & Speedrunner Visual Reports (`retrotas/mcp_server.py`, `retrotas/cli.py`)**:
   - *Observed gap:* `run_phase4e_campaign` and `verify_nes_with_mesen2` are CLI/Python-only (`0` hooks in `mcp_server.py`), and JSON reports lack human-friendly `before/trigger/after` PNG snapshots.
   - *Fix:* Expose `run_campaign_nes` and `verify_with_mesen2` in `retrotas-mcp` and add a Markdown + PNG finding report generator.
7. **Phase 5 (`v1.0.0`) — Multi-Console Architecture *(Strictly Frozen Until Phase 4F Completes)***: Extract shared `ConsoleProfile` protocols for SNES (`65816`), GB/GBC, GBA, and Genesis.

---

## 3. Mandatory Verification Gates

```bash
mypy --strict retrotas timing_sweep.py benchmarks tests
python3 -W error::ResourceWarning -m unittest discover -s tests -v
bash demo/check.sh
git grep -E '/[U]sers/'
```
