# Changelog

All notable changes to **RetroTAS** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.0] — 2026-12-04

### Added & Improved

- **Phase 4F (`P0–P5`) — Vertical NES/C Core Algorithms Perfected (`CIRAM` Filtering, Two-Phase `room_addrs`, Universal Stage-Clear Oracle, Multi-Frame `Concolic Z3 v2.5`, Live `Mesen 2.1.1` DPCM Parity & `34` MCP Tools + Visual Reports):**
  - **P0 (HUD-Masked `CIRAM` Filtering & Noisy-Axis Calibration, `detectors.py`, `go_explore.py`, `native/quickernes_bridge.cpp`, `tests/test_v4f_p0_ciram.py`):**
    - Added staggered HUD-masked PPU playfield sampling (`hud_masked_ciram_sig` & `hud_masked_ciram_diff`, excluding top/bottom 2 HUD tile rows & attribute tables) in C++ and Python, `end_ciram_bytes` transition guards (`_ciram_transition_near`, `_is_screen_edge`, `_is_transient_revert_glitch`), per-cell `ciram_bytes` propagation across `GoExploreArchive`, `frontier_room_transition` reclassification on true screen loads/respawns, and idle-baseline volatile-axis suppression (`noisy_base_axes`, keeping *Alter Ego* at `0` FP).
    - Reduced long-horizon homebrew `verified_anomalies` from `3/2/2/12` down to **`0/0/0/1`** across *Böbl 1.1*, *Super Bat Puncher Demo*, *Miedow*, and *Nova the Squirrel v1.0.6a*.
  - **P1 (Two-Phase Post-`AutoPILOT` `room_addrs` & Extended OAM Shadow Filtering, `ram_tracker.py`, `autopilot.py`, `tests/test_v4f_p1_rooms.py`):**
    - Added non-`0xFF` initialized OAM-shadow detection (`_is_oam_shadow_page`), extended OAM-shadow exclusion (`$0200`..`$0700`, fixing *Indivisible NES* `$077B` vs `$003F`) and lag-transient wrap filtering in `_infer_room_addrs`, plus `capture_timeline_and_ciram_transitions` and `refine_ram_map_from_timeline` correlating ZP/BSS/WRAM state variables within `±3f` of discrete `CIRAM`/`PALRAM` scene loads.
    - Recovered genuine `room_addrs` post-`AutoPILOT` on *Böbl 1.1* (`$004B/$004C/$044E`), *Alter Ego* (`$06BB`), *Super Bat Puncher Demo* (`$0034/$00F8`), *Miedow* (`$0008/$000A/$005E`), and *Indivisible* (`$063A/$006C/$0361`).
  - **P2 (Universal Stage-Clear / Boss-HP Oracle & Honest Baseline Split, `oracles.py`, `autopilot.py`, `cli.py`, `tests/test_v4f_p2_level_clear.py`):**
    - Added generic `LevelClearDetection` / `detect_level_clear_from_timeline` / `detect_level_clear` (sustained scene switch + pad->OAM lock, level ID change, or boss HP zeroing), strictly separated `autopilot_loop_trim_frames` vs `level_route_timesave_frames` and `baseline_source` (`autopilot_level_clear` vs `autopilot_blind_loop` vs `user_baseline_fm2`), and added `--baseline-fm2` to `retrotas hunt --phase4e`.
  - **P3 (Multi-Frame `Concolic Z3 v2.5` Unrolling `K=4..12`, `concolic_z3.py`, `hunter.py`, `go_explore.py`, `autopilot.py`, `tests/test_v4f_p3_concolic_v25.py`):**
    - Added progressive `unroll_schedule=(4, 6, 8, 12)` main-loop unrolling (`_select_mainloop_slice`, `_run_frame_hybrid_trace` reconvergence guard relaxation & bounded side-DAG merges, pause-free `solver.push()` prioritization, `min_frames`/`max_frames`), solving 6+ frame momentum/subpixel wall-clips `10/10` cold (`socd_used=False`) and boosting live homebrew campaigns (*Böbl* `2` solved, *SBP* `2`, *Miedow* `1`, *Nova* `2`), injected into both `Go-Explore` and `AutoResearch`.
  - **P4 (Real Headless `Mesen 2.1.1` Setup, 3-Way Parity & Live DPCM `$4016` Proof, `scripts/setup_mesen2.sh`, `mesen_cross_check.py`, `benchmarks/nes_glitch_roms.py`, `tests/test_v4f_p4_mesen2.py`):**
    - Added cross-platform `scripts/setup_mesen2.sh` (macOS ARM64 `Mesen.app` & Linux) with headless `settings.json` (`AllowIoOsAccess=true`, `NesController`), updated `verify_nes_with_mesen2` to real `Mesen 2.1.1` `--testRunner --timeout=N --doNotSaveSettings [lua] [rom]` protocol (`active_addrs_match`, `ram_similarity_pct`), and added live `build_dpcm_live_hazard_rom()` + `verify_dpcm_hazard_with_mesen2`.
    - Proven live **`Mesen 2.1.1` DPCM `$4016` double-clock corruption** (`mesen_corrupted_reads=2`, `mismatch_pad=0x03` vs `libquickerNES=0`, `cold_verified=True`), **3-way determinism parity (`libquickerNES == chimera-run == Mesen2`)** on `clip-bounds.nes`, and active-address parity on **3/4 live homebrew campaigns** (*Böbl* `98.44%`, *SBP* `89.11%`, *Nova* `97.07%`; honest `mesen2_ram_mismatch` reported on *Miedow* `97.56%` over `1,257f`).
  - **P5 (`34` MCP Tools & Pure-Stdlib PNG/Markdown Speedrunner Reports, `retrotas/verify/report.py`, `mcp_server.py`, `cli.py`, `tests/test_v4f_p5_mcp_and_report.py`):**
    - Exported `run_campaign_nes` and `verify_with_mesen2` in `retrotas-mcp` (`34` total sandboxed stdio tools), added pure-stdlib `tga_to_png` (replacing macOS-only `sips` dependency), `capture_movie_frames_png` (`before`, `trigger`, `after`), `write_speedrunner_report`, and `--report-dir` on `retrotas hunt`.
  - **Open-Source Release Hardening & Portability (`retrotas/paths.py`, `retrotas/__init__.py`, `cli.py`, `ccleste_adapter.py`, `chimera_client.py`, `quickernes_native.py`, `mesen_cross_check.py`, `mcp_server.py`, `.github/workflows/ci.yml`, `tests/test_oss_release_readiness.py`):**
    - Synchronized `retrotas.__version__` (`0.9.0`) + added `retrotas --version` and `retrotas doctor [--json]` environment diagnostics.
    - Added pure-Python static fallback for `retrotas disasm` and `retrotas scan` (`frame=0`, `movie=None`) so static 6502 analysis + Z3 witnesses run immediately after `pip install` without requiring `.build/` native binaries first.
    - Generalized cross-platform/wheel path lookup via `resolve_retrotas_root()` (`RETROTAS_HOME`, CWD markers, package fallback, `RETROTAS_RUNNER`, `RETROTAS_CORE`, `RETROTAS_QUICKERNES_LIB`, `RETROTAS_MCP_ALLOWED_ROOTS`), architecture-aware `quickernes-{aarch64,x86_64}.chimeraCore` resolution, Linux `-shared -fPIC` / `.so` `ccleste` builds, and CI non-editable wheel smoke testing.
  - **Final Verification (`v0.9.0`):** `mypy --strict` passes across **`81` source files** (`0` errors), **`123/123` unit tests pass (`0` ResourceWarning)**, clean `git archive` CI simulation + non-editable wheel install smoke check pass without `.build/`, **`8/8 (100.0%)` NES glitch archetypes (`8/8` `cold_verified=True`)**, **`8/8 (100.0%)` Celeste key-skips**, **`4/4` homebrew campaigns (`0/0/0/1` `verified_anomalies`, `10/10` cold)**, and **`9/9` blind NES ROMs (`0` crashes, `0/9` FP, `15.59s–47.39s`)**.

## [0.8.0] — 2026-12-04

### Added & Improved

- **Phase 4E — Closed-Loop `AutoPILOT -> Concolic v2 -> Go-Explore -> AutoResearch`, Spatial Waypoint Segmentation & `Mesen2` Verifier Hook**:
  - **Anti-Oscillation `AutoPILOT` & Scene Tracking (`retrotas/fuzz/autopilot.py`)**: Replaced simple `abs(x1 - x0) >= 4` ping-pong triggers in `build_universal_explorer_code` with cumulative modular `rel_x` frontier tracking, door/ladder probes (`U`/`D`/`A`), noisy-OAM-ignoring `_stagnation_signature`, `osc_cnt >= 4 -> api.request_handoff('obstacle_oscillation')`, and `CIRAM` `scene_transitions` breakthrough checks in `run_full_level_autopilot`.
  - **Spatial/Scene Waypoint `AutoResearch` (`ram_tracker.py`, `oracles.py`, `hunter.py`, `autopilot.py`)**: Added `WaypointSegment` & `segment_nes_movie_waypoints` (8/16-bit modular wrap), shared `_sweep_rta_window_nes` + WRAM-safe `evaluate_wr_nes_waypoint`, `extra_macros` injection & `_optimize_waypoint_route`, and milestone fallback when `room_addrs` are absent or `<= 1` room is traversed.
  - **Closed-Loop Campaign & Static-Targeted Concolic v2 (`autopilot.py`, `concolic_z3.py`, `cli.py`)**: Added `target_pcs` filtering (`max_insns=160`) to `solve_concolic_branch_flip`, unified `run_phase4e_campaign` chaining `AutoPILOT` -> static-targeted `Concolic Z3 v2` -> warm `Go-Explore` -> Waypoint/Room `AutoResearch` -> `10/10` cold `.fm2` + `.retrotas/memory/`, and exposed `--phase4e`, `--autopilot-frames`, and `--mesen-bin` on `retrotas hunt`.
  - **Cycle-Accurate `Mesen2` Cross-Checker (`retrotas/verify/mesen_cross_check.py`, `verifier.py`)**: Added optional headless `Mesen2` (`--testRunner` + Lua RAM dump) cross-check hook (`verify_nes_with_mesen2`) with pre-execution raw `has_socd_conflict` gating and honest `mesen2_not_installed` reporting when absent.
  - **Known Glitch Scoreboard & Open-Source Release Hardening (`benchmarks/nes_glitch_roms.py`, `benchmarks/run_known_glitch_suite.py`, `.github/workflows/ci.yml`, `scripts/build_quickernes.sh`, `tests/test_v4e_chaining_and_mesen.py`)**:
    - Added 4 synthetic archetypes (`subpixel_zip`, `jmp_indirect_page_wrap`, `lag_pause_bypass`, `dpcm_hazard`) alongside existing archetypes -> **`8/8 (100.0%)` classic NES archetypes** rediscovered (`7/7` dynamic `10/10` cold + `1/1` static DPCM flagged `requires_cycle_accurate_emu=True`, `socd_used=False`), **`8/8 (100.0%)` Celeste Classic key-skips (`10/10` cold)**, **4/4 live closed-loop homebrew Phase 4E campaigns** (*Böbl* `+1120f` autopilot loop trim, *SBP* `+11f`, *Miedow* `+162f`, *Nova* `+71f`, all `10/10` cold, `145.8k–187.4k emu-fps`), and **`9/9` zero-FP blind regression (`results/blind-9rom-v4e/cross_game_summary.json`)**.
    - Fixed waypoint mute-cache key collision in `autopilot.py` (added `sha256` suffix of segment input + respected `use_cache=ccfg.save_memory`), hardened clean-clone CI without `.build/` (`test_v4d_p4_calibration.py`, `test_v4e_chaining_and_mesen.py`, `test_v4b_go_explore.py`, `-W error::ResourceWarning` in `.github/workflows/ci.yml`), added Linux `g++` fallback + pinned commit in `scripts/build_quickernes.sh`, added `retrotas.native` `package-data` in `pyproject.toml`, and closed adapter resources in `examples/autopilot_controller.py`.
    - Verified **`99/99` unit tests pass locally (0 `ResourceWarning`)**, clean-CI simulation passes (`0` errors, `0` warnings), **`72` `mypy --strict` files pass**, and `bash demo/check.sh` passes.

## [0.7.0] — 2026-12-04

### Added & Fixed

- **Phase 4D (`P0–P4`) — Persistent C++ Core Pool, Static Precision, Trace-Guided Concolic Z3 v2, Warm-Start Go-Explore & 9-ROM Zero-FP Deep Calibration**:
  - **P0 (Native C++ Core & Pool Lifecycle, `retrotas/native/quickernes_bridge.cpp`, `retrotas/adapters/quickernes_native.py`, `retrotas/adapters/chimera_client.py`)**:
    - Replaced per-batch thread spawning in `RtQuickerNesPool` with a persistent worker threadpool using `std::condition_variable`, added parallel state saving (`run_explore_fast`), and switched `ControllerApi.act()` (`retrotas/fuzz/autopilot.py`) to `O(1)` incremental stepping on a live `QuickerNesHandle`.
    - Included `WRAM` (`high_mem`) and hardware `OAM` (`spr_mem()`) in `compute_metrohash` to eliminate MMC1/MMC3 L1/L2 dedup collisions, enforced `state_mask` (`APUR`/`CHRR`/`NTAB`) consistency (`prime_base_state`), and reused shared handles/worker pools without temporary-directory leaks (`0` `ResourceWarning`).
    - Replaced dropped middle-frame trace PCs with lossless per-frame `ROM PC` bitmaps and full-window `capture_frame_trace` / `run_pc_probe`. Preserved upstream `quickerNES` `read_dmc()` timing parity with `chimera-run` and explicitly kept `requires_cycle_accurate_emu=True` on DPCM findings.
  - **P1 (6502 Static Analysis & Universal RAM Mapping, `disasm6502.py`, `static_flaws.py`, `ram_tracker.py`, `navigator.py`, `hunter.py`)**:
    - Separated `$4014` (`OAM_DMA`) from `$4010/$4012/$4013` DMC audio registers (`0` false-positive `dpcm_controller_glitch` on *Nova*, *SBP*, *Böbl*), filtered cross-bank PRG-ROM RMW data tables from `cfg` instructions, deduplicated `WR+ACE` flaws, filtered FamiTone2 init zero-clear loops in `slot_use_after_despawn`, enforced `controller_addr`/bit-order checks in `lag_pause_window`, and prioritized player-coordinate `subpixel_zipping_candidate` flaws.
    - Generalized 16-bit `_infer_hi_addr`, CIRAM/PALRAM + modular-jump gated `_infer_room_addrs`, velocity-impulse (`y_vel`) exclusion in `refined_y`, cached prefix/snapshot intro probing in `auto_reach_gameplay_with_status`, and lossless active PC window checks in `navigator.py` and `hunter.py`.
  - **P2 (Trace-Guided Concolic Z3 v2, `retrotas/analysis/concolic_z3.py`, `mcp_server.py`)**:
    - Added active PC-trace slicing over main loops with `JSR`/`RTS`, `PHA`/`PLA`, indexed lookup tables, overflow `V`-flag handling, and `solve_concolic_branch_flip` wired into `hunter.py`, `go_explore.py`, `cli.py`, and the new `solve_concolic_nes` stdio MCP tool (confirmed `10/10` cold flips in *Nova* `0x9070` and *SBP* `0xC40D`).
  - **P3 (Screen-Seam Detectors, Warm-Start Go-Explore & Full-Level `AutoPILOT`, `detectors.py`, `go_explore.py`, `autopilot.py`)**:
    - Preserved genuine screen-seam clips while filtering CIRAM page scrolls and integrating `subpixel_zip_anomaly`; added omnidirectional + PC-novelty scoring, honest `local_cell_shortcut` / `frontier_room_transition` separation, warm checkpoint seeding, and the `run_go_explore` stdio MCP tool (`32` total MCP tools).
    - Unified `RomAutoresearchCache` with persistent `.retrotas/memory/<sha16>/` `GameMemory` and added `build_universal_explorer_code` + long-horizon `run_full_level_autopilot` (`2,400f` traversal across real ROMs).
  - **P4 (9-ROM Calibration & Deep Live Hunts, `coverage.py`, `benchmarks/run_v7_deep_hunt.py`, `tests/test_v4d_p4_calibration.py`)**:
    - Filtered 4-step periodic counters from `_infer_subpixel_addr`, handled 1-frame transient zero glitches and wide `>=8` punch/hitbox camera shifts (`3.8x`) in `detectors.py`, added `OAM` 10-frame flicker streak + rapid-scene cooldown in `autopilot.py`, precomputed target fallback + `0xF3` button mask in `hunter.py`, and fast stack-floor guard in `coverage.py`.
    - Verified `benchmarks/run_blind_9rom_v4.py` (`results/blind-9rom-v4d/cross_game_summary.json`: **`9/9` gameplay entry, `0` crashes, `0/9` FP**) and `120`-wave `2,400f` live deep hunts (`results/v7-deep-hunt/deep_hunt_summary.json`).

## [0.6.0] — 2026-12-03

### Added

- **Phase 4C — Hardware/Physics Exploit Detectors, Specialized Mutators & Concolic Z3 Bridge**:
  - Added 6502 DMC audio register labels (`$4010-$4013`) and hardware errata hazard tags (`jmp_indirect_page_wrap`, `zp_index_wrap`, `dmc_dma_register`) in `retrotas/analysis/disasm6502.py`.
  - Added 5 Phase 4C static detectors in `retrotas/analysis/static_flaws.py` (`jmp_indirect_page_wrap`, `zp_index_wrap_risk`, `dpcm_controller_glitch`, `subpixel_zipping_candidate`, `lag_pause_window`) and widened `$0300-$07FF` UAF slot-reuse scanning, prioritizing these kinds in `retrotas/fuzz/hunter.py`.
  - Added dynamic anomaly detectors `detect_dpcm_ghost_input`, `detect_lag_frame_trigger`, and `detect_subpixel_zip` in `retrotas/probes/detectors.py`.
  - Added hardware-legal exploit mutators `mutate_dpcm_parity_alignment`, `mutate_subpixel_zip_osc`, `mutate_lag_pause_buffer`, and `PHASE4C_EXPLOIT_STRATEGIES` in `retrotas/fuzz/mutators.py`.
  - Implemented Concolic Z3 Bridge (`retrotas/analysis/concolic_z3.py`: `solve_concolic_inputs`, `ConcolicSolveResult`): couples live emulator RAM snapshots with a topological forward-DAG 6502 Z3 bitvector interpreter (including `$4016` `ROL`/`ROR` bit-order detection and `allow_socd=False` legality constraints) to synthesize multi-frame inputs verified live and `10/10` cold.
  - Added `tests/test_v4c_exploits_z3.py` (`67/67` total tests pass locally, `63` `mypy --strict` files clean).

## [0.5.0] — 2026-12-03

### Added

- **Phase 4B — Native In-Process `libquickerNES` (`>250k fps`), `Go-Explore` Archive & Persistent `GameMemory`**:
  - Built standalone C ABI shared library builder (`retrotas/native/quickernes_bridge.cpp`, `scripts/build_quickernes.sh` -> `.build/local/libquickerNES.dylib`, no Waterbox `core.wbx`), with headless PPU skip, `"APUR"`/`"CHRR"`/`"NTAB"` state masking, in-C++ `RtQuickerNesPool`, MetroHash128 L1/L2 dedup, and `< $8000` trace filtering. Benchmarked `251,799 emu-fps` (`8` workers) / `271,092 emu-fps` (`12` workers) with byte-exact (`0 diffs`) RAM parity vs `chimera-run`.
  - Added `retrotas/adapters/quickernes_native.py` (`QuickerNesLib`, `QuickerNesClient`, `QuickerNesWorkerPool`, `QuickerNesAdapter`) wired transparently into `ChimeraAdapter(..., use_native=None)` while retaining `chimera-run` for `10/10` frame-0 cold verification.
  - Implemented `Go-Explore` Cell Archive (`retrotas/fuzz/go_explore.py`: `GoExploreArchive`, `CellRecord`, `run_go_explore_nes`) and persistent `.retrotas/memory/<sha16>/` `GameMemory` (`retrotas/analysis/game_memory.py`).
  - Added `benchmarks/run_v5_autopilot_e2e.py` demonstrating end-to-end `AutoPILOT -> Go-Explore -> AutoResearch -> .fm2` across `Böbl 1.1`, `Super Bat Puncher Demo`, `Miedow`, and `Nova the Squirrel v1.0.6a` (`10/10` cold verified, `socd_used=false`), plus `tests/test_v4b_quickernes.py` and `tests/test_v4b_go_explore.py`.

## [0.4.1] — 2026-12-03

### Fixed

- **Phase 4A — Blind Cross-Game `0` False Positives & `9/9` Gameplay Entry**:
  - Tightened `evaluate_ace_nes` (`retrotas/probes/oracles.py`) with `touched_pc=False` and `>= $8000` `both_const` pointer checks to eliminate false `TIER-3` hits in *GunTneR* and *The Legends of Owlia*.
  - Added paired/instant pit-respawn transition suppression in `retrotas/probes/detectors.py` (closing *Alter Ego* twin/pit respawn `TIER-2` false positives) and fade-in settle / subpixel / menu dwell handling in `retrotas/analysis/ram_tracker.py` (clearing *Super Bat Puncher Demo*'s animated menu via `adaptive_dwell_burst_a`).
  - Re-ran `benchmarks/run_blind_9rom_v4.py` (`results/v4-blind-cross-test/cross_game_summary.json`): **`9/9` completed in gameplay (`intro_fallback=false` on all 9), `0` crashes, `0` false positives (`0/9`)**.

## [0.4.0] — 2026-12-02

### Added

- **Stage 3 — `AutoPILOT` + `AutoResearch` MVP (`retrotas/fuzz/autopilot.py`, `retrotas/adapters/fm2.py`)**:
  - Added bidirectional FCEUX `.fm2` <-> Chimera input movie conversion (`fm2_to_nes_entries`, `nes_entries_to_fm2`, `load_nes_movie_lines`) with hardware-legal SOCD sanitization (`sanitize_socd_bits`) by default (`allow_socd=False`).
  - Added `run_nes_controller` closed-loop AST-sandboxed Python controller (`run(api)` and `policy(obs)`) operating live over NES RAM, 64 OAM sprites, `CIRAM`, and `PALRAM` with rolling checkpoint re-anchoring (`reanchor_every=96`) and wake events (`scene_change`, `stagnation`, `reset`, `goal`, `handoff`).
  - Exposed `run_nes_controller` as the 30th stdio MCP tool in `retrotas-mcp`.
  - Added segmented keep/discard WR-skip search (`run_autoresearch_segments`) backed by per-ROM learning cache (`RomAutoresearchCache`), minimum net timesave + RTA window filtering, stitched `10/10` cold verification, and CLI flags (`retrotas hunt --autoresearch --export-fm2 ... --min-timesave --min-rta-width --max-segments --allow-socd`).
- **Stage 2 — Persistent `ChimeraWorkerPool` & Execution Fast Path (`retrotas/adapters/chimera_client.py`)**:
  - Implemented persistent LRU worker pool (`_MAX_WARM_POOLS=4`, `_PooledWorkerLease`) supporting zero-spawn in-memory state reloads via Chimera `load_state_file` and parent-checkpoint prefix reuse.
  - Added automatic 1-pipe fast path for small batches (`_SMALL_BATCH_WORKER_THRESHOLD=48`) and parallel worker spawning for cold pools.
  - Optimized `inspect_sequence` to execute concurrent pipes without costly disk `--dump RAM`, and parallelized `capture_full_ram_timeline` and `auto_discover_nes_ram`.
  - Added `benchmarks/bench_chimera_pool.py` and `benchmarks/run_blind_9rom_v4.py`.
- **Stage 1 — Blind Cross-Game Reliability & False-Positive Fixes**:
  - Added `normalize_nes_watch` and `read_nes_address_safe` across `retrotas/adapters/chimera_client.py`, `ram_tracker.py`, `amplifier.py`, and `hunter.py` to support WRAM `$6000-$7FFF` and zero/work RAM mirrors `>= $0800` safely without crashes.
  - Hardened `evaluate_ace_nes` (`retrotas/probes/oracles.py`) with `const_set` and `< $8000` RAM-target checks so legitimate dynamic ROM dispatchers like `JMP ($0086)` are not mislabeled as `TIER-3 CONTROLLED_ACE`.
  - Filtered C/BSS scratch pools (`$0300-$07FF`) and baseline-matched respawn jumps (`baseline_timeline`) in `detectors.py` / `ram_tracker.py`, and suppressed gameplay/WR discovery emissions when `intro_fallback=True`.
  - Added two-phase `auto_reach_gameplay_with_status` (`max_intro_frames=1500`) driven by `CIRAM` / `PALRAM` transitions to bypass multi-stage long intros.
- **Open-Source Packaging & Hygiene**:
  - Added `chimera_available()` skip guards for integration tests so unit tests run cleanly in CI without local emulator binaries.
  - Added `LICENSE`, `NOTICE.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.github/` templates + CI workflow, `scripts/setup_chimera.sh`, `examples/autopilot_controller.py`, and full documentation in `docs/`.

## [0.3.2] — 2026-11-30

### Added

- Zero-movie autonomous NES pipeline (`--autonomous`, `--playthrough`) with automatic intro skipping (`auto_reach_gameplay`), differential/correlation NES RAM mapper (`auto_discover_nes_ram`), wall-barrier probing, and SOCD-safe input mutation.
- Validated on a blind 9-homebrew NES suite (`results/v3-blind-cross-test/cross_game_summary.json`).

## [0.3.0] — 2026-11-28

### Added

- **RetroTAS v3 Engine**: Incremental `--state-file` checkpoint advancement, `oam_tile` + 16-bit `hi:lo` navigator targets, MMC3 8 KB multi-bank disassembly + RTS pointer-table extraction + taint graph (`$4016 -> sinks`), `Seam Frontier` (`find_seam_targets`), `unexpected_progress_probe`, WR/ACE/Discovery oracles (`evaluate_wr_candidate`, `evaluate_ace_candidate`), and closed-loop `hunt_flaw`.
- Solved `8/8` key-skip rooms in Celeste Classic with `10/10` cold replay proof.

## [0.2.0] — 2026-11-26

### Added

- **Machine-Code-First v2**: 6502 static disassembler & cross-reference analyzer, optional Z3 symbolic witnesses (`z3-solver`) & `r2pipe` cross-check, OAM/RAM/Celeste map inspectors, multi-stage beam-search navigators (`reach_nes_target`, `reach_celeste_target`), `29` MCP tools, and multi-game audits (`timing-race`, `wrong-warp`, `clip-bounds`, `slot-dispatch`, Celeste Classic, Nova the Squirrel, Super Bat Puncher, Böbl).

## [0.1.0] — 2026-11-25

### Added

- Initial Track A & Track B timing-sweep lab (`timing_sweep.py`), Chimera FIFO `McpLink` client (`retrotas/adapters/chimera_client.py`), parallel savestate fuzzing, calibratable probe library, `FindingGraph`, `10/10` cold verifier, CLI, and `demo/check.sh`.
