# Changelog

All notable changes to **RetroTAS** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
