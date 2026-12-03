# Changelog

All notable changes to **RetroTAS** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
