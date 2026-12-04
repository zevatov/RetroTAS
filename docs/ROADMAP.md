# RetroTAS Roadmap

## Shipped Milestones

- [x] **v0.1.0 — Track A & Track B Lab**: Chimera FIFO `McpLink` client, `--first-byte` patch (`patches/0001-chimera-first-byte.patch`), parallel savestate fuzzer, calibratable probe library, `FindingGraph`, Track B fastest vs most-forgiving timing sweeps, `10/10` cold verifier, CLI & `demo/check.sh`.
- [x] **v0.2.0 — Machine-Code-First v2**: Multi-bank 6502 static disassembler, Z3 & `r2pipe` cross-checks, `$4016` input taint analysis, `inspect_nes_oam_and_ram`, `inspect_celeste_map`, multi-stage beam-search navigators, 29 stdio MCP tools.
- [x] **v0.3.0 / v0.3.2 — Autonomous v3 Engine**: Incremental `--state-file` checkpoints, `oam_tile` + 16-bit `hi:lo` navigator targets, MMC3 8KB banks & RTS jump tables, `Seam Frontier`, `unexpected_progress_probe`, WR/ACE oracles, zero-movie `--autonomous` / `--playthrough`, `8/8` Celeste key skips, initial 9-ROM blind suite.
- [x] **v0.4.0 — Blind Precision, 10.8x Pool & AutoPILOT MVP**:
  - Stage 1: WRAM `$6000-$7FFF` & RAM-mirror safe indexing, strict `< $8000` + `const_set` ACE filter, C/BSS `$0300-$07FF` & baseline respawn suppression, adaptive `1500f` multi-stage intro bypass.
  - Stage 2: Persistent LRU `ChimeraWorkerPool`, derived-parent state reuse, 1-pipe small batch, diskless concurrent `inspect_sequence` (`10.8x` pool / `8.49x` timeline / `2.1x–4.3x` across blind ROMs, `9/9` zero crashes).
  - Stage 3: Bidirectional `.fm2` bridge with SOCD sanitization, sandboxed closed-loop `run_nes_controller` MCP tool (`30` total), segmented keep/discard `AutoResearch` + `RomAutoresearchCache`.
  - GitHub Release Prep: Open-source governance (`LICENSE`, `NOTICE.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.github/` CI & templates), `setup_chimera.sh`, runnable examples, `docs/`.
- [x] **v0.4.1 — Phase 4A (`0` FP Across 9 Blind NES ROMs)**: Tightened `evaluate_ace_nes` (`touched_pc=False`, `>= $8000` `both_const`), pit-respawn detector filtering (*Alter Ego*), and menu dwell bypass (*Super Bat Puncher Demo* at `1500f`, *Owlia* after cursor) -> `9/9` gameplay entry, `0` crashes, `0` FP (`results/v4-blind-cross-test/cross_game_summary.json`).
- [x] **v0.5.0 — Phase 4B (Native `>250k fps` Core, `Go-Explore` & `AutoPILOT->AutoResearch` E2E)**: Built direct C ABI `.build/local/libquickerNES.dylib` (`251k–271k emu-fps`, `0` RAM diffs vs `chimera-run`, MetroHash128 L1/L2 dedup), `GoExploreArchive`, persistent `.retrotas/memory/<sha16>/` `GameMemory`, and verified `4/4` real homebrew `.fm2` routes `10/10` cold (`results/v5-autopilot/e2e_summary.json`).
- [x] **v0.6.0 — Phase 4C (6502 Errata, DPCM/Subpixel/Lag Modules & Concolic Z3 Bridge)**: Added `JMP ($xxFF)` / ZP wrap / DPCM `$4016` / subpixel zip / lag-pause static & dynamic detectors, legal exploit mutators, and live `solve_concolic_inputs` 6502 DAG Z3 bridge verified `10/10` cold (`tests/test_v4c_exploits_z3.py`, `67/67` unit tests pass).
- [x] **v0.7.0 — Phase 4D (Persistent Native Core Pool, Concolic Z3 v2, Warm-Start Go-Explore & `0/9` FP Deep Calibration)**:
  - **P0 (`d2d93ce`)**: Persistent `RtQuickerNesPool` (`std::condition_variable`), WRAM+OAM in `MetroHash128`, `state_mask` consistency, lossless per-frame `ROM PC` tracing (`run_pc_probe`, `capture_frame_trace`), shared pool/handle reuse (`0` `ResourceWarning`), `O(1)` `ControllerApi.act()`.
  - **P1 (`2cbbdea`)**: `$4014 OAM_DMA` vs `$4010-$4013` DMC separation, PRG-ROM RMW table filtering, `WR+ACE` dedup, CIRAM/PALRAM-gated `_infer_room_addrs`, cached intro probing, `y_vel` rejection in `refined_y`, lossless PC window probing.
  - **P2 (`34a024c`)**: Trace-guided Concolic Z3 v2 (`JSR`/`RTS`, `PHA`/`PLA`, LUT, `V`-flag, `solve_concolic_branch_flip`, `solve_concolic_nes` MCP tool -> `32` tools).
  - **P3 (`ee4a2f7`)**: Screen-seam clip detectors, warm-start 120-wave Go-Explore (`run_go_explore`), honest `local_cell_shortcut` classification, `2,400f` full-level `AutoPILOT`, unified `GameMemory` + `RomAutoresearchCache`.
  - **P4 (`550ed8f`)**: 4-step timer & hitbox (`3.8x`) / transient-zero calibration, `9/9` zero-FP blind suite (`results/blind-9rom-v4d/cross_game_summary.json`), `120`-wave deep live hunts `@ 146k–184k emu-fps` + Concolic v2 `10/10` flips (`results/v7-deep-hunt/DEEP_HUNT_REPORT.md`), `94/94` tests passing.

---

## Next Up: Phase 4E (`v0.7.x`) — Automated Discovery Chaining & Cycle-Accurate DPCM Cross-Check

- [ ] **P4E.1 — End-to-End `Concolic v2` + `Go-Explore` -> `AutoResearch` Chaining**:
  - Automatically feed cold-verified `Concolic v2` and `120`-wave `Go-Explore` discoveries into room-segmented `AutoResearch` sweeps to confirm level-wide WR skips and save curated `.fm2` files in `.retrotas/memory/<sha16>/regress/`.
- [ ] **P4E.2 — Optional Cycle-Accurate DPCM Backend (`Mesen2`)**:
  - Wire optional `Mesen2` subprocess/headless cross-verification specifically for `requires_cycle_accurate_emu=True` (`$4010/$4012/$4013` DPCM) findings while keeping `libquickerNES` + `chimera-run` byte-identical by default.

## Future: Phase 5 (`v1.0.0`) — Multi-Console Architecture

- [ ] **`libretro` Adapter Layer (`RetroConsoleAdapter`)**: Generalize memory domains, controller encodings, OAM/VRAM seam frontiers, and disassembly backends behind a shared adapter protocol to unlock **SNES (65816)**, **Game Boy / GBC (LR35902)**, **GBA (ARM7TDMI)**, and **Sega Genesis (M68K)**.
- [ ] **TASVideos Cross-Validation Harness**: Automated comparison of RetroTAS-discovered skips and RTA timing windows against documented human/TAS route benchmarks on open-source & homebrew titles.
