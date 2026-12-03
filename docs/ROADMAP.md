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

---

## Next Up: Phase 4D (`v0.6.x`) — Native Core Depth & Real-Game AutoPILOT Scaling

- [ ] **P4D.1 — Extended Homebrew `AutoResearch` & Multi-Room `.fm2` Runs**:
  - Run longer `AutoPILOT -> Go-Explore -> Concolic Z3 -> AutoResearch` campaigns across remaining blind suite titles (*Owlia*, *Indivisible*, *GunTneR*, *Alter Ego*, *Sgt. Helmet*) to archive curated `.fm2` timesaves under `.retrotas/memory/<sha16>/regress/`.
- [ ] **P4D.2 — Mapper Coverage & Hardware Trace Parity**:
  - Audit additional mapper edge cases inside native `libquickerNES` against `chimera-run` (`MMC1`/`MMC3`/audio IRQ edge cases) before expanding console targets.

## Future: Phase 5 (`v1.0.0`) — Multi-Console Architecture

- [ ] **`libretro` Adapter Layer (`RetroConsoleAdapter`)**: Generalize memory domains, controller encodings, OAM/VRAM seam frontiers, and disassembly backends behind a shared adapter protocol to unlock **SNES (65816)**, **Game Boy / GBC (LR35902)**, **GBA (ARM7TDMI)**, and **Sega Genesis (M68K)**.
- [ ] **TASVideos Cross-Validation Harness**: Automated comparison of RetroTAS-discovered skips and RTA timing windows against documented human/TAS route benchmarks on open-source & homebrew titles.
