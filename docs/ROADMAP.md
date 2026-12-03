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

---

## Next Up: Phase 4 (`v0.5.0`) — Zero False Positives & Native Speed

- [ ] **P4.1 — Blind 9-ROM `0` False-Positive Sweeps**:
  - Eliminate remaining `TIER-3` false positives in *GunTneR* (`2`) and *Owlia* (`5`) by proving dynamic jump-table pointer writes originate from `$4016`-tainted RAM rather than static ROM tables loaded at boot/frame setup.
  - Suppress multi-sprite swap teleports (e.g., *Alter Ego* twin-swap `8` `TIER-2` hits) by correlating `velocity_or_coord_jump` against controller button state + swap animation / paired entity coordinate inversion.
  - Enhance `auto_reach_gameplay_with_status` title/menu probing (`B`+`Start`, menu cursor cycling + wait budgets up to `2400f`) so animated menus like *Super Bat Puncher Demo* clear into gameplay automatically.
- [ ] **P4.2 — Full-Game `AutoPILOT` -> `AutoResearch` Pipeline**:
  - Extend `run_nes_controller` with reusable exploration skills (camera-scroll tracking, hazard avoidance from `OAM` velocity diffs, pit/doorway detection) so agents generate full multi-level `.fm2` routes autonomously from frame `0` — then feed generated routes straight into `run_autoresearch_segments` for iterative WR skip mining.
- [ ] **P4.3 — Native In-Process NES Core (`libquickerNES`)**:
  - Compile `ToolAssisted-run/chimera-core-quickernes` directly into a shared native `.dylib` / `.so` (`ctypes` / CFFI bridge) bypassing Waterbox (`core.wbx`) and subprocess FIFO setup — targeting `< 1 ms` cold core init and `50,000+ fps` headless fuzzing throughput comparable to `CelesteAdapter`.

## Future: Phase 5 (`v1.0.0`) — Multi-Console Architecture

- [ ] **`libretro` Adapter Layer (`RetroConsoleAdapter`)**: Generalize memory domains, controller encodings, OAM/VRAM seam frontiers, and disassembly backends behind a shared adapter protocol to unlock **SNES (65816)**, **Game Boy / GBC (LR35902)**, **GBA (ARM7TDMI)**, and **Sega Genesis (M68K)**.
- [ ] **TASVideos Cross-Validation Harness**: Automated comparison of RetroTAS-discovered skips and RTA timing windows against documented human/TAS route benchmarks on open-source & homebrew titles.
