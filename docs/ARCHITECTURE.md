# RetroTAS Architecture (`v0.9.0`)

RetroTAS separates **deterministic headless verification, static disassembly, memory telemetry, and input search** (Python + in-process C ABI / Chimera host engines + optional headless `Mesen 2.1.1`) from **high-level reasoning and closed-loop scripting** (any LLM connected via stdio **MCP**, or standalone CLI / Python API).

```mermaid
flowchart LR
  subgraph Brain["AI Analyst / Controller Author (Claude Code, Codex, Antigravity — $0 Extra API)"]
    LLM["Inspects 6502 taint flows, Seam Frontier & GameMemory\nWrites closed-loop AutoPILOT scripts"]
  end

  subgraph Bridge["retrotas-mcp (34 Stdio MCP Tools) & CLI"]
    MCP["FastMCP Server + Sandbox (_resolve_workspace_or_allowed)\nretrotas {mcp,doctor,disasm,scan,reach,fuzz,concolic,go-explore,scenario,audit,hunt}"]
  end

  subgraph Engine["Deterministic Discovery & Optimization Engine"]
    Static["All-Bank 6502 Disasm ($4010-$4013, Errata) + Taint + Concolic Z3 v2.5 (K=4..12)"]
    Seam["Seam Frontier & 2-Phase RAM/Room Discovery: HUD-Masked CIRAM, .retrotas/memory/"]
    Nav["Warm Go-Explore Archive (WRAM+OAM MetroHash) + AutoPILOT 2400f AST Sandbox"]
    Pool["Persistent RtQuickerNesPool (std::condition_variable) + ChimeraWorkerPool"]
    Oracle["LevelClear & WR/ACE Oracles + AutoResearch Keep/Discard + Speedrunner PNG Reports"]
  end

  subgraph Emus["Headless Emulation Backends"]
    Chimera["NES: libquickerNES.dylib (in-process C ABI) + chimera-run (10/10) + Mesen 2.1.1"]
    Celeste["Celeste Classic: ctypes shared lib (demo/celeste_host.c, 182k+ fps)"]
  end

  Brain <-->|"MCP JSON-RPC stdio"| Bridge
  Bridge --> Engine
  Engine --> Emus
  Emus -->|"10/10 cold runs from frame 0"| Proof["Verified .fm2 / .txt / Markdown + PNG Report / JSON"]
```

---

## 1. Repository Module Map

| Package / Module | Responsibility | Key Types & Functions |
|---|---|---|
| [`retrotas/adapters/quickernes_native.py`](../retrotas/adapters/quickernes_native.py) | Direct C ABI wrapper (`libquickerNES.dylib`), persistent `RtQuickerNesPool`, WRAM+OAM MetroHash128 | `QuickerNesAdapter`, `QuickerNesClient`, `QuickerNesWorkerPool`, `QuickerNesLib` |
| [`retrotas/adapters/chimera_client.py`](../retrotas/adapters/chimera_client.py) | Native adapter auto-routing (`use_native`), shared pool reuse, Chimera FIFO `McpLink`, cold verifier | `ChimeraAdapter`, `ChimeraPipeClient`, `ChimeraWorkerPool`, `normalize_nes_watch`, `read_nes_address_safe` |
| [`retrotas/adapters/fm2.py`](../retrotas/adapters/fm2.py) | Bidirectional FCEUX `.fm2` <-> Chimera movie parser/serializer + SOCD check | `fm2_to_nes_entries`, `nes_entries_to_fm2`, `load_nes_movie_lines` |
| [`retrotas/adapters/ccleste_adapter.py`](../retrotas/adapters/ccleste_adapter.py) | In-process `ctypes` adapter for `ccleste` compiled via [`demo/celeste_host.c`](../demo/celeste_host.c) | `CelesteAdapter`, `CelesteState` |
| [`retrotas/analysis/disasm6502.py`](../retrotas/analysis/disasm6502.py) | All-bank 6502 recursive-descent disassembler, OAM/DMC separation, cross-bank RMW filtering | `disassemble_all_banks`, `find_ram_xrefs`, `extract_rts_pointer_tables` |
| [`retrotas/analysis/static_flaws.py`](../retrotas/analysis/static_flaws.py) | `$4016` input taint, errata/DPCM/subpixel/lag-pause scanners (`WR+ACE` dedup), `$0300-$07FF` UAF | `scan_nes_static_flaws`, `scan_celeste_source_flaws` |
| [`retrotas/analysis/concolic_z3.py`](../retrotas/analysis/concolic_z3.py) | `Concolic Z3 v2.5`: `K=4..12` main-loop unrolling, reconvergence relaxation, pause-free `solver.push()`, `target_pcs` filtering (`max_insns=160`) -> `10/10` | `solve_concolic_inputs`, `solve_concolic_branch_flip`, `ConcolicSolveResult` |
| [`retrotas/analysis/game_memory.py`](../retrotas/analysis/game_memory.py) | Persistent `.retrotas/memory/<sha16>/` notes, skills, muted sigs & `.fm2` regressions | `GameMemory` |
| [`retrotas/analysis/ram_tracker.py`](../retrotas/analysis/ram_tracker.py) | Cached intro bypass (`1500f`), `_is_oam_shadow_page`, two-phase `CIRAM`-synced `room_addrs` (`refine_ram_map_from_timeline`), & `WaypointSegment` | `auto_reach_gameplay_with_status`, `auto_discover_nes_ram`, `capture_timeline_and_ciram_transitions`, `segment_nes_movie_waypoints` |
| [`retrotas/analysis/seam_frontier.py`](../retrotas/analysis/seam_frontier.py) | Generic physical anomaly surface finder from NES `CIRAM`/OAM & Celeste tilemaps | `find_nes_seam_targets`, `find_celeste_seam_targets` |
| [`retrotas/analysis/coverage.py`](../retrotas/analysis/coverage.py) | Executed PC set, NMI/PPU stack handler suppression (`known_ppu_stack_pcs`), fast stack-floor guard | `CoverageTracker`, `CoverageReport` |
| [`retrotas/fuzz/go_explore.py`](../retrotas/fuzz/go_explore.py) | Warm-start `Go-Explore` archive (per-cell `ciram_bytes`, `Concolic` injection, `frontier_room_transition` separation) + `run_explore_fast` | `GoExploreArchive`, `CellRecord`, `run_go_explore_nes` |
| [`retrotas/fuzz/navigator.py`](../retrotas/fuzz/navigator.py) | Multi-stage beam search toward RAM/OAM/`oam_tile`/16-bit/lossless PC goals | `reach_nes_target`, `reach_celeste_target` |
| [`retrotas/fuzz/autopilot.py`](../retrotas/fuzz/autopilot.py) | `O(1)` `ControllerApi`, anti-oscillation explorer, segmented `AutoResearch`, & `run_phase4e_campaign` (`--baseline-fm2`, `loop_trim` vs `route_timesave`) | `run_nes_controller`, `run_full_level_autopilot`, `run_autoresearch_segments`, `run_phase4e_campaign` |
| [`retrotas/fuzz/mutators.py`](../retrotas/fuzz/mutators.py) | Controller mutators + Phase 4C DPCM parity, subpixel zip & lag-pause buffer operators | `mutate_nes_entries`, `mutate_dpcm_parity_alignment`, `mutate_subpixel_zip_osc`, `mutate_lag_pause_buffer` |
| [`retrotas/fuzz/hunter.py`](../retrotas/fuzz/hunter.py) | Closed-loop `--autonomous`, `--playthrough`, `--phase4e` optimizer (`_optimize_waypoint_route`), & `hunt_nes_flaws` | `hunt_autonomous_nes`, `hunt_playthrough_nes`, `hunt_nes_flaws`, `probe_wall_barriers` |
| [`retrotas/fuzz/fuzzer.py`](../retrotas/fuzz/fuzzer.py) & [`amplifier.py`](../retrotas/fuzz/amplifier.py) | Parallel savestate fuzzing + generational mutation amplifier | `ChimeraFuzzer`, `CelesteFuzzer`, `amplify_nes_finding` |
| [`retrotas/probes/detectors.py`](../retrotas/probes/detectors.py) & [`oracles.py`](../retrotas/probes/oracles.py) | HUD-masked `CIRAM` & `noisy_base_axes` guards, `detect_level_clear`, `_sweep_rta_window_nes`, `subpixel_zip_anomaly`, strict `< $8000` ACE | `DetectorSuite`, `hud_masked_ciram_diff`, `detect_level_clear`, `evaluate_wr_nes_waypoint`, `evaluate_ace_nes` |
| [`retrotas/verify/verifier.py`](../retrotas/verify/verifier.py), [`mesen_cross_check.py`](../retrotas/verify/mesen_cross_check.py) & [`report.py`](../retrotas/verify/report.py) | `10/10` cold proof, real headless `Mesen 2.1.1` (`--testRunner`) 3-way parity & DPCM `$4016` check, stdlib `tga_to_png` + Markdown reports | `verify_chimera_cold`, `verify_nes_with_mesen2`, `verify_dpcm_hazard_with_mesen2`, `write_speedrunner_report` |
| [`retrotas/timing/scenario.py`](../retrotas/timing/scenario.py) & [`timing_sweep.py`](../timing_sweep.py) | Track B declarative timing sweep (`RAM` byte or cropped `TGA` SHA-256 finish) | `run_scenario`, `sweep` |
| [`retrotas/paths.py`](../retrotas/paths.py) | Cross-platform env/wheel/`arch` resolution (`RETROTAS_HOME`, `RETROTAS_CORE`, `RETROTAS_RUNNER`, `RETROTAS_QUICKERNES_LIB`) | `resolve_retrotas_root`, `resolve_default_core`, `resolve_default_runner`, `resolve_quickernes_lib`, `resolve_ccleste_paths` |
| [`retrotas/mcp_server.py`](../retrotas/mcp_server.py) | `34` stdio MCP tools with path sandbox | `mcp`, `_resolve_workspace_or_allowed` |

---

## 2. Execution Engine & `ChimeraWorkerPool` (v0.4.0 Stage 2)

Every NES trial executes inside `chimera-run` speaking Chimera's local FIFO `McpLink` protocol (`$XDG_RUNTIME_DIR` or `/tmp/chimera-mcp-<uid>`). In v0.3, `spawn_pool` spawned fresh subprocesses for every fuzz batch (`566.4 ms` spawn overhead — 90%+ of wall time). Stage 2 eliminates this bottleneck while preserving byte-exact deterministic parity:

1. **Persistent LRU Warm Pools (`_MAX_WARM_POOLS = 4`)**:
   - Pools stay alive across batches on the same `ChimeraAdapter`.
   - When re-acquiring a warm pool for a **derived checkpoint** whose movie shares a prefix with the pool's base checkpoint (within `_ANCHOR_REPLAY_BUDGET_FRAMES = 3072`), `_PooledWorkerLease` writes the derived `.state` file and issues in-memory `load_state_file` without respawning processes (`0.12–0.26 ms` spawn time).
2. **Parallel Cold Spawn & Small-Batch Auto-Select**:
   - Cold worker startup uses `ThreadPoolExecutor` (`566.4 ms -> 155.91 ms`, **3.63x** faster).
   - Batches with `expected_trials <= _SMALL_BATCH_WORKER_THRESHOLD` (`48`) automatically use `1` worker pipe to skip multi-process startup waste.
3. **Lightweight `inspect_sequence`**:
   - Avoids disk `--dump RAM` I/O on normal inspection: reads RAM/WRAM/OAM/CIRAM directly over concurrent FIFO pipes and captures CPU traces on demand (`24.72 ms` RAM-only vs `145.8 ms`, **5.9x** speedup; `33.24 ms` 24-frame timeline vs `282.1 ms`, **8.49x** speedup).

---

## 3. False-Positive Suppression & Universal Safety Guards (v0.4.0 Stage 1)

Four cross-game reliability defects uncovered during blind testing across 9 homebrew ROMs were fixed generically:

- **Safe High-RAM / WRAM Addressing**: [`normalize_nes_watch`](../retrotas/adapters/chimera_client.py) & [`read_nes_address_safe`](../retrotas/adapters/chimera_client.py) map NES `$0800-$1FFF` RAM mirrors via `& 0x07FF` and battery/work RAM `$6000-$7FFF` to `"WRAM"` (`addr - 0x6000`), rejecting invalid PPU/APU register reads instead of crashing `amplifier.py` on `bytes[29288]`.
- **Strict ACE Target Classification**: [`evaluate_ace_nes`](../retrotas/probes/oracles.py) distinguishes genuine RAM payload hijacks from normal ROM dispatchers (`JMP ($0086)` pointing into PRG ROM `>= $8000`) by verifying written pointer bytes against RAM `< $8000` (`const_set`) alongside candidate execution trace steps.
- **BSS Pool & Baseline Respawn Suppression**:
  - Stride-table detectors in `DetectorSuite` exclude C/BSS scratch pools (`$0300-$07FF`) that naturally mutate during level/entity loads.
  - `detect_nes_physics_clip_or_skip` accepts `baseline_timeline` to match and suppress legitimate baseline screen transitions / death-respawn teleports (`dx` jumps shared with baseline play).
  - Unskippable intros (`intro_fallback=True`) suppress misleading gameplay discovery claims in `hunt_autonomous_nes`.
- **Adaptive Multi-Stage Intro Bypass**: `auto_reach_gameplay_with_status` (`max_intro_frames = 1500`) detects real screen transitions via combined `CIRAM` + `PALRAM` diffs, testing adaptive `Start` / `A+B` / `cursor+confirm` rhythms to clear multi-screen title sequences (e.g., *The Legends of Owlia* at `1368f`, *Indivisible NES* at `1008f`).

---

## 4. `AutoPILOT` + `AutoResearch` Pattern (v0.4.0 Stage 3)

Modelled after Andrej Karpathy's agentic *AutoPILOT / AutoResearch* workflow:

1. **Sanitized `.fm2` Interchange (`retrotas/adapters/fm2.py`)**:
   - Converts standard FCEUX `.fm2` 8-button records (`RLDUTSBA`) to/from Chimera `LogKey` movies with hardware-legal SOCD stripping (`allow_socd=False` strips `L+R` and `U+D` by default while recording exact `socd_used`).
2. **Sandboxed Closed-Loop Controller (`run_nes_controller`)**:
   - Compiles agent-authored Python controllers defining either `run(api)` (multi-step `api.act(buttons, frames)` / `api.observe()` / `api.handoff(reason)`) or `policy(obs)`.
   - Validated upfront by `_ControllerAstValidator` and `_SAFE_BUILTINS` (no `import`, no file/network I/O, no `eval`/`exec`/dunder access).
   - Periodically re-anchors rolling checkpoints (`reanchor_every = 96`) to bound replay cost while streaming RAM, OAM, `CIRAM`, and `PALRAM` observations.
   - Stops immediately and returns control to the caller on wake events: `goal`, `scene_change`, `stagnation`, `reset`, `handoff`, `max_frames`, or `script_done`.
3. **Segmented Keep/Discard Optimization (`run_autoresearch_segments`)**:
   - Segments a baseline route into room/stage boundaries via `segment_nes_movie_rooms`.
   - For each segment, tries route variants & flaw mutations, evaluates them with `evaluate_wr_nes`, and applies a deterministic **keep / discard** gate:
     - **Keep** only if `cold_verified` (`10/10`), `net_timesave >= min_timesave`, and `rta_window_width >= min_rta_width`.
     - **Discard** immediately otherwise and mute ineffective mutation tags in [`RomAutoresearchCache`](../retrotas/fuzz/autopilot.py) (stored under `.build/retrotas_cache/<rom_sha256[:16]>.json`) across repeated runs.
   - Stitches kept segments, verifies the whole path `10/10` cold from frame `0`, and exports a clean `.fm2`.

---

## 5. Complete `retrotas-mcp` Tool Catalog (`34` Tools)

| Domain | Tool Name | Purpose |
|---|---|---|
| **Session & Disassembly** | `open_nes_session` | Open NES checkpoint (or auto-skip intro), profile RAM, baseline coverage |
| | `disassemble_6502` | All-bank / bus 6502 disassembly annotated with visited `*` & hazards |
| | `find_hazards_and_xrefs` | List flagged indirect jumps, indexed stores, stack ops & xrefs |
| | `find_code_for_ram` | Find all PRG instructions reading/writing/RMW-modifying an address |
| | `scan_static_flaws` | Multi-bank WR/ACE scan + RTS tables + `$4016` taint graph + Z3 |
| | `solve_concolic_nes` | Trace-guided `Concolic Z3 v2.5` multi-frame RAM-goal & branch-flip synthesis |
| | `scan_celeste_source_flaws` | Scan `ccleste` C source for speedrun physics & collision bugs |
| | `close_nes_session` | Release temporary checkpoint files |
| **Inspection & Stepping** | `step_nes_inputs` | Step inputs from NES checkpoint, diff RAM, capture PNG, optionally branch |
| | `find_ram_variables` | Auto-discover controller, player X/Y (8/16-bit), OAM slot, rooms, PPU stack PCs |
| | `inspect_nes_oam_and_ram` | Decode 64 OAM sprites and read RAM / WRAM / CIRAM slices |
| | `inspect_celeste_map` | Dump 16x16 Celeste tilemap, active objects, and C source flaws |
| | `step_celeste_inputs` | Step 6-bit Celeste inputs and inspect trajectory/state |
| **Navigation & Seams** | `reach_nes_target` | Incremental beam-search toward RAM/OAM/`oam_tile`/16-bit/lossless PC targets |
| | `reach_celeste_target` | 16x16 room beam search (`key`, `chest`, `next_room`, `platform_wrap`) |
| | `find_seam_targets` | Auto-discover wall corners, screen seams & object overlaps |
| **AutoPILOT, Explore & Campaign** | `run_nes_controller` | Execute `O(1)` AST-sandboxed Python controller (`run(api)`/`policy(obs)`) & `.fm2` export |
| | `run_go_explore` | Native multi-threaded `Go-Explore` cell archive search with MetroHash128 dedup |
| | `run_campaign_nes` | Full closed-loop `AutoPILOT -> 2-phase room_addrs -> Concolic Z3 v2.5 -> Go-Explore -> AutoResearch -> .fm2` campaign |
| **Fuzzing, Oracles & Proof** | `register_and_calibrate_probe` | Calibrate negative/positive RAM watch probe against sequences |
| | `fuzz_from_checkpoint` | Parallel savestate fuzzing with Layer 1 detectors + `FindingGraph` |
| | `inspect_hit` | Full RAM diff, register dump, coverage & lossless CPU trace of one candidate |
| | `amplify_finding` | Multi-generation taint/input mutation escalating anomaly -> ACE/clip |
| | `evaluate_wr_candidate` | Compute net timesave & RTA timing window width for NES/Celeste skip |
| | `evaluate_ace_candidate` | Strict ACE classification (`PC < $8000` / pointer hijack) & flaw linking |
| | `get_finding_graph` | Return deduplicated finding tree and escalation chains |
| | `verify_cold_replay` | `10/10` independent frame-0 cold process verification |
| | `verify_with_mesen2` | Headless cycle-accurate `Mesen 2.1.1` `--testRunner` cross-check against `quickerNES` |
| | `hunt_flaw` | Closed-loop autonomous / playthrough / autoresearch / flaw hunter |
| **Celeste Lab** | `open_celeste_session` | Open in-memory `ccleste` checkpoint from TAS or room index |
| | `fuzz_celeste` | 182k+ fps in-memory fuzzing with Celeste glitch detectors |
| | `verify_celeste_cold_replay` | `10/10` cold replay proof on Celeste |
| | `scan_celeste_levels` | Blind scan across all `0..30` levels |
| **Track B Timing** | `run_timing_sweep_scenario` | Run declarative RAM/visual-crop timing window sweep + `10/10` cold check |

---

## 6. Phase 4D–4F Native, Closed-Loop & Cycle-Accurate `Mesen2` Verification (`v0.7.0–v0.9.0`)

1. **Persistent C++ Thread Pool & Complete Hashing**: `RtQuickerNesPool` (`retrotas/native/quickernes_bridge.cpp`) keeps persistent worker threads synchronized via `std::condition_variable`, includes `WRAM` + hardware `OAM` inside `compute_metrohash` alongside `low_mem` + phase to prevent MMC1/MMC3 collisions, computes staggered HUD-masked `CIRAM` signatures (`compute_ciram_hud_sig`), enforces explicit `state_mask` initialization (`prime_base_state`), and exposes lossless per-frame `ROM PC` bitmaps/traces (`run_pc_probe`, `capture_frame_trace`).
2. **Multi-Frame `Concolic Z3 v2.5` (`K=4..12`)**: Unrolls active-trace main-loop slices (`_select_mainloop_slice`, `_run_frame_hybrid_trace` with reconvergence guard relaxation & bounded side-DAG merges, pause-free `solver.push()`, `target_pcs` filtering up to `max_insns=160`) to solve both single-frame and multi-frame momentum/subpixel branches (`solve_concolic_inputs`, `solve_concolic_branch_flip`), feeding solved macros into `Go-Explore` and `AutoResearch`.
3. **Closed-Loop Phase 4E/4F Chaining, Two-Phase `room_addrs` & Stage-Clear Oracle**: `run_phase4e_campaign` (`retrotas hunt --phase4e`) chains `AutoPILOT` -> two-phase `CIRAM`-synced `room_addrs` (`capture_timeline_and_ciram_transitions`, `refine_ram_map_from_timeline`) -> static-targeted `Concolic Z3 v2.5` -> `CIRAM`-gated warm `Go-Explore` -> `LevelClear` / `WaypointSegment` `AutoResearch` (`autopilot_loop_trim_frames` vs `level_route_timesave_frames`, `--baseline-fm2`) -> `10/10` cold `.fm2` & Markdown/PNG reports (`--report-dir`).
4. **Live Cycle-Accurate `Mesen 2.1.1` Parity & DPCM `$4016` Proof**: `scripts/setup_mesen2.sh` stages headless `Mesen 2.1.1` (`--testRunner --timeout=N --doNotSaveSettings [lua] [rom]` with `AllowIoOsAccess=true` and `NesController` defaults). Upstream `quickerNES` retains `chimera-run` parity (`requires_cycle_accurate_emu=True` on `$4010-$4013`), while `verify_dpcm_hazard_with_mesen2` reproduces the real hardware `$4016` DPCM glitch (`corrupted_reads=2`, `mismatch_pad=0x03`) alongside `clip-bounds` 3-way parity (`libquickerNES == chimera-run == Mesen2`).
