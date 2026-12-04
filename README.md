<div align="center">

🌐 **English** · [Русский](README.ru.md) · [中文](README.zh-CN.md)

# RetroTAS (`retrotas-mcp`)

**Local MCP server and Python CLI for 6502 static-to-TAS research, automated glitch hunting, closed-loop `.fm2` control, and frame-timing analysis.**

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org)
[![Strict Mypy](https://img.shields.io/badge/mypy---strict-0EA5E9?style=for-the-badge)](pyproject.toml)
[![MCP Server](https://img.shields.io/badge/MCP-34%20Stdio%20Tools-8B5CF6?style=for-the-badge)](docs/ARCHITECTURE.md#5-complete-retrotas-mcp-tool-catalog-34-tools)
[![Verification](https://img.shields.io/badge/Cold%20Proof-10%2F10%20Frame--0-22C55E?style=for-the-badge)](#how-it-works)
[![License MIT](https://img.shields.io/badge/License-MIT-007AFF?style=for-the-badge)](LICENSE)

[ Architecture ](#architecture) • [ How It Works ](#how-it-works) • [ Test & Benchmark Results ](#test--benchmark-results) • [ Code Status ](#current-code-status) • [ Roadmap ](#roadmap) • [ Quickstart ](#quickstart)

</div>

---

**RetroTAS** is a local stdio **MCP server** (`retrotas-mcp`, 34 tools) and Python CLI for **speedrunners, TAS creators, and retro game reverse-engineers**.

Instead of manually hunting memory addresses or brute-forcing millions of frames by hand, you connect your coding agent (Claude Code, Codex CLI, Antigravity) directly to a live NES / C-port emulator via MCP:

- **For Speedrunners & TAS Creators:** Automatically searches for wall clips, wrong-warps, and key skips; measures **fastest vs. most-forgiving** RTA timing windows; runs closed-loop `.fm2` `AutoPILOT` scripts and segmented `AutoResearch` frame-saving loops; proves every route with **`10/10` cold replays from frame `0`** using hardware-legal inputs (`allow_socd=False`).
- **For Game Reverse-Engineering & QA:** Without prior symbols or source code, maps player coordinates, `OAM` sprites, and room IDs; disassembles all 6502 PRG banks; traces controller inputs (`$4016`) to unclamped math or indirect jumps (`JMP (ind)`); and catches softlocks/OOB glitches in homebrew ROMs.

---

## Architecture

```mermaid
flowchart LR
  Agent["Coding Agent / CLI"] <-->|"MCP stdio (34 tools)"| Server["retrotas-mcp + Path Sandbox"]
  Server --> Static["6502 Disasm ($4010-$4013, Errata) + Taint + Concolic Z3 v2.5"]
  Server --> Nav["2-Phase RAM/Room Discovery + GameMemory + CIRAM-Gated Go-Explore"]
  Server --> Auto["AutoPILOT (2400f AST Loop) + LevelClear + AutoResearch (.fm2 keep/discard)"]
  Static & Nav & Auto --> Pool["Persistent RtQuickerNesPool (146k-271k fps) + chimera-run + Mesen 2.1.1 / ccleste"]
  Pool -->|"10/10 cold runs from frame 0"| Proof["Verified .fm2 + Markdown/PNG Report + JSON"]
```

- **Adapters (`retrotas/adapters/`)**: In-process C ABI [`quickernes_native.py`](retrotas/adapters/quickernes_native.py) (`251k–271k emu-fps`), Chimera FIFO `ChimeraPipeClient` + persistent LRU `ChimeraWorkerPool`, FCEUX `.fm2` converter (`fm2.py`), and direct `ctypes` host for Celeste Classic (`ccleste_adapter.py`).
- **Static & Memory Analysis (`retrotas/analysis/`)**: All-bank 6502 disassembler (`disasm6502.py`), `$4016`/DPCM/`JMP ($xxFF)`/ZP-wrap/subpixel/lag-pause scanners (`static_flaws.py`), multi-frame Concolic Z3 v2.5 (`concolic_z3.py`), persistent `.retrotas/memory/<sha16>/` `GameMemory` (`game_memory.py`), two-phase `CIRAM`-synced RAM/WRAM/OAM/room mapper & adaptive menu bypass (`ram_tracker.py`), and `CIRAM`/OAM `Seam Frontier` (`seam_frontier.py`).
- **Search & Control (`retrotas/fuzz/`)**: `Go-Explore` Cell Archive (`go_explore.py`) with MetroHash128 L1/L2 dedup & HUD-masked `CIRAM` cell state, beam-search navigators (`navigator.py`), AST-sandboxed closed-loop `run_nes_controller` + segmented `AutoResearch` (`autopilot.py`), parallel fuzzer (`fuzzer.py`), and exploit mutators (`mutators.py`, `amplifier.py`).
- **Oracles, Cross-Check & Reports (`retrotas/probes/`, `retrotas/verify/`)**: HUD-masked `CIRAM` & `noisy_base_axes` guards (`detectors.py`), `detect_level_clear`, WR window & strict `< $8000` ACE oracles (`oracles.py`), `10/10` cold replay verifier (`verifier.py`), live headless `Mesen 2.1.1` parity & DPCM `$4016` verifier (`mesen_cross_check.py`), and stdlib PNG/Markdown speedrunner reports (`report.py`).

Details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## How It Works

1. **Intro Bypass & RAM Mapping (Zero Prior Symbols):** `auto_reach_gameplay_with_status` detects `CIRAM`/`PALRAM` screen transitions (up to `1500f`) to clear menus/intros, then `auto_discover_nes_ram` locates controller mirrors, 8/16-bit player `X/Y`, OAM sprite slots, and room IDs.
2. **Static Scan & Seam Frontier:** `disassemble_all_banks` + `scan_nes_static_flaws` map PRG banks, extract `RTS` pointer tables, and trace `$4016` inputs to indirect jumps or unclamped math; `find_nes_seam_targets` locates screen corners, tile seams, and object overlaps.
3. **Closed-Loop `AutoPILOT` & Fuzzing:** Either an agent-written Python script (`run_nes_controller`) drives gameplay while waking on `scene_change` / `stagnation` / `reset` / `goal`, or `hunt_autonomous_nes` / `ChimeraFuzzer` mutates inputs over `ChimeraWorkerPool`.
4. **Segmented `AutoResearch` & Timing Windows:** `run_autoresearch_segments` splits routes by room, mutates segments, keeps only verified frame saves (`min_timesave`, `min_rta_width`), caches failed tags in `RomAutoresearchCache`, and exports `.fm2`.
5. **Cold Proof (`10/10`):** Every candidate is re-run from frame `0` across `10` fresh processes (`verify_chimera_cold` / `verify_celeste_cold`) with zero savestates and hardware-legal SOCD sanitization.

---

## Test & Benchmark Results

### Test Suite & Verification Gates (`v0.9.0`)

| Check | Scope | Result |
|---|---|---|
| `mypy --strict retrotas timing_sweep.py benchmarks tests` | All `81` Python source, benchmark, and test files | **Pass (`0` errors)** |
| `python3 -W error::ResourceWarning -m unittest discover -s tests -v` | Full local suite (unit, 6502, `Concolic Z3 v2.5` 6f+, `libquickerNES`, `CIRAM`-gated `Go-Explore`, 2-phase `room_addrs`, `LevelClear`, live `Mesen 2.1.1` DPCM, 34-tool MCP, PNG reports & OSS portability) | **`123/123` passed (0 ResourceWarning)** |
| `bash demo/check.sh` | Synthetic `timing-race.nes` sweep + `--first-byte` marker checks | **Pass** |

### Benchmarks ([`docs/BENCHMARKS.md`](docs/BENCHMARKS.md))

| Benchmark | Measured Result | Cold Proof | Report |
|---|---|---|---|
| **Phase 4F Known Glitch & Live Scoreboard (`v0.9.0`)** | **`8/8` (`100%`)** NES archetypes (`8/8` `cold_verified=True`, incl. live **`Mesen 2.1.1` DPCM `$4016` `corrupted_reads=2` vs `libquickerNES=0`** + 3-way `clip-bounds` parity), **`8/8` (`100%`)** Celeste skips, **`4/4`** closed-loop homebrew campaigns (`0/0/0/1` anomalies vs `3/2/2/12`, `3/4` Mesen2 parity, *Böbl* `+12f`, *SBP* `+14f @ f443`, *Miedow* `+151f @ f1218`, *Nova* `10/10` @ `110.4k–184.1k fps`) | **`10/10`** (`socd=False`) | [`KNOWN_GLITCH_REPORT.md`](results/v9-known-glitches/KNOWN_GLITCH_REPORT.md) |
| **Blind 9-ROM NES Suite (`v0.9.0`)** | **`9/9` completed in gameplay (`intro_fallback=false`), `0` crashes, `0/9` false positives** (`15.59s–47.39s` per game, clean `$0700` OAM separation on *Indivisible*) | All cold | [`cross_game_summary.json`](results/blind-9rom-v4f/cross_game_summary.json) |
| **Phase 4D Deep Live Hunts (`v0.7.0`)** | **`2,400f` AutoPILOT** + **`120`-wave Go-Explore** (`146k–184k emu-fps`), Concolic Z3 v2 cold flips (*Nova* `0x9070`, *SBP* `0xC40D`), `0` DPCM FP | **`10/10`** (`socd=False`) | [`DEEP_HUNT_REPORT.md`](results/v7-deep-hunt/DEEP_HUNT_REPORT.md) |
| **In-Process `libquickerNES.dylib`** | **`251,799 emu-fps`** (`8w`) / **`271,092 emu-fps`** (`12w`), `0` byte RAM diffs vs `chimera-run` | Byte parity | [`tests/test_v4b_quickernes.py`](tests/test_v4b_quickernes.py) |
| **`ChimeraWorkerPool` (`48 x 24f`)** | `628.1 ms -> 58.18 ms` (**`10.8x`**); `timeline`: **`8.49x`**; `inspect(ram)`: **`5.9x`** | Parity OK | [`benchmark.json`](results/v4-stage2-pool/benchmark.json) |
| **Celeste Classic (`ccleste`, `31` levels)** | **`8/8`** key-skip rooms solved (`500m +70f`, `1300m +46f`, `1500m +40f`, `1900m +308f`, `3000m +34f`) + `182k+ fps` sweep | **`10/10`** | [`v3_hunt_report.json`](results/v3-discovery-hunt/v3_hunt_report.json) |
| **Synthetic Exploits & Concolic Z3** | `wrong-warp` **`+53f`**, `clip-bounds` **`+21f`** + Z3 concolic wall clip, `slot-dispatch` -> **`full_ace`** | **`10/10`** | [`v2_audit_report.json`](results/v2-code-first-audit/v2_audit_report.json) |

---

## Current Code Status

### Working Solidly (`v0.9.0`)
- **Zero-Anomaly Long-Horizon `Go-Explore` & 2-Phase `room_addrs` (`P0–P1`):** HUD-masked `CIRAM` signatures & diffs (`hud_masked_ciram_sig`/`diff`), per-cell `ciram_bytes`, volatile baseline axis checks (`noisy_base_axes`), `$0200..$0700` OAM shadow exclusion (`_is_oam_shadow_page`), and `AutoPILOT` `±3f` BSS/WRAM room refinement (`capture_timeline_and_ciram_transitions`, `refine_ram_map_from_timeline`) drop long-horizon homebrew anomalies from `3/2/2/12` down to **`0/0/0/1`** while recovering room IDs on *Böbl*, *Alter Ego*, *SBP*, *Miedow*, and *Indivisible* and keeping **`9/9` blind NES ROMs at `0/9` FPs**.
- **Stage-Clear Oracle & Multi-Frame `Concolic Z3 v2.5` (`P2–P3`):** `detect_level_clear` detects level completion (*SBP* `f443`, *Miedow* `f1218`), strictly separates `autopilot_loop_trim_frames` vs `level_route_timesave_frames` (`--baseline-fm2`), and unrolls active 6502 main-loop traces across `K=4..12` frames (`unroll_schedule`), solving 6+ frame momentum/subpixel clips `10/10` cold and boosting live campaign branch flips (*Böbl* `2`, *SBP* `2`, *Nova* `2`).
- **Live `Mesen 2.1.1` Parity & `34` MCP Tools + Visual Reports (`P4–P5`):** `scripts/setup_mesen2.sh` configures headless `Mesen 2.1.1` (`--testRunner`), proving 3-way determinism on `clip-bounds.nes`, live `$4016` DPCM glitch reproduction (`corrupted_reads=2`, `mismatch_pad=0x03`), **`8/8 (100%)`** NES archetypes (`8/8` `cold_verified=True`), **`8/8`** Celeste skips, **`34`** MCP tools (`run_campaign_nes`, `verify_with_mesen2`), and `--report-dir` Markdown + PNG (`before`/`trigger`/`after`) speedrunner reports.

### Next Up: Targeted NES/OSS Improvements & Phase 5 (`v1.0.0`)
- **OSS Portability & Vertical Polish (`v0.9.x`):** Test outputs already highlight crisp engineering growth areas: running compiled `libquickerNES.so` in Linux CI (where clean-clone CI skips external-binary tests), aligning `Mesen2` power-on RAM fill (`0xFF` vs `AllZeros`) and cycle-accurate frame drift (*Miedow* `97.56%`), discovering `room_addrs` earlier in short 3-wave blind runs, and exporting emulator `.wch`/Lua HUD watch overlays for speedrunners.
- **`ConsoleProfile` & `libretro` Multi-Console Support (`v1.0.0`, Starts on Explicit Authorization):** Generalize memory snapshot diffs, controller abstractions, and `capstone` disassembly beyond NES (`2 KB`) to **SNES (`65C816`, `128 KB` WRAM)**, **Game Boy / GBC (`LR35902`)**, **GBA (`ARM7TDMI`)**, and **Sega Genesis (`M68K`)**.

---

## Roadmap

- [x] **`v0.4.1` — Phase 4A (`0` False Positives):** Closed *GunTneR*, *Owlia*, *Alter Ego*, and *Super Bat Puncher Demo* edge cases (`9/9` gameplay, `0` FP).
- [x] **`v0.5.0` — Phase 4B (`>250k fps` Native Core & `Go-Explore` E2E):** In-process C ABI `libquickerNES.dylib`, `GoExploreArchive`, `GameMemory`, and `4/4` real ROM E2E `.fm2` runs verified `10/10` cold.
- [x] **`v0.6.0` — Phase 4C (Exploit Detectors & Concolic Z3 Bridge):** `JMP ($xxFF)`/ZP wrap/DPCM/subpixel/lag-pause scanners, legal mutators, and live `solve_concolic_inputs` Z3 synthesis (`67/67` unit tests pass).
- [x] **`v0.7.0` — Phase 4D (Persistent Native Pool, Concolic Z3 v2, Warm-Start Go-Explore & `0/9` FP Deep Suite):** Fixed all `v0.6.0` audit bottlenecks (`94/94` tests pass, `69` `mypy --strict` files, `0/9` blind FPs, `146k–184k emu-fps` full-loop live hunts).
- [x] **`v0.8.0` — Phase 4E (Closed-Loop Discovery->`AutoResearch`, Waypoints, `Mesen2` Hook & Known Glitch Scoreboard):** Unified `run_phase4e_campaign` (`--phase4e`), modular `WaypointSegment` optimization, `target_pcs` Concolic Z3 v2, `verify_nes_with_mesen2`, **`8/8` NES archetypes**, **`8/8` Celeste skips**, `4/4` closed-loop homebrew `10/10` cold, `99/99` tests & `72` `mypy --strict` files.
- [x] **`v0.9.0` — Phase 4F (`P0–P5`, Vertical Core Perfected & OSS Ready):** `CIRAM`-gated `Go-Explore` (`0` false anomalies across `4/4` homebrew & `0/9` blind FPs), post-`AutoPILOT` `room_addrs` & extended OAM shadow filter, `LevelClear` oracle + `--baseline-fm2`, multi-frame `Concolic Z3 v2.5` (`K=4..12`), live `Mesen 2.1.1` 3-way parity + DPCM `$4016` proof (`8/8` NES `cold_verified=True`), **`34`** MCP tools + visual PNG reports, plus `retrotas doctor`, pure-static `scan`/`disasm` fallback, and portable Linux/wheel path resolution (`123/123` tests, `81` `mypy --strict` files).
- [ ] **`v1.0.0` — Multi-Console Architecture:** Generalize `ConsoleProfile` + `libretro` / Chimera cores for **SNES (65C816)**, **GB/GBC (LR35902)**, **GBA (ARM7TDMI)**, and **Genesis (M68K)**.

Full roadmap & engineering handoff: [`docs/ROADMAP.md`](docs/ROADMAP.md) · [`docs/HANDOFF.md`](docs/HANDOFF.md).

---

## Quickstart

### 1. Install

```bash
git clone https://github.com/zevatov/RetroTAS.git
cd RetroTAS
pip install -e .                  # or non-editable: pip install .
pip install -e ".[analysis,dev]"  # optional: z3-solver, r2pipe, capstone, mypy
retrotas doctor                   # verify dependencies, binaries, and next steps
```

Pure static 6502 disassembly & flaw scanning (`retrotas disasm`, `retrotas scan`) works immediately out of the box without native binaries; set `RETROTAS_HOME` if running wheel installs outside your repo checkout (and optionally `RETROTAS_RUNNER`, `RETROTAS_CORE`, `RETROTAS_QUICKERNES_LIB`, `RETROTAS_MESEN_BIN`, `RETROTAS_MCP_ALLOWED_ROOTS`).

### 2. Stage Chimera Runner, Optional Native Core & Headless Mesen2 *(required for live NES execution)*

```bash
./scripts/setup_chimera.sh         # Chimera headless oracle (10/10 cold verification)
./scripts/build_quickernes.sh      # Optional in-process libquickerNES (>250k emu-fps)
./scripts/setup_mesen2.sh          # Optional cycle-accurate Mesen 2.1.1 (--testRunner DPCM/parity)
```

### 3. Register `retrotas-mcp`

```json
{
  "mcpServers": {
    "retrotas": {
      "command": "retrotas-mcp",
      "cwd": "/path/to/RetroTAS"
    }
  }
}
```

### 4. CLI & Example Commands

```bash
# Static 6502 flaw scan + Z3 witnesses
retrotas scan --game results/timing-race/timing-race.nes --oracle all --z3

# Closed-loop AutoPILOT controller example -> .fm2 export
python3 examples/autopilot_controller.py

# Segmented keep/discard AutoResearch WR search
retrotas hunt --game <rom.nes> --movie <baseline.txt> --autoresearch \
  --min-timesave 1 --min-rta-width 3 --export-fm2 /tmp/out_wr.fm2 --verify 10

# Movie-free autonomous flaw hunt from frame 0
retrotas hunt --game <rom.nes> --autonomous --waves 3 --verify 10

# Full Phase 4F closed-loop campaign -> .fm2 + PNG/Markdown report + optional Mesen2 parity
retrotas hunt --game <rom.nes> --phase4e --autopilot-frames 1600 --waves 80 --verify 10 \
  --baseline-fm2 <optional_baseline.fm2> --export-fm2 /tmp/out_phase4f.fm2 --report-dir /tmp/out_report

# Track B timing window sweep
retrotas scenario --config benchmarks/configs/timing_race.json --out /tmp/timing_out --overwrite
```

---

## Exposed MCP Tools (`34`)

| Group | Tools |
|---|---|
| **NES & Disassembly** | `open_nes_session`, `disassemble_6502`, `find_hazards_and_xrefs`, `step_nes_inputs`, `find_ram_variables`, `close_nes_session` |
| **Static, Concolic & Taint** | `find_code_for_ram`, `scan_static_flaws`, `solve_concolic_nes`, `scan_celeste_source_flaws` |
| **Memory & Seams** | `inspect_nes_oam_and_ram`, `inspect_celeste_map`, `step_celeste_inputs`, `find_seam_targets` |
| **`AutoPILOT`, `Go-Explore` & Campaign** | `run_nes_controller`, `run_go_explore`, `run_campaign_nes`, `reach_nes_target`, `reach_celeste_target` |
| **Hunt, Oracles & Proof** | `hunt_flaw`, `evaluate_wr_candidate`, `evaluate_ace_candidate`, `register_and_calibrate_probe`, `fuzz_from_checkpoint`, `inspect_hit`, `amplify_finding`, `get_finding_graph`, `verify_cold_replay`, `verify_with_mesen2` |
| **Celeste & Track B** | `open_celeste_session`, `fuzz_celeste`, `verify_celeste_cold_replay`, `scan_celeste_levels`, `run_timing_sweep_scenario` |

---

## License

- Source code, patches, tests, and synthetic ROM generators: **MIT License** ([`LICENSE`](LICENSE), [`NOTICE.md`](NOTICE.md)).
- Chimera notices: [`licenses/Chimera-LICENSE.txt`](licenses/Chimera-LICENSE.txt), [`licenses/Chimera-NOTICE.txt`](licenses/Chimera-NOTICE.txt).
- Author: [Stanislav Zevatov](https://github.com/zevatov) • [t.me/vostr_dev](https://t.me/vostr_dev)
