<div align="center">

🌐 **English** · [Русский](README.ru.md) · [中文](README.zh-CN.md)

# RetroTAS (`retrotas-mcp`)

**Local MCP server and Python CLI for 6502 static-to-TAS research, automated glitch hunting, closed-loop `.fm2` control, and frame-timing analysis.**

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org)
[![Strict Mypy](https://img.shields.io/badge/mypy---strict-0EA5E9?style=for-the-badge)](pyproject.toml)
[![MCP Server](https://img.shields.io/badge/MCP-30%20Stdio%20Tools-8B5CF6?style=for-the-badge)](docs/ARCHITECTURE.md#5-complete-retrotas-mcp-tool-catalog-30-tools)
[![Verification](https://img.shields.io/badge/Cold%20Proof-10%2F10%20Frame--0-22C55E?style=for-the-badge)](#how-it-works)
[![License MIT](https://img.shields.io/badge/License-MIT-007AFF?style=for-the-badge)](LICENSE)

[ Architecture ](#architecture) • [ How It Works ](#how-it-works) • [ Test & Benchmark Results ](#test--benchmark-results) • [ Code Status ](#current-code-status) • [ Roadmap ](#roadmap) • [ Quickstart ](#quickstart)

</div>

---

**RetroTAS** is a local stdio **MCP server** (`retrotas-mcp`, 30 tools) and Python CLI for **speedrunners, TAS creators, and retro game reverse-engineers**.

Instead of manually hunting memory addresses or brute-forcing millions of frames by hand, you connect your coding agent (Claude Code, Codex CLI, Antigravity) directly to a live NES / C-port emulator via MCP:

- **For Speedrunners & TAS Creators:** Automatically searches for wall clips, wrong-warps, and key skips; measures **fastest vs. most-forgiving** RTA timing windows; runs closed-loop `.fm2` `AutoPILOT` scripts and segmented `AutoResearch` frame-saving loops; proves every route with **`10/10` cold replays from frame `0`** using hardware-legal inputs (`allow_socd=False`).
- **For Game Reverse-Engineering & QA:** Without prior symbols or source code, maps player coordinates, `OAM` sprites, and room IDs; disassembles all 6502 PRG banks; traces controller inputs (`$4016`) to unclamped math or indirect jumps (`JMP (ind)`); and catches softlocks/OOB glitches in homebrew ROMs.

---

## Architecture

```mermaid
flowchart LR
  Agent["Coding Agent / CLI"] <-->|"MCP stdio (30 tools)"| Server["retrotas-mcp + Path Sandbox"]
  Server --> Static["6502 Disasm ($4010-$4013, Errata) + Taint + Concolic Z3"]
  Server --> Nav["RAM/OAM Discovery + GameMemory + Go-Explore Archive"]
  Server --> Auto["AutoPILOT (AST Sandbox) + AutoResearch (.fm2 keep/discard)"]
  Static & Nav & Auto --> Pool["libquickerNES C ABI (251k–271k fps) + chimera-run / ccleste"]
  Pool -->|"10/10 cold runs from frame 0"| Proof["Verified .fm2 + .chimeraProject + JSON"]
```

- **Adapters (`retrotas/adapters/`)**: In-process C ABI [`quickernes_native.py`](retrotas/adapters/quickernes_native.py) (`251k–271k emu-fps`), Chimera FIFO `ChimeraPipeClient` + persistent LRU `ChimeraWorkerPool`, FCEUX `.fm2` converter (`fm2.py`), and direct `ctypes` host for Celeste Classic (`ccleste_adapter.py`).
- **Static & Memory Analysis (`retrotas/analysis/`)**: All-bank 6502 disassembler (`disasm6502.py`), `$4016`/DPCM/`JMP ($xxFF)`/ZP-wrap/subpixel/lag-pause scanners (`static_flaws.py`), Concolic Z3 input bridge (`concolic_z3.py`), persistent `.retrotas/memory/<sha16>/` `GameMemory` (`game_memory.py`), auto-RAM/WRAM/OAM mapper & adaptive menu bypass (`ram_tracker.py`), and `CIRAM`/OAM `Seam Frontier` (`seam_frontier.py`).
- **Search & Control (`retrotas/fuzz/`)**: `Go-Explore` Cell Archive (`go_explore.py`) with MetroHash128 L1/L2 dedup, beam-search navigators (`navigator.py`), AST-sandboxed closed-loop `run_nes_controller` + segmented `AutoResearch` (`autopilot.py`), parallel fuzzer (`fuzzer.py`), and exploit mutators (`mutators.py`, `amplifier.py`).
- **Oracles & Verification (`retrotas/probes/`, `retrotas/verify/`)**: Clip, DPCM ghost-input, lag-frame, and subpixel-zip detectors (`detectors.py`), WR timing window & strict `< $8000` ACE oracles (`oracles.py`), and zero-savestate `10/10` cold replay verifier (`verifier.py`).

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

### Test Suite & Verification Gates (`v0.6.0`)

| Check | Scope | Result |
|---|---|---|
| `mypy --strict retrotas timing_sweep.py benchmarks tests` | All `63` Python source, benchmark, and test files | **Pass (`0` errors)** |
| `python3 -m unittest discover -s tests -v` | Full local suite (unit, 6502, Z3 concolic, `libquickerNES`, `Go-Explore`, MCP, NES/Celeste) | **`67/67` passed (`70.16s`)** |
| `bash demo/check.sh` | Synthetic `timing-race.nes` sweep + `--first-byte` marker checks | **Pass** |

### Benchmarks ([`docs/BENCHMARKS.md`](docs/BENCHMARKS.md))

| Benchmark | Measured Result | Cold Proof | Report |
|---|---|---:|---|
| **In-Process `libquickerNES.dylib`** | **`251,799 emu-fps`** (`8w`) / **`271,092 emu-fps`** (`12w`), `0` byte RAM diffs vs `chimera-run` | Byte parity | [`tests/test_v4b_quickernes.py`](tests/test_v4b_quickernes.py) |
| **E2E `AutoPILOT -> Go-Explore -> AutoResearch`** | **`4/4` real ROMs** (*Böbl* `+11f` AR / `44f` GE, *SBP* `+2f`/`48f`, *Miedow* `+18f`/`28f`, *Nova* `+12f`/`24f`) | **`10/10`** (`socd=False`) | [`e2e_summary.json`](results/v5-autopilot/e2e_summary.json) |
| **Blind 9-ROM NES Suite (`v4.1`)** | **`9/9` completed in gameplay (`intro_fallback=false`), `0` crashes, `0/9` false positives** | All cold | [`cross_game_summary.json`](results/v4-blind-cross-test/cross_game_summary.json) |
| **`ChimeraWorkerPool` (`48 x 24f`)** | `628.1 ms -> 58.18 ms` (**`10.8x`**); `timeline`: **`8.49x`**; `inspect(ram)`: **`5.9x`** | Parity OK | [`benchmark.json`](results/v4-stage2-pool/benchmark.json) |
| **Celeste Classic (`ccleste`, `31` levels)** | **`8/8`** key-skip rooms solved (`500m +70f`, `1300m +46f`, `1500m +40f`, `1900m +308f`, `3000m +34f`) + `182k+ fps` sweep | **`10/10`** | [`v3_hunt_report.json`](results/v3-discovery-hunt/v3_hunt_report.json) |
| **Synthetic Exploits & Concolic Z3** | `wrong-warp` **`+53f`**, `clip-bounds` **`+21f`** + Z3 concolic wall clip, `slot-dispatch` -> **`full_ace`** | **`10/10`** | [`v2_audit_report.json`](results/v2-code-first-audit/v2_audit_report.json) |

---

## Current Code Status

### Working Solidly (`v0.6.0`)
- **Zero False Positives & Menu Clearing (`v0.4.1`):** All `9/9` blind NES homebrew titles enter gameplay cleanly (`intro_fallback=false`) with `0` crashes and `0` false positives across `GunTneR`, `Owlia`, `Alter Ego`, `Super Bat Puncher Demo`, `Böbl`, `Nova`, `Miedow`, `Indivisible`, and `Sgt. Helmet`.
- **Native `>250k fps` C Core & `Go-Explore` (`v0.5.0`):** Standalone C ABI `libquickerNES.dylib` (`scripts/build_quickernes.sh`) delivers `251k–271k emu-fps`, `MetroHash128` L1/L2 dedup, persistent `.retrotas/memory/<sha16>/` `GameMemory`, and verified E2E `.fm2` generation with `chimera-run` `10/10` cold proof.
- **Exploit Detectors & Concolic Z3 Bridge (`v0.6.0`):** Static/dynamic DPCM `$4016`, `JMP ($xxFF)` / ZP wrap, subpixel zipping, lag-pause buffering, and live RAM -> forward-DAG 6502 Z3 synthesis (`solve_concolic_inputs`) verified `10/10` cold.

### Next Up
- **Extended Homebrew `AutoResearch` Campaigns:** Scale long multi-room `Go-Explore` + Concolic Z3 runs across remaining blind-suite titles.
- **2 KB NES RAM -> Multi-Console (`v1.0.0`):** Generalize `ConsoleProfile` for **SNES (`128 KB` WRAM)**, **GB/GBC**, **GBA**, and **Genesis**.

---

## Roadmap

- [x] **`v0.4.1` — Phase 4A (`0` False Positives):** Closed *GunTneR*, *Owlia*, *Alter Ego*, and *Super Bat Puncher Demo* edge cases (`9/9` gameplay, `0` FP).
- [x] **`v0.5.0` — Phase 4B (`>250k fps` Native Core & `Go-Explore` E2E):** In-process C ABI `libquickerNES.dylib`, `GoExploreArchive`, `GameMemory`, and `4/4` real ROM E2E `.fm2` runs verified `10/10` cold.
- [x] **`v0.6.0` — Phase 4C (Exploit Detectors & Concolic Z3 Bridge):** `JMP ($xxFF)`/ZP wrap/DPCM/subpixel/lag-pause scanners, legal mutators, and live `solve_concolic_inputs` Z3 synthesis (`67/67` unit tests pass).
- [ ] **`v1.0.0` — Multi-Console Architecture:** Generalize `ConsoleProfile` + `libretro` / Chimera cores for **SNES (65816)**, **GB/GBC (LR35902)**, **GBA (ARM7TDMI)**, and **Genesis (M68K)**.

Full roadmap & engineering handoff: [`docs/ROADMAP.md`](docs/ROADMAP.md) · [`docs/HANDOFF.md`](docs/HANDOFF.md).

---

## Quickstart

### 1. Install

```bash
git clone https://github.com/zevatov/RetroTAS.git
cd RetroTAS
pip install -e .
pip install -e ".[analysis,dev]"   # optional: z3-solver, r2pipe, capstone, mypy
```

### 2. Stage Chimera Runner *(required for live NES execution)*

```bash
./scripts/setup_chimera.sh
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

# Track B timing window sweep
retrotas scenario --config benchmarks/configs/timing_race.json --out /tmp/timing_out --overwrite
```

---

## Exposed MCP Tools (`30`)

| Group | Tools |
|---|---|
| **NES & Disassembly** | `open_nes_session`, `disassemble_6502`, `find_hazards_and_xrefs`, `step_nes_inputs`, `find_ram_variables`, `close_nes_session` |
| **Static & Taint** | `find_code_for_ram`, `scan_static_flaws`, `scan_celeste_source_flaws` |
| **Memory & Seams** | `inspect_nes_oam_and_ram`, `inspect_celeste_map`, `step_celeste_inputs`, `find_seam_targets` |
| **`AutoPILOT` & Navigators** | `run_nes_controller`, `reach_nes_target`, `reach_celeste_target` |
| **Hunt, Oracles & Proof** | `hunt_flaw`, `evaluate_wr_candidate`, `evaluate_ace_candidate`, `register_and_calibrate_probe`, `fuzz_from_checkpoint`, `inspect_hit`, `amplify_finding`, `get_finding_graph`, `verify_cold_replay` |
| **Celeste & Track B** | `open_celeste_session`, `fuzz_celeste`, `verify_celeste_cold_replay`, `scan_celeste_levels`, `run_timing_sweep_scenario` |

---

## License

- Source code, patches, tests, and synthetic ROM generators: **MIT License** ([`LICENSE`](LICENSE), [`NOTICE.md`](NOTICE.md)).
- Chimera notices: [`licenses/Chimera-LICENSE.txt`](licenses/Chimera-LICENSE.txt), [`licenses/Chimera-NOTICE.txt`](licenses/Chimera-NOTICE.txt).
- Author: [Stanislav Zevatov](https://github.com/zevatov) • [t.me/vostr_dev](https://t.me/vostr_dev)
