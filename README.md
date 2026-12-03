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
  Server --> Static["6502 Disasm (8/16KB) + Taint ($4016 -> Sinks) + Z3"]
  Server --> Nav["RAM/OAM Discovery + Seam Frontier + Beam Search"]
  Server --> Auto["AutoPILOT (AST Sandbox) + AutoResearch (.fm2 keep/discard)"]
  Static & Nav & Auto --> Pool["ChimeraWorkerPool (LRU, 10.8x) / ccleste (182k+ fps)"]
  Pool -->|"10/10 cold runs from frame 0"| Proof["Verified .fm2 + .chimeraProject + JSON"]
```

- **Adapters (`retrotas/adapters/`)**: Native FIFO `ChimeraPipeClient` + persistent LRU `ChimeraWorkerPool`, FCEUX `.fm2` converter (`fm2.py`), and direct `ctypes` host for Celeste Classic (`ccleste_adapter.py`).
- **Static & Memory Analysis (`retrotas/analysis/`)**: All-bank 6502 recursive-descent disassembler (`disasm6502.py`), `$4016` input taint & Z3/`r2pipe` witnesses (`static_flaws.py`), auto-RAM/WRAM/OAM mapper & intro bypass (`ram_tracker.py`), and `CIRAM`/OAM `Seam Frontier` (`seam_frontier.py`).
- **Search & Control (`retrotas/fuzz/`)**: Beam-search navigators (`navigator.py`), AST-sandboxed closed-loop controller `run_nes_controller` + segmented `keep/discard` `AutoResearch` (`autopilot.py`), parallel savestate fuzzer (`fuzzer.py`), and taint-directed `amplifier.py`.
- **Oracles & Verification (`retrotas/probes/`, `retrotas/verify/`)**: Glitch detectors (`detectors.py`), WR timing window & strict ACE oracles (`oracles.py`), and zero-savestate `10/10` cold replay verifier (`verifier.py`).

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

### Test Suite & Verification Gates (`v0.4.0`)

| Check | Scope | Result |
|---|---|---|
| `mypy --strict retrotas timing_sweep.py benchmarks tests` | All `55` Python source, benchmark, and test files | **Pass (`0` errors)** |
| `python3 -m unittest discover -s tests -v` | Full local suite (unit, 6502, AST, `.fm2`, MCP, live NES/Celeste) | **`54/54` passed (`125.2s`)** |
| CI check without local Chimera binaries | Pure-Python + MCP + mock tests | **`35` passed, `19` skipped, `0` failed** |
| `bash demo/check.sh` | Synthetic `timing-race.nes` sweep + `--first-byte` marker checks | **Pass** |

### Benchmarks ([`docs/BENCHMARKS.md`](docs/BENCHMARKS.md))

| Benchmark | Measured Result | Cold Proof | Report |
|---|---|---:|---|
| **`ChimeraWorkerPool` (`48 x 24f`)** | `628.1 ms -> 58.18 ms` (**`10.8x`**); `timeline`: **`8.49x`**; `inspect(ram)`: **`5.9x`** | Parity OK | [`benchmark.json`](results/v4-stage2-pool/benchmark.json) |
| **Blind 9-ROM NES Suite (`v3.3 -> v4.0`)** | **`9/9` completed (`0` crashes vs `2` in v3.3)**; **`2.1x–4.3x`** faster; `6/9` at `0` FP; clears `1368f` (*Owlia*) & `1008f` (*Indivisible*) | All cold | [`cross_game_summary.json`](results/v4-blind-cross-test/cross_game_summary.json) |
| **Celeste Classic (`ccleste`, `31` levels)** | **`8/8`** key-skip rooms solved (`500m +70f`, `1300m +46f`, `1500m +40f`, `1900m +308f`, `3000m +34f`) + `182k+ fps` sweep | **`10/10`** | [`v3_hunt_report.json`](results/v3-discovery-hunt/v3_hunt_report.json) |
| **Real NES Homebrew (`Nova`, `SBP`, `Böbl`)** | `16`-bank scans (`1.45s`), `TIER-2` discoveries (`+99..+945` PRG PCs), Böbl pipe **6f RTA window** (`-6f`) | **`10/10`** | [`bobl_pipe`](results/bobl-pipe/report.json) |
| **Synthetic Exploits (`wrong-warp`, `clip`, `slot-ace`)** | Signed underflow **`+53f`**, unclamped math **`+21f`**, `JMP ($0025)` -> **`full_ace`** (`PC=$0027..$002B`) | **`10/10`** | [`v2_audit_report.json`](results/v2-code-first-audit/v2_audit_report.json) |

---

## Current Code Status

### Working Solidly
- **Core Analysis & Verification:** 6502 all-bank disassembler, `$4016` taint graph, `ChimeraWorkerPool` (`10.8x`), `10/10` frame-0 cold verifier, `CelesteAdapter` (`8/8` key skips), and Track B timing window separation (`fastest` vs `most_forgiving`).
- **Blind Crash & Noise Hardening (`v4.0`):** Safe WRAM (`$6000-$7FFF`) and mirror (`>= $0800`) indexing eliminated all `IndexError` crashes across the 9-ROM suite; `Sgt. Helmet`, `Indivisible`, `Nova`, `Miedow`, `Böbl`, and `SBP` run with `0` false positives.
- **`AutoPILOT` + `AutoResearch` MVP:** Sandboxed `run_nes_controller` MCP tool, wake events, `.fm2` roundtrip with SOCD stripping, and `RomAutoresearchCache` keep/discard optimization verified on synthetic + live ROMs.

### Will Be Revisited / Improved Next
- **Remaining 3 Blind-Test Edge Cases:** *GunTneR* (`2` `TIER-3`) and *Owlia* (`5` `TIER-3`) still trigger `evaluate_ace_nes` on legitimate indirect ROM dispatchers; *Alter Ego* (`8` `TIER-2`) flags mirrored twin-swap teleports as `velocity_or_coord_jump`; *Super Bat Puncher Demo* hits `intro_fallback` on its animated start menu.
- **Waterbox Subprocess Overhead (`~155 ms` cold spawn):** `quickernes-aarch64.chimeraCore` runs Waterbox `core.wbx` via `chimera-run`. Needs a native in-process C ABI `libquickerNES` library to reach `100k+ fps` without IPC overhead.
- **2 KB NES RAM Assumption:** `Checkpoint.ram` and differential profiling assume 2 KB NES RAM; scaling to SNES (`128 KB` WRAM), GBA, or Genesis requires snapshot diffs, a `ConsoleProfile` abstraction, and `capstone` disassembly.

---

## Roadmap

- **Next (`v0.4.1` — `0` False Positives):** Eliminate remaining false `TIER-3`/`TIER-2` hits in *GunTneR*, *Owlia*, and *Alter Ego*, and pass *Super Bat Puncher Demo*'s menu transition to hit `0` FP across all 9 blind ROMs.
- **Mid-Term (`v0.5.0` — Native Speed & Full-Level `AutoPILOT`):** Build native in-process `libquickerNES` (`100k+ fps`, keeping `10/10` cold `chimera-run` as final proof) and add reusable 2D/room traversal skills to `run_nes_controller` -> `AutoResearch` for multi-level `.fm2` runs.
- **Long-Term (`v1.0.0` — Multi-Console):** Generalize `ConsoleProfile` + `libretro` / Chimera cores for **SNES (65816)**, **GB/GBC (LR35902)**, **GBA (ARM7TDMI)**, and **Genesis (M68K)**.

Full roadmap & next-session notes: [`docs/ROADMAP.md`](docs/ROADMAP.md) · [`docs/HANDOFF.md`](docs/HANDOFF.md).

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
