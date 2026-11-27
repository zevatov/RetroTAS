# RetroTAS (`retrotas-mcp`) — Zero-Prior Glitch, Skip & ACE Discovery Engine

**Turn any coding LLM (Antigravity, Claude Code, Codex CLI) into an autonomous speedrun glitch hunter, ACE researcher, and frame-timing analyzer across NES ROMs and C game ports — with zero paid API keys and mandatory `10/10` cold replay proof from frame `0`.**

RetroTAS separates the **deterministic search, disassembly & verification engine** (8 KB/16 KB all-bank 6502 + jump-table + taint analysis, CIRAM/OAM Seam Frontier, incremental beam-search navigator, targeted fuzzing, WR/ACE/discovery oracles) from the **analytical brain** (your existing LLM connected over standard stdio **MCP**, or standalone Python CLI).

> **Zero-Cheats / Zero-Redistribution Guarantee:** Every finding is reproduced using **controller inputs only** (no memory pokes, no Game Genie codes, no external TAS movie leaks). Commercial/homebrew ROMs and third-party sources stay local in `.build/` or `~/Downloads/` and are excluded by `.gitignore`. Any trick reported as verified must pass `10/10` clean cold runs from frame `0`.

---

## Architecture (`v3 Zero-Prior Novel Glitch, Skip & ACE Discovery`)

```mermaid
graph LR
  subgraph LLM["AI Analyst (Antigravity / Claude / Codex — No Extra API Key)"]
    brain["Reviews taint flows, Seam Frontier targets & Tier-1..3 DiscoveryReports"]
  end

  subgraph MCP["retrotas-mcp (29 Stdio MCP Tools + Sandbox)"]
    bridge["JSON-RPC stdio server & CLI: disasm, scan, reach, hunt, fuzz, scenario, audit"]
  end

  subgraph Core["Autonomous Static-to-TAS Engine (Python)"]
    dis["8KB/16KB 6502 + Pointer Tables + Taint Graph ($4016 -> Sinks) + Z3/r2"]
    seam["Seam Frontier: NES CIRAM/OAM corners & overlaps + Celeste hazards"]
    nav["Incremental Navigator: --state-file anchors, oam_tile, 16-bit hi:lo, 8/8 Celeste BFS"]
    hunt["hunt_flaw + Taint-Directed Amplifier + unexpected_progress_probe + DiscoveryReport"]
    tim["Track B Timing Sweep (fastest vs most_forgiving window separation)"]
  end

  subgraph Backends["Execution Backends"]
    nes["NES: chimera-run + quickerNES (--mcp-serve changes FIFO)"]
    cel["C Port: Direct ctypes over Celeste Classic (demo/celeste_host.c, 182k+ fps)"]
  end

  LLM <-->|"MCP stdio"| MCP
  MCP --> Core
  Core --> Backends
  Core -->|"Cold replay proof from frame 0 (10/10)"| Proof["Verified .txt + .chimeraProject + JSON"]
```

---

## Live Audit Results (`v1` + `v2` + `v3`)

### Autonomous `v3` Discovery Hunt ([`v3_hunt_report.json`](results/v3-discovery-hunt/v3_hunt_report.json))

| Target | `v3` Pipeline Coverage | Confirmed Result (`10/10` Cold Verified) |
|---|---|---|
| **Celeste Classic** (`ccleste`, **`8/8`** key-skip rooms) | `Seam Frontier` + `5f/4f` fallback BFS + per-tile diversity + honest `KEY -> exit` baseline | **`8/8`** rooms solved (`500m` **`+70f`**, `1300m` **`+46f`**, `1500m` **`+40f`**, `1900m` `55f`, `2500m` `310f`, `2600m` `150f`, `2800m` **`+5f`**, `3000m` **`+34f`**) — all **`10/10`** |
| **Nova the Squirrel v1.0.6a** *(16 banks, MMC1)* | `6` RTS pointer tables, `30+` taint flows, `16-bit hi:lo` (`$0026:$0025`) seam nav, `hunt_flaw` | **`2` `TIER-2 NEW_TECH_OR_CLIP`** (`$8844` `+301` PRG PCs, `$926E` `+196` PRG PCs), **`10/10`** |
| **Super Bat Puncher Demo** *(8 banks, MMC1)* | `14` RTS pointer tables, `30+` taint flows, `Seam Frontier` nav (`$004B:$002B`), `hunt_flaw` | **`3` `TIER-2 NEW_TECH_OR_CLIP`** (`$86DE` `+826/+754` PCs, `$8167` `+945` PCs), **`10/10`** |
| **Böbl 1.1** *(4 banks, UxROM)* | `2` pointer tables, `30+` taint flows, `gate_flag_bypass` hunt (`$D24C`, `$EDEB`) | **`2` `TIER-2 NEW_TECH_OR_CLIP`** (`subpixel_wiggle` / `oob_index_push`, `+99` PCs), **`10/10`** |

### Machine-Code-First `v2` Audit ([`v2_audit_report.json`](results/v2-code-first-audit/v2_audit_report.json))

| Target | Static Analysis / Navigation | Oracle Result (`10/10` Cold Verified) |
|---|---|---|
| **`wrong-warp.nes`** *(synthetic)* | `SBC #$02 -> BMI` flagged by `scan_static_flaws` + Z3 witness (`M_0010=130`) -> `reach_nes_target` (`10f`) | **`+53f` Net Timesave** (`63f -> 10f`), **`11f` RTA window** (`[-2, +8]`), **`10/10`** |
| **`clip-bounds.nes`** *(synthetic)* | `ADC #$05 -> STA $0011` flagged + Z3 witness (`M_0011=251`) -> `reach_nes_target` (`24f`) | **`+21f` Net Timesave** (`45f -> 24f`), **`8f` RTA window** (`[-3, +4]`), **`10/10`** |
| **`slot-dispatch.nes`** *(synthetic)* | `JMP ($0025)` flagged as `unbounded_indirect_jmp` -> `amplify_finding` (`chain_depth=4`) | **`full_ace`** (`PC=$0027..$002B`, `RAM[$40]=0xA5`), **`10/10`** |
| **Celeste Classic** (`ccleste`, `4/8` key-skip rooms) | `celeste.c` scanner (`PLATFORM_update`, `spikes_at`, `solid_at`) + 16×16 BFS navigator (`forbid_key=True`) | Solved `1300m`, `1500m`, `1900m` (**`+3f` Net Timesave**, `2f` RTA), `2500m` — all **`10/10`** |
| **Nova the Squirrel v1.0.6a** *(16 banks, MMC1)* | `31,119` insns (`13,828` CFG) scanned in `1.452s` (`+2.2x` vs `r2pipe` on 2 banks), `100%` ZP match with `memory.s`, Z3 witnesses | `80` static flaws (`6` signed branch, `34` unclamped math, `3` `JMP (ind)`), `12` visible OAM sprites, **`10/10`** |
| **Super Bat Puncher Demo** *(8 banks, MMC1)* | `17,694` insns (`7,196` CFG), `80` static flaws (`JMP ($0076)`), `10` OAM sprites, doorway `+438` PRG PCs | `memory_corruption_primitive` + doorway transition, **`10/10`** |
| **Böbl 1.1** *(4 banks, UxROM)* | `4,260` insns across 4 banks, `11` OAM sprites, `$0053` xrefs | `memory_corruption_primitive` (`$0053: 0->252`), **`10/10`** |

### Blind Multi-Game & Track B Summary

| Game / Suite | Finding | Verification |
|---|---|---|
| **Celeste Classic** (`31` levels blind sweep @ `182k+ fps`) | `coyote_air_jump` (`31/31`), `wallboost_gain` (`31/31`), `hyper_or_super_jump` (`31/31`), `oob_escape` (`28/31`), `spike_overlap_without_death` (`21/31`) | **`10/10`** cold |
| **Böbl 1.1** (`bobl_pipe.json`, 2-stage visual crop) | `fastest = -3f` (`2047`, saves `2f`); `most_forgiving = -6f` (**`6f` window `[-8, -3]`** @ `2048`) | **`10/10`** cold |
| **`timing_race.json`** (`RAM:16:1`) | `fastest = -2f -> 48` (width `1`); `most_forgiving = +2f -> 57` (width `3` `[+1, +3]`) | **`10/10`** cold |

---

## Exposed MCP Tools (`29` Tools via `retrotas-mcp`)

| Group | Tools |
|---|---|
| **NES Exploration & RAM Reverse-Engineering** | `open_nes_session`, `step_nes_inputs` *(PNG screenshot + checkpoint branch)*, `find_ram_variables` *(differential RAM)*, `disassemble_6502` *(all-bank / bus)*, `find_hazards_and_xrefs`, `close_nes_session` |
| **Machine-Code-First Static & Taint Analysis (`v2-1` / `v3-2`)** | `find_code_for_ram` *(all-bank typed xrefs)*, `scan_static_flaws` *(8KB/16KB, jump tables, taint flows, noise filter, 4 zero-day detectors, Z3)*, `scan_celeste_source_flaws` |
| **Memory, OAM & Level Map Inspectors (`v2-2`)** | `inspect_nes_oam_and_ram` *(64 OAM sprites + RAM/WRAM/CIRAM)*, `inspect_celeste_map` *(rich 16×16 tilemap + `objects[]`)*, `step_celeste_inputs` |
| **Beam-Search Navigators & Seam Frontier (`v2-3` / `v3-1` / `v3-3`)** | `reach_nes_target` *(incremental `--state-file`, `oam_tile`, 16-bit `hi:lo`, `target_pc`)*, `reach_celeste_target` *(8/8 key-skip BFS + `5f/4f` fallback)*, `find_seam_targets` |
| **Autonomous `v3` Hunter & Oracles (`v2-4` / `v3-3` / `v3-4`)** | `hunt_flaw` *(closed-loop static + seam -> nav -> targeted fuzz -> taint amplify -> `DiscoveryReport`)*, `evaluate_wr_candidate`, `evaluate_ace_candidate` |
| **Fuzzing, Probes & Verification (`v1`)** | `register_and_calibrate_probe`, `fuzz_from_checkpoint`, `inspect_hit`, `amplify_finding`, `get_finding_graph`, `verify_cold_replay` |
| **Celeste Fuzzing & Sweep** | `open_celeste_session`, `fuzz_celeste`, `verify_celeste_cold_replay`, `scan_celeste_levels` |
| **Track B Timing Optimization** | `run_timing_sweep_scenario` |

---

## Quickstart & Installation

### Prerequisites
- Python `3.12+`
- Local `chimera-run` + `quickernes-aarch64.chimeraCore` in `.build/local/` (for NES execution)
- Optional: `ccleste` source in `.build/ccleste-src/` (auto-compiled to `.build/celeste/game.dylib` via `demo/celeste_host.c`)

### Install

```bash
# Core package (zero external solver dependencies; installs `retrotas` and `retrotas-mcp`)
pip install -e .

# Optional symbolic witness & cross-check extras (z3-solver, r2pipe, capstone)
pip install -e ".[analysis]"
```

### Register `retrotas-mcp` in Antigravity / Claude Code / Codex CLI

```json
{
  "mcpServers": {
    "retrotas": {
      "command": "retrotas-mcp",
      "cwd": "/path/to/retrotas"
    }
  }
}
```

### CLI Examples

```bash
# Scan all 6502 PRG banks for WR & ACE static flaws (with optional Z3 witnesses)
retrotas scan --game results/timing-race/timing-race.nes --oracle all --z3

# Find all-bank code references touching RAM $0010
retrotas scan --game results/timing-race/timing-race.nes --ram-addr 0x0010

# Summarize all PRG banks or disassemble active bank
retrotas disasm --game results/timing-race/timing-race.nes --all-banks

# Beam-search navigator on Celeste Classic (solve 1300m without touching the key)
retrotas reach --celeste --level 12 --goal-kind next_room --forbid-key --max-frames 220 --verify 3

# Parallel savestate fuzzing + amplification + 10/10 cold replay proof on any NES checkpoint
retrotas fuzz --game <rom.nes> --movie <movie.txt> --checkpoint 15 --horizon 20 --trials 200 --out /tmp/fuzz_out

# Autonomous v3 closed-loop flaw hunt on any NES ROM
retrotas hunt --game results/timing-race/timing-race.nes --top-k 2 --trials 40 --verify 10

# Run Track B multi-stage timing scenario (Böbl 1.1 transparent pipe)
retrotas scenario --config benchmarks/configs/bobl_pipe.json --out results/bobl-pipe --overwrite

# Run Track A / v2 / v3 benchmark audit suites
retrotas audit --suite v3

# Start stdio MCP server
retrotas mcp
```

### Verification Gate

```bash
mypy --strict retrotas timing_sweep.py benchmarks tests
python3 -m unittest discover -s tests -v
bash demo/check.sh
```
