# RetroTAS (`retrotas-mcp`) — Machine-Code-First Emulator Connector & Automated Glitch Hunter

**Turn any coding LLM (Antigravity, Claude Code, Codex CLI) into an automated speedrun glitch hunter, ACE researcher, and frame-timing analyzer across NES ROMs and C game ports — with zero paid API keys and mandatory `10/10` cold replay proof from frame `0`.**

RetroTAS separates the **deterministic search, disassembly & verification engine** (all-bank 6502 static flaw finder, OAM/RAM/tilemap inspectors, beam-search navigator, savestate fuzzing, WR/ACE oracles) from the **analytical brain** (your existing LLM connected over standard stdio **MCP**, or standalone Python CLI).

> **Zero-Cheats / Zero-Redistribution Guarantee:** Every finding is reproduced using **controller inputs only** (no memory pokes, no Game Genie codes, no external TAS movie leaks). Commercial/homebrew ROMs and third-party sources stay local in `.build/` or `~/Downloads/` and are excluded by `.gitignore`. Any trick reported as verified must pass `10/10` clean cold runs from frame `0`.

---

## Architecture (`v2 Machine-Code-First / Static-to-TAS Bridge`)

```mermaid
graph LR
  subgraph LLM["AI Analyst (Antigravity / Claude / Codex — No Extra API Key)"]
    brain["Reviews static flaws, Z3 witnesses, OAM/CIRAM/tilemaps & WR/ACE reports"]
  end

  subgraph MCP["retrotas-mcp (27 Stdio MCP Tools + Sandbox)"]
    bridge["JSON-RPC stdio server & CLI: disasm, scan, reach, fuzz, amplify, oracles, scenario"]
  end

  subgraph Core["Deterministic Static-to-TAS Engine (Python)"]
    dis["All-Bank 6502 + C Scanner: 151 opcodes, CFG + island recovery, WR/ACE static flaws, optional Z3/r2"]
    nav["Beam-Search Navigator: NES (RAM/OAM/target_pc) & Celeste (16x16 BFS + novelty)"]
    det["RAM Tracker (u32 128B/RPC) + Layer 1 Detectors + Dual-Gate Calibrated Probes"]
    ora["Dual Oracles: WR (Net Timesave + RTA window) & ACE (full_ace / hijack / corruption)"]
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

## Live Audit Results (`v1` + `v2`)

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

## Exposed MCP Tools (`27` Tools via `retrotas-mcp`)

| Group | Tools |
|---|---|
| **NES Exploration & RAM Reverse-Engineering** | `open_nes_session`, `step_nes_inputs` *(PNG screenshot + checkpoint branch)*, `find_ram_variables` *(differential RAM)*, `disassemble_6502` *(all-bank / bus)*, `find_hazards_and_xrefs`, `close_nes_session` |
| **Machine-Code-First Static Analysis (`v2-1`)** | `find_code_for_ram` *(all-bank typed xrefs)*, `scan_static_flaws` *(WR + ACE + optional Z3 witness)*, `scan_celeste_source_flaws` |
| **Memory, OAM & Level Map Inspectors (`v2-2`)** | `inspect_nes_oam_and_ram` *(64 OAM sprites + RAM/WRAM/CIRAM)*, `inspect_celeste_map` *(rich 16×16 tilemap + `objects[]`)*, `step_celeste_inputs` |
| **Beam-Search Navigators (`v2-3`)** | `reach_nes_target` *(RAM/OAM/target_pc)*, `reach_celeste_target` *(coord/object/next_room/platform_wrap)* |
| **WR & ACE Dual Oracles (`v2-4`)** | `evaluate_wr_candidate` *(Net Timesave + RTA window)*, `evaluate_ace_candidate` *(full_ace / hijack / corruption + static cross-link)* |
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

# Run Track B multi-stage timing scenario (Böbl 1.1 transparent pipe)
retrotas scenario --config benchmarks/configs/bobl_pipe.json --out results/bobl-pipe --overwrite

# Run v2 / Track A benchmark audit suites
retrotas audit --suite v2

# Start stdio MCP server
retrotas mcp
```

### Verification Gate

```bash
mypy --strict retrotas timing_sweep.py benchmarks tests
python3 -m unittest discover -s tests -v
bash demo/check.sh
```
