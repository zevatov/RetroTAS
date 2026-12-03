# RetroTAS Benchmarks & Audit Results

All metrics below come directly from recorded benchmark outputs under [`results/`](../results/) using legal homebrew ROMs, synthetic bytecode generators ([`demo/make_fixture.py`](../demo/make_fixture.py), [`benchmarks/nes_glitch_roms.py`](../benchmarks/nes_glitch_roms.py)), and `ccleste`. No commercial ROMs or external TAS inputs are used or redistributed.

---

## 1. Stage 2 Execution Speedup: Persistent `ChimeraWorkerPool` (`v0.4.0`)

Measured via [`benchmarks/bench_chimera_pool.py`](../benchmarks/bench_chimera_pool.py) on synthetic `wrong-warp.nes` (raw record: [`results/v4-stage2-pool/benchmark.json`](../results/v4-stage2-pool/benchmark.json)):

| Operation | v0.3 Baseline (ms) | v0.4.0 Stage 2 (ms) | Speedup | Parity Verified |
|---|---:|---:|---:|:---:|
| **Warm pool reuse (`4` workers, `48 x 24f` batch total)** | `628.1` | **`58.18`** | **`10.8x`** | `true` |
| Warm pool lease overhead (same checkpoint) | `566.4` | **`0.26`** | **`2178x`** | `true` |
| Derived checkpoint (`+24f`) parent pool lease | — | **`0.12`** (batch `39.08`) | — | `true` |
| Cold pool spawn (`4` parallel workers) | `566.4` | **`155.91`** | **`3.63x`** | `true` |
| `inspect_sequence` (RAM-only, no `--dump RAM`) | `145.8` | **`24.72`** | **`5.9x`** | `ram_trace_eq_ram_only: true` |
| `inspect_sequence` (`trace=24`) | `808.5` | **`306.15`** | **`2.64x`** | `10,000` CPU trace steps |
| `capture_full_ram_timeline` (`24` frames) | `282.1` | **`33.24`** | **`8.49x`** | `ram_timeline_final_eq: true` |
| `read_domains_at` (`none`) | `192.4` | **`18.88`** | **`10.19x`** | `oam_bytes=256`, `regs_pc=0xC043` |

### Why Subprocess Spawn Dropped to 155ms — And Why Native C ABI Is Phase 4

Inspecting `quickernes-aarch64.chimeraCore` revealed it ships a Waterbox ELF payload (`core.wbx` executed through `libminiboxhost.dylib`) rather than a prebuilt standalone `.dylib`. That explains the remaining `~155 ms` cold Waterbox/subprocess boundary and points cleanly to building `libquickerNES.dylib` directly from upstream `quickerNES` C++ sources for Phase 4 (`< 1 ms` startup, zero Waterbox IPC overhead).

---

## 2. Blind 9-ROM Autonomous Cross-Game Suite (`v3.3` vs `v4.0`)

Zero-movie `--autonomous` execution across 9 diverse open-source / homebrew NES ROMs ([`benchmarks/run_blind_9rom_v4.py`](../benchmarks/run_blind_9rom_v4.py), full data: [`results/v4-blind-cross-test/cross_game_summary.json`](../results/v4-blind-cross-test/cross_game_summary.json)):

| # | Game | Genre / Mapper | v3.3 Status & Time | v4.0 Status & Time | Intro Skipped | Player X / Y Discovered | v3.3 -> v4.0 Discoveries |
|---|---|---|---|---|---|---|---:|
| 1 | **Böbl 1.1** | Metroidvania (UxROM, 64KB) | `completed` (`44.69s`) | **`completed` (`21.14s`, 2.1x)** | `144f` (`single_start`) | `$0007` / `$0008` (OAM `60`) | `0 -> 0` |
| 2 | **Nova the Squirrel v1.0.6a** | Platformer (MMC1, 256KB) | **`crashed` (`IndexError`)** | **`completed` (`106.98s`)** | `336f` (`periodic_start_a`) | `$0023` / `$002C` (OAM `6`) | `crash -> 0` |
| 3 | **Super Bat Puncher Demo** | Platformer (MMC1, 128KB) | `completed` (`54.14s`) | **`completed` (`17.39s`, 3.1x)** | `40f` (`intro_fallback`) | `—` *(title menu transition pending)* | `0 -> 0` |
| 4 | **GunTneR v1.3** | Vertical Shmup (NROM, 16KB) | `completed` (`146.85s`) | **`completed` (`57.84s`, 2.5x)** | `158f` (`periodic_start_a`) | `$0017` / `$0018` (OAM `1`) | `5 -> 2` `TIER-3` |
| 5 | **Alter Ego** | Puzzle-Platformer (NROM, 32KB) | `completed` (`201.71s`) | **`completed` (`72.99s`, 2.8x)** | `264f` (`periodic_start_a`) | `$0621` / `$0022` (OAM `60`) | `9 -> 8` `TIER-2` |
| 6 | **The Legends of Owlia** | Top-Down Adventure (UxROM, 512KB) | **`crashed` (`IndexError`)** | **`completed` (`119.05s`)** | `1368f` (`adaptive_cursor_confirm`) | `—` *(title/cutscene after cursor)* | `crash -> 5` `TIER-3` |
| 7 | **Miedow** | Top-Down Adventure (CNROM, 32KB) | `completed` (`117.95s`) | **`completed` (`46.36s`, 2.5x)** | `133f` (`single_start`) | `$0022` / `$0023` (OAM `7`) | `0 -> 0` |
| 8 | **Indivisible NES** | Action-RPG (MMC3, 128KB) | `completed` (`122.29s`) | **`completed` (`155.58s`)** | `1008f` (`adaptive_start_a_b`) | `$003F` / `$003E` (OAM `42`) | `2 -> 0` |
| 9 | **Sgt. Helmet - Training Day** | Top-Down Shooter (NROM, 32KB) | `completed` (`158.38s`) | **`completed` (`36.81s`, 4.3x)** | `172f` (`periodic_start_a`) | Rooms `[$0094, $0004, $0006]` | `3 -> 0` |

### Key Takeaways & Honest Residual Gaps

- **9/9 Zero-Crash Completion**: WRAM (`$6000-$7FFF`) + RAM-mirror (`>= $0800`) safety guards eliminated both `v3.3` crashes (*Nova*, *Owlia*).
- **Noise Cut Without Loss**: False-positive discoveries dropped on *Sgt. Helmet* (`3 -> 0`), *Indivisible NES* (`2 -> 0`), and *GunTneR* (`5 -> 2`), while running **`2.1x–4.3x`** faster.
- **Open Research Gaps (Phase 4 Targets — see [`HANDOFF.md`](HANDOFF.md))**:
  1. *GunTneR* still emits `2` `TIER-3` hits and *Owlia* emits `5` `TIER-3` hits (both need stricter RAM taint/write-origin proof before promoting `JMP (ind)`).
  2. *Alter Ego* emits `8` `TIER-2` hits caused by normal mirrored twin/alter-ego teleport swaps that look like `velocity_or_coord_jump`.
  3. *Super Bat Puncher Demo* stops at `intro_fallback=True` because its animated title screen requires menu confirmation beyond `40f`.

---

## 3. Stage 3 Live `AutoPILOT` & `AutoResearch` Checks (`v0.4.0`)

- **Closed-loop Example ([`examples/autopilot_controller.py`](../examples/autopilot_controller.py))**: on `timing-race.nes` from frame `30`, `policy(obs)` triggers `Wake=goal` at relative frame `18` (`abs_frame=48`, matching the theoretical `-2f` optimal finish), with `socd_used=False`, exporting a `905`-byte `.fm2`.
- **Stage 3 Regression Tests ([`tests/test_v4_stage3_autopilot.py`](../tests/test_v4_stage3_autopilot.py))**: verifies `.fm2` roundtrip & SOCD stripping, AST sandbox enforcement, `scene_change` / `stagnation` / `reset` / `goal` wakes, segmented `keep`/`discard` WR optimization, `RomAutoresearchCache` learning, `run_nes_controller` MCP tool, and `10/10` cold replay proof.

---

## 4. Machine-Code-First `v2` & Autonomous `v3` Benchmarks

### Celeste Classic (`ccleste`, `8/8` Key-Skip Rooms — [`v3_hunt_report.json`](../results/v3-discovery-hunt/v3_hunt_report.json))

| Room | Depth | Baseline (with Key) | Skip (No Key) | Net Timesave | RTA Window | Cold Verification |
|---|---:|---:|---:|---:|---:|---|
| Level 4 | `500m` | `135f` | `65f` | **`+70f`** | `2f` (RTA-tight) | `10/10` (`e61ff03c0efd5109`) |
| Level 12 | `1300m` | `125f` | `80f` | **`+46f`** | `2f` (RTA-tight) | `10/10` (`a6a08219422936b1`) |
| Level 14 | `1500m` | `110f` | `70f` | **`+40f`** | `1f` (TAS-only) | `10/10` (`2101b7e981899392`) |
| Level 18 | `1900m` | `>360f` (`baseline_reached=no` alt) | `55f` | **`+308f`** | `6f` (RTA-friendly) | `10/10` (`35042e35ce13b4c4`) |
| Level 24 | `2500m` | `290f` | `310f` | `-17f` *(solved)* | `12f` (RTA-friendly) | `10/10` (`3b098191dd50734a`) |
| Level 25 | `2600m` | `>360f` | `150f` | **`+212f`** | `1f` (TAS-only) | `10/10` (`4e51eec71fada40d`) |
| Level 27 | `2800m` | `175f` | `170f` | **`+5f`** | `1f` (TAS-only) | `10/10` (`45f0e97bce536f2f`) |
| Level 29 | `3000m` | `165f` | `132f` | **`+34f`** | `9f` (RTA-friendly) | `10/10` (`4ff019797c296467`) |

*(Plus `31/31` level blind sweep @ `182,122 fps`: `coyote_air_jump` `31/31`, `wallboost_gain` `31/31`, `hyper_or_super_jump` `31/31`, `oob_escape` `28/31`, `spike_overlap_without_death` `21/31`, verified `10/10` — [`audit_report.json`](../results/multi-game-audit/audit_report.json).)*

### Synthetic Ground-Truth Exploits (`v2_audit_report.json`)

| ROM (`16KB NROM-128`) | Mechanism Detected Statically | Verified Exploited Result | Cold Proof |
|---|---|---|---|
| `wrong-warp.nes` | Signed underflow (`SBC #$02 -> BMI`) + Z3 witness | `+53f` Net Timesave (`63f -> 10f`), `11f` RTA window `[-2, +8]` | `10/10` (`cd236a8fa9d6`) |
| `clip-bounds.nes` | Unclamped position math (`ADC #$05 -> STA $0011`) + Z3 | `+21f` Net Timesave (`45f -> 24f`), `8f` RTA window `[-3, +4]` | `10/10` (`171cbcfadb90`) |
| `slot-dispatch.nes` | `unbounded_indirect_jmp` (`JMP ($0025)` @ `$C0F2`) | `full_ace` executing RAM `$0027..$002B`, `RAM[$40]=0xA5` | `10/10` (`0c4e7e1b3209`) |

### Track B Timing Window Audits

- **`timing-race.nes`** ([`results/timing-race/report.json`](../results/timing-race/report.json)): baseline finish `65`, `fastest = -2f -> 48` (`+17f`, width `1`), `most_forgiving = +2f -> 57` (`+8f`, width `3`, window `[+1, +3]`), `10/10` cold.
- **Böbl 1.1 Transparent Pipe** ([`results/bobl-pipe/report.json`](../results/bobl-pipe/report.json)): 2-stage visual crop (`pipe_entry` -> `pipe_exit`), baseline finish `2049`, `fastest = -3f -> 2047` (`+2f`, width `1`), `most_forgiving = -6f -> 2048` (`+1f`, **width `6` `[-8, -3]`**), `10/10` cold.
