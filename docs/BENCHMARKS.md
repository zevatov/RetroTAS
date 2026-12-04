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

## 2. Phase 4B Native Core & E2E `AutoPILOT -> Go-Explore -> AutoResearch` (`v0.5.0`)

Measured with [`benchmarks/run_v5_autopilot_e2e.py`](../benchmarks/run_v5_autopilot_e2e.py) (`--waves 8 --verify 10`) using the in-process C ABI `.build/local/libquickerNES.dylib` (`380,928 bytes`, headless PPU skip, `APUR`/`CHRR`/`NTAB` state masking, `RtQuickerNesPool`, MetroHash128 L1/L2 dedup) plus `10/10` frame-0 `chimera-run` cold verification ([`results/v5-autopilot/e2e_summary.json`](../results/v5-autopilot/e2e_summary.json)):

- **Raw Native Core Throughput (`libquickerNES.dylib`)**: **`251,799 emu-fps`** (`8` workers) and **`271,092 emu-fps`** (`12` workers) on *Böbl 1.1* (`flat_code_map=False`, `22,941`-byte state), with **`0` RAM byte diffs** vs `chimera-run` across *Böbl*, *Nova*, *Indivisible*, `wrong-warp`, `clip-bounds`, and `slot-dispatch`.

| Game | Intro Cleared | `Go-Explore` Cells / Speed | Best GE Timesave | `AutoResearch` Kept | Stitched `.fm2` | `10/10` Cold Proof (`socd=False`) |
|---|---|---|---:|---|---:|---|
| **Böbl 1.1** | `144f` (`single_start`) | `73` cells / `7` rooms (`54,589.7 emu_fps`) | `+44f` | `1/6` segs (`+11f`) | `554f` | `true` (`sha256=57baa104c8ec`) |
| **Super Bat Puncher Demo** | `1500f` (`adaptive_dwell_burst_a`) | `44` cells (`64,690.8 emu_fps`) | `+48f` | `1/4` segs (`+2f`) | `1919f` | `true` (`sha256=4c310bd7c3b2`) |
| **Miedow** | `133f` (`single_start`) | `92` cells / `30` rooms (`58,758.7 emu_fps`) | `+28f` | `1/5` segs (`+18f`) | `536f` | `true` (`sha256=6974d4fdb18f`) |
| **Nova the Squirrel v1.0.6a** | `352f` (`periodic_start_a`) | `60` cells / `2` rooms (`54,937.4 emu_fps`) | `+24f` | `2/5` segs (`+12f`) | `760f` | `true` (`sha256=8d39f6279429`) |

---

## 3. Blind 9-ROM Autonomous Cross-Game Suite (`v3.3 -> v4.0 -> v4.1`)

Zero-movie `--autonomous` execution across 9 diverse open-source / homebrew NES ROMs ([`benchmarks/run_blind_9rom_v4.py`](../benchmarks/run_blind_9rom_v4.py), full data: [`results/v4-blind-cross-test/cross_game_summary.json`](../results/v4-blind-cross-test/cross_game_summary.json)):

| # | Game | Genre / Mapper | v3.3 Status & Time | v4.1 Status & Time | Intro Skipped (`v4.1`) | Player X / Y Discovered | `v3.3 -> v4.0 -> v4.1` FPs |
|---|---|---|---|---|---|---|---:|
| 1 | **Böbl 1.1** | Metroidvania (UxROM, 64KB) | `completed` (`44.69s`) | **`completed` (`20.49s`)** | `144f` (`single_start`) | `$0007` / `$0008` (OAM `60`) | `0 -> 0 -> 0` |
| 2 | **Nova the Squirrel v1.0.6a** | Platformer (MMC1, 256KB) | **`crashed` (`IndexError`)** | **`completed` (`108.27s`)** | `352f` (`periodic_start_a`) | `$002A` / `$002C` (OAM `6`) | `crash -> 0 -> 0` |
| 3 | **Super Bat Puncher Demo** | Platformer (MMC1, 128KB) | `completed` (`54.14s`) | **`completed` (`62.85s`)** | `1500f` (`adaptive_dwell_burst_a`) | `$0018` / `$00CB` (OAM `15`) | `0 -> 0 -> 0` |
| 4 | **GunTneR v1.3** | Vertical Shmup (NROM, 16KB) | `completed` (`146.85s`) | **`completed` (`55.24s`)** | `174f` (`periodic_start_a`) | `$0017` / `$0018` (OAM `1`) | `5 -> 2 -> 0` |
| 5 | **Alter Ego** | Puzzle-Platformer (NROM, 32KB) | `completed` (`201.71s`) | **`completed` (`60.34s`)** | `264f` (`periodic_start_a`) | `$0621` / `$0022` (OAM `60`) | `9 -> 8 -> 0` |
| 6 | **The Legends of Owlia** | Top-Down Adventure (UxROM, 512KB) | **`crashed` (`IndexError`)** | **`completed` (`134.25s`)** | `1500f` (`adaptive_dwell_burst_a`) | `$0024` / `$0022` (OAM `4`) | `crash -> 5 -> 0` |
| 7 | **Miedow** | Top-Down Adventure (CNROM, 32KB) | `completed` (`117.95s`) | **`completed` (`45.93s`)** | `133f` (`single_start`) | `$0022` / `$0023` (OAM `7`) | `0 -> 0 -> 0` |
| 8 | **Indivisible NES** | Action-RPG (MMC3, 128KB) | `completed` (`122.29s`) | **`completed` (`152.45s`)** | `1008f` (`adaptive_start_a_b`) | `$003F` / `$003E` (OAM `42`) | `2 -> 0 -> 0` |
| 9 | **Sgt. Helmet - Training Day** | Top-Down Shooter (NROM, 32KB) | `completed` (`158.38s`) | **`completed` (`67.57s`)** | `201f` (`periodic_start_a`) | `$0091` / `$0092` (OAM `32`) | `3 -> 0 -> 0` |

### Key Takeaways (`v0.4.1`)

- **9/9 Gameplay Entry & Zero False Positives (`0/9`)**: Every ROM completes with `intro_fallback=false`, `0` crashes, and `0` false positives (`GunTneR`, `Owlia`, and `Alter Ego` edge cases closed in Phase 4A).

---

## 4. Phase 4C Verification Gates (`v0.6.0`)

- `mypy --strict retrotas timing_sweep.py benchmarks tests`: **Pass (`63` source files, `0` errors)**
- `python3 -m unittest discover -s tests -v`: **`67/67` passed (`70.159s`)** including live Concolic Z3 combo & wall-clip `10/10` cold synthesis in [`tests/test_v4c_exploits_z3.py`](../tests/test_v4c_exploits_z3.py).
- `bash demo/check.sh`: **Pass**.

---

## 5. Phase 4D Benchmarks, 9-ROM Zero-FP Calibration & Deep Live Hunts (`v0.7.0`)

### Verification Gates (`v0.7.0`)

- `mypy --strict retrotas timing_sweep.py benchmarks tests`: **Pass (`69` source files, `0` errors)**
- `python3 -W error::ResourceWarning -m unittest discover -s tests -v`: **`94/94` passed (zero `ResourceWarning`)**, covering persistent pool/WRAM+OAM MetroHash/lossless PC tests (`test_v4d_native_core.py`), static CFG/RAM calibration (`test_v4d_static_and_ram.py`), Concolic Z3 v2 live flips (`test_v4d_concolic_v2.py`), warm Go-Explore & full-level AutoPILOT (`test_v4d_p3_explore_autopilot.py`), P4 regression guards (`test_v4d_p4_calibration.py`), and 32-tool MCP (`test_scenario_and_mcp.py`).
- `bash demo/check.sh`: **Pass**.

### 9-ROM Blind Suite v0.7.0 (`results/blind-9rom-v4d/cross_game_summary.json`)

| # | Game | Status & Time (`v0.7.0` vs `v3.3`) | Intro Skipped (`v0.7.0`) | Refined X / Y | FPs (`v0.7.0`) |
|---|---|---|---:|---|---:|
| 1 | **Böbl 1.1** | **`completed` (`21.57s` vs `44.69s`)** | `144f` (`single_start`, `fb=false`) | `$0007` / `$0008` | **`0`** |
| 2 | **Nova the Squirrel v1.0.6a** | **`completed` (`35.83s` vs `crash`)** | `337f` (`periodic_start_a`, `fb=false`) | `$0023` / `$0218` | **`0`** |
| 3 | **Super Bat Puncher Demo** | **`completed` (`38.67s` vs `54.14s`)** | `1284f` (`adaptive_dwell_burst_a`, `fb=false`) | `$00C9` / `$00CB` | **`0`** |
| 4 | **GunTneR v1.3** | **`completed` (`15.76s` vs `146.85s`)** | `108f` (`periodic_start_a`, `fb=false`) | `$0017` / `$0018` | **`0`** |
| 5 | **Alter Ego** | **`completed` (`16.53s` vs `201.71s`)** | `252f` (`periodic_start_a`, `fb=false`) | `$0627` / `$0022` | **`0`** |
| 6 | **The Legends of Owlia** | **`completed` (`46.93s` vs `crash`)** | `1440f` (`adaptive_dwell_burst_a`, `fb=false`) | `$0024` / `$0022` | **`0`** |
| 7 | **Miedow** | **`completed` (`20.55s` vs `117.95s`)** | `133f` (`single_start`, `fb=false`) | `$0022` / `$0023` | **`0`** |
| 8 | **Indivisible NES** | **`completed` (`42.90s` vs `122.29s`)** | `816f` (`adaptive_start_a_b`, `fb=false`) | `$003F` / `$003E` | **`0`** |
| 9 | **Sgt. Helmet - Training Day** | **`completed` (`23.03s` vs `158.38s`)** | `196f` (`periodic_start_a`, `fb=false`) | `$0091` / `$0092` | **`0`** |

- **Key Result**: **`9/9` gameplay entry (`intro_fallback=false`), `0` crashes, strictly `0/9` false positives**, with cached prefix/snapshot intro bypass cutting *Indivisible* intro solve time to `<2s` and boosting speed by up to **`12.2x`** vs `v3.3`.

### Deep Live Hunts (`benchmarks/run_v7_deep_hunt.py` -> `results/v7-deep-hunt/deep_hunt_summary.json`)

| ROM | Static DPCM FPs | Refined RAM (`X / X_hi / Y`) | `AutoPILOT` | `Go-Explore` (`120` waves) | Verified Anomalies (`10/10` cold, `socd=False`) | Local Shortcuts Filtered | Concolic Z3 v2 (`10/10` cold) |
|---|---:|---|---|---|---|---:|---|
| **Nova the Squirrel v1.0.6a** | `0` | `$0023` / `$0024` / `$0218` (`y_vel=$002C`) | `2,400f` (`6` segs) | `864` cells, `267,449f @ 146,254 fps` | `17` candidates *(uncategorized world/respawn X/Y jumps without game-specific room byte)* | `571` | **`1/2`** (`0x9070 -> 0x9072`, `f337`) |
| **Super Bat Puncher Demo** | `0` | `$00C9` / `$00CA` / `$00CB` | `2,400f` (`6` segs) | `944` cells, `267,478f @ 150,183 fps` | `4` candidates (`subpixel_zip_anomaly` / hitbox X jumps) | `1,846` | **`2/2`** (`0xC40D -> 0xC40F`, `f1284` & `f2034`) |
| **Böbl 1.1** | `0` | `$0007` / `None` / `$0008` | `2,400f` (`6` segs) | `129` cells, `266,857f @ 184,097 fps` | `10` candidates (`coord_wrap` / `subpixel_zip_anomaly`) | `163` | `0/2` (`0xCF31`, `0xF4A1`) |

*(Note: Pure native pool throughput stays at `251k–271k emu-fps`; full 120-wave Go-Explore deep hunts including Python mid-frame cell checks, PC novelty tracking, and cold replay verification sustain `146k–184k emu-fps`.)*

---

## 6. Phase 4F Scoreboard, Live `Mesen2` DPCM Proof & Zero-Anomaly Campaigns (`v0.9.0`)

Measured with [`benchmarks/run_known_glitch_suite.py`](../benchmarks/run_known_glitch_suite.py) (`--waves 80 --autopilot-frames 1600 --verify 10 --workers 8`, `156.608s`) -> [`KNOWN_GLITCH_REPORT.md`](../results/v9-known-glitches/KNOWN_GLITCH_REPORT.md) & [`known_glitch_suite.json`](../results/v9-known-glitches/known_glitch_suite.json), plus [`benchmarks/run_blind_9rom_v4.py`](../benchmarks/run_blind_9rom_v4.py) -> [`results/blind-9rom-v4f/cross_game_summary.json`](../results/blind-9rom-v4f/cross_game_summary.json):

### Verification Gates (`v0.9.0`)

- `mypy --strict retrotas timing_sweep.py benchmarks tests`: **Pass (`81` source files, `0` errors)**
- `python3 -W error::ResourceWarning -m unittest discover -s tests -v`: **`123/123` passed locally (`0` `ResourceWarning`)**, plus clean-clone CI simulation from `git archive HEAD` without `.build/` & non-editable `pip install` smoke test pass (`0` errors, `0` `ResourceWarning`, `Hygiene check` pass), covering `tests/test_v4f_p{0..5}_*.py` and `tests/test_oss_release_readiness.py`.
- `bash demo/check.sh` & `python3 -W error::ResourceWarning examples/autopilot_controller.py`: **Pass**.

### Classic NES Glitch Archetypes (`8/8` = `100.0%`, `8/8` `cold_verified=True`, `socd_used=False`)

| Archetype | Rediscovered | Detail | Cold Proof |
|---|---|---|---|
| `signed_underflow_wrong_warp` | `True` | `+49f` | `10/10` |
| `uncapped_speed_wall_clip` | `True` | `concolic solved 12f` | `10/10` |
| `oob_slot_zero_page_ace` | `True` | `Controlled ACE / Hijack (full_ace)` | `10/10` |
| `autonomous_turnaround_pipe_clip` | `True` | `velocity_or_coord_jump (f23): Same-room X jumped 266->284 (delta=18 > limit=10)` | `10/10` |
| `subpixel_fractional_wall_zip` | `True` | `rooms_seen=[[0], [1]], cells=4` | `10/10` |
| `jmp_indirect_page_wrap_6502` | `True` | `branch=0xC04A->0xC04C` | `10/10` |
| `pause_buffer_hazard_bypass` | `True` | `rooms_seen=[[0], [1]], cells=5` | `10/10` |
| `dpcm_dma_controller_hazard_static` | `True` | `1 flagged; Mesen2 DPCM $4016 corrupted_reads=2 (mismatch_pad=0x03) vs libquickerNES=0; parity_clip=True` | **Live `Mesen 2.1.1` + 3-way `clip-bounds` parity** |

### Celeste Classic Key-Skips: **`8/8 (100.0%)`** (`10/10` cold)

### Live Closed-Loop Homebrew Phase 4F Campaigns (`1600f` AP, `verify=10`, `socd_used=False`, `save_memory=False`)

| ROM | Intro (`fb=False`) | `AutoPILOT` | Concolic v2.5 | `Go-Explore` Cells / Speed | Verified Anomalies | Local Shortcuts | `AutoResearch` Kept & Source | Stitched `.fm2` | Cold / `Mesen 2.1.1` |
|---|---|---|---|---|---:|---:|---|---:|---|
| **Böbl 1.1** | `144f` | `1,600f` (`bridged 4/5`) | `2` | `121` @ `184,126.7 fps` | **`0`** *(was `3`)* | `171` | `1/1` (`+12f`, `autopilot_blind_loop`) | `622f` | `10/10` / **`mesen2_ok` (`addrs_ok=True`, `98.44%`)** |
| **Super Bat Puncher Demo** | `1,284f` | `1,600f` (`bridged 1/2`) | `2` | `1,649` @ `110,380.1 fps` | **`0`** *(was `2`)* | `1,430` | `2/5` (`+14f`, `autopilot_level_clear @ f443`) | `1,773f` | `10/10` / **`mesen2_ok` (`addrs_ok=True`, `89.11%`)** |
| **Miedow** | `133f` | `1,600f` (`bridged 2/2`) | `1` | `456` @ `151,920.3 fps` | **`0`** *(was `2`)* | `653` | `1/7` (`+151f`, `autopilot_level_clear @ f1218`) | `1,257f` | `10/10` / `mesen2_ram_mismatch` (`97.56%`, honest CNROM drift) |
| **Nova the Squirrel v1.0.6a** | `337f` | `1,600f` (`bridged 2/3`) | `2` | `269` @ `149,280.4 fps` | **`1`** *(was `12`)* | `293` | `0/2` (`+0f`, `autopilot_blind_loop`) | `1,937f` | `10/10` / **`mesen2_ok` (`addrs_ok=True`, `97.07%`)** |

*(Also tested: `Concolic Z3 v2.5` multi-frame 6f momentum/subpixel wall-clip passes `10/10` cold (`RAM[$24]=1, RAM[$23]=0x28`) and post-`AutoPILOT` two-phase `room_addrs` recovery resolves genuine room IDs on *Böbl*, *Alter Ego*, *SBP*, and *Miedow* in [`tests/test_v4f_p1_rooms.py`](../tests/test_v4f_p1_rooms.py).)*

### Blind 9-ROM NES Regression (`v0.9.0` -> `results/blind-9rom-v4f/cross_game_summary.json`)

- **`9/9` gameplay entry (`intro_fallback=false`), `0` crashes, `0/9` false positives** across *Böbl*, *Nova*, *Super Bat Puncher Demo*, *GunTneR*, *Alter Ego*, *Owlia*, *Miedow*, *Indivisible NES* (`$003F/$003E` cleanly separated from `$0700` OAM shadow + rooms `0x063A/0x006C/0x0361`), and *Sgt. Helmet* (`15.592s–47.39s` per ROM).

---

## 7. Phase 4E Known Glitch Scoreboard & Closed-Loop Campaigns (`v0.8.0`)

Measured with [`benchmarks/run_known_glitch_suite.py`](../benchmarks/run_known_glitch_suite.py) (`--waves 100 --autopilot-frames 2400 --verify 10`) -> [`KNOWN_GLITCH_REPORT.md`](../results/v8-known-glitches/KNOWN_GLITCH_REPORT.md) & [`known_glitch_suite.json`](../results/v8-known-glitches/known_glitch_suite.json), plus `benchmarks/run_blind_9rom_v4.py` -> [`results/blind-9rom-v4e/cross_game_summary.json`](../results/blind-9rom-v4e/cross_game_summary.json):

### Verification Gates (`v0.8.0`)

- `mypy --strict retrotas timing_sweep.py benchmarks tests`: **Pass (`72` source files, `0` errors)**
- `python3 -W error::ResourceWarning -m unittest discover -s tests -v`: **`99/99` passed locally (`0` `ResourceWarning`)**, plus clean-clone CI simulation without `.build/` passes (`0` errors, `0` `ResourceWarning`, `Hygiene check` pass), covering [`tests/test_v4e_chaining_and_mesen.py`](../tests/test_v4e_chaining_and_mesen.py).
- `bash demo/check.sh`: **Pass**.

### Classic NES Glitch Archetypes (`8/8` = `100.0%`, `socd_used=False`)

| Archetype | Rediscovered | Detail | Cold Proof |
|---|---:|---|---|
| `signed_underflow_wrong_warp` | `True` | `+50f` | `10/10` |
| `uncapped_speed_wall_clip` | `True` | `concolic solved 12f` | `10/10` |
| `oob_slot_zero_page_ace` | `True` | `Controlled ACE / Hijack (full_ace)` | `10/10` |
| `autonomous_turnaround_pipe_clip` | `True` | `velocity_or_coord_jump (f23): Same-room X jumped 266->284 (delta=18 > limit=10)` | `10/10` |
| `subpixel_fractional_wall_zip` | `True` | `rooms_seen=[[0], [1]], cells=4` | `10/10` |
| `jmp_indirect_page_wrap_6502` | `True` | `branch=0xC04A->0xC04C` | `10/10` |
| `pause_buffer_hazard_bypass` | `True` | `rooms_seen=[[0], [1]], cells=5` | `10/10` |
| `dpcm_dma_controller_hazard_static` | `True` | `1 flagged (requires_cycle_accurate_emu=True)` | Static *(Mesen2 hook optional)* |

### Celeste Classic Key-Skips: **`8/8 (100.0%)`** (`10/10` cold)

### Live Closed-Loop Homebrew Phase 4E Campaigns (`verify=10`, `socd_used=False`, `save_memory=False` clean run)

| ROM | Intro (`fb=False`) | `AutoPILOT` | Concolic v2 | `Go-Explore` Cells / Speed | Verified Anomalies | Local Shortcuts | `AutoResearch` Kept *(vs AP baseline)* | Stitched `.fm2` | Cold / Mesen2 |
|---|---|---|---|---|---|---:|---|---:|---|
| **Böbl 1.1** | `144f` | `2,085f` (`bridged 4/7`) | `1` | `120` @ `187,431.5 fps` | `3` | `195` | `1/1` (`+1,120f` AP loop trim) | `1,110f` | `10/10` / `mesen2_not_installed` |
| **Super Bat Puncher Demo** | `1,284f` | `2,132f` (`bridged 1/3`) | `2` | `949` @ `147,777.8 fps` | `2` | `1,403` | `1/2` (`+11f`) | `3,410f` | `10/10` / `mesen2_not_installed` |
| **Miedow** | `133f` | `2,400f` (`bridged 4/5`) | `1` | `488` @ `159,831.9 fps` | `2` | `794` | `1/10` (`+162f`) | `2,372f` | `10/10` / `mesen2_not_installed` |
| **Nova the Squirrel v1.0.6a** | `337f` | `2,400f` (`bridged 5/7`) | `2` | `856` @ `145,762.9 fps` | `12` | `416` | `1/3` (`+71f`) | `2,667f` | `10/10` / `mesen2_not_installed` |

*(Honest note: `AutoResearch` gains above optimize against each ROM's own blind `AutoPILOT` trajectory — e.g., trimming a 1,120f navigation loop in Böbl — rather than beating human WR TAS records. Also, on ROMs where `room_addrs=[]` such as Nova/Böbl, a portion of long-horizon `Go-Explore` `verified_anomalies` reflects unmapped screen scrolls/respawns and is scheduled for frame-level `CIRAM` filtering in `v0.8.x`.)*

### Blind 9-ROM NES Regression (`v0.8.0` -> `results/blind-9rom-v4e/cross_game_summary.json`)

- **`9/9` gameplay entry (`intro_fallback=false`), `0` crashes, `0/9` false positives** across *Böbl*, *Nova*, *Super Bat Puncher Demo*, *GunTneR*, *Alter Ego*, *Owlia*, *Miedow*, *Indivisible NES*, and *Sgt. Helmet* (`15.817s–47.562s` per ROM).

---

## 6. Stage 3 Live `AutoPILOT` & Synthetic Benchmarks (`v0.4.0`)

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
