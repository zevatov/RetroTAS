# Next Session Engineering Handoff (`v0.9.0`)

This document captures the verified local `main` state at `v0.9.0` (after completing **Phase 4F `P0–P5`** strictly vertically on NES/C). Local git tag `v0.9.0` is kept local until an explicit user push authorization.

---

## 1. Verified State Summary (`v0.9.0`)

- **All strict typing, full local test suite (`ResourceWarning` clean), non-editable wheel install, clean-clone CI simulation, demo checks, and hygiene checks pass:**
  - `mypy --strict retrotas timing_sweep.py benchmarks tests`: **`Success: no issues found in 81 source files`**
  - `python3 -W error::ResourceWarning -m unittest discover -s tests -v`: **`Ran 123 tests -> OK` (`0` ResourceWarning)**
  - Clean `git archive` CI simulation in `/tmp` without `.build/` + non-editable `pip install`: **`Hygiene check passed cleanly`, `mypy --strict` pass, `unittest -W error::ResourceWarning` pass (`0` errors, `0` warnings)**, plus `retrotas --version`, `retrotas doctor --json`, and pure-static `retrotas scan` / `disasm` pass without `.build/`.
  - `bash demo/check.sh`: **`Timing sweep and marker checks passed.`**
  - `python3 -W error::ResourceWarning examples/autopilot_controller.py`: **`Wake=goal at relative frame 18 (abs frame 48), socd_used=False, fm2_bytes=905`**
- **Phase 4F & OSS Hardening Completed Modules (`P0–P5` + Release Polish):**
  - **P0 (`7af830b`, `25df8a8`, `test_v4f_p0_ciram.py`)**: HUD-masked `CIRAM` signatures & diffs (`hud_masked_ciram_sig`, `hud_masked_ciram_diff` in `detectors.py` and `quickernes_bridge.cpp`), `end_ciram_bytes`, `_is_transient_revert_glitch`, `noisy_base_axes`, per-cell `ciram_bytes` in `go_explore.py`, and `frontier_room_transition` reclassification.
  - **P1 (`af7f882`, `25df8a8`, `7837ce6`, `test_v4f_p1_rooms.py`)**: Non-`0xFF` `_is_oam_shadow_page`, `$0200..$0700` OAM shadow exclusion + lag-transient filter, coord-wrap fallback retention when CIRAM is static, `capture_timeline_and_ciram_transitions`, and `refine_ram_map_from_timeline` correlating ZP/BSS/WRAM within `±3f` of scene transitions (*Böbl*, *Alter Ego*, *SBP*, *Miedow*).
  - **P2 (`ed7c881`, `test_v4f_p2_level_clear.py`)**: Generic `LevelClearDetection` / `detect_level_clear_from_timeline` / `detect_level_clear` oracle, `autopilot_loop_trim_frames` vs `level_route_timesave_frames` split, `baseline_source`, and `--baseline-fm2` in `cli.py`.
  - **P3 (`6ee0b3f`, `c884edd`, `test_v4f_p3_concolic_v25.py`)**: `Concolic Z3 v2.5` multi-frame unrolling (`min_frames=1, max_frames=12, unroll_schedule=(4, 6, 8, 12)`), reconvergence guard relaxation, pause-free `solver.push()`, bounded side-DAG merges, and `Go-Explore` / `AutoResearch` macro injection.
  - **P4 (`7631c88`, `test_v4f_p4_mesen2.py`)**: Cross-platform `scripts/setup_mesen2.sh` (`Mesen 2.1.1`), real `--testRunner --timeout=N --doNotSaveSettings [lua] [rom]` invocation (`active_addrs_match`, `ram_similarity_pct`), 3-way `libquickerNES == chimera-run == Mesen2` parity, and `verify_dpcm_hazard_with_mesen2` / `build_dpcm_live_hazard_rom()` proving live `$4016` DPCM glitch (`corrupted_reads=2, mismatch_pad=0x03`).
  - **P5 (`8b829a6`, `retrotas/verify/report.py`, `tests/test_v4f_p5_mcp_and_report.py`)**: Exported `run_campaign_nes` and `verify_with_mesen2` in `retrotas-mcp` (**34 tools**), pure-stdlib `tga_to_png`, `capture_movie_frames_png`, `write_speedrunner_report`, and `--report-dir` on `retrotas hunt`.
  - **OSS Hardening (`retrotas/paths.py`, `retrotas/__init__.py`, `cli.py`, `tests/test_oss_release_readiness.py`)**: Synced `__version__ == "0.9.0"`, `retrotas doctor [--json]` and `--version`, pure-static `scan`/`disasm` without `.build/`, portable `RETROTAS_HOME` / `RETROTAS_RUNNER` / `RETROTAS_CORE` / `RETROTAS_QUICKERNES_LIB` / `RETROTAS_MCP_ALLOWED_ROOTS` lookup, Linux `-shared -fPIC` `ccleste` build & `x86_64` `.chimeraCore` auto-detection, and non-editable wheel CI test.
- **Verified Benchmarks (`v0.9.0`):**
  - `benchmarks/run_known_glitch_suite.py` ([`KNOWN_GLITCH_REPORT.md`](../results/v9-known-glitches/KNOWN_GLITCH_REPORT.md)):
    - Classic NES glitch archetypes: **`8/8 (100.0%)` (`8/8` `cold_verified=True`, `socd_used=False`)**, including live **`Mesen 2.1.1` DPCM `$4016` reproduction (`corrupted_reads=2`, `mismatch_pad=0x03` vs `libquickerNES=0`)** and 3-way `clip-bounds` parity (`active_addrs_match=True`).
    - Celeste Classic key-skips: **`8/8 (100.0%)`** (`10/10` cold).
    - Closed-loop homebrew campaigns (`1600f` AP, `verify=10`, `save_memory=False`, `156.608s` total suite): *Böbl 1.1* (`concolic=2`, `121` cells @ `184,127 fps`, `anoms=0`, `+12f` trim, `Mesen2 OK 98.44%`), *Super Bat Puncher Demo* (`concolic=2`, `1649` cells @ `110,380 fps`, `anoms=0`, `level_clear @ 443`, `+14f` route, `Mesen2 OK 89.11%`), *Miedow* (`concolic=1`, `456` cells @ `151,920 fps`, `anoms=0`, `level_clear @ 1218`, `+151f` route, `Mesen2 ram_mismatch 97.56%`), *Nova* (`concolic=2`, `269` cells @ `149,280 fps`, `anoms=1`, `+0f`, `Mesen2 OK 97.07%`) — all `4/4` `10/10` cold, `socd_used=False`.
  - `benchmarks/run_blind_9rom_v4.py` ([`cross_game_summary.json`](../results/blind-9rom-v4f/cross_game_summary.json)): **`9/9` gameplay (`intro_fallback=false`), `0` crashes, `0/9` false positives** (`15.592s–47.39s` per ROM).

---

## 2. Growth Priorities & Future Phase 5

- **v0.9.x Growth Targets Visible From `v0.9.0` Tests & Benchmarks (`docs/ROADMAP.md`):**
  1. Compile and execute `libquickerNES.so` in `ubuntu-latest` CI so native C++, `Go-Explore`, and 6f `Concolic Z3 v2.5` run on every PR instead of skipping `68/123` emulator-dependent tests.
  2. Support optional `RamPowerOnState` alignment (`0xFF` vs `AllZeros`) in `Mesen2` parity checks (accounting for `clip-bounds` `2037/2048` uninitialized diffs) and diagnose cycle-accurate NMI/poll alignment (*Miedow* `97.56%`).
  3. Upgrade blind exploration (`blind-9rom-v4f` `room_addrs=[]` on 3 waves, *Nova* `AR 0/2`, *Böbl* `autopilot_blind_loop`) toward multi-room goal planning + longer `>12f` Concolic macro chaining, plus speedrunner `.wch`/Lua HUD watch exports.
- **Multi-Console Architecture (`v1.0.0`, Starts Only Upon Explicit User Authorization):** Extend the verified NES/C discovery pipeline to **SNES (`65C816`, `128 KB` WRAM)**, **Game Boy / GBC (`LR35902`)**, **GBA (`ARM7TDMI`)**, and **Sega Genesis (`M68K + Z80`)**.
- **Git & Release Rule:** Do **NOT** push `main` or `v0.9.0` to GitHub without explicit user permission.

---

## 3. Mandatory Verification Gates

```bash
mypy --strict retrotas timing_sweep.py benchmarks tests
python3 -W error::ResourceWarning -m unittest discover -s tests -v
retrotas doctor --json
retrotas scan --game results/timing-race/timing-race.nes --oracle all --z3
bash demo/check.sh
python3 -W error::ResourceWarning examples/autopilot_controller.py
git grep -E '/[U]sers/'
```
