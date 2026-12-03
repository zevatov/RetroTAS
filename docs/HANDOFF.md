# Next Session Engineering Handoff (`v0.4.0 -> v0.5.0`)

This document captures the exact repository state at `v0.4.0`, verified baselines, root-cause leads on remaining edge cases, and a paste-ready continuation prompt for the next development session.

---

## 1. Current State Summary (`v0.4.0`)

- **All code, docs, tests, and CI hygiene gates are green:**
  - `mypy --strict retrotas timing_sweep.py benchmarks tests` passes cleanly across all Python source/benchmark/test files.
  - `python3 -m unittest discover -s tests -v` runs all `54` tests locally (`0` skips when `.build/local/` is present; cleanly skips Chimera tests in CI without `.build/local/`).
  - `bash demo/check.sh` passes end-to-end.
  - `retrotas-mcp` exposes `30` stdio MCP tools, including [`run_nes_controller`](../retrotas/fuzz/autopilot.py) with `.fm2` export and `hunt --autoresearch`.
  - Stage 2 `ChimeraWorkerPool` delivers `10.8x` speedup on `48 x 24f` warm batches (`628.1 ms -> 58.18 ms`), `8.49x` on 24f RAM timelines, and `2.1x–4.3x` faster `9/9` blind NES runs with **zero crashes** (vs `2` crashes in `v3.3`).

---

## 2. Priority Open Targets for Phase 4 (`v0.5.0`)

### Target 1: Close Remaining False Positives in `results/v4-blind-cross-test/cross_game_summary.json`

Inspect those 4 exact cases directly before coding fixes:

1. **GunTneR v1.3 (`2` residual `TIER-3 CONTROLLED_ACE`) & The Legends of Owlia (`5` residual `TIER-3 CONTROLLED_ACE`)**:
   - Inspect `results/v4-blind-cross-test/guntner_auto.json` and `results/v4-blind-cross-test/owlia_auto.json` to see which PRG indirect jump sites triggered `evaluate_ace_nes`.
   - Root hypothesis: `const_set` / RAM write checks can still fire on legitimate engine state-machine jump tables stored in WRAM/ZP or populated by ROM lookups on state transition frames. Fix generically in [`retrotas/probes/oracles.py`](../retrotas/probes/oracles.py) + [`retrotas/analysis/static_flaws.py`](../retrotas/analysis/static_flaws.py) by checking whether pointer bytes written in RAM came from immediate/ROM table loads vs uncontrolled input arithmetic / buffer overflow, AND confirming `pc < 0x8000` execution actually landed inside writable RAM or diverged off legitimate pointer tables.
2. **Alter Ego (`8` residual `TIER-2 NEW_TECH_OR_CLIP`)**:
   - Inspect `results/v4-blind-cross-test/Alter_Ego_auto.json` (`player_x_hex = 0x0621`, `player_y_hex = 0x0022`).
   - Root hypothesis: *Alter Ego*'s core puzzle mechanic swaps the player sprite with its mirrored twin when pressing Select/swap, producing legitimate 1-frame coordinate deltas larger than `normal_max_dx`. Detect symmetric/paired OAM swaps (`dx_mirror`) or action-triggered instantaneous swap animations cleanly in `detectors.py` without hiding genuine single-direction wall clips or OOB warps.
3. **Super Bat Puncher Demo (`intro_fallback = true`, `intro_frames_skipped = 40`)**:
   - Inspect `results/v4-blind-cross-test/sbp_auto.json`.
   - Root hypothesis: animated intros or multi-prompt main menus only react after scrolling/animation completes (past frame `40`) or on specific hold/release cadences (`Start` -> wait -> `Start`/`A`). Upgrade `auto_reach_gameplay_with_status` in [`retrotas/analysis/ram_tracker.py`](../retrotas/analysis/ram_tracker.py) with longer dwell settle sweeps and sustained OAM/RAM movement verification across `A`/`Start`/`Down+A`.

### Target 2: Multi-Level `AutoPILOT` -> `AutoResearch` Chaining

- Today (`v0.4.0`), `run_nes_controller` handles single-session wake loops (`scene_change`, `stagnation`, `reset`, `goal`, `handoff`) and `run_autoresearch_segments` optimizes segmented movies with keep/discard caching.
- Next step: build reusable higher-level navigation templates in `retrotas/fuzz/autopilot.py` (generic 2D progress scoring using auto-discovered `ram_map` + OAM sprite tracking + `CIRAM` tilemap frontier) so an agent can boot from frame `0` -> beat Level 1 -> trigger `AutoResearch` segment mining automatically -> emit a stitched multi-level WR-candidate `.fm2` verified `10/10` cold.

### Target 3: Direct Native `libquickerNES` Core (`C ABI`, No Waterbox Subprocess)

- Check why `.build/local/quickernes-aarch64.chimeraCore` currently stops pool startup around `155 ms`: it embeds `core.wbx` via `libminiboxhost.dylib`.
- Port/compile upstream [`ToolAssisted-run/chimera-core-quickernes`](https://github.com/ToolAssisted-run/chimera-core-quickernes) (`f2774248c7d818a0c14f92359c64bfecfb3db833`) into an in-process `.dylib` / `.so` loaded via `ctypes` (matching `CelesteAdapter`'s 182k+ fps pattern), while retaining `10/10` cold Chimera verification as the final immutable oracle gate!

---

## 3. Verification Gates (Must Stay 100% Green)

```bash
mypy --strict retrotas timing_sweep.py benchmarks tests
python3 -m unittest discover -s tests -v
bash demo/check.sh
```

---

## 4. Prompt to Start the Next Chat

Copy and paste into your next session:

> Continue developing **RetroTAS** in the repository root (`v0.4.0`, see `docs/HANDOFF.md`, `docs/ROADMAP.md`, and `docs/BENCHMARKS.md`).
>
> Hard rules:
> - Zero game-specific hardcoding or cheats — universal algorithms and controller-legal inputs only (`socd_used` tracked strictly; zero ROMs or external replays in git).
> - Free / F2P / OSS / homebrew ROMs only; every reported discovery or WR skip must pass `10/10` cold replay from frame `0`.
> - After every code edit run: `mypy --strict retrotas timing_sweep.py benchmarks tests`, `python3 -m unittest discover -s tests -v`, and `bash demo/check.sh`.
>
> Phase 4 (`v0.5.0`) targets:
> 1. Reach **0 false positives** across all 9 blind ROMs in `results/v4-blind-cross-test/cross_game_summary.json`: eliminate the remaining `TIER-3` hits in *GunTneR* (`2`) and *Owlia* (`5`), suppress swap-teleport `TIER-2` hits in *Alter Ego* (`8`), crack *Super Bat Puncher Demo*'s animated menu (`intro_fallback=true`), and re-run `benchmarks/run_blind_9rom_v4.py`.
> 2. Upgrade `AutoPILOT -> AutoResearch` in `retrotas/fuzz/autopilot.py` with reusable traversal/progress primitives (`RAM`/`OAM`/`CIRAM`) so an agent can beat full levels from frame `0` and stitch optimized `.fm2` routes automatically.
> 3. Research and prototype an in-process native `libquickerNES` shared library (C ABI without Waterbox `core.wbx`), keeping `10/10` cold `chimera-run` verification as the immutable oracle gate.
