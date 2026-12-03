# NOTICE

This document applies to the **RetroTAS** distribution and companion patches/notices.

## RetroTAS Engine, CLI & MCP Server

Copyright (c) 2026 Stanislav

RetroTAS Python source code, analysis modules, tests, benchmarks, patches, and synthetic test ROM generators are licensed under the **MIT License** — see [`LICENSE`](LICENSE).

## Chimera Runner Patch & Notices

- [`patches/0001-chimera-first-byte.patch`](patches/0001-chimera-first-byte.patch) patches upstream [`ToolAssisted-run/chimera`](https://github.com/ToolAssisted-run/chimera) at commit `89ff7b02da5408197896cec8cea9465b45c71df0` (MIT License) to expose deterministic `--first-byte` / `--first-byte-from` frame observation in `chimera-run`.
- Upstream Chimera license and third-party notices are preserved verbatim in [`licenses/Chimera-LICENSE.txt`](licenses/Chimera-LICENSE.txt) and [`licenses/Chimera-NOTICE.txt`](licenses/Chimera-NOTICE.txt).

## External Runtime Components (Not Bundled)

RetroTAS does **not** redistribute emulator binaries, cores, commercial/homebrew game ROMs, third-party TAS movie files (`.fm2`, `.bk2`), or `ccleste` sources:

- **`quickerNES` core** (`ToolAssisted-run/chimera-core-quickernes`, commit `f2774248c7d818a0c14f92359c64bfecfb3db833`): loaded externally at runtime from `.build/local/`; subject to its own upstream license.
- **Synthetic test fixture**: [`results/timing-race/timing-race.nes`](results/timing-race/timing-race.nes) is a minimal 16 KB synthetic NROM-128 ROM generated entirely from original 6502 bytecode by [`demo/make_fixture.py`](demo/make_fixture.py).
