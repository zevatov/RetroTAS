<div align="center">

🌐 [English](README.md) · [Русский](README.ru.md) · **中文**

# RetroTAS (`retrotas-mcp`)

**本地 MCP 服务器与 Python CLI：用于 6502 静态分析到 TAS 桥接、自动漏洞/跳关挖掘、闭环 `.fm2` 控制与帧级时序分析。**

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org)
[![Strict Mypy](https://img.shields.io/badge/mypy---strict-0EA5E9?style=for-the-badge)](pyproject.toml)
[![MCP Server](https://img.shields.io/badge/MCP-30%20工具-8B5CF6?style=for-the-badge)](docs/ARCHITECTURE.md#5-complete-retrotas-mcp-tool-catalog-30-tools)
[![Verification](https://img.shields.io/badge/冷启动回放-10%2F10%20第0帧验证-22C55E?style=for-the-badge)](#工作原理)
[![License MIT](https://img.shields.io/badge/License-MIT-007AFF?style=for-the-badge)](LICENSE)

[ 架构 ](#架构) • [ 工作原理 ](#工作原理) • [ 测试与基准结果 ](#测试与基准结果) • [ 代码现状 ](#当前代码状态) • [ 路线图 ](#近期路线图) • [ 快速开始 ](#快速开始)

</div>

---

**RetroTAS** 是一款本地 stdio **MCP 服务器**（`retrotas-mcp`，30 个工具）与 Python CLI，专为**速通玩家、TAS 作者与复古游戏逆向工程师**打造。

无需手动翻找内存地址或盲试数百万帧按键，你只需将编码代理（Claude Code、Codex CLI、Antigravity）通过 MCP 直连实时模拟器：

- **面向速通与 TAS 玩家：** 自动挖掘穿墙（clip）、错位传送（wrong-warp）与跳关路线；区分**最快（`fastest`）与最宽容（`most_forgiving`）** 的实战 RTA 按键窗口；运行闭环 `.fm2` `AutoPILOT` 脚本与分段省帧搜索（`AutoResearch`）；所有路线均以硬件合法输入（`allow_socd=False`）从第 `0` 帧起通过 **`10/10` 冷重放验证**。
- **面向游戏代码逆向与 QA：** 在无源码与符号表的条件下自动定位坐标、`OAM` 精灵与房间变量；反汇编全部 6502 PRG Bank；追踪手柄输入（`$4016`）至越界运算与间接跳转（`JMP (ind)`）；帮助自制 ROM 开发者捕捉卡死与越界漏洞。

---

## 架构

```mermaid
flowchart LR
  Agent["代理 / CLI"] <-->|"MCP stdio (30 工具)"| Server["retrotas-mcp + 沙盒"]
  Server --> Static["6502 反汇编 ($4010-$4013, 勘误) + 污点 + Concolic Z3"]
  Server --> Nav["RAM/OAM 发现 + GameMemory + Go-Explore Archive"]
  Server --> Auto["AutoPILOT (AST 沙盒) + AutoResearch (.fm2 keep/discard)"]
  Static & Nav & Auto --> Pool["libquickerNES C ABI (251k–271k fps) + chimera-run / ccleste"]
  Pool -->|"第 0 帧 10/10 冷重放"| Proof["已验证 .fm2 + .chimeraProject + JSON"]
```

- **适配层 (`retrotas/adapters/`)**：进程内 C ABI [`quickernes_native.py`](retrotas/adapters/quickernes_native.py)（`251k–271k emu-fps`）、FIFO `ChimeraPipeClient` + `ChimeraWorkerPool`、FCEUX `.fm2` 转换（`fm2.py`）、以及 `ccleste` `ctypes` 宿主（`ccleste_adapter.py`）。
- **静态与内存分析 (`retrotas/analysis/`)**：6502 反汇编（`disasm6502.py`）、`$4016`/DPCM/`JMP ($xxFF)`/ZP回绕/亚像素/卡顿静态扫描（`static_flaws.py`）、Concolic Z3 桥接（`concolic_z3.py`）、`.retrotas/memory/<sha16>/` `GameMemory`（`game_memory.py`）、自动 RAM/WRAM/OAM 与菜单突破（`ram_tracker.py`）、`Seam Frontier`（`seam_frontier.py`）。
- **搜索与控制 (`retrotas/fuzz/`)**：带 MetroHash128 的 `Go-Explore` 单元库（`go_explore.py`）、Beam-search（`navigator.py`）、AST 沙盒 `run_nes_controller` + `AutoResearch`（`autopilot.py`）、并行模糊测试（`fuzzer.py`）和变异器（`mutators.py`, `amplifier.py`）。
- **预言机与验证 (`retrotas/probes/`, `retrotas/verify/`)**：穿墙/DPCM/卡顿/亚像素检测器（`detectors.py`）、WR 窗口与严格 `< $8000` ACE 预言机（`oracles.py`）、零存档 `10/10` 冷验证器（`verifier.py`）。

详情：[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

---

## 工作原理

1. **片头突破与 RAM 映射（零先验）：** `auto_reach_gameplay_with_status` 监测 `CIRAM`/`PALRAM` 画面切换（最高 `1500f`）进入实机流程；`auto_discover_nes_ram` 自动定位手柄镜像、8/16 位玩家 `X/Y`、OAM 精灵槽和房间变量。
2. **静态扫描与 `Seam Frontier`：** `disassemble_all_banks` + `scan_nes_static_flaws` 扫描全部 PRG Bank，提取 `RTS` 跳转表并追踪 `$4016` 输入至间接跳转和无边界运算；`find_nes_seam_targets` 提取墙角、画面接缝与对象重叠。
3. **闭环 `AutoPILOT` 与模糊测试：** 代理脚本（`run_nes_controller`）读取实时 RAM/OAM 并在 `scene_change` / `stagnation` / `reset` / `goal` 时唤醒交还控制权；或由 `hunt_autonomous_nes` / `ChimeraFuzzer` 在 `ChimeraWorkerPool` 上并发变异。
4. **分段 `AutoResearch` 与时序窗口：** `run_autoresearch_segments` 按房间切分路线，仅保留通过验证的省帧变体（`min_timesave`、`min_rta_width`），用 `RomAutoresearchCache` 记录无效标签并导出 `.fm2`。
5. **冷重放证明（`10/10`）：** 每个候选序列必须在 `10` 个全新进程中从第 `0` 帧起零存档完整重放通过（`verify_chimera_cold` / `verify_celeste_cold`）。

---

## 测试与基准结果

### 测试门禁 (`v0.6.0`)

| 检查项 | 覆盖范围 | 结果 |
|---|---|---|
| `mypy --strict retrotas timing_sweep.py benchmarks tests` | 全部 `63` 个源码、基准与测试文件 | **Pass（`0` 错误）** |
| `python3 -m unittest discover -s tests -v` | 完整本地测试（单元、6502、Z3 Concolic、`libquickerNES`、`Go-Explore`、MCP） | **`67/67` 通过（`70.16s`）** |
| `bash demo/check.sh` | 合成 `timing-race.nes` 扫描与 `--first-byte` 回归 | **Pass** |

### 基准测试（[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)）

| 基准项 | 实测结果 | 冷验证 | 报告 |
|---|---|---:|---|
| **进程内 `libquickerNES.dylib`** | **`251,799 emu-fps`**（`8` 线程）/ **`271,092 emu-fps`**（`12` 线程），与 `chimera-run` RAM `0` 字节差异 | 一致性 OK | [`tests/test_v4b_quickernes.py`](tests/test_v4b_quickernes.py) |
| **端到端 `AutoPILOT -> Go-Explore -> AutoResearch`** | **`4/4` 真实自制 ROM**（*Böbl* `+11f` AR / `44f` GE、*SBP* `+2f`/`48f`、*Miedow* `+18f`/`28f`、*Nova* `+12f`/`24f`） | **`10/10`**（`socd=False`） | [`e2e_summary.json`](results/v5-autopilot/e2e_summary.json) |
| **9 款 NES ROM 盲测（`v4.1`）** | **`9/9` 进入实机游玩（`intro_fallback=false`），`0` 崩溃，`0/9` 误报** | 全程冷启动 | [`cross_game_summary.json`](results/v4-blind-cross-test/cross_game_summary.json) |
| **`ChimeraWorkerPool`（`48 x 24f`）** | `628.1 ms -> 58.18 ms`（**`10.8x`**）；`timeline`：**`8.49x`**；`inspect(ram)`：**`5.9x`** | 一致性 OK | [`benchmark.json`](results/v4-stage2-pool/benchmark.json) |
| **Celeste Classic（`ccleste`，`31` 关）** | 解决 **`8/8`** 无钥匙跳关（`500m +70f`、`1300m +46f`、`1500m +40f`、`1900m +308f`、`3000m +34f`）+ `182k+ fps` 全扫 | **`10/10`** | [`v3_hunt_report.json`](results/v3-discovery-hunt/v3_hunt_report.json) |
| **合成漏洞 + Concolic Z3** | 有符号下溢 **`+53f`**、穿墙 **`+21f`** + Z3 穿墙输入综合、`slot-dispatch` -> **`full_ace`** | **`10/10`** | [`v2_audit_report.json`](results/v2-code-first-audit/v2_audit_report.json) |

---

## 当前代码状态 (`v0.6.0`)

### 已稳定验证的能力
- **盲测 `0` 误报加固（`v0.4.1`）：** 彻底收敛 *GunTneR*（`0`）、*Owlia*（`0`）、*Alter Ego*（`0`）与 *Super Bat Puncher Demo*（`1500f` 突破菜单）；`9/9` 全部顺利进入游玩、`0` 崩溃、`0` 误报。
- **原生 `>250k fps` C 核心与 `Go-Explore`（`v0.5.0`）：** 直连 C ABI `libquickerNES.dylib`（无 Waterbox `core.wbx`）、`MetroHash128` L1/L2 去重、持久化 `.retrotas/memory/<sha16>/`，并由 `chimera-run` 达成 `4/4` 真实 ROM `10/10` 冷验证 `.fm2`。
- **硬件漏洞检测与 Concolic Z3 桥接（`v0.6.0`）：** DPCM `$4016`、`JMP ($xxFF)` / ZP 回绕、亚像素加速与卡顿帧检测器，配合合规变异器与 `solve_concolic_inputs` Z3 多帧输入综合。

### 后续演进方向
- **多房间 `AutoResearch` 长程运行：** 结合 `.retrotas/memory/` 持久记忆继续拓展其余自制 ROM 的自动化路线挖掘。
- **多主机统一架构（`v1.0.0`）：** 抽象 `ConsoleProfile` 并接入 **SNES (65816)**、**GB/GBC (LR35902)**、**GBA (ARM7TDMI)** 与 **Genesis (M68K)**。

---

## 路线图

- [x] **`v0.4.1` — 阶段 4A（`0` 误报）：** 9 款盲测 ROM 全部进入游玩且 `0` 崩溃、`0/9` 误报。
- [x] **`v0.5.0` — 阶段 4B（`>250k fps` 原生核心与 `Go-Explore` 端到端）：** 进程内 C ABI `libquickerNES.dylib`、`GoExploreArchive`、`GameMemory` 与 `4/4` 真实 ROM `10/10` `.fm2`。
- [x] **`v0.6.0` — 阶段 4C（6502 勘误、DPCM/亚像素/卡顿模块与 Concolic Z3）：** `67/67` 测试全数通过。
- [ ] **`v1.0.0` — 多主机架构：** `ConsoleProfile` + **SNES / GB / GBA / Genesis**。

详细计划：[`docs/ROADMAP.md`](docs/ROADMAP.md) · [`docs/HANDOFF.md`](docs/HANDOFF.md)。

---

## 快速开始

### 1. 安装

```bash
git clone https://github.com/zevatov/RetroTAS.git
cd RetroTAS
pip install -e .
pip install -e ".[analysis,dev]"   # 可选：z3-solver, r2pipe, capstone, mypy
```

### 2. 编译本地 Chimera *(用于 NES 实机仿真)*

```bash
./scripts/setup_chimera.sh
```

### 3. 注册 `retrotas-mcp`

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

### 4. 常用命令

```bash
# 6502 静态漏洞扫描 + Z3 证明
retrotas scan --game results/timing-race/timing-race.nes --oracle all --z3

# 闭环 AutoPILOT 控制器示例 -> 导出 .fm2
python3 examples/autopilot_controller.py

# 分段 keep/discard WR 省帧寻优
retrotas hunt --game <rom.nes> --movie <baseline.txt> --autoresearch \
  --min-timesave 1 --min-rta-width 3 --export-fm2 /tmp/out_wr.fm2 --verify 10

# 零先验从第 0 帧自动探索漏洞
retrotas hunt --game <rom.nes> --autonomous --waves 3 --verify 10

# Track B 时序窗口扫描
retrotas scenario --config benchmarks/configs/timing_race.json --out /tmp/timing_out --overwrite
```

---

## `retrotas-mcp` 工具列表（`30` 个）

| 类别 | 工具名称 |
|---|---|
| **NES 与反汇编** | `open_nes_session`, `disassemble_6502`, `find_hazards_and_xrefs`, `step_nes_inputs`, `find_ram_variables`, `close_nes_session` |
| **静态与污点** | `find_code_for_ram`, `scan_static_flaws`, `scan_celeste_source_flaws` |
| **内存与接缝** | `inspect_nes_oam_and_ram`, `inspect_celeste_map`, `step_celeste_inputs`, `find_seam_targets` |
| **`AutoPILOT` 与寻路** | `run_nes_controller`, `reach_nes_target`, `reach_celeste_target` |
| **挖掘、预言机与冷验证** | `hunt_flaw`, `evaluate_wr_candidate`, `evaluate_ace_candidate`, `register_and_calibrate_probe`, `fuzz_from_checkpoint`, `inspect_hit`, `amplify_finding`, `get_finding_graph`, `verify_cold_replay` |
| **Celeste 与 Track B** | `open_celeste_session`, `fuzz_celeste`, `verify_celeste_cold_replay`, `scan_celeste_levels`, `run_timing_sweep_scenario` |

---

## 许可证

- 源代码、补丁、测试及合成测试 ROM 生成器采用 **MIT License**（[`LICENSE`](LICENSE)、[`NOTICE.md`](NOTICE.md)）。
- 配套 Chimera 许可声明：[`licenses/Chimera-LICENSE.txt`](licenses/Chimera-LICENSE.txt)、[`licenses/Chimera-NOTICE.txt`](licenses/Chimera-NOTICE.txt)。
- 作者：[Stanislav Zevatov](https://github.com/zevatov) • [t.me/vostr_dev](https://t.me/vostr_dev)
