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
  Server --> Static["6502 反汇编 (8/16KB) + 污点 ($4016 -> Sinks) + Z3"]
  Server --> Nav["RAM/OAM 发现 + Seam Frontier + Beam Search"]
  Server --> Auto["AutoPILOT (AST 沙盒) + AutoResearch (.fm2 keep/discard)"]
  Static & Nav & Auto --> Pool["ChimeraWorkerPool (LRU, 10.8x) / ccleste (182k+ fps)"]
  Pool -->|"第 0 帧 10/10 冷重放"| Proof["已验证 .fm2 + .chimeraProject + JSON"]
```

- **适配层 (`retrotas/adapters/`)**：原生 FIFO `ChimeraPipeClient` + 常驻 LRU `ChimeraWorkerPool`、FCEUX `.fm2` 双向转换（`fm2.py`）、以及 Celeste Classic 的直连 `ctypes` 宿主（`ccleste_adapter.py`）。
- **静态与内存分析 (`retrotas/analysis/`)**：全 Bank 6502 递归下降反汇编（`disasm6502.py`）、`$4016` 输入污点图与 Z3/`r2pipe` 证明（`static_flaws.py`）、自动 RAM/WRAM/OAM 映射与片头突破（`ram_tracker.py`）、物理接缝探测 `Seam Frontier`（`seam_frontier.py`）。
- **搜索与控制 (`retrotas/fuzz/`)**：Beam-search 路径搜索（`navigator.py`）、AST 沙盒控制器 `run_nes_controller` 与分段 `keep/discard` `AutoResearch`（`autopilot.py`）、并行即时存档模糊测试（`fuzzer.py`）和污点放大器（`amplifier.py`）。
- **预言机与验证 (`retrotas/probes/`, `retrotas/verify/`)**：异常检测器（`detectors.py`）、WR 时序窗口与严格 ACE 判定（`oracles.py`）、零存档 `10/10` 冷启动验证器（`verifier.py`）。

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

### 测试门禁 (`v0.4.0`)

| 检查项 | 覆盖范围 | 结果 |
|---|---|---|
| `mypy --strict retrotas timing_sweep.py benchmarks tests` | 全部 `55` 个源码、基准与测试文件 | **Pass（`0` 错误）** |
| `python3 -m unittest discover -s tests -v` | 完整本地测试（单元、6502、AST、`.fm2`、MCP、NES/Celeste） | **`54/54` 通过（`125.2s`）** |
| 无 Chimera 二进制的 CI 模拟 | 纯 Python + AST + MCP + 模拟测试 | **`35` 通过，`19` 跳过，`0` 失败** |
| `bash demo/check.sh` | 合成 `timing-race.nes` 扫描与 `--first-byte` 回归 | **Pass** |

### 基准测试（[`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)）

| 基准项 | 实测结果 | 冷验证 | 报告 |
|---|---|---:|---|
| **`ChimeraWorkerPool`（`48 x 24f`）** | `628.1 ms -> 58.18 ms`（**`10.8x`**）；`timeline`：**`8.49x`**；`inspect(ram)`：**`5.9x`** | 一致性 OK | [`benchmark.json`](results/v4-stage2-pool/benchmark.json) |
| **9 款 NES ROM 盲测（`v3.3 -> v4.0`）** | **`9/9` 完赛（`0` 崩溃，对比 v3.3 曾有 `2` 崩溃）**；提速 **`2.1x–4.3x`**；`6/9` 达成 `0` 误报；突破 `1368f`（*Owlia*）与 `1008f`（*Indivisible*） | 全程冷启动 | [`cross_game_summary.json`](results/v4-blind-cross-test/cross_game_summary.json) |
| **Celeste Classic（`ccleste`，`31` 关）** | 解决 **`8/8`** 无钥匙跳关（`500m +70f`、`1300m +46f`、`1500m +40f`、`1900m +308f`、`3000m +34f`）+ `182k+ fps` 全扫 | **`10/10`** | [`v3_hunt_report.json`](results/v3-discovery-hunt/v3_hunt_report.json) |
| **真实自制 NES（`Nova`、`SBP`、`Böbl`）** | `16` Bank 全扫描（`1.45s`）、`TIER-2` 新路径（`+99..+945` PRG PC）、Böbl 水管 **6f RTA 容错窗口**（`-6f`） | **`10/10`** | [`bobl_pipe`](results/bobl-pipe/report.json) |
| **合成漏洞（`wrong-warp`、`clip`、`slot-ace`）** | 有符号下溢 **`+53f`**、穿墙 **`+21f`**、`JMP ($0025)` -> **`full_ace`**（`PC=$0027..$002B`） | **`10/10`** | [`v2_audit_report.json`](results/v2-code-first-audit/v2_audit_report.json) |

---

## 当前代码状态

### 表现稳定的部分
- **核心分析与验证：** 6502 全 Bank 反汇编、`$4016` 污点图、`ChimeraWorkerPool`（`10.8x`）、第 0 帧 `10/10` 冷验证、`CelesteAdapter`（`8/8` 跳关）及 Track B `fastest` vs `most_forgiving` 窗口分离。
- **盲测加固（`v4.0`）：** 安全 WRAM（`$6000-$7FFF`）与镜像区（`>= $0800`）索引彻底消除了 9 ROM 套件崩溃；`Sgt. Helmet`、`Indivisible`、`Nova`、`Miedow`、`Böbl`、`SBP` 均已 `0` 误报。
- **`AutoPILOT` + `AutoResearch` MVP：** 沙盒化的 `run_nes_controller` MCP 工具、唤醒事件、带 SOCD 清理的 `.fm2` 双向转换及 `RomAutoresearchCache` 已在合成和真实 ROM 上验证通过。

### 后续将重点重构与改进的部分
- **盲测剩余 3 处误报边界：** *GunTneR*（`2` `TIER-3`）与 *Owlia*（`5` `TIER-3`）仍会在正常 ROM 间接跳转表触发 `evaluate_ace_nes`；*Alter Ego*（`8` `TIER-2`）会把合法的双角色位置互换识别为 `velocity_or_coord_jump`；*Super Bat Puncher Demo* 动画标题菜单卡在 `intro_fallback`。
- **Waterbox 启动开销（`~155 ms` 冷池启动）：** `quickernes-aarch64.chimeraCore` 内嵌 Waterbox `core.wbx`。计划编译原生进程内 C ABI `libquickerNES` 消除 IPC 开销，迈向 `100k+ fps`。
- **2 KB NES RAM 绑定假设：** `Checkpoint.ram` 与差分分析目前耦合 2 KB 内存；扩展至 SNES（`128 KB` WRAM）、GBA 与 Genesis 需要统一 `ConsoleProfile`、快照差分与 `capstone` 反汇编。

---

## 近期路线图

- **近期（`v0.4.1` — `0` 误报）：** 消除 *GunTneR*、*Owlia*、*Alter Ego* 剩余误报并突破 *Super Bat Puncher Demo* 菜单，实现 9 款盲测 ROM 全面 `0` 误报。
- **中期（`v0.5.0` — 原生速度与整关 `AutoPILOT`）：** 编译进程内 `libquickerNES`（`100k+ fps`，保留 `chimera-run` `10/10` 作为最终仲裁），为 `run_nes_controller` -> `AutoResearch` 增加通用 2D/房间推进原语，输出多关卡优化 `.fm2`。
- **远期（`v1.0.0` — 多主机扩展）：** 抽象 `ConsoleProfile` 并接入 **SNES (65816)**、**GB/GBC (LR35902)**、**GBA (ARM7TDMI)** 与 **Genesis (M68K)** 核心。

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
