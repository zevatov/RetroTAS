<div align="center">

🌐 [English](README.md) · **Русский** · [中文](README.zh-CN.md)

# RetroTAS (`retrotas-mcp`)

**Локальный MCP-сервер и Python CLI для статического 6502-анализа, поиска багов/скипов, замкнутого управления `.fm2` и анализа пофреймовых таймингов.**

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org)
[![Strict Mypy](https://img.shields.io/badge/mypy---strict-0EA5E9?style=for-the-badge)](pyproject.toml)
[![MCP Server](https://img.shields.io/badge/MCP-32%20инструмента-8B5CF6?style=for-the-badge)](docs/ARCHITECTURE.md#5-complete-retrotas-mcp-tool-catalog-32-tools)
[![Verification](https://img.shields.io/badge/Холодный%20реплей-10%2F10%20с%20кадра%200-22C55E?style=for-the-badge)](#как-это-работает)
[![License MIT](https://img.shields.io/badge/License-MIT-007AFF?style=for-the-badge)](LICENSE)

[ Архитектура ](#архитектура) • [ Как это работает ](#как-это-работает) • [ Результаты тестов ](#результаты-тестов-и-замеров) • [ Состояние кода ](#текущее-состояние-кода) • [ Роадмапа ](#ближайшая-роадмапа) • [ Быстрый старт ](#быстрый-старт)

</div>

---

**RetroTAS** — это локальный stdio **MCP-сервер** (`retrotas-mcp`, 32 инструмента) и Python CLI для **спидраннеров, TAS-авторов и реверс-инженеров ретро-игр**.

Вместо ручного поиска адресов памяти и перебора миллионов кадров ты подключаешь своего AI-агента (Claude Code, Codex CLI, Antigravity) напрямую к живому эмулятору через MCP:

- **Для спидраннеров и TAS:** автоматически ищет клипы сквозь стены, wrong-warp'ы и скипы; разделяет **самый быстрый (`fastest`) и самый прощающий (`most_forgiving`)** тайминг для живого RTA-исполнения; запускает замкнутые `.fm2` контроллеры (`AutoPILOT`) и посегментное выжимание кадров (`AutoResearch`); доказывает каждую находку **`10/10` холодными запусками с кадра `0`** строго легальным вводом (`allow_socd=False`).
- **Для разбора кода игр и QA:** без исходников и подсказок находит координаты, спрайты `OAM` и ID комнат; дизассемблирует все банки 6502; отслеживает поток ввода от кнопок (`$4016`) до багов физики и косвенных переходов (`JMP (ind)`); ловит софтлоки и выходы за карту в homebrew ROM.

---

## Архитектура

```mermaid
flowchart LR
  Agent["Агент / CLI"] <-->|"MCP stdio (32 инструмента)"| Server["retrotas-mcp + Sandbox"]
  Server --> Static["6502 Дизасм ($4010-$4013, Errata) + Taint + Concolic Z3 v2"]
  Server --> Nav["Поиск RAM/OAM + GameMemory + Warm Go-Explore Archive"]
  Server --> Auto["AutoPILOT (2400f AST-песочница) + AutoResearch (.fm2 keep/discard)"]
  Static & Nav & Auto --> Pool["RtQuickerNesPool (146k-271k fps) + chimera-run / ccleste"]
  Pool -->|"10/10 холодный реплей с кадра 0"| Proof["Проверенный .fm2 + .chimeraProject + JSON"]
```

- **Адаптеры (`retrotas/adapters/`)**: нативный C ABI [`quickernes_native.py`](retrotas/adapters/quickernes_native.py) (`251k–271k emu-fps`), FIFO-клиент `ChimeraPipeClient` + пул `ChimeraWorkerPool`, конвертер `.fm2` (`fm2.py`) и `ctypes`-адаптер Celeste Classic (`ccleste_adapter.py`).
- **Статика и память (`retrotas/analysis/`)**: 6502 дизассемблер (`disasm6502.py`), детекторы `$4016`/DPCM/`JMP ($xxFF)`/ZP-wrap/subpixel/lag-pause (`static_flaws.py`), Concolic Z3 Bridge (`concolic_z3.py`), память игры `.retrotas/memory/<sha16>/` (`game_memory.py`), авторазметка RAM/WRAM/OAM и пропуск меню (`ram_tracker.py`), швы `Seam Frontier` (`seam_frontier.py`).
- **Поиск и управление (`retrotas/fuzz/`)**: `Go-Explore` архив ячеек с MetroHash128 (`go_explore.py`), навигаторы (`navigator.py`), AST-песочница `run_nes_controller` + `AutoResearch` (`autopilot.py`), фаззер (`fuzzer.py`) и мутаторы (`mutators.py`, `amplifier.py`).
- **Оракулы и верификация (`retrotas/probes/`, `retrotas/verify/`)**: детекторы клипов/DPCM/лагов/subpixel (`detectors.py`), оракулы окон тайминга WR и строгого `< $8000` ACE (`oracles.py`), холодная проверка `10/10` (`verifier.py`).

Подробно: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Как это работает

1. **Пропуск интро и разметка RAM (без подсказок):** `auto_reach_gameplay_with_status` отслеживает переходы экранов по `CIRAM`/`PALRAM` (до `1500f`) и выходит в геймплей, после чего `auto_discover_nes_ram` автоматически находит адрес контроллера, 8/16-битные `X/Y` игрока, слот OAM и переменные комнат.
2. **Статика и `Seam Frontier`:** `disassemble_all_banks` + `scan_nes_static_flaws` разбирают банки ROM, достают `RTS`-таблицы указателей и трассируют ввод `$4016` до косвенных переходов и неограниченной математики; `find_nes_seam_targets` находит углы стен, швы экранов и наложения спрайтов.
3. **Замкнутый `AutoPILOT` и фаззинг:** агентский скрипт (`run_nes_controller`) управляет игрой по живой памяти/OAM с пробуждением по событиям (`scene_change` / `stagnation` / `reset` / `goal`), либо `hunt_autonomous_nes` / `ChimeraFuzzer` крутят мутации через `ChimeraWorkerPool`.
4. **Сегментный `AutoResearch` и тайминги:** `run_autoresearch_segments` режет маршрут по комнатам, тестирует варианты, оставляет только подтверждённые ускорения (`min_timesave`, `min_rta_width`), запоминает провальные стратегии в `RomAutoresearchCache` и экспортирует `.fm2`.
5. **Холодное доказательство (`10/10`):** каждый кандидат прогоняется с `0`-го кадра в `10` чистых процессах (`verify_chimera_cold` / `verify_celeste_cold`) без savestate и с фильтрацией SOCD.

---

## Результаты тестов и замеров

### Тесты и проверки кода (`v0.7.0`)

| Проверка | Покрытие | Статус |
|---|---|---|
| `mypy --strict retrotas timing_sweep.py benchmarks tests` | Все `69` файлов исходников, бенчмарков и тестов | **Pass (`0` ошибок)** |
| `python3 -W error::ResourceWarning -m unittest discover -s tests -v` | Полный локальный прогон (unit, 6502, Concolic Z3 v2, `libquickerNES`, `Go-Explore`, P4 калибровка, MCP) | **`94/94` пройдено (`0` ResourceWarning)** |
| `bash demo/check.sh` | Синтетический `timing-race.nes` и тест `--first-byte` | **Pass** |

### Бенчмарки ([`docs/BENCHMARKS.md`](docs/BENCHMARKS.md))

| Бенчмарк | Результат | Верификация | Отчёт |
|---|---|---|---|
| **Глубокие охоты Phase 4D (`v0.7.0`)** | **`2,400f` AutoPILOT** + **`120` волн Go-Explore** (`146k–184k emu-fps`), Concolic Z3 v2 (`10/10` *Nova* `0x9070`, *SBP* `0xC40D`), `0` DPCM FP | **`10/10`** (`socd=False`) | [`DEEP_HUNT_REPORT.md`](results/v7-deep-hunt/DEEP_HUNT_REPORT.md) |
| **Слепой тест 9 NES ROM (`v0.7.0`)** | **`9/9` вошли в геймплей (`intro_fallback=false`), `0` крашей, `0/9` FP** (`15.8s–46.9s` на игру, до `12.2x` быстрее v3) | Холодный прогон | [`cross_game_summary.json`](results/blind-9rom-v4d/cross_game_summary.json) |
| **In-Process `libquickerNES.dylib`** | **`251,799 emu-fps`** (`8` потоков) / **`271,092 emu-fps`** (`12` потоков), `0` отличий RAM от `chimera-run` | Паритет OK | [`tests/test_v4b_quickernes.py`](tests/test_v4b_quickernes.py) |
| **E2E `AutoPILOT -> Go-Explore -> AutoResearch`** | **`4/4` реальных ROM** (*Böbl* `+11f` AR / `44f` GE, *SBP* `+2f`/`48f`, *Miedow* `+18f`/`28f`, *Nova* `+12f`/`24f`) | **`10/10`** (`socd=False`) | [`e2e_summary.json`](results/v5-autopilot/e2e_summary.json) |
| **`ChimeraWorkerPool` (`48 x 24f`)** | `628.1 ms -> 58.18 ms` (**`10.8x`**); `timeline`: **`8.49x`**; `inspect(ram)`: **`5.9x`** | Паритет OK | [`benchmark.json`](results/v4-stage2-pool/benchmark.json) |
| **Celeste Classic (`ccleste`, `31` уровень)** | **`8/8`** комнат без ключа (`500m +70f`, `1300m +46f`, `1500m +40f`, `1900m +308f`, `3000m +34f`) + `182k+ fps` | **`10/10`** | [`v3_hunt_report.json`](results/v3-discovery-hunt/v3_hunt_report.json) |
| **Синтетика + Concolic Z3** | Знаковое переполнение **`+53f`**, клип **`+21f`** + Z3 синтез клипа стены, `slot-dispatch` -> **`full_ace`** | **`10/10`** | [`v2_audit_report.json`](results/v2-code-first-audit/v2_audit_report.json) |

---

## Текущее состояние кода (`v0.7.0`)

### Что уже работает надёжно
- **Постоянный нативный пул и честная верификация (`v0.7.0 P0`):** постоянный C++ threadpool (`std::condition_variable`), `WRAM` + аппаратный `OAM` в `MetroHash128`, согласованные маски `APUR`/`CHRR`/`NTAB`, беспропускная пофреймовая трасса `ROM PC`, `0` `ResourceWarning` и `O(1)` инкрементальный `ControllerApi.act()`. (DPCM помечается `requires_cycle_accurate_emu=True` без нарушения паритета с `chimera-run`.)
- **Trace-Guided Concolic Z3 v2 и точность статики (`v0.7.0 P1–P2`):** разделение `$4014 OAM_DMA` и DMC `$4010-$4013`, фильтр RMW-таблиц ROM, дедупликация `WR+ACE`, фильтрация `CIRAM`/`PALRAM` и активный срез главного цикла 6502 с `JSR`/`RTS`/`PHA`/`PLA`/`LUT`/`V`-флагом и живым ветвлением `10/10` (`solve_concolic_nes`).
- **Warm-Start 120-волновой `Go-Explore` и калибровка 9 ROM (`v0.7.0 P3–P4`):** омнинаправленный архив + novelty PC (`run_go_explore`), честное отделение `local_cell_shortcut` от аномалий физики, длинный прогон `AutoPILOT` `2,400f`, общая память `.retrotas/memory/` + `RomAutoresearchCache` и **`9/9` слепой прогон с `0/9` FP за `15.8s–46.9s`**.

### Дальнейшие цели
- **Автоматическая связка в `AutoResearch` (`P4E`):** подача сидов `Concolic Z3 v2` и `120`-волнового `Go-Explore` напрямую в посегментный `AutoResearch` по пройденным уровням + опциональная DPCM-проверка в `Mesen2`.
- **Выход на мульти-консоль (`v1.0.0`):** обобщение `ConsoleProfile` для **SNES (65816)**, **GB/GBC (LR35902)**, **GBA (ARM7TDMI)** и **Genesis (M68K)**.

---

## Роадмапа

- [x] **`v0.4.1` — Фаза 4A (`0` ложных срабатываний):** `9/9` в геймплее, `0` крашей, `0/9` FP на всех слепых NES ROM.
- [x] **`v0.5.0` — Фаза 4B (`>250k fps` нативное ядро и `Go-Explore`):** C ABI `libquickerNES.dylib`, `GoExploreArchive`, `GameMemory` и `4/4` сквозных `.fm2` с проверкой `10/10`.
- [x] **`v0.6.0` — Фаза 4C (детекторы 6502/DPCM/subpixel/lag и Concolic Z3):** `67/67` юнит- и интеграционных тестов пройдено.
- [x] **`v0.7.0` — Фаза 4D (постоянный пул C++, Concolic Z3 v2, warm `Go-Explore` и калибровка 9 ROM):** закрыты все узкие места аудита (`94/94` тестов без `ResourceWarning`, `69` файлов `mypy --strict`, `0/9` FP, живые 120-волновые охоты `@ 146k–184k emu-fps`).
- [ ] **`v1.0.0` — Мульти-консоль:** `ConsoleProfile` + **SNES / GB / GBA / Genesis**.

Детально: [`docs/ROADMAP.md`](docs/ROADMAP.md) · [`docs/HANDOFF.md`](docs/HANDOFF.md).

---

## Быстрый старт

### 1. Установка

```bash
git clone https://github.com/zevatov/RetroTAS.git
cd RetroTAS
pip install -e .
pip install -e ".[analysis,dev]"   # опционально: z3-solver, r2pipe, capstone, mypy
```

### 2. Сборка локального Chimera *(для запуска NES)*

```bash
./scripts/setup_chimera.sh
```

### 3. Подключение `retrotas-mcp`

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

### 4. Примеры команд

```bash
# Статический скан 6502 + Z3 свидетели
retrotas scan --game results/timing-race/timing-race.nes --oracle all --z3

# Пример замкнутого AutoPILOT-контроллера -> .fm2
python3 examples/autopilot_controller.py

# Сегментный keep/discard поиск WR-скипов
retrotas hunt --game <rom.nes> --movie <baseline.txt> --autoresearch \
  --min-timesave 1 --min-rta-width 3 --export-fm2 /tmp/out_wr.fm2 --verify 10

# Автономный поиск с кадра 0 без реплея
retrotas hunt --game <rom.nes> --autonomous --waves 3 --verify 10

# Промер окна тайминга (Трек Б)
retrotas scenario --config benchmarks/configs/timing_race.json --out /tmp/timing_out --overwrite
```

---

## Инструменты `retrotas-mcp` (`32`)

| Группа | Инструменты |
|---|---|
| **NES и дизассемблер** | `open_nes_session`, `disassemble_6502`, `find_hazards_and_xrefs`, `step_nes_inputs`, `find_ram_variables`, `close_nes_session` |
| **Статика, Concolic и Taint** | `find_code_for_ram`, `scan_static_flaws`, `solve_concolic_nes`, `scan_celeste_source_flaws` |
| **Память и `Seam Frontier`** | `inspect_nes_oam_and_ram`, `inspect_celeste_map`, `step_celeste_inputs`, `find_seam_targets` |
| **`AutoPILOT`, `Go-Explore` и навигация** | `run_nes_controller`, `run_go_explore`, `reach_nes_target`, `reach_celeste_target` |
| **Охотник, оракулы и реплей** | `hunt_flaw`, `evaluate_wr_candidate`, `evaluate_ace_candidate`, `register_and_calibrate_probe`, `fuzz_from_checkpoint`, `inspect_hit`, `amplify_finding`, `get_finding_graph`, `verify_cold_replay` |
| **Celeste и Трек Б** | `open_celeste_session`, `fuzz_celeste`, `verify_celeste_cold_replay`, `scan_celeste_levels`, `run_timing_sweep_scenario` |

---

## Лицензия

- Исходный код, патчи, тесты и генераторы синтетических ROM: **MIT License** ([`LICENSE`](LICENSE), [`NOTICE.md`](NOTICE.md)).
- Уведомления Chimera: [`licenses/Chimera-LICENSE.txt`](licenses/Chimera-LICENSE.txt), [`licenses/Chimera-NOTICE.txt`](licenses/Chimera-NOTICE.txt).
- Автор: [Stanislav Zevatov](https://github.com/zevatov) • [t.me/vostr_dev](https://t.me/vostr_dev)
