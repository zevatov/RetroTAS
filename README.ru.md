<div align="center">

🌐 [English](README.md) · **Русский** · [中文](README.zh-CN.md)

# RetroTAS (`retrotas-mcp`)

**Локальный MCP-сервер и Python CLI для статического 6502-анализа, поиска багов/скипов, замкнутого управления `.fm2` и анализа пофреймовых таймингов.**

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org)
[![Strict Mypy](https://img.shields.io/badge/mypy---strict-0EA5E9?style=for-the-badge)](pyproject.toml)
[![MCP Server](https://img.shields.io/badge/MCP-30%20инструментов-8B5CF6?style=for-the-badge)](docs/ARCHITECTURE.md#5-complete-retrotas-mcp-tool-catalog-30-tools)
[![Verification](https://img.shields.io/badge/Холодный%20реплей-10%2F10%20с%20кадра%200-22C55E?style=for-the-badge)](#как-это-работает)
[![License MIT](https://img.shields.io/badge/License-MIT-007AFF?style=for-the-badge)](LICENSE)

[ Архитектура ](#архитектура) • [ Как это работает ](#как-это-работает) • [ Результаты тестов ](#результаты-тестов-и-замеров) • [ Состояние кода ](#текущее-состояние-кода) • [ Роадмапа ](#ближайшая-роадмапа) • [ Быстрый старт ](#быстрый-старт)

</div>

---

**RetroTAS** — это локальный stdio **MCP-сервер** (`retrotas-mcp`, 30 инструментов) и Python CLI для **спидраннеров, TAS-авторов и реверс-инженеров ретро-игр**.

Вместо ручного поиска адресов памяти и перебора миллионов кадров ты подключаешь своего AI-агента (Claude Code, Codex CLI, Antigravity) напрямую к живому эмулятору через MCP:

- **Для спидраннеров и TAS:** автоматически ищет клипы сквозь стены, wrong-warp'ы и скипы; разделяет **самый быстрый (`fastest`) и самый прощающий (`most_forgiving`)** тайминг для живого RTA-исполнения; запускает замкнутые `.fm2` контроллеры (`AutoPILOT`) и посегментное выжимание кадров (`AutoResearch`); доказывает каждую находку **`10/10` холодными запусками с кадра `0`** строго легальным вводом (`allow_socd=False`).
- **Для разбора кода игр и QA:** без исходников и подсказок находит координаты, спрайты `OAM` и ID комнат; дизассемблирует все банки 6502; отслеживает поток ввода от кнопок (`$4016`) до багов физики и косвенных переходов (`JMP (ind)`); ловит софтлоки и выходы за карту в homebrew ROM.

---

## Архитектура

```mermaid
flowchart LR
  Agent["Агент / CLI"] <-->|"MCP stdio (30 инструментов)"| Server["retrotas-mcp + Sandbox"]
  Server --> Static["6502 Дизассемблер (8/16KB) + Taint ($4016 -> Sinks) + Z3"]
  Server --> Nav["Поиск RAM/OAM + Seam Frontier + Beam Search"]
  Server --> Auto["AutoPILOT (AST-песочница) + AutoResearch (.fm2 keep/discard)"]
  Static & Nav & Auto --> Pool["ChimeraWorkerPool (LRU, 10.8x) / ccleste (182k+ fps)"]
  Pool -->|"10/10 холодный реплей с кадра 0"| Proof["Проверенный .fm2 + .chimeraProject + JSON"]
```

- **Адаптеры (`retrotas/adapters/`)**: нативный FIFO-клиент `ChimeraPipeClient` + долгоживущий пул `ChimeraWorkerPool`, конвертер `.fm2` (`fm2.py`) и прямой `ctypes`-адаптер для Celeste Classic (`ccleste_adapter.py`).
- **Статика и память (`retrotas/analysis/`)**: многобанковый рекурсивный дизассемблер 6502 (`disasm6502.py`), taint-анализ от `$4016` и свидетели Z3/`r2pipe` (`static_flaws.py`), автопоиск RAM/WRAM/OAM и пропуск интро (`ram_tracker.py`), поиск физических швов `Seam Frontier` (`seam_frontier.py`).
- **Поиск и управление (`retrotas/fuzz/`)**: beam-search навигаторы (`navigator.py`), AST-песочница `run_nes_controller` + сегментный `keep/discard` `AutoResearch` (`autopilot.py`), параллельный фаззер (`fuzzer.py`) и taint-направленный `amplifier.py`.
- **Оракулы и верификация (`retrotas/probes/`, `retrotas/verify/`)**: детекторы аномалий (`detectors.py`), оракулы окон тайминга WR и строгого ACE (`oracles.py`), холодная проверка `10/10` (`verifier.py`).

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

### Тесты и проверки кода (`v0.4.0`)

| Проверка | Покрытие | Статус |
|---|---|---|
| `mypy --strict retrotas timing_sweep.py benchmarks tests` | Все `55` файлов исходников, бенчмарков и тестов | **Pass (`0` ошибок)** |
| `python3 -m unittest discover -s tests -v` | Полный локальный прогон (unit, 6502, AST, `.fm2`, MCP, NES/Celeste) | **`54/54` пройдено (`125.2s`)** |
| Прогон CI без бинарников Chimera | Чистый Python + AST + MCP + моки | **`35` пройдено, `19` пропущено, `0` ошибок** |
| `bash demo/check.sh` | Синтетический `timing-race.nes` и тест `--first-byte` | **Pass** |

### Бенчмарки ([`docs/BENCHMARKS.md`](docs/BENCHMARKS.md))

| Бенчмарк | Результат | Верификация | Отчёт |
|---|---|---|---|
| **`ChimeraWorkerPool` (`48 x 24f`)** | `628.1 ms -> 58.18 ms` (**`10.8x`**); `timeline`: **`8.49x`**; `inspect(ram)`: **`5.9x`** | Паритет OK | [`benchmark.json`](results/v4-stage2-pool/benchmark.json) |
| **Слепой тест 9 NES ROM (`v3.3 -> v4.0`)** | **`9/9` завершены (`0` крашей против `2` в v3.3)**; **`2.1x–4.3x`** быстрее; `6/9` с `0` FP; пройдены интро `1368f` (*Owlia*) и `1008f` (*Indivisible*) | Холодный прогон | [`cross_game_summary.json`](results/v4-blind-cross-test/cross_game_summary.json) |
| **Celeste Classic (`ccleste`, `31` уровень)** | **`8/8`** комнат без ключа (`500m +70f`, `1300m +46f`, `1500m +40f`, `1900m +308f`, `3000m +34f`) + скан `182k+ fps` | **`10/10`** | [`v3_hunt_report.json`](results/v3-discovery-hunt/v3_hunt_report.json) |
| **Реальный NES Homebrew (`Nova`, `SBP`, `Böbl`)** | Анализ 16 банков за `1.45с`, `TIER-2` (`+99..+945` новых PC), труба Böbl: **окно RTA `6f`** (`-6f`) | **`10/10`** | [`bobl_pipe`](results/bobl-pipe/report.json) |
| **Синтетика (`wrong-warp`, `clip`, `slot-ace`)** | Знаковое переполнение **`+53f`**, клип границ **`+21f`**, `JMP ($0025)` -> **`full_ace`** (`PC=$0027..$002B`) | **`10/10`** | [`v2_audit_report.json`](results/v2-code-first-audit/v2_audit_report.json) |

---

## Текущее состояние кода

### Что уже сделано хорошо
- **Аналитика и верификация:** многобанковый 6502 дизассемблер, `$4016` taint-граф, пул `ChimeraWorkerPool` (`10.8x`), жёсткий `10/10` холодный верификатор, `CelesteAdapter` (`8/8` скипов) и разделение окон тайминга (`fastest` vs `most_forgiving`).
- **Защита от крашей и шума (`v4.0`):** безопасная индексация WRAM (`$6000-$7FFF`) и зеркал (`>= $0800`) полностью убрала падения на 9-ROM тесте; `Sgt. Helmet`, `Indivisible`, `Nova`, `Miedow`, `Böbl` и `SBP` проходят с `0` ложных срабатываний.
- **`AutoPILOT` + `AutoResearch` MVP:** AST-песочница `run_nes_controller`, wake-события, `.fm2` туда-обратно с очисткой SOCD и кэш неудач `RomAutoresearchCache` проверены на синтетике и живых ROM.

### Что будет пересматриваться дальше
- **3 остаточных кейса из слепого прогона:** *GunTneR* (`2` `TIER-3`) и *Owlia* (`5` `TIER-3`) всё ещё поднимают `evaluate_ace_nes` на легитимных табличных переходах ROM; *Alter Ego* (`8` `TIER-2`) принимает обмен координатами с двойником за `velocity_or_coord_jump`; *Super Bat Puncher Demo* упирается в `intro_fallback` на анимированном меню.
- **Прослойка Waterbox (`~155 ms` холодный старт):** внутри `quickernes-aarch64.chimeraCore` работает Waterbox `core.wbx` через `chimera-run`. Планируется замена на прямой C ABI `libquickerNES` в памяти без IPC-оверхеда под `100k+ fps`.
- **Завязка на 2 KB NES RAM:** `Checkpoint.ram` и профилировщик жёстко рассчитаны на 2 KB памяти NES; для `SNES` (`128 KB` WRAM), `GBA` и `Genesis` нужна абстракция `ConsoleProfile`, снапшот-диффы и `capstone`.

---

## Ближайшая роадмапа

- **Следующий шаг (`v0.4.1` — `0` ложных срабатываний):** дочистить оставшиеся FP у *GunTneR*, *Owlia*, *Alter Ego* и пробить меню *Super Bat Puncher Demo*, чтобы получить чистые `0` FP на всех 9 ROM.
- **Среднесрочно (`v0.5.0` — нативная скорость и полные уровни на `AutoPILOT`):** собрать in-process `libquickerNES` (`100k+ fps`, сохраняя `10/10` холодный `chimera-run` как арбитр) и добавить универсальные навигационные примитивы для прохождения целых уровней с последующим сжатием `.fm2` через `AutoResearch`.
- **Дальше (`v1.0.0` — мульти-консоль):** вынести `ConsoleProfile` и подключить ядра **SNES (65816)**, **GB/GBC (LR35902)**, **GBA (ARM7TDMI)** и **Genesis (M68K)**.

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

## Инструменты `retrotas-mcp` (`30`)

| Группа | Инструменты |
|---|---|
| **NES и дизассемблер** | `open_nes_session`, `disassemble_6502`, `find_hazards_and_xrefs`, `step_nes_inputs`, `find_ram_variables`, `close_nes_session` |
| **Статика и Taint** | `find_code_for_ram`, `scan_static_flaws`, `scan_celeste_source_flaws` |
| **Память и `Seam Frontier`** | `inspect_nes_oam_and_ram`, `inspect_celeste_map`, `step_celeste_inputs`, `find_seam_targets` |
| **`AutoPILOT` и навигаторы** | `run_nes_controller`, `reach_nes_target`, `reach_celeste_target` |
| **Охотник, оракулы и реплей** | `hunt_flaw`, `evaluate_wr_candidate`, `evaluate_ace_candidate`, `register_and_calibrate_probe`, `fuzz_from_checkpoint`, `inspect_hit`, `amplify_finding`, `get_finding_graph`, `verify_cold_replay` |
| **Celeste и Трек Б** | `open_celeste_session`, `fuzz_celeste`, `verify_celeste_cold_replay`, `scan_celeste_levels`, `run_timing_sweep_scenario` |

---

## Лицензия

- Исходный код, патчи, тесты и генераторы синтетических ROM: **MIT License** ([`LICENSE`](LICENSE), [`NOTICE.md`](NOTICE.md)).
- Уведомления Chimera: [`licenses/Chimera-LICENSE.txt`](licenses/Chimera-LICENSE.txt), [`licenses/Chimera-NOTICE.txt`](licenses/Chimera-NOTICE.txt).
- Автор: [Stanislav Zevatov](https://github.com/zevatov) • [t.me/vostr_dev](https://t.me/vostr_dev)
