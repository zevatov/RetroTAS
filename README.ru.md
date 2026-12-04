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

### Тесты и проверки кода (`v0.8.0`)

| Проверка | Покрытие | Статус |
|---|---|---|
| `mypy --strict retrotas timing_sweep.py benchmarks tests` | Все `72` файлов исходников, бенчмарков и тестов | **Pass (`0` ошибок)** |
| `python3 -W error::ResourceWarning -m unittest discover -s tests -v` | Полный локальный прогон (unit, 6502, Concolic Z3 v2, `libquickerNES`, `Go-Explore`, P4 калибровка, Phase 4E и Mesen2, MCP) | **`99/99` пройдено (`0` ResourceWarning)** |
| `bash demo/check.sh` | Синтетический `timing-race.nes` и тест `--first-byte` | **Pass** |

### Бенчмарки ([`docs/BENCHMARKS.md`](docs/BENCHMARKS.md))

| Бенчмарк | Результат | Верификация | Отчёт |
|---|---|---|---|
| **Known Glitch & Live Scoreboard Phase 4E (`v0.8.0`)** | **`8/8` (`100%`)** NES-архетипов (`7/7` динам. `10/10` + `1` статика DPCM), **`8/8` (`100%`)** скипов Celeste, **`4/4`** замкнутых homebrew-прогонов (*Böbl* `+1120f` петля AP, *SBP* `+11f`, *Miedow* `+162f`, *Nova* `+71f` @ `145.8k–187.4k fps`) | **`10/10`** (`socd=False`) | [`KNOWN_GLITCH_REPORT.md`](results/v8-known-glitches/KNOWN_GLITCH_REPORT.md) |
| **Слепой тест 9 NES ROM (`v0.8.0`)** | **`9/9` вошли в геймплей (`intro_fallback=false`), `0` крашей, `0/9` FP** (`15.8s–47.6s` на игру) | Холодный прогон | [`cross_game_summary.json`](results/blind-9rom-v4e/cross_game_summary.json) |
| **Глубокие охоты Phase 4D (`v0.7.0`)** | **`2,400f` AutoPILOT** + **`120` волн Go-Explore** (`146k–184k emu-fps`), Concolic Z3 v2 (`10/10` *Nova* `0x9070`, *SBP* `0xC40D`), `0` DPCM FP | **`10/10`** (`socd=False`) | [`DEEP_HUNT_REPORT.md`](results/v7-deep-hunt/DEEP_HUNT_REPORT.md) |
| **In-Process `libquickerNES.dylib`** | **`251,799 emu-fps`** (`8` потоков) / **`271,092 emu-fps`** (`12` потоков), `0` отличий RAM от `chimera-run` | Паритет OK | [`tests/test_v4b_quickernes.py`](tests/test_v4b_quickernes.py) |
| **`ChimeraWorkerPool` (`48 x 24f`)** | `628.1 ms -> 58.18 ms` (**`10.8x`**); `timeline`: **`8.49x`**; `inspect(ram)`: **`5.9x`** | Паритет OK | [`benchmark.json`](results/v4-stage2-pool/benchmark.json) |
| **Celeste Classic (`ccleste`, `31` уровень)** | **`8/8`** комнат без ключа (`500m +70f`, `1300m +46f`, `1500m +40f`, `1900m +308f`, `3000m +34f`) + `182k+ fps` | **`10/10`** | [`v3_hunt_report.json`](results/v3-discovery-hunt/v3_hunt_report.json) |
| **Синтетика + Concolic Z3** | Знаковое переполнение **`+53f`**, клип **`+21f`** + Z3 синтез клипа стены, `slot-dispatch` -> **`full_ace`** | **`10/10`** | [`v2_audit_report.json`](results/v2-code-first-audit/v2_audit_report.json) |

---

## Текущее состояние кода (`v0.8.0`)

### Что уже работает надёжно
- **Замкнутый конвейер Phase 4E (`v0.8.0`):** анти-осцилляционный `AutoPILOT` (отслеживание `rel_x` и прорыв по `scene_transitions`), адресный `Concolic Z3 v2` (`target_pcs`, до `160` инструкций), тёплый `Go-Explore` и сегментный `AutoResearch` по `WaypointSegment` и комнатам (`run_phase4e_campaign`, `retrotas hunt --phase4e`), подтверждённый **`4/4` холодными `.fm2` (`+11f..+1120f` vs базовый автопилот)**, **`8/8` (`100%`)** классических NES-глитчей и **`8/8` Celeste**.
- **Постоянный пул и цикл-точная граница (`v0.7.0–v0.8.0`):** постоянный C++ threadpool (`RtQuickerNesPool`), `WRAM`+`OAM` в `MetroHash128`, беспропускная трасса `ROM PC`, `O(1)` `ControllerApi.act()`, а также опциональный `Mesen2`-кроссчекер (`verify_nes_with_mesen2`, `--mesen-bin`; честно фиксирует `mesen2_not_installed` при отсутствии бинарника).
- **Слепая калибровка `0/9` FP (`v0.7.0–v0.8.0`):** разделение `$4014` и DMC `$4010-$4013`, фильтры RMW/init/хитбоксов и **`9/9` вход в геймплей (`intro_fallback=false`, `0` крашей, `0/9` FP)** за `15.8s–47.6s` на игру.

### Куда расти дальше: Фаза 4F (`v0.9.0`, доводим алгоритмы до идеала — без мульти-консоли)
- **`CIRAM`-фильтр `Go-Explore` и 2-фазные `room_addrs` (`P0–P1`):** исключить скроллы/респауны в длинном `Go-Explore` при `room_addrs=[]` (*Nova*, *Böbl*) по `CIRAM`-диффу (без HUD) и донаходить `room_addrs` после `300–600f` прохода `AutoPILOT` (сейчас у `5/9` ROM на старте `room_addrs=[]`).
- **Детектор конца уровня, многокадровый `Concolic Z3 v2.5` и живой `Mesen2` (`P2–P4`):** авто-фиксация `stage_clear`/`boss_hp`, разворот 6502 Z3 на `4–12` кадров для инерции/субпикселей и живая проверка `$4010-$4013` DPCM на `Mesen2`.
- **MCP-инструменты и визуальные отчёты (`P5`):** вывести `run_campaign_nes` и `verify_with_mesen2` в `retrotas-mcp` (`34` инструмента) + Markdown/PNG отчёты (`до/триггер/после`) для спидраннеров.
- **Мульти-консоль (`v1.0.0`, строго заморожена до завершения Фазы 4F):** `ConsoleProfile` для **SNES (65816)**, **GB/GBC (LR35902)**, **GBA (ARM7TDMI)** и **Genesis (M68K)**.

---

## Роадмапа

- [x] **`v0.4.1` — Фаза 4A (`0` ложных срабатываний):** `9/9` в геймплее, `0` крашей, `0/9` FP на всех слепых NES ROM.
- [x] **`v0.5.0` — Фаза 4B (`>250k fps` нативное ядро и `Go-Explore`):** C ABI `libquickerNES.dylib`, `GoExploreArchive`, `GameMemory` и `4/4` сквозных `.fm2` с проверкой `10/10`.
- [x] **`v0.6.0` — Фаза 4C (детекторы 6502/DPCM/subpixel/lag и Concolic Z3):** `67/67` юнит- и интеграционных тестов пройдено.
- [x] **`v0.7.0` — Фаза 4D (постоянный пул C++, Concolic Z3 v2, warm `Go-Explore` и калибровка 9 ROM):** закрыты все узкие места аудита (`94/94` тестов без `ResourceWarning`, `69` файлов `mypy --strict`, `0/9` FP, живые 120-волновые охоты `@ 146k–184k emu-fps`).
- [x] **`v0.8.0` — Фаза 4E (замкнутая цепочка в `AutoResearch`, waypoints, хук `Mesen2`, `8/8` Scoreboard и опенсорс-чистота):** `run_phase4e_campaign` (`--phase4e`), `WaypointSegment`, `target_pcs` Concolic Z3 v2, `verify_nes_with_mesen2`, **`8/8` NES-архетипов**, **`8/8` Celeste**, `4/4` homebrew `10/10` cold, чистый CI без `.build/`, `99/99` тестов и `72` файла `mypy --strict`.
- [ ] **`v0.9.0` — Фаза 4F (доведение вертикальных алгоритмов NES/C до идеала):** `CIRAM`-фильтр длинного `Go-Explore`, 2-фазные `room_addrs`, детектор конца уровня/босса, многокадровый `Concolic Z3 v2.5` (`4–12f`), живая сверка `Mesen2` и `34` MCP-инструмента + PNG-отчёты.
- [ ] **`v1.0.0` — Мульти-консоль *(после завершения Фазы 4F)*:** `ConsoleProfile` + **SNES / GB / GBA / Genesis**.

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

### 2. Сборка локального Chimera и нативного ядра *(для запуска NES)*

```bash
./scripts/setup_chimera.sh         # Оракул Chimera (холодная проверка 10/10)
./scripts/build_quickernes.sh      # Опционально: нативный libquickerNES (>250k emu-fps)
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

# Полный замкнутый цикл Phase 4E: AutoPILOT -> Concolic v2 -> Go-Explore -> AutoResearch
retrotas hunt --game <rom.nes> --phase4e --autopilot-frames 2400 --waves 100 --verify 10 \
  --export-fm2 /tmp/out_phase4e.fm2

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
