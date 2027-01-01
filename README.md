Аудит локальных LLM в статике: проверка целостности, формата и безопасности файлов моделей.

## Что это

`Audit-LLM` — CLI-инструмент для проверки локальных LLM-моделей на:

- **Целостность** — не изменился ли файл с момента последней проверки (SHA-256 + HMAC-подписанный эталон)
- **Формат** — валиден ли заголовок (GGUF, safetensors) + метаданные модели
- **Безопасность** — статический анализ pickle-кода в `.pt`/`.pth`/`.bin`/`.ckpt`/`.pkl`/`.joblib` и контейнерах (ZIP/TAR/GZIP/NPY); `.dill` — **не pickle** (не эмулируется как pickle-совместимый; `unsupported_format`)

## Возможности

- SHA-256 хеширование с эталоном, подписанным HMAC
- Проверка заголовков GGUF (architecture, context_length, quantization, license) и safetensors
- **Magic bytes detection** (`MagicCheck`) — быстрая классификация формата (GGUF, HDF5, TFLite, GGML, ZIP, pickle) до `hash`
- **Статический анализ pickle** без выполнения: эмулятор стека (OpcodeEmulator), резолв STACK_GLOBAL/INST/OBJ через memo (CVE-2025-71325)
- Контейнеры: ZIP/TAR/GZIP/NPY, рекурсия, бюджет распаковки (защита от Zip Bomb)
- RuleEngine: hard/soft blocklist + контекстные правила (reduce_chain, many_reduces, dynamic_global)
- **Политики**: strict / balanced (дефолт) / permissive
- Карантин подозрительных файлов с метаданными
- **Прогресс-бар с ETA**, общим прогрессом по всем файлам, скоростью текущей проверки
- **Per-check строки** (`✓ hash pass 125 ms`) + **per-file duration**
- **Автодополнение** команд и путей в shell, история (`~/.auditllm_history`), горячие клавиши (`Ctrl+C/D/L/R`)
- JSON-вывод для CI/CD
- Коды возврата для автоматизации
- **Инкрементальный аудит**: `--new-only` — только новые файлы
- **Promote**: добавить проверенные файлы в эталон без пересканирования
- **Report**: последний audit из лога / детали конкретного файла из state
- **Reset**: сброс эталона, state и лога с бэкапом
- **Trust**: проверка репутации HF-репозитория + **security status** (safe/unsafe/unknown)
- **Эталон update**: `etalon update` — синхронизация эталона с диском (удаление отсутствующих) без пересчёта хешей
- **State cleanup**: `etalon update` чистит `state.json` от «мёртвых» записей (опционально `--keep-state`)
- **Сканер**: `min_size`, `include_ext`/`exclude_ext`, `exclude_patterns` (`.git`, `__pycache__`, `*.tmp`)
- Расширяемая архитектура через абстракцию `Check` (`SUPPORTED`, `depends_on`, `cancel_check`)

## Установка

```bash
git clone <repo> ~/audit_llm
cd ~/audit_llm

python -m venv venv
source venv/bin/activate

pip install -e ".[dev]"
```

## Настройка

Создать `.env` в корне проекта:

```
AUDIT_SECRET_KEY=your-super-secret-key-at-least-32-chars
```

Опционально — `config.toml`:

```toml
[paths]
models_dir = "/mnt/data/models"
data_dir = "/var/lib/audit-llm"
quarantine_dir = "/var/lib/audit-llm/quarantine"

[scanner]
min_size = 1048576          # 1 МБ — отсекать мелкие файлы
include_ext = [".gguf", ".safetensors"]
exclude_ext = [".tmp"]
```

**Приоритеты:** CLI-флаги > `config.toml` > дефолты (внутри проекта).

## Быстрый старт

```bash
# 1. Положить модели в models/
cp model.gguf models/

# 2. Создать эталон (HMAC-подписанный)
auditllm init

# 3. Проверить
auditllm audit

# 4. Посмотреть реестр
auditllm list

# 5. Инкрементальный аудит (только новые)
auditllm audit --new-only
auditllm promote   # добавить проверенные в эталон
```

## CLI

### `init` — создать эталон

```bash
auditllm init
auditllm init --models-dir /mnt/data/models --data-dir /var/lib/audit-llm
auditllm init --min-size 0    # все файлы (включая мелкие)
```

### `audit` — проверить модели

```bash
auditllm audit                              # полная проверка
auditllm audit model.gguf                    # один файл
auditllm audit --new-only                    # только новые файлы
auditllm audit --new-only --update-etalon    # проверить + добавить в эталон
auditllm audit --new-only --update-etalon --allow-partial-update  # + удалить absent
auditllm audit --check hash --check header  # только конкретные проверки
auditllm audit --no-quarantine               # не перемещать в карантин
auditllm audit --no-progress                 # без прогресс-бара
auditllm audit --min-size 0                  # все файлы
auditllm audit --include-ext .gguf           # только .gguf
auditllm audit --exclude-ext .tmp            # исключить .tmp
```

**Коды возврата:** `0` — чисто, `1` — added/removed, `2` — modified/fail проверок.

Файл с pickle-расширением < `min_size` (дефолт 1 MB) → `skipped_too_small` + код `1` (не `0`); `--min-size 0` — проверить всё. `0` = проверено и чисто.

### `list` — реестр проверенных моделей

```bash
auditllm list
auditllm list --all          # включая «мёртвые» (нет на диске / нет в эталоне)
auditllm list --json
```

Показывает: имя, размер, наличие на диске, в эталоне ли, статусы проверок, **Time**, дата последней проверки.  
**Сортировка:** здоровые → не в эталоне → мёртвые.  
`summary.etalon_verified` (JSON) + warning в **`stderr`** при `--json`, если подпись эталона не совпадает (HMAC — один `hmac.new` на JSON эталона, без пересчёта хешей файлов; `in_etalon` при этом — по unverified, с индикатором).

### `inbox` — что лежит в папке сейчас

```bash
auditllm inbox
auditllm inbox --new-only    # только непроверенные
auditllm inbox --json
```

Показывает: имя, размер, статус в реестре, в эталоне ли. **Сортировка:** verified → modified → new.  
`summary.etalon_verified` + warning в `stderr` при `--json` (как в `list`).

### `inspect` — ручной анализ (без сохранения)

```bash
auditllm inspect model.gguf              # быстрые проверки (magic + header + pickle)
auditllm inspect model.gguf --show hash  # + hash (медленно; показывает прогресс-бар)
auditllm inspect --all                    # все файлы в папке
auditllm inspect model.gguf --search "llama"     # поиск по metadata/opcodes
auditllm inspect model.gguf --json
auditllm inspect model.pth --findings                       # структурированный список findings
# → dangerous[] = [{category: "reduce_taint", ...}] — tainted-значение достигло REDUCE
auditllm inspect model.pth --findings --pickle-policy permissive  # разбор без блокировки
auditllm inspect model.pth --pickle-policy strict           # строгий режим
auditllm inspect model.pth --pickle-strict-allowlist        # allowlist: неизвестный глобал → major
auditllm inspect model.pth --disasm                         # полный disassembly потока (все опкоды, лимит 1000)
auditllm inspect model.pth --container                      # дерево вложенных контейнеров (outer.zip!inner.zip!data.pkl)
auditllm inspect model.gguf --show hash --no-progress       # без прогресс-бара
```

**Большие потоки:** `--max-stream-bytes` N (дефолт 50 MB) и `--max-unpack-budget-mb N` (дефолт 200 MB) — переопределить лимиты inspect (не audit). Для файла > 50 MB — truncated_stream (fail-closed); для распаковки > 200 MB — budget_exceeded. Проверить весь поток: `auditllm inspect <file> --max-stream-bytes 600000000 --max-unpack-budget-mb 600 --findings`.

**Ручной анализ:** `--search PATTERN` — поиск по `header.metadata` и `pickle.disassembly`.  

**Режимы вывода pickle:** `--findings` (только findings), `--disasm` (весь поток опкодов), `--container` (дерево контейнеров). Взаимоисключающие с `--json` и между собой.

#### Ручная проверка pickle: что искать

`inspect` уже прогнал опкоды и сформировал `dangerous[]` (critical) и `warnings[]` (major/minor). Ручная проверка **не** заменяет `inspect`, но помогает **перепроверить** подозрительный файл (недоверенный источник, «fine-tuned» от третьего лица).

**Путь в shell:** `inspect <path>` понимает относительный путь **от текущей директории** (cwd), **не** от `models_dir`. В `auditllm shell` используй абсолютный путь или путь от cwd; `inspect --all` — все файлы из `models_dir`.

**Порядок:**

1. **`dangerous[]` — смотреть первым.** Если пуст — RCE-гаджетов **не найдено** (но `inspect` — **не** sandbox, см. «Что НЕ покрывает»). Если **не** пуст — категории:
   - `hard_block` / `reduce_return_hard_block` — `os.system`/`eval`/`subprocess`/... **достигли** стока;
   - `reduce_taint` — tainted-значение (в т.ч. `HARD`) достигло `REDUCE`;
   - `sink_taint` — tainted-значение достигло `BUILD`/`SETITEM`/`OBJ`/`INST`;
   - `build_unknown_state` — `BUILD` на класс вне `SAFE_GLOBALS` с tainted state;
   - `reduce_chain` / `reduce_chain_soft` — `REDUCE` на hard/soft-global (только если **достиг** стока);
   - `dynamic_global` — `STACK_GLOBAL` с не-строками на стеке (обфускация; `critical` при достигнутом tainted-стоке — C1);
   - `parse_error_fail_closed` / `memo_miss_fail_closed` / `unknown_opcode_fail_closed` — рассинхрон эмулятора с CPython (fail-closed);
   - `data_plane_exec` — payload в данных (`pickle.loads(marshal.loads(...))` и т.п.);
   - `container_path_traversal` — path traversal в ZIP/TAR (`../`, абсолютные пути).

2. **`warnings[]` — отфильтровать шум.** Для легитимных torch-моделей **ожидаемы**:
   - `soft_major` — `torch.*`/`numpy.*`/`subprocess.*` (модуль опасен, но **вызов** легитимен: `_rebuild_tensor_v2`, `HalfStorage`);
   - `many_reduces` — 100+ `REDUCE` (норма для state_dict с сотнями тензоров);
   - `unknown_import` — `collections.OrderedDict` и т.п. (minor, не в allowlist);
   - `truncated_stream` / `budget_exceeded` — **fail-closed** (V1a): `major` → `fail` в `balanced`/`permissive`; это защита (файл > 50 MB stream / > 200 MB unpack), но вердикт — **fail**;
   - `memo_miss` — **теперь `critical`** (`memo_miss_fail_closed`, `dangerous[]`): `BINGET` неизвестного слота (рассинхрон эмулятора с CPython).

`warnings[]` сгруппированы по `(type, module)` — `{type, category, severity, module, count, positions[:5], message, inner_file}`. `count` — сколько повторов (`truncated_stream` ×4 → 1 запись); `soft_major` с разными `module` — отдельные записи (не сжимаются). `parse_warnings`/`dangerous[]` — не группируются.

3. **`inspect --disasm` — точечный grep по опасным global.** Точный вариант (с `\b` и `grep -v`, иначе сотни ложных строк).
   **В zsh/CLI** pipe работает; **в `auditllm shell` — нет** (используй `--search PATTERN`; pipe-токены попадают в пути и дают `file_not_found`):

   ```zsh
   auditllm inspect /abs/path/model.pth --disasm \
     | grep -Ei "(\b(os|posix|nt|subprocess)\b|builtins\.(eval|exec|__import__)|importlib|ctypes|socket|shutil|pty)" \
     | grep -v "torch\|collections" \
     || echo "no suspicious globals"
   ```

   `no suspicious globals` — RCE-гаджетов по именам **нет**. Иначе — смотреть `pos` и контекст (`REDUCE` рядом? `POP` до стока?).

4. **`inspect --disasm` — `__main__` и `_load_from_bytes`.** Отдельно опасны:
   - `GLOBAL '__main__ ...'` — класс из `__main__` (потенциальный `__setstate__` с побочными эффектами);
   - `torch.storage._load_from_bytes` — **вложенный** `torch.load` без `weights_only`.

   **В zsh/CLI** (в shell — `--search __main__` / `--search _load_from_bytes`):

   ```zsh
   auditllm inspect /abs/path/model.pth --disasm | grep -E "(__main__|_load_from_bytes)"
   ```

5. **`inspect --findings`** — структурированный список (code/severity/module/pos) **без** полного disasm. Удобно для **быстрой** триажи.

6. **`inspect --container`** — дерево вложенности (`outer.zip!inner.zip!data.pkl`). Если `data.pkl` **не** в корне — проверить **все** уровни (`--disasm` показывает `inner_file`).

**Чего НЕ делать:** не загружать файл в Python/torch, пока `dangerous[]` не пуст и `--disasm`-grep не пуст — это **не** sandbox.

**GGUF metadata:** architecture, context_length, embedding_length, block_count, quantization, license, rope.freq_base, head_count_kv и др.


### `load-check` — верификация невидимых мест (отдельный режим)

```bash
auditllm load-check model.pth            # subprocess + timeout 30s + strace
auditllm load-check model.pth --json
auditllm load-check model.pth --timeout 60
```
**Отдельный режим** (не `checks/`, свой контракт): проверяет **тело** `__setstate__`/`__init__`/`__reduce__` consumer-класса и **вложенную загрузку/eval в хосте после вердикта** — то, что статический анализ опкодов не видит. **Не заменяет** `audit`/`inspect`; порядок: `audit → load-check → report`.

**`consumer`** — `pickle`/`torch`/`joblib`/`dill`; magic приоритетнее расширения (`0x80` → `pickle`; `PK` → `torch`); `torch` не установлен → `exception` → код 1. `--timeout N` — таймаут дочернего процесса (дефолт 30 с).

**Три exit-кода:**
- `0` — загрузилось, след в cwd/allowlist (без `execve`/сети); `reason: "clean"`;
- `1` — не воспроизвелось (`exception`/`timeout`/`oom`/`strace_unavailable`);
- `2` — вышло за cwd (`execve_outside_cwd`/`openat_outside_cwd`/`network_socket`).

**`strace`-правила** (`strace -f -e trace=execve,openat,connect`):
- `execve` **кроме первого** (запуск `python`) → выход (даже `/usr/bin/id` — не allowlist для `execve`);
- `openat` вне cwd/allowlist/файла-аргумента → выход;
- `connect` `AF_INET`/`AF_INET6` → выход; `AF_UNIX` — **нет** (системные сокеты NSS/systemd);
- `strace`-escape (октальные `\320\227` → `З`) декодируется до сравнения.

**Allowlist `openat`** (собран фактически на `legit_import.pkl`/`legit.dill`): `/usr/`, `/lib/`, `/lib64/`, `/etc/ld.so*`, `/proc/self/`, `/dev/null`, `/dev/urandom`, `/tmp/`, venv, cwd. **Оговорка:** `openat` в `/tmp/` не считается выходом (dill-temp); гаджет только с `open` в `/tmp/` без `execve`/сети не ловится — вне контракта.

**`sys.modules` diff** — в дочернем `-c` (маркер `LC_SYS_MODULES_DIFF=` в stderr), диагностика.

**`strace` fallback** — нет `strace`/`ptrace` → код 1 `strace_unavailable`.

**shell:** `load-check <file>` распознан (`-` → `_`).

**Приёмка:** `main_class_clean_state.pkl` → 2, `jsonpickle_chain.pkl` → 2, `legit.pth` → 0; `Wan2.1_VAE.pth` (torch не установлен) → 1 (`exception`).



### `promote` — из state в эталон (без сканирования)

```bash
auditllm promote                       # добавить все pass/warn из state
auditllm promote model.gguf            # конкретный файл
auditllm promote model.gguf --force    # даже с fail
auditllm promote --dry-run             # показать, не менять
```

**Мгновенно** — не сканирует файлы. После `promote` → `hash = [OK]` в `list`.

Требует полной проверки: в state должны быть результаты magic и pickle (константа PROMOTE_REQUIRED_CHECKS). Если файл проверялся только с --check hash --check header, promote откажет (⛔ Пропущены (неполная проверка)) — иначе файл попал бы в эталон без проверки pickle. Обход — --force (осознанно).

### `etalon update` — синхронизация эталона с диском

```bash
auditllm etalon update --dry-run       # показать, что будет удалено
auditllm etalon update                 # интерактивно (введи 'yes')
auditllm etalon update --yes           # без подтверждения (CI)
auditllm etalon update --yes --keep-state  # не чистить state
```

**Удаляет** из эталона записи, которых нет на диске. **Не добавляет** новые (для этого `audit --update-etalon`).  
**Чистит** `state.json` от «мёртвых» (если не `--keep-state`).

### `report` — последний audit / детали файла

```bash
auditllm report                       # последний audit из лога (diff)
auditllm report model.gguf            # детали из state (мгновенно)
auditllm report model.gguf --json
```

`report --json` — `summary`: `scanner_version` (версия утилиты), `fail_mode` (`gadget_found` — critical найден; `stream_not_exhausted` — fail-closed major, не дошли до конца потока), `unverified_reason` (`truncated_stream`/`budget_exceeded` — fail-closed причины). для compliance — без версии и `fail_mode` вердикт невоспроизводим; `[!]` vs `[!~]` различаются и в JSON.

### `reset` — сброс с бэкапом

```bash
auditllm reset              # интерактивное подтверждение (введи 'yes')
auditllm reset --yes        # без подтверждения
auditllm reset --no-backup  # без бэкапа (опасно)
```

**Сбрасывает:** эталон, state, лог. **Бэкапы** — в `data/backups/`.  
**НЕ трогает:** модели, карантин, config, `.env`.

### `trust` — репутация HF-репозитория

```bash
auditllm trust meta-llama/Llama-2-7b
auditllm trust meta-llama/Llama-2-7b --json
```

Проверяет: author (официальный?), downloads, likes, license, model card, gated, **security status** (safe/unsafe/unknown).  
Возвращает trust score 0–100.

### `shell` — интерактивная оболочка (REPL)

```bash
auditllm shell
```

Команды: `init`, `audit [<file>]`, `list`, `inbox`, `inspect`, `load-check <file>`, `promote`, `etalon update`, `report`, `trust`, `reset`, `config`, `help`, `exit`.  
**Автодополнение** команд и путей, история (`~/.auditllm_history`), горячие клавиши: `Ctrl+C` (прервать), `Ctrl+D` (выход), `Ctrl+L` (очистить), `Ctrl+R` (поиск), `Tab` (дополнение).

## Проверки

### `hash` — SHA-256

Сравнивает хеш файла с эталоном. Определяет `size_mismatch` / `hash_mismatch`.  
По умолчанию включён в `audit`, выключен в `inspect` (медленно — читает весь файл).

### `magic` — magic bytes

Быстрая классификация формата: GGUF, safetensors, HDF5, TFLite, GGML, ZIP, pickle.
pass — распознан, warn — неизвестные magic bytes.

safetensors не имеет фиксированной сигнатуры: первые 8 байт — little-endian uint64 (длина JSON-заголовка), затем JSON с {. Детекция — по длине в разумных пределах и первому байту { (не через startswith).

### `header` — заголовок модели

**GGUF:** magic `GGUF`, version, tensor_count, metadata_kv_count + метаданные (architecture, context_length, ...).  
**safetensors:** JSON-заголовок, tensor_count, dtype_distribution, sample_tensors.

**`header pass` — «поля прочитаны», не «валиден по спецификации».** `details["boundary"]` называет непроверенное:
- **GGUF:** `string_len`/`tensor_dims`/`array_count` не сверяются с остатком файла; `tensor_offsets` — с размером; `general.architecture`/`general.block_count` — присутствие; `tensor_count` vs секция данных; квант vs маркировка. CVE-2026-65315 (Ollama GGUF metadata parser: attacker-controlled length/count → OOM/panic) — **поверхность рантайма**, не поток; `inspect --min-size 0` на crafted → `magic pass`, не «заголовок валиден»; `skipped_too_small` на sub-1KB → **код 1** (контракт 0).
- **safetensors:** `__metadata__` — только строки не проверяется; offsets — сплошность/перекрытия; имена тензоров — путь/`..` (не `container_path_traversal` — тот ZIP/TAR).
- `architecture_override_present` — рядом с `.safetensors`/`.gguf` лежит `config.json`/`modeling.py` с `trust_remote_code`/`auto_map` → `major` (`warn`): «поток чист, вердикт не валиден: архитектура резолвится кодом рядом, не форматом» (тот же класс, что `unpickler_override_present`).

**`header pass` — «поля прочитаны», не «валиден по спецификации».** `details["boundary"]` называет непроверенное:
- GGUF: `string_len`/`tensor_dims`/`array_count` не сверяются с остатком файла; `tensor_offsets` — с размером; `general.architecture`/`general.block_count` — присутствие; `tensor_count` vs секция данных; квант vs маркировка. CVE-2026-65315 (Ollama GGUF metadata parser: attacker-controlled length/count → OOM/panic) — **поверхность рантайма**, не поток; `inspect --min-size 0` на crafted → `magic pass`, не «заголовок валиден»; `skipped_too_small` на sub-1KB → **код 1** (контракт 0).
- safetensors: `__metadata__` — только строки не проверяется; offsets — сплошность/перекрытия; имена тензоров — путь/`..` (не `container_path_traversal` — тот ZIP/TAR).
- `architecture_override_present` — рядом с `.safetensors`/`.gguf` лежит `config.json`/`modeling.py` с `trust_remote_code`/`auto_map` → `major` (`warn`): «поток чист, вердикт не валиден: архитектура резолвится кодом рядом, не форматом» (тот же класс, что `unpickler_override_present`).

### `pickle` — безопасность pickle

**Анализ достижимости по опкодам, не sandbox.** Статический анализ pickle-потоков **без выполнения**.
Finding формируется **не** по факту присутствия опасного имени, а **когда tainted-значение достигает стока** (`REDUCE`/`BUILD`/`SETITEM`/`OBJ`/`INST`). Константная строка `'os.system'`, снятая `POP` до `REDUCE`, **не** даёт `critical`.

Поддерживает:
- **«Сырой» pickle:** `.pkl`, `.pickle`, `.joblib`
- **`.dill`** — dill — **не pickle** (не эмулируется как pickle-совместимый): `unsupported_format` (`major`, `warnings[]`); dill-гаджет (`__builtin__.__main__` / `dill._dill._create_function` / `_create_code`) → `unknown_global_strict` (`major`, `warnings[]`); `dangerous[]` пуст
- **PyTorch-чекпоинты:** `.pt`, `.pth`, `.bin`, `.ckpt` (ZIP-контейнеры)
- **Контейнеры:** `.zip`, `.tar`, `.gz`, `.tgz`, `.bz2`, `.xz`, `.7z`, `.npy`, `.npz`
  - классификация по **magic bytes**, не по расширению
  - рекурсивный обход (глубина 3, `context["pickle_max_depth"]`)
  - бюджет распаковки 200 MB (`context["pickle_unpack_budget_mb"]`) — защита от Zip Bomb
  - лимит потока 50 MB (`context["pickle_max_stream_bytes"]`, дефолт `MAX_PICKLE_STREAM_BYTES`) — поток больше → `truncated_stream` (fail-closed, V1a)

**Что НЕ покрывает:** «отмывание» через легитимные библиотеки (`jsonpickle.decode` со строковым путём к функции, `torch.load` с `weights_only=False` и т.п.) — требует **динамической** проверки, **вне** статического анализа опкодов. Это **не** sandbox: код не выполняется, alias-analysis между потоками нет (агрегация по файлу — см. ниже). base64/zlib-декодирование `BINBYTES` — **не** реализовано (калибровка на легитимных). **dill** — не pickle: не эмулируется как pickle-совместимый; `unsupported_format` (major, `warnings[]`).

**Python 3.14:** `pickletools.genops` урезан (68 опкодов; `BINARY_ADD`/`SLICE*`/`BUILD_STRING`/`BINBYTES8`/`SHORT_BINUNICODE` MISSING). `_pickle.loads` их **видит**. `PickleCheck.run` на `BINBYTES8`-payload → `parse_error_fail_closed` (fail-closed, безопасно; `_process`-юниты работают).

**No-op / отменено:**
- хвост после `STOP` — не-pickle → `genops` падает → `parse_errors` → `parse_error_fail_closed`; валидный pickle → `MULTI_STREAM` (major). Отдельной правки не требуется.
- `promote` без `--force` fail не добавляет (`skipped_fail` — уже); `--force` — осознанное действие; `trust`-порог неприменим (нет `repo_id`; `check_trust` — сеть; `init`/`promote` — локальные).
- V1a-расширение на не-`SAFE` глобалы **отменено**: `numpy.array` → `UNKNOWN` + не в `SAFE_GLOBALS` дал бы ложный `data_plane_exec` на `legit_import.pkl`.
- `7z` — не поддерживается (`7z_not_supported`), path traversal не проверяется (нет stdlib);
- (base64/zlib-декодирование `BINBYTES`; отдельно, калибровка на легитимных (вне этого плана);
- symlink/hardlink в TAR — отсеяны `isfile()` (`isreg()`), не читаются; отдельного warning нет.

**No-op:**
- (sink-моделирование dunder): стоки уже смоделированы как `TAINT_SINK` (`BUILD`/`SETITEM`/`OBJ`/`INST`); `build_unknown_state` + `reconstructor_tainted` — есть; отдельного правила не нужно.
- (вложенный pickle `.pth`/тензоры): `nested_pickle_possible` (`BINBYTES*` с `0x80`) + `torch.load`/`_load_from_bytes` `soft_major` — уже покрыто; отдельного правила не нужно.
- (`joblib`/`.npy`/`.npz` за array): `PICKLE_NAME_HINTS` (`.joblib`) + `_walk_npy` (`dtype='O'` + `item[:1]==0x80`) — уже покрыто; `dtype != O` — pickle обычно нет (`allow_pickle=False`).

**Граница вердикта (важно):** вердикт — **не гарантия безопасности**. Формулировка точная: «в видимой части потока, в пределах модели эмулятора, известных гаджетов не найдено». Что **не** видно статике:
- **тела `__setstate__`/`__init__`/`__reduce__`** классов потребителя (легитимный `__main__`-класс с `os.system(state)` при чистом state → `dangerous[]` пуст); `__main__` + `BUILD`/`OBJ` → `main_class_sink` (`major`, fail-closed) — **код потребителя**, **не** payload; до A — `build_unknown_state` (`warn`), после A — `fail_closed` (`fail_reason="fail_closed"`);
- **вложенная загрузка/eval в хосте после вердикта** (`jsonpickle.decode`, `eval(config_string)`, `__reduce_ex__` с фолбэком);
- **межпоточное состояние процесса** (`sys.modules`/monkeypatch — «злая пара» из двух чистых стримов);
- **разрешение имён целевым unpickler'ом** (`find_class` override, `copyreg.dispatch_table`, кастомные unpickler'ы torch/dill/cloudpickle); `EXT*` — не резолвится (`ext_registry_unresolved`);
- `torch < 2.6.0` + `torch.load(weights_only=True)` — **RCE** (CVE-2025-32434) → `torch_weights_only_unsafe` (`critical`); `weights_only=True` **безопасен** только с torch ≥ 2.6.0; **ложное чувство безопасности**; torch не установлен — skip.
- файл с pickle-расширением < `min_size` (дефолт 1 MB) → `audit` **не** даёт `0` — `skipped_too_small` (fail-closed) + код `1`; `--min-size 0` — проверить всё. `0` = проверено и чисто.
- `torch_weights_only_unsafe` — версия torch **сканера**; целевое окружение **не проверено** (`torch_version_target: "unknown"`); оговорка в `message`.
- `sys_modules_override` — `SETITEM`/`BUILD` на `sys.modules` → major fail-closed (подмена резолвера — «злая пара»).
- `unpickler_override_present` — соседний `.py` с `find_class`/`dispatch_table`/`Unpickler` → major (поток чист, но вердикт не валиден).
- `report --json` — `summary` (`scanner_version`, `fail_mode` = `gadget_found`|`stream_not_exhausted`|`verdict_not_valid`, `unverified_reason`).

**`SAFE_GLOBALS` — не allowlist целевого unpickler'а.** Это минимальный белый список легитимных глобалов **для эвристики** (`--pickle-strict-allowlist`), а не политика безопасности целевого загрузчика. `HARD_BLOCK` **приоритетнее** `SOFT_*` при чтении findings. **grep** (`--disasm | grep`) — **диагностика, не gate**: решение принимается по `dangerous[]`/`warnings[]` и политике, grep — вспомогательный. `SAFE_GLOBALS`-callable (`_rebuild_tensor_v2`/`OrderedDict`) не даёт `reduce_build` (иначе ложный шум на torch); `_RECONSTRUCTOR_GLOBALS` (`copyreg._reconstructor`/`__newobj__`) — отдельное `reconstructor_tainted` (они в `SAFE_GLOBALS`, `build_unknown_state` не сработает; `major`, **не** fail-closed); `copyreg.dispatch_table` — отдельное `dispatch_table_override` (fail-closed V1a, по объекту, не по taint).

**memo — на поток**, не глобально: `BINGET` видит только memo своего потока; межпоточный `memo` не моделируется (multi-stream — отдельные потоки, агрегация по файлу).

**Бюджет taint-анализа** (`context["pickle_taint_budget_ops"]`, дефолт `50000`): при исчерпании — **fail-closed** (`unknown`/`major`), поток **не** пропускается. Защита от «удлинения потока» обфускатором.

**Архитектура:**

| Компонент | Роль |
|---|---|
| `ContainerWalker` | обход ZIP/TAR/GZIP/NPY, рекурсия, бюджет |
| `OpcodeEmulator` | эмуляция стека + memo, резолв `STACK_GLOBAL`/`INST`/`OBJ`, multi-stream, протоколы 0–5 |
| `RuleEngine` | `HARD_BLOCK` (32 точных `module.attr`) / `SOFT_MODULES_MAJOR` / `SOFT_MODULES_MINOR` (3) + контекстные правила |
| `VerdictAggregator` | сборка `CheckResult` с учётом политики |

**Контекстные правила:**
- `reduce_chain` — `REDUCE` на hard-blocked global → `critical`, **только если достиг стока** (иначе `os.system` за `POP` давал ложный critical)
- `reduce_chain_soft` — `REDUCE` на soft global → `major`
- `many_reduces` — `>2 REDUCE` в потоке → `major`
- `reduce_build` — `REDUCE → BUILD` (паттерн `__reduce__`-эксплойта) → `major`; по паре «объект — результат `REDUCE` (`_ReduceObj`) + `BUILD`», независимо от `POP`/`DUP`/`MEMOIZE` между ними; **только для не-`SAFE_GLOBALS` callable** (`_rebuild_tensor_v2`/`OrderedDict` — SAFE → не считается, иначе ложный шум на torch)
- `main_class_sink` — `BUILD`/`OBJ` на `__main__`-класс → `major` **независимо от taint**; fail-closed (V1a) — `__setstate__`/`__init__` класса потребителя может вызвать `os.system` даже при clean state
- `reconstructor_tainted` — `BUILD` на `copyreg._reconstructor`/`copyreg.__newobj__` с tainted state (`>= UNKNOWN`) → `major` (они в `SAFE_GLOBALS`, `build_unknown_state` не сработает; **не** fail-closed)
- `dispatch_table_override` — `SETITEM`/`BUILD` на `copyreg.dispatch_table` → `major` fail-closed V1a (по объекту, не по taint; тот же класс, что `sys_modules_override`/`main_class_sink`)
- `exfil_sink` — `OBJ`/`BUILD` на `smtplib`/`socket`/`signal`/`sqlite3` с tainted args (`>= UNKNOWN`) → `critical` (exfil/backdoor)
- `dynamic_global` — `STACK_GLOBAL` с не-строками на стеке: `critical`, **если** за ним достигнут tainted-сток; иначе `minor` в `permissive`
- `BINARY_ADD`/`SLICE`/`BUILD_STRING` — эмулируются; taint **join** (`max_taint` по операндам, как на `REDUCE`); `BINBYTES*` с pickle magic (`0x80`) → `UNKNOWN` (не `CLEAN`); memo-join (`PUT`/`BINGET`) — унаследует уровень
- `EXT*`/`PERSID`/`NEXT_BUFFER`/`BYTEARRAY8` → `UNKNOWN` (out-of-band ссылки резолвит целевой unpickler); `EXT1`/`EXT2`/`EXT4` → `details["ext_registry_unresolved"] = True` (реестр `copyreg._extension_registry` не резолвится — приватный, не гарантирован; вердикт **не** гарантирован)
- `data_plane_exec` — `pickle.loads`/`marshal.loads`/`codecs.decode`/`zlib.decompress`/`compile`/`types.FunctionType`/`dill._create_function`/… + bytes/tainted args → `critical`
- `nested_pickle_possible` / `nested_marshal_possible` — `BINBYTES*` с pickle/marshal magic  → `major`
- `container_path_traversal` — `../`/абсолютные пути/symlink-hardlink → `critical`; `container_duplicate_member` — дубликаты имён ZIP → `major` + fail-closed
- `torch_weights_only_unsafe` — `.pt`/`.pth`/`.bin`/`.ckpt` + `torch < 2.6.0` → `critical` (CVE-2025-32434, RCE); `importlib.metadata.version("torch")` (без `import torch`); torch не установлен — skip; `>= 2.6.0` — pass
- `sys_modules_override` — `SETITEM`/`BUILD` на `sys.modules` → `major` (fail-closed, V1a) — подмена резолвера
- `dispatch_table_override` — `SETITEM`/`BUILD` на `copyreg.dispatch_table` → `major` (fail-closed, V1a) — подмена резолвера (по объекту, не по taint)
- `unpickler_override_present` — соседний `.py` с `find_class`/`dispatch_table`/`Unpickler` → `major` (поток чист, но вердикт не валиден)

**Резолв REDUCE-гаджетов** (обход блок-листа, CVE-2025-71325): OpcodeEmulator статически разрешает возвращаемое значение известных гаджетов (pkgutil.resolve_name, getattr) и эмитит REDUCE_RETURN. RuleEngine обрабатывает его как module_attr с префиксом:
- `reduce_return_hard_block` — гаджет вернул `HARD_BLOCK` (например, pkgutil.resolve_name("os:system") → os.system) → `critical`
- `reduce_return_soft_major` / `reduce_return_soft_minor` / `reduce_return_unknown_import` — аналогично прямым аналогам

**Allowlist (--pickle-strict-allowlist, context["pickle_strict_allowlist"]):**
- `unknown_global_strict` — глобал не из `SAFE_GLOBALS` → `major` (независимо от политики; политика меняет только вердикт, `allowlist` — обнаружение)
- `SAFE_GLOBALS` — минимальный белый список легитимных глобалов (torch/numpy/контейнеры/copyreg/_codecs), расширяется по мере ложных срабатываний

**Политики** (`context["pickle_policy"]`, дефолт `balanced`):

| Severity | `strict` | `balanced` | `permissive` |
|---|---|---|---|
| `critical` | `fail` | `fail` | `fail` |
| `major` | `fail` | `warn` | `warn` |
| `minor` | `fail` | `warn` | `warn` |
| (нет) | `warn` | `warn` | `warn` |

**CLI-флаг:** `auditllm inspect <file> --pickle-policy {strict,balanced,permissive}` — переключить политику при ручном разборе (только `inspect`, не `audit`). В shell: `inspect <file> --pickle-policy permissive`.

**Исключение для fail-closed (V1a):** ... `main_class_sink` (major + fail-closed, V1a); `sys_modules_override` (major + fail-closed, V1a); `dispatch_table_override` (major + fail-closed, V1a).

**Всегда `warn` или `fail`** — pickle принципиально небезопасен.

**Как читать `details`:**
- `dangerous[]` — `critical` findings: ... `exfil_sink` (OBJ/BUILD на smtplib/socket/signal/sqlite3 с tainted args); `torch_weights_only_unsafe` (`.pt`/`.pth`/`.bin`/`.ckpt` + `torch < 2.6.0`)
- `warnings[]` — `major`/`minor` findings + ... `main_class_sink` ... `dispatch_table_override` ... `truncated_stream` / `budget_exceeded` — теперь **fail-closed** (V1a); sys_modules_override (major), dispatch_table_override (major), unpickler_override_present (major), skipped_too_small — не Finding потока — audit-уровень (warnings[] audit — не PickleCheck). `warnings[]` сгруппированы по `(type, module)` — `{type, category, severity, module, count, positions[:5], message, inner_file}`; `parse_warnings`/`dangerous[]` — не группируются.
- **Смотри `dangerous[]`, а не `warnings[]`:** легитимные `.pth`/`.ckpt` дают 10+ `warn` (`torch.*`, `many_reduces`) — это **ожидаемо** для `balanced`; реальная опасность — в `dangerous[]`. `warnings[]` сгруппированы по `(type, module)` — `count` показывает повторы (`truncated_stream` ×4 → 1 запись; `soft_major` с разными `module` — не сжимаются).
- `policy` — активная политика
- `findings_count` — общее число findings
- `inner_files` — первые 10 имён внутри контейнера
- `containers[]` — по одному `{path, chain}` на каждый поток: `path` = `outer.zip!inner.zip!data.pkl`, `chain` = `["outer.zip", "inner.zip", "data.pkl"]`
- `container_truncated` — бюджет/лимит исчерпан
- `reduce_count`, `reduce_build_count`, `stream_count`, `disassembly` (лимит 1000 опкодов)
- `torch_version` — версия установленного torch (`str` или `None` — не установлен)
- `torch_weights_only_unsafe` — `True` если `torch < 2.6.0` + torch-расширение (`bool`)
- `ext_registry_unresolved` — `True` если встречен `EXT1`/`EXT2`/`EXT4` (`bool`); реестр не резолвится
- `torch_version_scanner` — версия torch сканера (`str` | `None`)
- `torch_version_target` — `"unknown"` (целевое окружение не проверено)
- `unpickler_override_present` — `True` если рядом `.py` с `find_class`/`dispatch_table`/`Unpickler` (`bool`)
- `fail_mode` — `"gadget_found"` (critical) | `"stream_not_exhausted"` (fail-closed major) | `"verdict_not_valid"` (`unpickler_override_present`) — при `fail`/`warn`
- `unverified_reason` — `["truncated_stream"]` / `["budget_exceeded"]` / `["unpickler_override_present"]`

**Статусы pickle (`[!]` vs `[!~]` vs `[??]`):** `[!]` — `fail` от `critical` (`dangerous[]` непуст); `[!~]` — `fail` **fail-closed** от `major` + V1a (`truncated_stream`/`budget_exceeded`/`taint_budget_exhausted`/`parse_error_fail_closed`/…; `dangerous[]` пуст); `[??]` — `verdict_not_valid` (`unpickler_override_present`; `warn`, вердикт не валиден, не «чисто»). `list`/`report`/`--findings` различают их; легенда — под таблицей `list`.

**Пример:**
```bash
auditllm inspect model.pth --json
# → pickle.status = "warn", warnings = [soft_major (torch.*), many_reduces (250)]
# → dangerous = [] (легитимная модель)
```

`unpickler_override_present` → `verdict_not_valid` (код 1, не 0); `dill` → `unsupported_format` + `unknown_global_strict` (`dangerous[]` пуст); `BINBYTES` с `0x80` → `UNKNOWN`, taint-join на комбайнерах. **`load-check`** — отдельный режим (три exit-кода, `strace`, `sys.modules` diff), **не заменяет** `audit`/`inspect`; порядок `audit → load-check → report`. (many_globals, NPZ/7z traversal, EXT* V1a, cross-stream memo, эмулятор dill, base64/zlib) — **вне** объёма. **header pass** — «поля прочитаны», не «валиден по спецификации»; `architecture_override_present` — `major` (архитектура резолвится кодом рядом).

## Коды возврата

| Код | Значение |
|-----|----------|
| `0` | Всё чисто (проверено и чисто) |
| `1` | Есть отличия (added/removed), `warn`, `skipped_too_small`, `verdict_not_valid` (`unpickler_override_present`), fail-closed major (V1a) |
| `2` | Критично (modified, `critical`/`dangerous[]` непуст, подпись эталона) |
| `130` | Отменено пользователем (Ctrl+C) |


**`load-check`** — **свои** три кода (см. раздел `load-check`): `0` clean / `1` `exception`/`timeout`/`oom`/`strace_unavailable` / `2` `execve_outside_cwd`/`openat_outside_cwd`/`network_socket`. Не пересекаются с кодами `audit`.

## Архитектура

```
audit_llm/
├── pyproject.toml
├── .env                    # AUDIT_SECRET_KEY (не в git)
├── .gitignore
├── config.toml.example
├── data/
│   ├── model_hashes.json   # подписанный эталон
│   ├── models_state.json   # результаты последнего аудита
│   ├── audit_log.jsonl     # лог с ротацией
│   └── backups/            # бэкапы после reset
├── models/                 # модели (можно переопределить)
├── quarantine/             # карантин
└── auditllm/
    ├── cli.py              # typer-команды
    ├── shell.py            # REPL (prompt_toolkit)
    ├── config.py           # Config, load_config, load_secret_key
    ├── core.py             # run_checks, cmd_*, print_report
    ├── state.py            # models_state.json
    ├── report.py           # read_last_audit (из лога)
    ├── load_check.py       # load-check (subprocess + strace + allowlist + sys.modules diff)
    ├── logging_setup.py    # JSON-логи с ротацией
    ├── progress.py         # ProgressReporter (ETA, overall, per-check)
    ├── spinner.py          # Spinner для inspect/trust
    ├── hashing.py          # get_file_hash
    ├── integrity.py        # HMAC-подпись эталона
    ├── quarantine.py       # изоляция файлов
    ├── scanner.py          # find_model_files (min_size, ext, patterns)
    ├── utils.py            # format_size
    └── checks/
        ├── base.py # Check, CheckResult (SUPPORTED, depends_on)
        ├── hash_check.py # HashCheck
        ├── magic_check.py # MagicCheck (GGUF, HDF5, TFLite, GGML, ZIP)
        ├── header_check.py # HeaderCheck (GGUF + safetensors)
        ├── pickle_check.py # PickleCheck (оркестратор)
        ├── pickle_scan/ # внутренние модули pickle-сканера
        │ ├── container_walker.py # обход ZIP/TAR/GZIP/NPY
        │ ├── opcode_emulator.py # эмулятор стека pickle + taint-стек
        │ ├── taint.py           # Taint-решётка (clean<soft_minor<soft_major<unknown<hard)
        │ ├── rules.py # RuleEngine (hard/soft + контекст)
        │ ├── verdict.py # VerdictAggregator (политики)
        │ └── __init__.py
        └── __init__.py # REGISTRY, get_checks, register_check
```

````markdown
## Тесты

```bash
pytest tests/ -v

`test_pickle_taint_deep.py` — `reduce_build` (non-SAFE), `reconstructor_tainted`, `exfil_sink`, memo-taint.
`test_load_check.py` / `test_load_check_acceptance.py` — P1 `load-check` (6+6 тестов; `skipif(not shutil.which("strace"))`).
````

## Как добавить новую проверку

1. Создать `auditllm/checks/my_check.py`:

```python
from auditllm.checks.base import Check, CheckResult

class MyCheck(Check):
    name = "my_check"
    description = "My custom check"
    SUPPORTED = {".myformat"}  # опционально

    def supports(self, file_path):
        return file_path.suffix.lower() in self.SUPPORTED

    def run(self, file_path, context=None, progress=None, cancel_check=None):
        return CheckResult(status="pass", message="OK")
```

2. Зарегистрировать в `checks/__init__.py`:

```python
from auditllm.checks.my_check import MyCheck

REGISTRY = {
    "hash": HashCheck,
    "magic": MagicCheck,
    "header": HeaderCheck,
    "pickle": PickleCheck,
    "my_check": MyCheck,
}
```

3. Готово. `audit` подхватит автоматически, `list` покажет новую колонку, `--check my_check` заработает.

**Или** — динамически: `register_check("my_check", MyCheck)`.

## Лицензия

MIT
```