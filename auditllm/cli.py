"""CLI-интерфейс audit-llm на основе typer."""
import logging
import sys
import typer
import json
import shutil

from pathlib import Path

from auditllm.config import load_secret_key, load_config, Config
from auditllm.logging_setup import setup_logger, suppress_console_logging
from auditllm.progress import ProgressReporter
from auditllm.trust import check_trust, status_from_score
from auditllm.core import (
    cmd_audit, cmd_init, cmd_list, cmd_inbox, cmd_inspect,
    cmd_promote, cmd_report, cmd_reset,
)

app = typer.Typer(
    name="auditllm",
    help="Audit LLM — аудит локальных LLM: целостность, безопасность, репутация",
    no_args_is_help=True,
    rich_markup_mode="rich",
)


@app.callback()
def main():
    """
    [bold blue]Audit LLM[/bold blue] v0.1.0

    Аудит локальных LLM: проверка целостности, безопасности и репутации.
    """
    pass


def _prepare(
        config_path: Path | None,
        models_dir: Path | None,
        data_dir: Path | None,
        quarantine_dir: Path | None,
        verbose: bool,
) -> tuple[Config, logging.Logger, bytes]:
    """Общий setup: конфиг + логгер + ключ."""
    if config_path is not None and not config_path.is_file():
        typer.echo(f"🚨 Конфиг не найден: {config_path}", err=True)
        raise typer.Exit(1)

    config = load_config(
        config_path=config_path or Path("config.toml"),
        models_dir=models_dir,
        data_dir=data_dir,
        quarantine_dir=quarantine_dir,
    )
    logger = setup_logger(config.log_path, verbose=verbose)
    try:
        key = load_secret_key()
    except ValueError as e:
        logger.error("secret_key_invalid", extra={"extra_data": {"error": str(e)}})
        raise typer.Exit(1)
    return config, logger, key


def _make_progress(no_progress: bool = False) -> ProgressReporter:
    """Создаёт ProgressReporter с авто-детектом TTY."""
    if no_progress or not sys.stdout.isatty():
        return ProgressReporter(enabled=False)
    return ProgressReporter(enabled=True, use_tty=True)


# ─── init ───────────────────────────────────────────────
@app.command()
def init(
    config_path: Path | None = typer.Option(
        None, "--config",
        help="Путь к config.toml",
        rich_help_panel="Configuration",
    ),
    models_dir: Path | None = typer.Option(
        None, "--models-dir",
        help="Переопределить папку моделей",
        rich_help_panel="Path Overrides",
    ),
    data_dir: Path | None = typer.Option(
        None, "--data-dir",
        help="Переопределить папку данных",
        rich_help_panel="Path Overrides",
    ),
    quarantine_dir: Path | None = typer.Option(
        None, "--quarantine-dir",
        help="Переопределить карантин",
        rich_help_panel="Path Overrides",
    ),
    no_progress: bool = typer.Option(
        False, "--no-progress",
        help="Отключить прогресс-бар",
        rich_help_panel="Output",
    ),
    verbose: bool = typer.Option(
        False, "-v", "--verbose",
        help="Подробный вывод",
        rich_help_panel="Output",
    ),
    min_size: int = typer.Option(
        1 * 1024 * 1024, "--min-size",
        help="Минимальный размер файла (байт)",
        rich_help_panel="Scanner",
    ),
    include_ext: list[str] = typer.Option(
        [], "--include-ext",
        help="Только указанные расширения (например, .gguf)",
        rich_help_panel="Scanner",
    ),
    exclude_ext: list[str] = typer.Option(
        [], "--exclude-ext",
        help="Исключить указанные расширения",
        rich_help_panel="Scanner",
    ),
):
    """Создать эталон: запомнить хеши всех моделей в папке."""
    config, logger, key = _prepare(config_path, models_dir, data_dir, quarantine_dir, verbose)
    if min_size != 1 * 1024 * 1024:
        config.min_size = min_size
    if include_ext:
        config.include_ext = set(include_ext)
    if exclude_ext:
        config.exclude_ext = set(exclude_ext)
    progress = _make_progress(no_progress=no_progress)
    try:
        if progress.enabled and progress.use_tty:
            with suppress_console_logging(logger):
                code = cmd_init(config, logger, key, progress=progress)
        else:
            code = cmd_init(config, logger, key, progress=progress)
    except KeyboardInterrupt:
        progress.finish()
        typer.echo("\n🚫 Отменено пользователем", err=True)
        raise typer.Exit(130)
    if code != 0:
        typer.echo(
            f"⚠️  Init завершился с кодом {code}. "
            f"Подробности: {config.log_path}",
            err=True,
        )
    raise typer.Exit(code)


# ─── audit ──────────────────────────────────────────────
@app.command()
def audit(
    file: Path | None = typer.Argument(
        None,
        help="Аудит одного файла (опционально). Без аргумента — все файлы.",
    ),
    config_path: Path | None = typer.Option(
        None, "--config",
        help="Путь к config.toml",
        rich_help_panel="Configuration",
    ),
    models_dir: Path | None = typer.Option(
        None, "--models-dir",
        help="Переопределить папку моделей",
        rich_help_panel="Path Overrides",
    ),
    data_dir: Path | None = typer.Option(
        None, "--data-dir",
        help="Переопределить папку данных",
        rich_help_panel="Path Overrides",
    ),
    quarantine_dir: Path | None = typer.Option(
        None, "--quarantine-dir",
        help="Переопределить карантин",
        rich_help_panel="Path Overrides",
    ),
    update_etalon: bool = typer.Option(
        False, "--update-etalon",
        help="Обновить эталон: добавить новые, убрать удалённые "
             "(modified не обновляются!)",
        rich_help_panel="Audit Behavior",
    ),
    no_quarantine: bool = typer.Option(
        False, "--no-quarantine",
        help="Не перемещать подозрительные файлы в карантин",
        rich_help_panel="Audit Behavior",
    ),
    new_only: bool = typer.Option(
        False, "--new-only",
        help="Проверять только файлы, которых нет в эталоне (быстро). "
             "Существующие файлы не перепроверяются.",
        rich_help_panel="Audit Behavior",
    ),
    check: list[str] | None = typer.Option(
        None, "--check",
        help="Проверки для запуска (можно несколько: --check hash --check header). "
             "По умолчанию — все зарегистрированные.",
        rich_help_panel="Audit Behavior",
    ),
    no_progress: bool = typer.Option(
        False, "--no-progress",
        help="Отключить прогресс-бар",
        rich_help_panel="Output",
    ),
    allow_partial_update: bool = typer.Option(
            False, "--allow-partial-update",
            help="Разрешить --update-etalon с --new-only (removed не будут удалены)",
            rich_help_panel="Audit Behavior",
        ),
    verbose: bool = typer.Option(
        False, "-v", "--verbose",
        help="Подробный вывод",
        rich_help_panel="Output",
    ),
    min_size: int = typer.Option(
        1 * 1024 * 1024, "--min-size",
        help="Минимальный размер файла (байт)",
        rich_help_panel="Scanner",
    ),
    include_ext: list[str] = typer.Option(
        [], "--include-ext",
        help="Только указанные расширения (например, .gguf)",
        rich_help_panel="Scanner",
    ),
    exclude_ext: list[str] = typer.Option(
        [], "--exclude-ext",
        help="Исключить указанные расширения",
        rich_help_panel="Scanner",
    ),
):
    """Запустить аудит: сравнить модели с эталоном.

    Без FILE — все файлы. С FILE — один файл.

    Примеры:
      auditllm audit                    # все файлы
      auditllm audit model.gguf         # один файл
      auditllm audit --new-only         # только новые
    """
    if check and "hash" not in check:
        typer.echo(
            "🚨 --check без 'hash' не поддерживается: аудит целостности "
            "требует сравнения хешей.\n"
            "   Добавь 'hash' в список проверок или убери --check.",
            err=True,
        )
        raise typer.Exit(1)
    if update_etalon and new_only and not allow_partial_update:
        typer.echo(
            "🚨 --update-etalon с --new-only не удалит отсутствующие файлы "
            "(diff строится только по новым).\n"
            "   Используй полный audit или добавь --allow-partial-update.",
            err=True,
        )
        raise typer.Exit(1)
    config, logger, key = _prepare(config_path, models_dir, data_dir, quarantine_dir, verbose)
    if min_size != 1 * 1024 * 1024:
        config.min_size = min_size
    if include_ext:
        config.include_ext = set(include_ext)
    if exclude_ext:
        config.exclude_ext = set(exclude_ext)
    if file is not None:
        from auditllm.core import cmd_audit_file
        progress = _make_progress(no_progress=no_progress)
        raise typer.Exit(cmd_audit_file(
            config, logger, key, file,
            no_quarantine=no_quarantine,
            check_names=check,
            progress=progress,
        ))
    progress = _make_progress(no_progress=no_progress)
    try:
        if progress.enabled and progress.use_tty:
            with suppress_console_logging(logger):
                code = cmd_audit(
                    config, logger, key,
                    update_etalon=update_etalon,
                    no_quarantine=no_quarantine,
                    new_only=new_only,
                    allow_partial_update=allow_partial_update,
                    progress=progress,
                    check_names=check,
                )
        else:
            code = cmd_audit(
                config, logger, key,
                update_etalon=update_etalon,
                no_quarantine=no_quarantine,
                new_only=new_only,
                allow_partial_update=allow_partial_update,
                progress=progress,
                check_names=check,
            )
    except KeyboardInterrupt:
        progress.finish()
        typer.echo("\n🚫 Отменено пользователем", err=True)
        raise typer.Exit(130)
    if code != 0:
        typer.echo(f"⚠️  Аудит завершился с кодом {code}. "
                   f"Подробности: {config.log_path}", err=True)
    raise typer.Exit(code)


# ─── list ───────────────────────────────────────────────
@app.command("list")
def list_models(
    config_path: Path | None = typer.Option(
        None, "--config",
        help="Путь к config.toml",
        rich_help_panel="Configuration",
    ),
    models_dir: Path | None = typer.Option(
        None, "--models-dir",
        help="Переопределить папку моделей",
        rich_help_panel="Path Overrides",
    ),
    data_dir: Path | None = typer.Option(
        None, "--data-dir",
        help="Переопределить папку данных",
        rich_help_panel="Path Overrides",
    ),
    quarantine_dir: Path | None = typer.Option(
        None, "--quarantine-dir",
        help="Переопределить карантин",
        rich_help_panel="Path Overrides",
    ),
    as_json: bool = typer.Option(
        False, "--json",
        help="Вывод в JSON (для CI/CD)",
        rich_help_panel="Output",
    ),
    show_all: bool = typer.Option(
        False, "--all",
        help="Показать все записи, включая отсутствующие и не в эталоне",
        rich_help_panel="Output",
    ),
    verbose: bool = typer.Option(
        False, "-v", "--verbose",
        help="Подробный вывод",
        rich_help_panel="Output",
    ),
):
    """Показать реестр проверенных моделей.

    Источник — models_state.json. Показывает все модели, которые когда-либо
    проходили проверку, включая отсутствующие на диске сейчас.
    Для просмотра того, что лежит в папке сейчас — команда inbox.
    """
    config, logger, key = _prepare(config_path, models_dir, data_dir, quarantine_dir, verbose)
    raise typer.Exit(cmd_list(config, logger, key, as_json=as_json, show_all=show_all))


# ─── report ─────────────────────────────────────────────
@app.command()
def report(
    paths: list[Path] = typer.Argument(
        None,
        help="Файлы для просмотра (если не указано — последний audit из лога)",
    ),
    as_json: bool = typer.Option(
        False, "--json",
        help="JSON-вывод",
        rich_help_panel="Output",
    ),
    config_path: Path | None = typer.Option(
        None, "--config",
        help="Путь к config.toml",
        rich_help_panel="Configuration",
    ),
    models_dir: Path | None = typer.Option(
        None, "--models-dir",
        help="Переопределить папку моделей",
        rich_help_panel="Path Overrides",
    ),
    data_dir: Path | None = typer.Option(
        None, "--data-dir",
        help="Переопределить папку данных",
        rich_help_panel="Path Overrides",
    ),
    quarantine_dir: Path | None = typer.Option(
        None, "--quarantine-dir",
        help="Переопределить карантин",
        rich_help_panel="Path Overrides",
    ),
    verbose: bool = typer.Option(
        False, "-v", "--verbose",
        help="Подробный вывод",
        rich_help_panel="Output",
    ),
):
    """Показать результат последней проверки.

    Без аргументов — последний audit из лога (diff).
    С файлами — детали из state (мгновенно, без сканирования).
    """
    config, logger, _ = _prepare(config_path, models_dir, data_dir, quarantine_dir, verbose)
    raise typer.Exit(cmd_report(config, logger, paths=paths, as_json=as_json))


# ─── reset ──────────────────────────────────────────────
@app.command("reset")
def reset(
    config_path: Path | None = typer.Option(
        None, "--config",
        help="Путь к config.toml",
        rich_help_panel="Configuration",
    ),
    models_dir: Path | None = typer.Option(
        None, "--models-dir",
        help="Переопределить папку моделей",
        rich_help_panel="Path Overrides",
    ),
    data_dir: Path | None = typer.Option(
        None, "--data-dir",
        help="Переопределить папку данных",
        rich_help_panel="Path Overrides",
    ),
    quarantine_dir: Path | None = typer.Option(
        None, "--quarantine-dir",
        help="Переопределить карантин",
        rich_help_panel="Path Overrides",
    ),
    no_backup: bool = typer.Option(
        False, "--no-backup",
        help="Не создавать бэкап (опасно)",
        rich_help_panel="Reset Behavior",
    ),
    yes: bool = typer.Option(
        False, "--yes", "-y",
        help="Без подтверждения (для CI/CD)",
        rich_help_panel="Reset Behavior",
    ),
    verbose: bool = typer.Option(
        False, "-v", "--verbose",
        help="Подробный вывод",
        rich_help_panel="Output",
    ),
):
    """Сбросить эталон, state и лог с бэкапом.

    Начало с чистого листа. Модели и карантин не трогаются.
    Бэкапы — в data/backups/.
    """
    config, logger, key = _prepare(config_path, models_dir, data_dir, quarantine_dir, verbose)
    raise typer.Exit(cmd_reset(config, logger, key, no_backup=no_backup, yes=yes))


# ─── inbox ──────────────────────────────────────────────
@app.command("inbox")
def inbox(
    config_path: Path | None = typer.Option(
        None, "--config",
        help="Путь к config.toml",
        rich_help_panel="Configuration",
    ),
    models_dir: Path | None = typer.Option(
        None, "--models-dir",
        help="Переопределить папку моделей",
        rich_help_panel="Path Overrides",
    ),
    data_dir: Path | None = typer.Option(
        None, "--data-dir",
        help="Переопределить папку данных",
        rich_help_panel="Path Overrides",
    ),
    quarantine_dir: Path | None = typer.Option(
        None, "--quarantine-dir",
        help="Переопределить карантин",
        rich_help_panel="Path Overrides",
    ),
    new_only: bool = typer.Option(
        False, "--new-only",
        help="Только непроверенные (новые)",
        rich_help_panel="Output",
    ),
    as_json: bool = typer.Option(
        False, "--json",
        help="Вывод в JSON (для CI/CD)",
        rich_help_panel="Output",
    ),
    verbose: bool = typer.Option(
        False, "-v", "--verbose",
        help="Подробный вывод",
        rich_help_panel="Output",
    ),
    min_size: int = typer.Option(
        1 * 1024 * 1024, "--min-size",
        help="Минимальный размер файла (байт)",
        rich_help_panel="Scanner",
    ),
    include_ext: list[str] = typer.Option(
        [], "--include-ext",
        help="Только указанные расширения (например, .gguf)",
        rich_help_panel="Scanner",
    ),
    exclude_ext: list[str] = typer.Option(
        [], "--exclude-ext",
        help="Исключить указанные расширения",
        rich_help_panel="Scanner",
    ),
):
    """Показать файлы в папке моделей (транзитная папка inbox).

    Источник — файловая система. Показывает, что лежит в папке сейчас,
    и связывает с реестром (models_state.json).
    """
    config, logger, key = _prepare(config_path, models_dir, data_dir, quarantine_dir, verbose)
    if min_size != 1 * 1024 * 1024:
        config.min_size = min_size
    if include_ext:
        config.include_ext = set(include_ext)
    if exclude_ext:
        config.exclude_ext = set(exclude_ext)
    raise typer.Exit(cmd_inbox(config, logger, key, as_json=as_json, new_only=new_only))


# ─── inspect ────────────────────────────────────────────
@app.command()
def inspect(
    paths: list[Path] = typer.Argument(
        None,
        help="Файлы для просмотра (можно несколько)",
    ),
    all_files: bool = typer.Option(
        False, "--all",
        help="Показать все файлы в папке моделей",
        rich_help_panel="Inspect Behavior",
    ),
    show: list[str] | None = typer.Option(
        None, "--show",
        help="Проверки для показа. "
             "По умолчанию: header, magic, pickle (быстрые). "
             "Для hash: --show hash (медленно — читает весь файл).",
        rich_help_panel="Inspect Behavior",
    ),
    search: str | None = typer.Option(
        None, "--search",
        help="Ручной анализ: поиск по metadata (header) и opcodes (pickle). "
             "Пример: --search 'llama'",
        rich_help_panel="Inspect Behavior",
    ),
    findings: bool = typer.Option(
        False, "--findings",
        help="Показать только структурированный список findings pickle-чека "
             "(critical/major/minor). Взаимоисключающе с --json.",
        rich_help_panel="Inspect Behavior",
    ),
    disasm: bool = typer.Option(
        False, "--disasm",
        help="Показать полный disassembly pickle-потока (все опкоды, лимит 1000). "
             "Для отладки инцидентов. Взаимоисключающе с --json.",
        rich_help_panel="Inspect Behavior",
    ),
    container: bool = typer.Option(
        False, "--container",
        help="Показать дерево вложенных контейнеров (outer.zip!inner.zip!data.pkl). "
             "Для отладки вложенных архивов. Взаимоисключающе с --json.",
        rich_help_panel="Inspect Behavior",
    ),
    pickle_policy: str | None = typer.Option(
        None, "--pickle-policy",
        help="Политика pickle-чека: strict / balanced / permissive. "
             "По умолчанию — balanced (PickleCheck.DEFAULT_POLICY).",
        rich_help_panel="Inspect Behavior",
    ),
    pickle_strict_allowlist: bool = typer.Option(
        False, "--pickle-strict-allowlist",
        help="Allowlist-режим: любой глобал не из SAFE_GLOBALS → major "
             "(unknown_global_strict). Меняет обнаружение, не вердикт. "
             "Независим от --pickle-policy.",
        rich_help_panel="Inspect Behavior",
    ),
    max_stream_bytes: int | None = typer.Option(
        None, "--max-stream-bytes",
        help="Переопределить pickle_max_stream_bytes (дефолт 50 MB) — "
             "проверить больший поток (inspect, не audit).",
        rich_help_panel="Inspect Behavior",
    ),
    max_unpack_budget_mb: int | None = typer.Option(
        None, "--max-unpack-budget-mb",
        help="Переопределить pickle_unpack_budget_mb (дефолт 200 MB) — "
             "распаковать больший контейнер (inspect, не audit).",
        rich_help_panel="Inspect Behavior",
    ),
    as_json: bool = typer.Option(
        False, "--json",
        help="Вывод в JSON (для CI/CD)",
        rich_help_panel="Output",
    ),
    config_path: Path | None = typer.Option(
        None, "--config",
        help="Путь к config.toml",
        rich_help_panel="Configuration",
    ),
    models_dir: Path | None = typer.Option(
        None, "--models-dir",
        help="Переопределить папку моделей",
        rich_help_panel="Path Overrides",
    ),
    data_dir: Path | None = typer.Option(
        None, "--data-dir",
        help="Переопределить папку данных",
        rich_help_panel="Path Overrides",
    ),
    quarantine_dir: Path | None = typer.Option(
        None, "--quarantine-dir",
        help="Переопределить карантин",
        rich_help_panel="Path Overrides",
    ),
    no_progress: bool = typer.Option(
        False, "--no-progress",
        help="Отключить прогресс-бар (актуально для --show hash)",
        rich_help_panel="Output",
    ),
    verbose: bool = typer.Option(
        False, "-v", "--verbose",
        help="Подробный вывод",
        rich_help_panel="Output",
    ),
):
    """Ручной анализ файлов (без сохранения в реестр).

    Запускает проверки для указанных файлов и показывает результат.
    Не изменяет models_state.json, не перемещает в карантин.

    По умолчанию запускает БЫСТРЫЕ проверки (header, magic, pickle).
    Для проверки хеша используй --show hash (читает весь файл).

    Для поиска по metadata/opcodes используй --search PATTERN.
    Для полного disassembly pickle-потока — --disasm.
    Для дерева вложенных контейнеров — --container.
    Для --show hash показывается прогресс-бар (отключить: --no-progress).
    """
    if not paths and not all_files:
        typer.echo("🚨 Укажи файлы или --all", err=True)
        raise typer.Exit(1)
    if findings and as_json:
        typer.echo("🚨 --findings и --json взаимоисключающие. Выбери одно.", err=True)
        raise typer.Exit(1)
    if disasm and as_json:
        typer.echo("🚨 --disasm и --json взаимоисключающие. Выбери одно.", err=True)
        raise typer.Exit(1)
    if container and as_json:
        typer.echo("🚨 --container и --json взаимоисключающие. Выбери одно.", err=True)
        raise typer.Exit(1)
    if findings and disasm:
        typer.echo("🚨 --findings и --disasm взаимоисключающие. Выбери одно.", err=True)
        raise typer.Exit(1)
    if findings and container:
        typer.echo("🚨 --findings и --container взаимоисключающие. Выбери одно.", err=True)
        raise typer.Exit(1)
    if disasm and container:
        typer.echo("🚨 --disasm и --container взаимоисключающие. Выбери одно.", err=True)
        raise typer.Exit(1)
    if pickle_policy is not None and pickle_policy not in ("strict", "balanced", "permissive"):
        typer.echo(
            f"🚨 --pickle-policy: недопустимое значение {pickle_policy!r}. "
            f"Допустимо: strict, balanced, permissive.",
            err=True,
        )
        raise typer.Exit(1)

    config, logger, _ = _prepare(config_path, models_dir, data_dir, quarantine_dir, verbose)
    progress = _make_progress(no_progress=no_progress)
    raise typer.Exit(cmd_inspect(
        config, logger,
        paths=paths,
        all_files=all_files,
        check_names=show,
        as_json=as_json,
        search=search,
        findings=findings,
        disasm=disasm,
        container=container,
        pickle_policy=pickle_policy,
        pickle_strict_allowlist=pickle_strict_allowlist,
        max_stream_bytes=max_stream_bytes,
        max_unpack_budget_mb=max_unpack_budget_mb,
        progress=progress if no_progress else None,
    ))


# ─── promote ────────────────────────────────────────────
@app.command("promote")
def promote(
    paths: list[Path] = typer.Argument(
        None,
        help="Файлы (если не указано — все из state)",
    ),
    force: bool = typer.Option(
        False, "--force",
        help="Добавить даже файлы с fail-проверками",
        rich_help_panel="Promote Behavior",
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run",
        help="Показать, что будет добавлено, но не менять эталон",
        rich_help_panel="Promote Behavior",
    ),
    as_json: bool = typer.Option(
        False, "--json",
        help="JSON-вывод",
        rich_help_panel="Output",
    ),
    config_path: Path | None = typer.Option(
        None, "--config",
        help="Путь к config.toml",
        rich_help_panel="Configuration",
    ),
    models_dir: Path | None = typer.Option(
        None, "--models-dir",
        help="Переопределить папку моделей",
        rich_help_panel="Path Overrides",
    ),
    data_dir: Path | None = typer.Option(
        None, "--data-dir",
        help="Переопределить папку данных",
        rich_help_panel="Path Overrides",
    ),
    quarantine_dir: Path | None = typer.Option(
        None, "--quarantine-dir",
        help="Переопределить карантин",
        rich_help_panel="Path Overrides",
    ),
    verbose: bool = typer.Option(
        False, "-v", "--verbose",
        help="Подробный вывод",
        rich_help_panel="Output",
    ),
):
    """Добавить проверенные файлы из state в эталон (без сканирования).

    Берёт результаты последнего audit из models_state.json.
    Для файлов без fail — добавляет. С --force — даже fail.
    """
    config, logger, key = _prepare(config_path, models_dir, data_dir, quarantine_dir, verbose)
    raise typer.Exit(cmd_promote(
        config, logger, key,
        paths=paths,
        force=force,
        dry_run=dry_run,
        as_json=as_json,
    ))


# ─── shell ──────────────────────────────────────────────
@app.command()
def shell(
    config_path: Path | None = typer.Option(
        None, "--config",
        help="Путь к config.toml",
        rich_help_panel="Configuration",
    ),
    models_dir: Path | None = typer.Option(
        None, "--models-dir",
        help="Переопределить папку моделей",
        rich_help_panel="Path Overrides",
    ),
    data_dir: Path | None = typer.Option(
        None, "--data-dir",
        help="Переопределить папку данных",
        rich_help_panel="Path Overrides",
    ),
    quarantine_dir: Path | None = typer.Option(
        None, "--quarantine-dir",
        help="Переопределить карантин",
        rich_help_panel="Path Overrides",
    ),
    verbose: bool = typer.Option(
        False, "-v", "--verbose",
        help="Подробный вывод",
        rich_help_panel="Output",
    ),
):
    """Интерактивная оболочка (REPL)."""
    try:
        from auditllm.shell import run_shell
    except ImportError as e:
        typer.echo(
            f"🚨 Команда 'shell' недоступна: {e}\n"
            "   Установи: pip install 'prompt_toolkit>=3.0.0'",
            err=True,
        )
        raise typer.Exit(1)

    config, logger, key = _prepare(config_path, models_dir, data_dir, quarantine_dir, verbose)
    raise typer.Exit(run_shell(config, logger, key))


# ─── etalon ─────────────────────────────────────────────
etalon_app = typer.Typer(help="Управление эталоном")


@etalon_app.command("update")
def etalon_update(
    dry_run: bool = typer.Option(
        False, "--dry-run",
        help="Показать, что будет удалено, но не менять эталон",
        rich_help_panel="Etalon Behavior",
    ),
    yes: bool = typer.Option(
        False, "--yes", "-y",
        help="⚠️  Без подтверждения (для CI/CD). Используй осознанно!",
        rich_help_panel="Etalon Behavior",
    ),
    keep_state: bool = typer.Option(
        False, "--keep-state",
        help="Не чистить state от «мёртвых» записей (сохранить историю)",
        rich_help_panel="Etalon Behavior",
    ),
    config_path: Path | None = typer.Option(
        None, "--config",
        help="Путь к config.toml",
        rich_help_panel="Configuration",
    ),
    models_dir: Path | None = typer.Option(
        None, "--models-dir",
        help="Переопределить папку моделей",
        rich_help_panel="Path Overrides",
    ),
    data_dir: Path | None = typer.Option(
        None, "--data-dir",
        help="Переопределить папку данных",
        rich_help_panel="Path Overrides",
    ),
    quarantine_dir: Path | None = typer.Option(
        None, "--quarantine-dir",
        help="Переопределить карантин",
        rich_help_panel="Path Overrides",
    ),
    verbose: bool = typer.Option(
        False, "-v", "--verbose",
        help="Подробный вывод",
        rich_help_panel="Output",
    ),
):
    """Синхронизировать эталон с диском (удалить отсутствующие).

    Не пересчитывает хеши — только удаляет записи, которых нет на диске.
    Новые файлы НЕ добавляет (для этого: auditllm audit --update-etalon).
    """
    config, logger, key = _prepare(config_path, models_dir, data_dir, quarantine_dir, verbose)
    from auditllm.core import cmd_etalon_update
    raise typer.Exit(cmd_etalon_update(
        config, logger, key,
        dry_run=dry_run, yes=yes, keep_state=keep_state,
    ))


app.add_typer(etalon_app, name="etalon")


# ─── trust ──────────────────────────────────────────────
@app.command()
def trust(
    repo_id: str = typer.Argument(..., help="HuggingFace repo ID, e.g. meta-llama/Llama-2-7b"),
    timeout: int = typer.Option(
        5, "--timeout",
        help="HTTP timeout в секундах",
        rich_help_panel="Output",
    ),
    as_json: bool = typer.Option(
        False, "--json",
        help="JSON output",
        rich_help_panel="Output",
    ),
    verbose: bool = typer.Option(
        False, "-v", "--verbose",
        help="Подробный вывод",
        rich_help_panel="Output",
    ),
):
    """Проверить репутацию репозитория на HuggingFace.

    Не проверяет содержимое файлов. Для аудита — команда audit.
    """
    result = check_trust(repo_id, timeout=timeout, show_spinner=not as_json)

    if as_json:
        _print_trust_json(result)
    else:
        _print_trust_table(result)

    if not result.exists:
        raise typer.Exit(1)
    status = status_from_score(result.trust_score)
    if status == "fail":
        raise typer.Exit(2)
    if status == "warn":
        raise typer.Exit(1)
    raise typer.Exit(0)


@app.command("load-check")
def load_check(
    path: Path = typer.Argument(..., help="Файл для проверки"),
    timeout: int = typer.Option(30, "--timeout", help="Таймаут, сек"),
    as_json: bool = typer.Option(False, "--json", help="JSON-вывод"),
    config_path: Path | None = typer.Option(None, "--config"),
    models_dir: Path | None = typer.Option(None, "--models-dir"),
    data_dir: Path | None = typer.Option(None, "--data-dir"),
    quarantine_dir: Path | None = typer.Option(None, "--quarantine-dir"),
    verbose: bool = typer.Option(False, "-v", "--verbose"),
):
    """Верификация невидимых мест (subprocess + timeout)."""
    config, logger, _ = _prepare(config_path, models_dir, data_dir, quarantine_dir, verbose)
    from auditllm.core import cmd_load_check
    raise typer.Exit(cmd_load_check(config, logger, path, as_json=as_json, timeout=timeout))


def _print_trust_table(result):
    """Простой вывод trust-проверки."""
    print()
    print(f"🔍 Trust check: {result.repo_id}")
    print()

    if not result.exists:
        print(f"❌ {result.error}")
        print()
        return

    print(f"  Author:       {result.author}"
          + (" (official)" if result.author_official else ""))
    print(f"  Downloads:    {result.downloads:,}")
    print(f"  Likes:        {result.likes:,}")
    print(f"  Created:      {result.created_at[:10] if result.created_at else '?'}")
    print(f"  Last update:  {result.last_modified[:10] if result.last_modified else '?'}")
    print(f"  License:      {result.license or '—'}")
    print(f"  Model card:   {'✓' if result.has_model_card else '✗'}")
    print(f"  Files:        {result.files_count}")
    print(f"  Gated:        {result.gated}")
    print(f"  Security:     {result.security_status}")
    print()

    print(f"  Trust score:  {result.trust_score}/100")
    print()

    for reason in result.reasons:
        sign = reason.get("sign", "0")
        marker = {"+": "✓", "-": "✗", "0": "○"}.get(sign, "·")
        print(f"    {marker} {reason['text']}")

    print()
    status = status_from_score(result.trust_score)
    label = {
        "pass": "✅ TRUSTED",
        "warn": "⚠️  CAUTION",
        "fail": "🚨 LOW TRUST",
    }.get(status, "?")
    print(f"  {label}")
    print()


def _print_trust_json(result):
    """JSON-вывод trust-проверки."""
    output = {
        "repo_id": result.repo_id,
        "exists": result.exists,
        "author": result.author,
        "author_official": result.author_official,
        "downloads": result.downloads,
        "likes": result.likes,
        "created_at": result.created_at,
        "last_modified": result.last_modified,
        "license": result.license,
        "has_model_card": result.has_model_card,
        "files_count": result.files_count,
        "trust_score": result.trust_score,
        "security_status": result.security_status,
        "reasons": result.reasons,
        "duration_ms": result.duration_ms,
        "error": result.error,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


# if __name__ == "__main__":
#     app()
















