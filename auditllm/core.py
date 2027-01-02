"""Бизнес-логика аудита: сканирование, сравнение, отчёты.

Не знает ничего о CLI — принимает простые аргументы, возвращает данные.
"""
import logging
from pathlib import Path
from datetime import datetime
import sys
from typing import Callable
import shutil

from auditllm.spinner import Spinner
from auditllm.checks.hash_check import HashCheck
from auditllm.integrity import (load_hashes_verified,
                                save_hashes_signed,
                                load_hashes_unverified,
                                EtalonCorruptedError,
                                EtalonSignatureError)
from auditllm.quarantine import quarantine_file
from auditllm.scanner import find_model_files
from auditllm.config import Config
from auditllm.utils import format_size
from auditllm.progress import ProgressReporter
from auditllm.checks.base import CheckResult
from auditllm.state import save_state, build_state
from auditllm.state import load_state
from auditllm.checks import get_checks, get_all_checks

from rich.console import Console
from rich.table import Table
from rich import box
import json


# ─── Сравнение ──────────────────────────────────────────
def compare_states(old: dict, new: dict) -> dict:
    """Сравнивает эталон и текущее состояние."""
    result = {
        'unchanged': [],
        'modified': [],
        'added': [],
        'removed': [],
    }
    old_keys = set(old.keys())
    new_keys = set(new.keys())

    for path in (old_keys & new_keys):
        old_entry = old[path]
        new_entry = new[path]

        if old_entry == new_entry:
            result['unchanged'].append(path)
        else:
            if old_entry['size'] != new_entry['size']:
                reason = 'size_mismatch'
            else:
                reason = 'hash_mismatch'

            result['modified'].append({
                'path': path,
                'reason': reason,
                'expected': old_entry,
                'actual': new_entry,
            })

    for path in (new_keys - old_keys):
        result['added'].append(path)

    for path in (old_keys - new_keys):
        result['removed'].append(path)

    return result


# ─── Отчёт ──────────────────────────────────────────────
def print_report(diff: dict, results: dict) -> None:
    """Печатает отчёт в рамке (Panel)."""
    import io
    from contextlib import redirect_stdout
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text

    buf = io.StringIO()
    with redirect_stdout(buf):
        _print_report_body(diff, results)

    Console().print(Panel(
        Text(buf.getvalue(), style="bright_white"),
        title=Text("ОТЧЁТ АУДИТА", style="bold white"),
        title_align="left",
        box=box.ROUNDED,
        border_style="grey50",
        padding=(0, 1),
    ))


def _print_report_body(diff: dict, results: dict) -> None:
    """Тело отчёта (без рамки) — вызывается из print_report."""
    unchanged = len(diff["unchanged"])
    modified = len(diff["modified"])
    added = len(diff["added"])
    removed = len(diff["removed"])
    total = unchanged + modified + added + removed

    print()
    print("📊 ЦЕЛОСТНОСТЬ:")
    print(f"  Проверено файлов: {total}")
    print(f"    Не изменены: {unchanged}")
    print(f"    Изменены:    {modified}")
    print(f"    Добавлены:   {added}")
    print(f"    Удалены:     {removed}")
    print()

    if diff["modified"]:
        print("  Изменённые файлы:")
        for item in sorted(diff["modified"], key=lambda x: x["path"]):
            print(f"    - {item['path']} | {item['reason']}")
        print()

    if diff["added"]:
        print("  Добавленные файлы:")
        for path in sorted(diff["added"]):
            print(f"    - {path}")
        print()

    if diff["removed"]:
        print("  Удалённые файлы:")
        for path in sorted(diff["removed"]):
            print(f"    - {path}")
        print()

    agg = _aggregate_checks(results)
    if agg:
        print("🔒 ПРОВЕРКИ БЕЗОПАСНОСТИ:")
        from rich.console import Console
        for check_name in sorted(agg):
            counts = agg[check_name]
            ok = f"[OK] × {counts['pass']:>2}" if counts["pass"] else "-"
            fail = f"[!] × {counts['fail']:>2}" if counts["fail"] else "-"
            warn = f"[?] × {counts['warn']:>2}" if counts["warn"] else "-"
            skip = f"[--] × {counts['skip']:>2}" if counts["skip"] else "-"
            Console().print(
                f"[bold]{check_name:<10}[/bold] {ok:>12} {fail:>12} {warn:>12} {skip:>12}"
            )
        pickle_fc = agg.get("pickle", {}).get("fail_closed", 0)
        if pickle_fc:
            Console().print(
                f"pickle: [!] × {agg['pickle']['fail']} — из них "
                f"fail-closed × {pickle_fc} (major + V1a; не critical). "
                f"critical: 0. fail — promote откажет без --force",
                markup=False,
            )
        print()

    critical_failures, major_failures, warnings = _collect_issues(results)

    if critical_failures:
        print("🚨 КРИТИЧНЫЕ ПРОБЛЕМЫ:")
        for check_name in sorted(critical_failures):
            print(f"  {check_name}:")
            for issue in sorted(critical_failures[check_name], key=lambda x: x["path"]):
                print(f"    - {issue['path']} — {issue['message']}")
                if issue.get("suggestion"):
                    print(f"      💡 {issue['suggestion'].lstrip('⚠️ ').strip()}")
        print()

    if major_failures:
        print("ЗАМЕЧАНИЯ:")
        for check_name in sorted(major_failures):
            print(f"  {check_name}:")
            for issue in sorted(major_failures[check_name], key=lambda x: x["path"]):
                print(f"    - {issue['path']} — {issue['message']}")
                if issue.get("suggestion"):
                    print(f"      💡 {issue['suggestion'].lstrip('⚠️ ').strip()}")
        print()

    if warnings:
        print("ПРЕДУПРЕЖДЕНИЯ:")
        for check_name in sorted(warnings):
            print(f"  {check_name}:")
            for issue in sorted(warnings[check_name], key=lambda x: x["path"]):
                print(f"    - {issue['path']} — {issue['message']}")
                if issue.get("suggestion"):
                    print(f"      💡 {issue['suggestion'].lstrip('⚠️ ').strip()}")
        print()

    critical_count = sum(len(v) for v in critical_failures.values())
    major_count = sum(len(v) for v in major_failures.values())
    warn_count = sum(len(v) for v in warnings.values())

    if modified or critical_count:
        verdict = "🚨 КРИТИЧНЫЕ ПРОБЛЕМЫ!"
        details = []
        if modified:
            details.append(f"{modified} изменённых")
        if critical_count:
            details.append(f"{critical_count} провалов")
        print(f"ВЕРДИКТ: {verdict} ({', '.join(details)})")
    elif major_count:
        print(f"ВЕРДИКТ: Есть замечания ({major_count} замечаний)")
    elif added or removed or warn_count:
        details = []
        if added:
            details.append(f"{added} добавленных")
        if removed:
            details.append(f"{removed} удалённых")
        if warn_count:
            details.append(f"{warn_count} предупреждений")
        print(f"ВЕРДИКТ: Есть замечания ({', '.join(details)})")
    else:
        print("ВЕРДИКТ: ✅ Все файлы соответствуют эталону")



# ─── Команда: init ──────────────────────────────────────
def cmd_init(
        config: Config,
        logger: logging.Logger,
        key: bytes,
        progress: "ProgressReporter | None" = None,
) -> int:
    """Создаёт эталон. Возвращает код выхода."""
    if config.etalon_path.exists():
        logger.error("etalon_already_exists", extra={"extra_data": {
            "path": str(config.etalon_path)
        }})
        return 1

    if not config.models_dir.is_dir():
        logger.error("models_dir_not_found", extra={"extra_data": {
            "path": str(config.models_dir)
        }})
        return 1

    logger.info("init_started")
    checks = get_all_checks()  # ← все проверки (hash, header, pickle)
    cancel_check = (lambda: progress.is_cancelled) if progress else None
    results = run_checks(
        config.models_dir, checks, logger,
        etalon=None,
        progress=progress,
        exclude_dirs=[config.quarantine_dir],
        min_size=config.min_size,
        include_ext=config.include_ext,
        exclude_ext=config.exclude_ext,
        cancel_check=cancel_check,
    )
    # P0-18c: pickle-аудит не выполнялся — все файлы skip (нет .pkl/.pt/.bin).
    # Нормально для .gguf/.safetensors; предупреждаем, что pickle не проверен.
    if results:
        pickle_results = [
            checks_res.get("pickle")
            for checks_res in results.values()
            if checks_res.get("pickle") is not None
        ]
        if pickle_results and all(r.status == "skip" for r in pickle_results):
            n = len(results)
            msg = (
                f"⚠️  pickle-аудит не выполнялся: все {n} файл(ов) — skip "
                f"(нет .pkl/.pt/.bin в папке). Это нормально для "
                f".gguf/.safetensors; при audit pickle-файлы будут проверены."
            )
            print(msg)
            logger.warning("pickle_not_scanned", extra={"extra_data": {
                "files": n,
                "hint": "все pickle-проверки skip — нет pickle-файлов в models_dir",
            }})
    for path, checks_res in results.items():
        hash_res = checks_res.get("hash")
        if hash_res and hash_res.status == "warn":
            hash_res.status = "pass"
            hash_res.message = "Hash calculated (etalon created)"
    hashes = extract_hash_size(results)
    save_hashes_signed(hashes, config.etalon_path, key)
    state = build_state(results, config.models_dir)
    save_state(state, config.state_path)
    logger.info("etalon_created", extra={"extra_data": {"count": len(hashes)}})
    print(f"✅ Эталон создан: {len(hashes)} файлов")
    return 0


# ─── Команда: audit ─────────────────────────────────────
def cmd_audit(
    config: Config,
    logger: logging.Logger,
    key: bytes,
    update_etalon: bool = False,
    no_quarantine: bool = False,
    new_only: bool = False,
    allow_partial_update: bool = False,
    progress: "ProgressReporter | None" = None,
    check_names: list[str] | None = None,
) -> int:
    """Запускает аудит. Возвращает код выхода."""
    if not config.etalon_path.exists():
        logger.error("etalon_not_found", extra={"extra_data": {
            "path": str(config.etalon_path),
            "hint": "Если это первый запуск — используй --init"
        }})
        return 1

    try:
        old_hashes = load_hashes_verified(config.etalon_path, key)
    except EtalonCorruptedError as e:
        logger.error("etalon_corrupted", extra={"extra_data": {
            "path": str(config.etalon_path),
            "error": str(e),
            "hint": "Эталон повреждён. Пересоздай: auditllm reset && auditllm init"
        }})
        return 2
    except EtalonSignatureError as e:
        logger.error("etalon_signature_invalid", extra={"extra_data": {
            "path": str(config.etalon_path),
            "error": str(e),
            "hint": "🚨 Возможна атака! Эталон подменён."
        }})
        return 2

    if not config.models_dir.is_dir():
        logger.error("models_dir_not_found", extra={"extra_data": {
            "path": str(config.models_dir)
        }})
        return 1

    try:
        checks = get_checks(check_names)
    except ValueError as e:
        logger.error("invalid_check", extra={"extra_data": {"error": str(e)}})
        return 1

    files_to_scan: list[Path] | None = None

    if new_only:
        all_files, skipped_small_new = find_model_files(
            config.models_dir,
            exclude_dirs=[config.quarantine_dir],
            min_size=config.min_size,
            return_skipped=True,
        )
        files_to_scan = [
            f for f in all_files
            if str(f.relative_to(config.models_dir)) not in old_hashes
        ]

        logger.info("new_only_mode", extra={"extra_data": {
            "total": len(all_files),
            "to_scan": len(files_to_scan),
            "skipped": len(all_files) - len(files_to_scan),
        }})

        if not files_to_scan:
            print("🔍 Режим --new-only: все файлы уже в эталоне")
            print("   Для полной проверки запусти: auditllm audit")
            if skipped_small_new:
                print(f"⚠️  Пропущены (< min_size={config.min_size}): "
                      f"{len(skipped_small_new)} файл(ов) — не проверены")
                return 1
            return 0

        print(
            f"🔍 Режим --new-only: {len(files_to_scan)} новых "
            f"из {len(all_files)} "
            f"(пропущено {len(all_files) - len(files_to_scan)})"
        )

    cancel_check = (lambda: progress.is_cancelled) if progress else None
    results = run_checks(
        config.models_dir, checks, logger,
        etalon=old_hashes,
        progress=progress,
        exclude_dirs=[config.quarantine_dir],
        files=files_to_scan,
        min_size=config.min_size,
        include_ext=config.include_ext,
        exclude_ext=config.exclude_ext,
        cancel_check=cancel_check,
    )

    new_state = build_state(results, config.models_dir)
    if new_only:
        old_state = load_state(config.state_path)
        merged_state = {**old_state, **new_state}
        save_state(merged_state, config.state_path)
    else:
        save_state(new_state, config.state_path)

    new_hashes = extract_hash_size(results)

    if new_only:
        combined = {**old_hashes, **new_hashes}
        diff = compare_states(old_hashes, combined)
    else:
        diff = compare_states(old_hashes, new_hashes)

    for item in diff["modified"]:
        path = item["path"]
        logger.warning("modified_detected", extra={"extra_data": {
            "path": path,
            "reason": item["reason"],
            "expected": item["expected"],
            "actual": item["actual"]
        }})

        if not no_quarantine:
            file_path = config.models_dir / path
            try:
                quarantine_file(
                    file_path=file_path,
                    reason=item["reason"],
                    details={"expected": item["expected"], "actual": item["actual"]},
                    quarantine_dir=config.quarantine_dir
                )
                logger.error("quarantined", extra={"extra_data": {"path": path}})
            except FileNotFoundError:
                logger.error("quarantine_failed_file_gone", extra={"extra_data": {
                    "path": path,
                    "hint": "Файл исчез между сканированием и карантином"
                }})

    critical_check_failed = False
    major_check_failed = False
    skipped_too_small: list[str] = []
    verdict_not_valid: list[str] = []
    for path, checks_res in results.items():
        if "_skipped_too_small" in checks_res:
            # P0-1: файл не проверен (размер < min_size) — не молча
            skipped_too_small.append(str(path))
            continue
        pickle_res = checks_res.get("pickle")
        if (pickle_res is not None
                and (pickle_res.details or {}).get("unpickler_override_present")):
            # P0-2.1: unpickler override -> вердикт невалиден -> код 1 (не 0)
            verdict_not_valid.append(str(path))
        for check_name, check_res in checks_res.items():
            if check_res.status == "fail":
                # P0-hotfix-label: fail_closed (major) — debug (в файл, не в консоль);
                # critical — error (в консоль — важно)
                log_fn = (logger.error if check_res.severity == "critical"
                          else logger.debug)
                log_fn("check_failed", extra={"extra_data": {
                    "path": path,
                    "check": check_name,
                    "message": check_res.message,
                    "severity": check_res.severity,
                    "fail_reason": (check_res.details or {}).get("fail_reason"),
                }})
                if check_res.severity == "critical":
                    critical_check_failed = True
                elif check_res.severity == "major":
                    major_check_failed = True

    for path in diff["added"]:
        logger.info("file_added", extra={"extra_data": {"path": path}})
    for path in diff["removed"]:
        logger.info("file_removed", extra={"extra_data": {"path": path}})

    print_report(diff, results)

    if update_etalon:
        if new_only and not allow_partial_update:
            logger.warning("partial_update_no_removed", extra={"extra_data": {
                "hint": "removed не будут удалены в --new-only"
            }})
            print("⚠️  --new-only: отсутствующие файлы НЕ будут удалены из эталона")
        updated = dict(old_hashes)
        added_clean = []
        added_with_warn = []
        skipped_fail = []

        for path in diff["added"]:
            file_checks = results.get(path, {})

            has_fail = any(res.status == "fail" for res in file_checks.values())
            has_warn = any(res.status == "warn" for res in file_checks.values())

            if has_fail:
                skipped_fail.append(path)
                continue

            updated[path] = new_hashes[path]
            if has_warn:
                added_with_warn.append(path)
            else:
                added_clean.append(path)

        for path in diff["removed"]:
            updated.pop(path, None)

        save_hashes_signed(updated, config.etalon_path, key)

        logger.info("etalon_updated", extra={"extra_data": {
            "count": len(updated),
            "added_clean": added_clean,
            "added_with_warn": added_with_warn,
            "skipped_fail": skipped_fail,
            "removed": len(diff["removed"]),
            "modified_skipped": len(diff["modified"]),
        }})

        print(f"✅ Эталон обновлён: {len(updated)} файлов")
        if added_clean:
            print(f"   Добавлены: {', '.join(added_clean)}")
        if added_with_warn:
            print(f"   ⚠️  Добавлены с warning: {', '.join(added_with_warn)}")
        if skipped_fail:
            print(f"   ❌ Пропущены (fail): {', '.join(skipped_fail)}")
            print(f"   Для принудительного добавления: auditllm promote <file> --force")
        if diff["removed"]:
            print(f"   Удалены из эталона: {len(diff['removed'])}")

    if diff["modified"] or critical_check_failed:
        return 2
    if (diff["added"] or diff["removed"] or major_check_failed
            or skipped_too_small or verdict_not_valid):
        return 1
    return 0


def cmd_audit_file(
    config: Config,
    logger: logging.Logger,
    key: bytes,
    file_path: Path,
    no_quarantine: bool = False,
    check_names: list[str] | None = None,
    progress: "ProgressReporter | None" = None,
) -> int:
    """Аудит одного файла. Возвращает код выхода."""
    if not config.etalon_path.exists():
        logger.error("etalon_not_found", extra={"extra_data": {
            "path": str(config.etalon_path),
            "hint": "Если это первый запуск — используй init"
        }})
        return 1

    try:
        old_hashes = load_hashes_verified(config.etalon_path, key)
    except EtalonCorruptedError as e:
        logger.error("etalon_corrupted", extra={"extra_data": {
            "path": str(config.etalon_path),
            "error": str(e),
        }})
        return 2
    except EtalonSignatureError as e:
        logger.error("etalon_signature_invalid", extra={"extra_data": {
            "path": str(config.etalon_path),
            "error": str(e),
        }})
        return 2

    if not file_path.is_file():
        candidate = config.models_dir / file_path
        if candidate.is_file():
            file_path = candidate
        else:
            print(f"🚨 Файл не найден: {file_path}")
            return 1

    try:
        relative = str(file_path.relative_to(config.models_dir))
    except ValueError:
        relative = file_path.name

    context = old_hashes.get(relative)

    try:
        checks = get_checks(check_names)
    except ValueError as e:
        logger.error("invalid_check", extra={"extra_data": {"error": str(e)}})
        return 1

    if progress:
        progress.start([(file_path.name, file_path.stat().st_size)])
        progress.start_file(0)

    cancel_check = (lambda: progress.is_cancelled) if progress else None
    results = {}
    for check in checks:
        if cancel_check and cancel_check():
            logger.info("scan_cancelled", extra={"extra_data": {
                "at_file": str(file_path),
                "at_check": check.name,
            }})
            break

        # P0-hotfix-label: per-check строки для всех проверок (как в run_checks),
        # не только hash; fail_reason для pickle (fail_closed -> [~]).
        if progress:
            progress.start_check(check.name)

        if not check.supports(file_path):
            res = CheckResult(
                status="skip",
                message=f"Not supported for {file_path.suffix}",
            )
        else:
            try:
                res = check.run(file_path, context=context, progress=progress,
                                cancel_check=cancel_check)
            except Exception as e:
                res = CheckResult(status="fail", message=f"Check crashed: {e}")

        if progress:
            fr = (res.details or {}).get("fail_reason") if check.name == "pickle" else None
            progress.finish_check(status=res.status, fail_reason=fr)

        results[check.name] = res

    if progress:
        progress.finish_file()
        progress.finish()

    # F1: обновляем state (как cmd_audit)
    new_state = build_state({relative: results}, config.models_dir)
    old_state = load_state(config.state_path)
    merged_state = {**old_state, **new_state}
    save_state(merged_state, config.state_path)

    # F1: diff только для текущего файла
    old_for_file = {relative: old_hashes[relative]} if relative in old_hashes else {}
    new_hashes = extract_hash_size({relative: results})
    diff = compare_states(old_for_file, new_hashes)
    print_report(diff, {relative: results})

    # Карантин
    hash_res = results.get("hash")
    if hash_res and hash_res.status == "fail" and not no_quarantine:
        try:
            quarantine_file(
                file_path=file_path,
                reason=hash_res.message,
                details=hash_res.details,
                quarantine_dir=config.quarantine_dir,
            )
            print(f"\n🚧 Перемещён в карантин: {file_path.name}")
            logger.error("quarantined", extra={"extra_data": {"path": relative}})
        except FileNotFoundError:
            logger.error("quarantine_failed_file_gone", extra={"extra_data": {
                "path": relative,
            }})

    critical_failed = any(
        r.status == "fail" and r.severity == "critical"
        for r in results.values()
    )
    major_failed = any(
        r.status == "fail" and r.severity == "major"
        for r in results.values()
    )
    if diff["modified"] or critical_failed:
        return 2
    if diff["added"] or diff["removed"] or major_failed or any(
            r.status == "warn" for r in results.values()
    ):
        return 1
    return 0


def cmd_etalon_update(
    config: Config,
    logger: logging.Logger,
    key: bytes,
    dry_run: bool = False,
    yes: bool = False,
    keep_state: bool = False,
) -> int:
    """Синхронизирует эталон с диском БЕЗ пересчёта хешей.

    Удаляет из эталона записи, которых нет на диске.
    Новые файлы НЕ добавляет (для этого нужен audit --update-etalon).

    Returns:
        0 — успех / нечего обновлять
        1 — эталон не найден / ошибка
        2 — подпись не совпадает
    """
    if not config.etalon_path.exists():
        logger.error("etalon_not_found", extra={"extra_data": {
            "path": str(config.etalon_path),
            "hint": "Если это первый запуск — используй init"
        }})
        return 1

    try:
        old_hashes = load_hashes_verified(config.etalon_path, key)
    except EtalonCorruptedError as e:
        logger.error("etalon_corrupted", extra={"extra_data": {
            "path": str(config.etalon_path),
            "error": str(e),
            "hint": "Эталон повреждён. Пересоздай: auditllm reset && auditllm init"
        }})
        return 2
    except EtalonSignatureError as e:
        logger.error("etalon_signature_invalid", extra={"extra_data": {
            "path": str(config.etalon_path),
            "error": str(e),
            "hint": "🚨 Возможна атака! Эталон подменён."
        }})
        return 2

    if not config.models_dir.is_dir():
        logger.error("models_dir_not_found", extra={"extra_data": {
            "path": str(config.models_dir)
        }})
        return 1

    # Только список файлов (без хешей)
    files = find_model_files(config.models_dir, exclude_dirs=[config.quarantine_dir])
    on_disk = {str(f.relative_to(config.models_dir)) for f in files}

    # removed: в эталоне, но нет на диске
    removed = sorted(set(old_hashes.keys()) - on_disk)
    # added: на диске, но нет в эталоне (не добавляем без хешей)
    added = sorted(on_disk - set(old_hashes.keys()))

    if not removed:
        print(f"✅ Эталон синхронизирован: {len(old_hashes)} файлов, удалять нечего")
        if added:
            print(f"   ⚠️  Новые файлы (нужен audit --update-etalon): {', '.join(added)}")
        return 0

    # E4: подробный отчёт с размерами
    print()
    print("=" * 60)
    print("СИНХРОНИЗАЦИЯ ЭТАЛОНА".center(60))
    print("=" * 60)
    print()
    print(f"  Файлов в эталоне:  {len(old_hashes)}")
    print(f"  Файлов на диске:   {len(on_disk)}")
    print()
    print(f"  🗑️  Будет удалено из эталона ({len(removed)}):")
    print()
    total_size = 0
    for p in removed:
        size = old_hashes[p].get("size", 0)
        total_size += size
        print(f"     - {p}  ({format_size(size)})")
    print()
    print(f"  Итого удаляется: {format_size(total_size)} из эталона")
    if added:
        print()
        print(f"  ➕ Новые файлы (НЕ добавляются без хешей, {len(added)}):")
        for p in added:
            print(f"     - {p}")
    print()
    print("  ⚠️  Модели на диске НЕ трогаются. Удаляются только записи из эталона.")
    print()

    if dry_run:
        print("🔍 Dry run — эталон НЕ изменён")
        return 0

    if not yes:
        try:
            answer = input("Введи 'yes' для подтверждения: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\nОтменено")
            return 0
        if answer != "yes":
            print("Отменено")
            return 0

    updated = {k: v for k, v in old_hashes.items() if k not in removed}
    save_hashes_signed(updated, config.etalon_path, key)

    # B: чистим state от «мёртвых» (если не --keep-state)
    state_cleaned = 0
    if not keep_state:
        state = load_state(config.state_path)
        before = len(state)
        state = {
            k: v for k, v in state.items()
            if k in updated or (config.models_dir / k).is_file()
        }
        state_cleaned = before - len(state)
        if state_cleaned > 0:
            save_state(state, config.state_path)
            logger.info("state_cleaned", extra={"extra_data": {
                "removed": state_cleaned,
            }})

    logger.info("etalon_updated", extra={"extra_data": {
        "count": len(updated),
        "removed": removed,
        "added_skipped": added,
        "state_cleaned": state_cleaned,
    }})

    print()
    print(f"✅ Эталон обновлён: {len(updated)} файлов (удалено {len(removed)})")
    if state_cleaned > 0:
        print(f"🧹 State очищен: удалено {state_cleaned} «мёртвых» записей")
    return 0


def _load_etalon_for_view(
    config: Config,
    key: bytes | None,
    logger: logging.Logger,
) -> tuple[dict, bool]:
    """P0-18b': эталон для list/inbox — verified, с fallback на unverified.

    Возвращает (etalon, etalon_verified).
    HMAC-проверка дешёвая (один hmac.new на JSON эталона, не O(файлов)).
    При ошибке подписи — не падаем (list/inbox информационные), но
    помечаем etalon_verified=False и пишем warning.
    """
    if key is None:
        logger.warning("etalon_key_missing", extra={"extra_data": {
            "path": str(config.etalon_path),
            "hint": "key не передан — эталон не проверен (fallback unverified)",
        }})
        return load_hashes_unverified(config.etalon_path), False
    try:
        return load_hashes_verified(config.etalon_path, key), True
    except FileNotFoundError:
        return {}, True  # эталона нет — не «подмена», просто пусто
    except (EtalonSignatureError, EtalonCorruptedError) as e:
        logger.warning("etalon_unverified_for_view", extra={"extra_data": {
            "path": str(config.etalon_path),
            "error": str(e),
            "hint": "Эталон не проверен (подпись/формат). Запусти auditllm audit.",
        }})
        return load_hashes_unverified(config.etalon_path), False


def cmd_list(
    config: Config,
    logger: logging.Logger,
    key: bytes | None = None,
    as_json: bool = False,
    show_all: bool = False,
) -> int:
    state = load_state(config.state_path)
    etalon, etalon_verified = _load_etalon_for_view(config, key, logger)
    if not state:
        logger.warning("state_not_found_for_list", extra={"extra_data": {
            "path": str(config.state_path),
            "hint": "Запусти audit или init для создания state"
        }})

    models = []
    for path, entry in state.items():
        file_path = config.models_dir / path
        present = file_path.is_file()
        in_etalon = path in etalon

        # B: скрываем «мёртвые» записи (нет на диске И нет в эталоне)
        if not show_all and not present and not in_etalon:
            continue
        if present:
            actual_size = file_path.stat().st_size
            if entry.get("size") != actual_size:
                checks_status = {name: "stale" for name in entry.get("checks", {})}
            else:
                checks_status = {
                    name: res.get("status", "unknown")
                    for name, res in entry.get("checks", {}).items()
                }
        else:
            checks_status = {
                name: res.get("status", "unknown")
                for name, res in entry.get("checks", {}).items()
            }
        models.append({
            "name": path,
            "path": path,
            "size": entry.get('size'),
            "size_human": format_size(entry["size"]) if entry.get("size") else "?",
            "present": present,
            "last_audit": entry.get('last_audit'),
            "file_duration_ms": entry.get('file_duration_ms', 0),
            "checks": checks_status,
            "in_etalon": in_etalon,
            # P0-hotfix-label: fail_reason для pickle (critical vs fail_closed)
            "pickle_fail_reason": (
                entry.get("checks", {}).get("pickle", {})
                .get("details", {}).get("fail_reason")
            ),
            # P0-2.1: fail_mode для pickle (verdict_not_valid)
            "pickle_fail_mode": (
                entry.get("checks", {}).get("pickle", {})
                .get("details", {}).get("fail_mode")
            ),
        })

    # 4.4: сортировка — здоровые сверху, требующие внимания внизу
    def _sort_key(m):
        if not m["present"]:
            return (2, m["path"])  # мёртвые — вниз
        if not m["in_etalon"]:
            return (1, m["path"])  # на диске, не в эталоне — середина
        return (0, m["path"])  # здоровые — вверх

    models.sort(key=_sort_key)
    present_count = sum(1 for m in models if m["present"])
    summary = {
        "total": len(models),
        "present": present_count,
        "absent": len(models) - present_count,
        "in_etalon": sum(1 for m in models if m["in_etalon"]),
        "not_in_etalon": sum(1 for m in models if not m["in_etalon"]),
        "etalon_verified": etalon_verified,
    }

    if not etalon_verified:
        # P0-18b': --json должен быть чистым JSON (CI/CD). Warning — в stderr;
        # в stdout — только при табличном выводе (не ломает json.loads).
        msg = ("⚠️  Эталон не проверен (подпись не совпадает или формат битый). "
               "in_etalon может быть недостоверен. Запусти: auditllm audit")
        print(msg, file=sys.stderr) if as_json else print(msg)

    if as_json:
        _print_list_json(config.models_dir, models, summary)
    else:
        _print_list_table(config.models_dir, models, summary)

    return 0


def cmd_inbox(
    config: Config,
    logger: logging.Logger,
    key: bytes | None = None,
    as_json: bool = False,
    new_only: bool = False,
) -> int:
    """Показывает файлы в папке моделей (транзитная папка inbox)."""
    if not config.models_dir.is_dir():
        logger.error("models_dir_not_found", extra={"extra_data": {
            "path": str(config.models_dir)
        }})
        return 1

    files = find_model_files(
        config.models_dir, exclude_dirs=[config.quarantine_dir],
        min_size=config.min_size,
        include_ext=config.include_ext,
        exclude_ext=config.exclude_ext,
    )
    state = load_state(config.state_path)
    etalon, etalon_verified = _load_etalon_for_view(config, key, logger)

    models = []
    for file_path in files:
        relative = file_path.relative_to(config.models_dir)
        st = file_path.stat()
        state_entry = state.get(str(relative))
        in_etalon = str(relative) in etalon

        if state_entry is None:
            registry_status = "new"
        elif state_entry.get("size") != st.st_size:
            registry_status = "modified"
        else:
            registry_status = "verified"

        if new_only and registry_status != "new":
            continue

        models.append({
            "name": str(relative),
            "path": str(relative),
            "size": st.st_size,
            "size_human": format_size(st.st_size),
            "registry_status": registry_status,
            "in_etalon": in_etalon,
        })

    # 4.4: сортировка — verified сверху, new внизу
    REGISTRY_ORDER = {"verified": 0, "modified": 1, "new": 2}
    # P0-hotfix-label: сортировка как в list — в эталоне сверху,
    # затем по registry_status (verified/modified/new), затем path.
    models.sort(key=lambda m: (
        0 if m["in_etalon"] else 1,
        REGISTRY_ORDER.get(m["registry_status"], 9),
        m["path"],
    ))

    summary = {
        "total": len(models),
        "verified": sum(1 for m in models if m["registry_status"] == "verified"),
        "new": sum(1 for m in models if m["registry_status"] == "new"),
        "modified": sum(1 for m in models if m["registry_status"] == "modified"),
        "total_size": sum(m["size"] for m in models),
        "total_size_human": format_size(sum(m["size"] for m in models)),
        "in_etalon": sum(1 for m in models if m["in_etalon"]),
        "not_in_etalon": sum(1 for m in models if not m["in_etalon"]),
        "etalon_verified": etalon_verified,
    }

    if not etalon_verified:
        msg = ("⚠️  Эталон не проверен (подпись не совпадает или формат битый). "
               "in_etalon может быть недостоверен. Запусти: auditllm audit")
        print(msg, file=sys.stderr) if as_json else print(msg)

    if as_json:
        _print_inbox_json(config.models_dir, models, summary)
    else:
        _print_inbox_table(config.models_dir, models, summary)

    return 0


def cmd_load_check(
        config: Config,
        logger: logging.Logger,
        path: Path,
        as_json: bool = False,
        timeout: int = 30,
) -> int:
    """load-check — отдельный режим (не checks/). Возвращает 0/1/2."""
    from auditllm.load_check import run_load_check
    resolved = _resolve_path(path, config.models_dir) or path
    res = run_load_check(resolved, timeout=timeout)
    if as_json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"load-check: {res['path']}")
        print(f"  consumer: {res['consumer']}")
        print(f"  exit_code: {res['exit_code']}  reason: {res['reason']}")
        strace = res.get("strace") or {}
        if strace.get("execve_outside_cwd"):
            for p in strace["execve_outside_cwd"]:
                print(f"  execve (outside cwd): {p}")
        if strace.get("openat_outside_cwd"):
            for p in strace["openat_outside_cwd"]:
                print(f"  openat (outside cwd): {p}")
        if strace.get("network_socket"):
            print(f"  network socket: {strace['network_socket']}")
        if res.get("sys_modules_diff"):
            print(f"  sys.modules diff: {res['sys_modules_diff']}")
    return res["exit_code"]


class _InspectReporter:
    """Адаптер над Spinner/ProgressReporter для cmd_inspect."""

    def __init__(self, progress: "ProgressReporter | None", spinner_enabled: bool) -> None:
        self._progress = progress
        self._spinner_cm = None
        self._spinner = None
        self._spinner_enabled = spinner_enabled and progress is None

    def __enter__(self):
        if self._progress is not None:
            self._progress.start([])
        elif self._spinner_enabled:
            self._spinner_cm = Spinner(enabled=True, prefix="🔍 ")
            self._spinner = self._spinner_cm.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._progress is not None:
            self._progress.finish()
        if self._spinner_cm is not None:
            self._spinner_cm.__exit__(exc_type, exc, tb)
        return False

    def update_file(self, i: int, file_path: Path, total: int) -> None:
        if self._progress is not None:
            try:
                size = file_path.stat().st_size
            except OSError:
                size = 0
            self._progress.start([(file_path.name, size)])
            self._progress.start_file(0)
        elif self._spinner is not None:
            self._spinner.update(f"{file_path.name} ({i + 1}/{total})")

    def update_check(self, file_path: Path, check_name: str) -> None:
        if self._progress is not None:
            self._progress.start_check(check_name)
        elif self._spinner is not None:
            self._spinner.update(f"{file_path.name} — {check_name}")

    def finish_check(self, check_name: str, status: str) -> None:
        if self._progress is not None:
            self._progress.finish_check(status=status)

    def finish_file(self) -> None:
        if self._progress is not None:
            self._progress.finish_file()


def _inspect_reporter(
    progress: "ProgressReporter | None", spinner_enabled: bool,
) -> _InspectReporter:
    return _InspectReporter(progress=progress, spinner_enabled=spinner_enabled)


def cmd_inspect(
        config: Config,
        logger: logging.Logger,
        paths: list[Path] | None = None,
        all_files: bool = False,
        check_names: list[str] | None = None,
        as_json: bool = False,
        search: str | None = None,
        findings: bool = False,
        disasm: bool = False,
        container: bool = False,
        pickle_policy: str | None = None,
        pickle_strict_allowlist: bool = False,
        max_stream_bytes: int | None = None,
        max_unpack_budget_mb: int | None = None,
        progress: "ProgressReporter | None" = None,
) -> int:
    """Просмотр файлов без сохранения. Возвращает код выхода."""
    if all_files:
        if not config.models_dir.is_dir():
            logger.error("models_dir_not_found", extra={"extra_data": {
                "path": str(config.models_dir)
            }})
            return 1
        files = find_model_files(
            config.models_dir,
            exclude_dirs=[config.quarantine_dir],
        )
    elif paths:
        files = []
        for p in paths:
            resolved = _resolve_path(Path(p), config.models_dir)
            if resolved is None:
                logger.error("file_not_found", extra={"extra_data": {
                    "path": str(p),
                    "hint": f"Не найден ни как {p}, ни в {config.models_dir}",
                }})
                return 1
            files.append(resolved)
    else:
        logger.error("no_files_specified", extra={"extra_data": {
            "path": str(config.models_dir),
            "hint": "Укажи файлы или --all",
        }})
        return 1

    if not files:
        logger.warning("no_files_found", extra={"extra_data": {
            "path": str(config.models_dir)
        }})
        return 0

    try:
        if check_names:
            checks = get_checks(check_names)
        else:
            checks = [c for c in get_all_checks() if c.name != "hash"]
    except ValueError as e:
        logger.error("invalid_check", extra={"extra_data": {"error": str(e)}})
        return 1

    check_context: dict | None = None
    if (pickle_policy is not None or pickle_strict_allowlist
            or max_stream_bytes is not None or max_unpack_budget_mb is not None):
        check_context = {}
        if pickle_policy is not None:
            check_context["pickle_policy"] = pickle_policy
        if pickle_strict_allowlist:
            check_context["pickle_strict_allowlist"] = True
        if max_stream_bytes is not None:
            check_context["pickle_max_stream_bytes"] = max_stream_bytes
        if max_unpack_budget_mb is not None:
            check_context["pickle_unpack_budget_mb"] = max_unpack_budget_mb

    results = []
    use_progress = (
            not as_json
            and progress is None
            and check_names is not None
            and "hash" in check_names
    )

    if use_progress:
        progress = ProgressReporter(enabled=True, use_tty=True)

    cancel_check = (lambda: progress.is_cancelled) if progress else None

    with _inspect_reporter(
            progress=progress, spinner_enabled=not as_json,
    ) as reporter:
        for i, file_path in enumerate(files):
            reporter.update_file(i, file_path, len(files))

            file_res = {"path": str(file_path), "name": file_path.name}
            try:
                st = file_path.stat()
                file_res["size"] = st.st_size
                file_res["size_human"] = format_size(st.st_size)
            except OSError:
                file_res["size"] = None
                file_res["size_human"] = "?"

            file_res["checks"] = {}
            for check in checks:
                if not check.supports(file_path):
                    file_res["checks"][check.name] = CheckResult(
                        status="skip",
                        message=f"Not supported for {file_path.suffix}",
                    )
                    continue

                reporter.update_check(file_path, check.name)
                try:
                    res = check.run(
                        file_path, context=check_context,
                        progress=progress,
                        cancel_check=cancel_check,
                    )
                except Exception as e:
                    res = CheckResult(status="fail", message=f"Check crashed: {e}")
                reporter.finish_check(check.name, res.status)
                file_res["checks"][check.name] = res

            reporter.finish_file()
            results.append(file_res)

    # findings — только структурированный список (без magic/header/disassembly)
    if findings:
        _print_findings_table(results)
        return 0
    # disasm — полный disassembly потока (все опкоды, лимит 1000)
    if disasm:
        _print_disasm_table(results)
        return 0
    # container — дерево вложенных контейнеров
    if container:
        _print_container_tree(results)
        return 0
    # F2: ручной анализ (поиск по metadata/opcodes)
    if search:
        print(f"\n🔍 Поиск: {search!r}\n")
        search_lower = search.lower()
        found_any = False
        for file_res in results:
            for check_name, check_res in file_res.get("checks", {}).items():
                details = check_res.details if hasattr(check_res, "details") else {}
                if check_name == "header":
                    metadata = details.get("metadata", {})
                    for key, value in metadata.items():
                        if search_lower in str(key).lower() or search_lower in str(value).lower():
                            print(f"  header: {key} = {value}")
                            found_any = True
                elif check_name == "pickle":
                    for item in details.get("disassembly", []):
                        arg = str(item.get("arg", ""))
                        opcode = str(item.get("opcode", ""))
                        if search_lower in arg.lower() or search_lower in opcode.lower():
                            print(f"  pickle: {opcode} {arg} (pos {item.get('pos')})")
                            found_any = True
        if not found_any:
            print("  (ничего не найдено)")
        return 0

    if as_json:
        _print_inspect_json(results)
    else:
        _print_inspect_table(results)

    return 0


PROMOTE_REQUIRED_CHECKS = frozenset({"magic", "pickle"})

def cmd_promote(
    config: Config,
    logger: logging.Logger,
    key: bytes,
    paths: list[Path] | None = None,
    force: bool = False,
    dry_run: bool = False,
    as_json: bool = False,
) -> int:
    """Добавить проверенные файлы из state в эталон БЕЗ сканирования."""
    state = load_state(config.state_path)
    if not state:
        logger.error("state_not_found", extra={"extra_data": {
            "path": str(config.state_path),
            "hint": "Запусти audit или init для создания state"
        }})
        return 1

    try:
        old_hashes = load_hashes_verified(config.etalon_path, key)
    except EtalonCorruptedError as e:
        logger.error("etalon_corrupted", extra={"extra_data": {
            "path": str(config.etalon_path),
            "error": str(e),
            "hint": "Эталон повреждён. Пересоздай: auditllm reset && auditllm init"
        }})
        return 2
    except EtalonSignatureError as e:
        logger.error("etalon_signature_invalid", extra={"extra_data": {
            "path": str(config.etalon_path),
            "error": str(e),
            "hint": "🚨 Возможна атака! Эталон подменён."
        }})
        return 2

    if paths:
        target_paths = []
        for p in paths:
            resolved = _resolve_path(Path(p), config.models_dir)
            if resolved is None:
                logger.error("file_not_found", extra={"extra_data": {
                    "path": str(p),
                    "hint": f"Не найден ни как {p}, ни в {config.models_dir}",
                }})
                return 1
            relative = str(resolved.relative_to(config.models_dir))
            target_paths.append(relative)
    else:
        target_paths = sorted(state.keys())

    updated = dict(old_hashes)
    added_clean = []
    added_with_warn = []
    added_forced = []
    skipped_fail = []
    skipped_incomplete = []
    skipped_not_in_state = []
    skipped_no_hash = []
    skipped_already_in_etalon = []
    # P0-hotfix-label: fail_reason для skipped_fail (critical vs fail_closed)
    fail_reasons: dict[str, str] = {}

    for path in target_paths:
        entry = state.get(path)
        if entry is None:
            skipped_not_in_state.append(path)
            continue

        if path in old_hashes:
            skipped_already_in_etalon.append(path)
            continue

        checks = entry.get("checks", {})
        missing_required = [
            name for name in PROMOTE_REQUIRED_CHECKS if name not in checks
        ]
        if missing_required and not force:
            skipped_incomplete.append(path)
            continue
        has_fail = any(r.get("status") == "fail" for r in checks.values())
        has_warn = any(r.get("status") == "warn" for r in checks.values())

        hash_res = checks.get("hash", {})
        details = hash_res.get("details", {})
        hash_val = None
        size_val = None
        if "hash" in details and "size" in details:
            hash_val = details["hash"]
            size_val = details["size"]
        elif "actual" in details:
            hash_val = details["actual"].get("hash")
            size_val = details["actual"].get("size")

        if not hash_val or not size_val:
            skipped_no_hash.append(path)
            continue

        if has_fail and not force:
            skipped_fail.append(path)
            # P0-hotfix-label: сохранить fail_reason (critical vs fail_closed)
            fr = (checks.get("pickle", {})
                  .get("details", {}).get("fail_reason"))
            if fr:
                fail_reasons[path] = fr
            continue

        updated[path] = {"hash": hash_val, "size": size_val}

        if has_fail:
            added_forced.append(path)
        elif has_warn:
            added_with_warn.append(path)
        else:
            added_clean.append(path)

    if dry_run:
        print("🔍 Dry run — эталон НЕ изменён")
        _print_added_lists(added_clean, added_with_warn, added_forced)
        _print_skipped_lists(
            skipped_fail, skipped_incomplete, skipped_not_in_state,
            skipped_no_hash, skipped_already_in_etalon,
            fail_reasons=fail_reasons,
        )
        if not (added_clean or added_with_warn or added_forced):
            if skipped_fail:
                print("   Все файлы пропущены (fail) — не добавлены")
            else:
                print("   Нечего добавлять")
        return 0

    total_added = len(added_clean) + len(added_with_warn) + len(added_forced)
    if total_added == 0:
        # P0-hotfix-label: если всё пропущено по fail — не «Нечего добавлять»
        if skipped_fail:
            print("Все файлы пропущены (fail) — не добавлены")
        else:
            print("Нечего добавлять в эталон")
        _print_skipped_lists(
            skipped_fail, skipped_incomplete, skipped_not_in_state,
            skipped_no_hash, skipped_already_in_etalon,
            fail_reasons=fail_reasons,
        )
        return 0

    save_hashes_signed(updated, config.etalon_path, key)

    # Обновить state: hash → pass
    for path in (added_clean + added_with_warn + added_forced):
        entry = state.get(path)
        if entry is None:
            continue
        checks = entry.get("checks", {})
        hash_res = checks.get("hash", {})
        if hash_res.get("status") == "warn":
            hash_res["status"] = "pass"
            hash_res["message"] = "Hash matches etalon (promoted)"
    save_state(state, config.state_path)

    logger.info("promoted", extra={"extra_data": {
        "count": len(updated),
        "added_clean": added_clean,
        "added_with_warn": added_with_warn,
        "added_forced": added_forced,
        "skipped_fail": skipped_fail,
        "skipped_incomplete": skipped_incomplete,
        "skipped_not_in_state": skipped_not_in_state,
        "skipped_no_hash": skipped_no_hash,
    }})

    if as_json:
        output = {
            "count": len(updated),
            "added_clean": added_clean,
            "added_with_warn": added_with_warn,
            "added_forced": added_forced,
            "skipped_fail": skipped_fail,
            "skipped_incomplete": skipped_incomplete,
            "skipped_not_in_state": skipped_not_in_state,
            "skipped_no_hash": skipped_no_hash,
        }
        print(json.dumps(output, indent=2, ensure_ascii=False))
    else:
        print(f"✅ Эталон обновлён: {len(updated)} файлов")
        _print_added_lists(added_clean, added_with_warn, added_forced)
        _print_skipped_lists(
            skipped_fail, skipped_incomplete, skipped_not_in_state,
            skipped_no_hash, skipped_already_in_etalon,
            fail_reasons=fail_reasons,
        )

    return 0


def _print_added_lists(added_clean, added_with_warn, added_forced):
    """Печатает added-списки: в строку если <= 3, иначе в столбик."""
    if added_clean:
        if len(added_clean) <= 3:
            print(f"   Добавлены: {', '.join(added_clean)}")
        else:
            print(f"   Добавлены ({len(added_clean)}):")
            for p in added_clean:
                print(f"      - {p}")
    if added_with_warn:
        if len(added_with_warn) <= 3:
            print(f"   ⚠️  Добавлены с warning: {', '.join(added_with_warn)}")
        else:
            print(f"   ⚠️  Добавлены с warning ({len(added_with_warn)}):")
            for p in added_with_warn:
                print(f"      - {p}")
    if added_forced:
        if len(added_forced) <= 3:
            print(f"   ⚠️  Добавлены принудительно (fail): {', '.join(added_forced)}")
        else:
            print(f"   ⚠️  Добавлены принудительно (fail, {len(added_forced)}):")
            for p in added_forced:
                print(f"      - {p}")


def _print_skipped_lists(
    skipped_fail, skipped_incomplete, skipped_not_in_state,
    skipped_no_hash, skipped_already_in_etalon,
    fail_reasons: dict[str, str] | None = None,
):
    """Печатает skipped-списки: всегда в столбик.

    P0-hotfix-label: fail_reasons — {path: 'critical'|'fail_closed'};
    показывается рядом с именем, чтобы отличить fail-closed от critical.
    """
    fail_reasons = fail_reasons or {}
    if skipped_fail:
        print(f"   ❌ Пропущены (fail, {len(skipped_fail)}):")
        for p in skipped_fail:
            fr = fail_reasons.get(p)
            suffix = f" ({fr})" if fr else ""
            print(f"      - {p}{suffix}")
        print(f"      Используй --force для принудительного добавления")
    if skipped_incomplete:
        print(f"   ⛔ Пропущены (неполная проверка, {len(skipped_incomplete)}):")
        for p in skipped_incomplete:
            print(f"      - {p}")
        print(f"      Нужны проверки: {', '.join(sorted(PROMOTE_REQUIRED_CHECKS))}. "
              f"Запусти: auditllm audit <file> (без --check) или добавь --force")
    if skipped_not_in_state:
        print(f"   ⏭️  Нет в state ({len(skipped_not_in_state)}):")
        for p in skipped_not_in_state:
            print(f"      - {p}")
    if skipped_no_hash:
        print(f"   ⏭️  Нет hash в state ({len(skipped_no_hash)}):")
        for p in skipped_no_hash:
            print(f"      - {p}")
    if skipped_already_in_etalon:
        print(f"   ⏭️  Уже в эталоне ({len(skipped_already_in_etalon)}):")
        for p in skipped_already_in_etalon:
            print(f"      - {p}")


def cmd_report(
        config: Config,
        logger: logging.Logger,
        paths: list[Path] | None = None,
        as_json: bool = False,
) -> int:
    """Показать результат последней проверки."""
    if not paths:
        from auditllm.report import read_last_audit

        audit = read_last_audit(config.log_path)
        if audit is None:
            logger.warning("no_audit_in_log", extra={"extra_data": {
                "path": str(config.log_path),
                "hint": "Запусти auditllm audit"
            }})
            print("Нет записей об аудите в логе")
            return 0

        if as_json:
            print(json.dumps(audit, indent=2, ensure_ascii=False))
        else:
            _print_last_audit(audit)
        return 0

    state = load_state(config.state_path)
    if not state:
        logger.error("state_not_found", extra={"extra_data": {
            "path": str(config.state_path),
            "hint": "Запусти audit или init для создания state"
        }})
        return 1

    results = []
    for p in paths:
        resolved = _resolve_path(Path(p), config.models_dir)

        if resolved is not None:
            relative = str(resolved.relative_to(config.models_dir))
        else:
            p_str = str(p)
            matches = [k for k in state.keys() if Path(k).name == Path(p_str).name]
            if len(matches) == 1:
                relative = matches[0]
            elif len(matches) > 1:
                logger.error("ambiguous_path", extra={"extra_data": {
                    "path": str(p),
                    "candidates": matches,
                    "hint": "Укажи полный относительный путь",
                }})
                return 1
            else:
                logger.error("file_not_found", extra={"extra_data": {
                    "path": str(p),
                    "hint": f"Не найден ни в {config.models_dir}, ни в state",
                }})
                return 1

        entry = state.get(relative)
        if entry is None:
            results.append({
                "path": relative,
                "error": "not in state",
            })
            continue

        file_path = config.models_dir / relative
        present = file_path.is_file()
        stale = False
        if present:
            actual_size = file_path.stat().st_size
            if entry.get("size") != actual_size:
                stale = True

        results.append({
            "path": relative,
            "name": Path(relative).name,
            "size": entry.get("size"),
            "last_audit": entry.get("last_audit"),
            "file_duration_ms": entry.get("file_duration_ms", 0),
            "present": present,
            "stale": stale,
            "checks": entry.get("checks", {}),
        })

    if as_json:
        _print_report_json(results, state)
    else:
        _print_report_table(results)

    return 0


def cmd_reset(
        config: Config,
        logger: logging.Logger,
        key: bytes,
        no_backup: bool = False,
        yes: bool = False,
) -> int:
    """Сбросить эталон, state и лог с бэкапом."""
    if not yes:
        print()
        print("⚠️  СБРОС:")
        print(f"   Эталон:   {config.etalon_path}")
        print(f"   State:    {config.state_path}")
        print(f"   Лог:      {config.log_path}")
        if not no_backup:
            print(f"   Бэкап:    {config.data_dir / 'backups'}")
        print()
        print("НЕ трогаются: модели, карантин, config, .env")
        print()

        try:
            answer = input("Введи 'yes' для подтверждения: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("\nОтменено")
            return 0

        if answer != "yes":
            print("Отменено")
            return 0

    backups_dir = config.data_dir / "backups"
    timestamp = datetime.now().strftime("%Y-%m-%d-%H-%M-%S")
    backup_paths = []

    if not no_backup:
        backups_dir.mkdir(parents=True, exist_ok=True)

        if config.etalon_path.exists():
            bak = backups_dir / f"model_hashes.json.{timestamp}.bak"
            shutil.copy2(config.etalon_path, bak)
            backup_paths.append(bak)

        if config.state_path.exists():
            bak = backups_dir / f"models_state.json.{timestamp}.bak"
            shutil.copy2(config.state_path, bak)
            backup_paths.append(bak)

        if config.log_path.exists():
            bak = backups_dir / f"audit_log.jsonl.{timestamp}.bak"
            shutil.copy2(config.log_path, bak)
            backup_paths.append(bak)

    save_hashes_signed({}, config.etalon_path, key)
    print(f"✅ Эталон сброшен: {config.etalon_path}")

    save_state({}, config.state_path)
    print(f"✅ State сброшен: {config.state_path}")

    if config.log_path.exists():
        config.log_path.unlink()
    config.log_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"✅ Лог сброшен: {config.log_path}")

    logger.info("reset_completed", extra={"extra_data": {
        "backups": [str(b) for b in backup_paths],
    }})

    if backup_paths:
        print()
        print("Бэкапы:")
        for bak in backup_paths:
            print(f"   - {bak}")

    return 0


# ─── Печать (inspect, list, report) ─────────────────────

def _print_inspect_table(results: list):
    for i, file_res in enumerate(results):
        if i > 0:
            print()
        print(f"📄 {file_res['name']} ({file_res['size_human']})")
        print(f"   {file_res['path']}")
        print()
        for check_name, check_res in file_res["checks"].items():
            print(f"🔒 {check_name}: [{_status_short(check_res.status)}] — {check_res.message}")
            if check_res.details:
                _print_details(check_res.details)
            print()


def _print_container_tree(results: list) -> None:
    """Печатает дерево вложенных контейнеров (из details.containers)."""
    any_rows = False

    for file_res in results:
        pickle_res = file_res.get("checks", {}).get("pickle")
        if pickle_res is None:
            continue
        if pickle_res.status == "skip":
            continue

        details = pickle_res.details or {}
        containers = details.get("containers", [])
        if not containers:
            continue

        any_rows = True

        print(f"📄 {file_res['name']} ({file_res['size_human']})")
        print(f"   {file_res['path']}")
        print(f"   pickle: [{_status_short(pickle_res.status)}] "
              f"policy={details.get('policy', '?')} "
              f"streams={details.get('stream_count', 0)}")
        print()

        for item in containers:
            chain = item.get("chain") or [item.get("path", "?")]
            for depth, name in enumerate(chain):
                indent = "   " * depth
                branch = "└── " if depth > 0 else "📦 "
                print(f"      {indent}{branch}{name}")
        print()

    if not any_rows:
        print("✅ Контейнеров не найдено (pickle: skip или нет потоков)")
        print()


def _print_disasm_table(results: list) -> None:
    """Печатает полный disassembly pickle-потока (из details.disassembly)."""
    any_rows = False

    for file_res in results:
        pickle_res = file_res.get("checks", {}).get("pickle")
        if pickle_res is None:
            continue
        if pickle_res.status == "skip":
            continue

        details = pickle_res.details or {}
        disassembly = details.get("disassembly", [])
        if not disassembly:
            continue

        any_rows = True

        print(f"📄 {file_res['name']} ({file_res['size_human']})")
        print(f"   {file_res['path']}")
        print(f"   pickle: [{_status_short(pickle_res.status)}] "
              f"policy={details.get('policy', '?')} "
              f"opcodes={len(disassembly)}")
        print()

        for item in disassembly:
            pos = item.get("pos", -1)
            opcode = item.get("opcode", "?")
            arg = item.get("arg", "")
            inner = item.get("inner_file")
            prefix = f"{inner}: " if inner else ""
            arg_str = f" {arg}" if arg else ""
            print(f"      {prefix}{pos:>4}: {opcode:<20}{arg_str}")
        print()

    if not any_rows:
        print("✅ Disassembly пуст (pickle: skip или нет потоков)")
        print()


def _print_findings_table(results: list) -> None:
    """Печатает только findings pickle-чека: critical / major / minor."""
    any_findings = False

    for file_res in results:
        pickle_res = file_res.get("checks", {}).get("pickle")
        if pickle_res is None:
            continue

        details = pickle_res.details or {}
        dangerous = details.get("dangerous", [])
        warnings = details.get("warnings", [])

        if pickle_res.status == "skip":
            continue

        if not dangerous and not warnings:
            continue

        any_findings = True

        print(f"📄 {file_res['name']} ({file_res['size_human']})")
        print(f"   {file_res['path']}")
        print(f"   pickle: [{_status_short(pickle_res.status, details.get('fail_reason'))}] "
              f"policy={details.get('policy', '?')} "
              f"findings={details.get('findings_count', 0)}")
        if pickle_res.status == "fail":
            fr = details.get("fail_reason")
            if fr == "fail_closed":
                print("   fail-closed: major + V1a (не critical; dangerous[] пуст)")
                if pickle_res.suggestion:
                    from rich import box
                    from rich.console import Console
                    from rich.panel import Panel
                    from rich.text import Text
                    # ⚠️ убран из текста рамки (остаётся в report/audit);
                    # текст ярче рамки — grey70 vs border grey50
                    text = pickle_res.suggestion.lstrip("⚠️ ").strip()
                    Console().print(Panel(
                        Text(text, style="bright_white"),
                        title="💡",
                        title_align="left",
                        box=box.ROUNDED,
                        border_style="grey50",
                        padding=(0, 1),
                    ))
            elif fr == "critical":
                print("   critical: dangerous[] непуст — см. список ниже")
        print()

        by_sev: dict[str, list[dict]] = {"critical": [], "major": [], "minor": []}
        for d in dangerous:
            by_sev["critical"].append(d)
        for w in warnings:
            sev = w.get("severity", "minor")
            if sev in by_sev:
                by_sev[sev].append(w)
            else:
                by_sev["minor"].append(w)

        markers = {"critical": "🚨", "major": "⚠️ ", "minor": "○ "}
        labels = {"critical": "critical", "major": "major", "minor": "minor"}

        for sev in ("critical", "major", "minor"):
            items = by_sev[sev]
            if not items:
                continue
            print(f"  {markers[sev]} {labels[sev]} ({len(items)}):")
            for item in items:
                code = item.get("category") or item.get("type", "?")
                module = item.get("module") or ""
                msg = item.get("message", "")
                pos = item.get("pos", -1)
                inner = item.get("inner_file")

                parts = []
                if module:
                    parts.append(module)
                parts.append(f"[{code}]")
                if pos >= 0:
                    parts.append(f"pos {pos}")
                if inner:
                    parts.append(f"in {inner}")

                line = " ".join(parts)
                if msg and msg != module:
                    line += f" — {msg}"
                print(f"      - {line}")
                if item.get("suggestion"):
                    print(f"          💡 {item['suggestion']}")
            print()

    if not any_findings:
        print("✅ Findings не обнаружены (pickle: чистые потоки или skip)")
        print()


def _print_details(details: dict):
    for k, v in details.items():
        if k == "error":
            continue

        if k == "dangerous" and isinstance(v, list):
            if not v:
                continue
            print(f"     dangerous:")
            for d in v:
                if isinstance(d, dict):
                    module = d.get("module", "?")
                    category = d.get("category", "?")
                    pos = d.get("pos", "?")
                    inner = d.get("inner_file")
                    prefix = f"{inner}: " if inner else ""
                    print(f"       - {prefix}{module} ({category}) at pos {pos}")
                else:
                    print(f"       - {d}")

        elif k == "warnings" and isinstance(v, list):
            if not v:
                continue
            print(f"     warnings:")
            for w in v:
                if isinstance(w, dict):
                    msg = w.get("message", "?")
                    inner = w.get("inner_file")
                    prefix = f"{inner}: " if inner else ""
                    print(f"       - {prefix}{msg}")
                else:
                    print(f"       - {w}")
        elif k == "disassembly" and isinstance(v, list):
            if not v:
                continue
            print(f"     disassembly:")
            for item in v[:30]:
                pos = item.get("pos", "?")
                opcode = item.get("opcode", "?")
                arg = item.get("arg", "")
                inner = item.get("inner_file")
                prefix = f"{inner}: " if inner else ""
                arg_str = f" {arg}" if arg else ""
                print(f"       {prefix}{pos:>4}: {opcode:<20}{arg_str}")
            if len(v) > 30:
                print(f"       ... ({len(v) - 30} more)")

        elif isinstance(v, dict):
            if not v:
                continue
            print(f"     {k}:")
            for kk, vv in v.items():
                print(f"       {kk}: {vv}")

        elif isinstance(v, list):
            if not v:
                continue
            print(f"     {k}:")
            for item in v[:10]:
                print(f"       - {item}")
            if len(v) > 10:
                print(f"       ... ({len(v) - 10} more)")
        else:
            print(f"     {k}: {v}")


def _status_short(status: str, fail_reason: str | None = None) -> str:
    """Короткий статус. P0-hotfix-label: fail+critical -> '!'; fail+fail_closed -> '!~'."""
    if status == "fail":
        return "!~" if fail_reason == "fail_closed" else "!"
    return {
        "pass": "OK",
        "warn": "?",
        "skip": "--",
    }.get(status, "?")


def _print_inspect_json(results: list):
    output = {
        "count": len(results),
        "files": [
            {
                "path": fr["path"],
                "name": fr["name"],
                "size": fr["size"],
                "size_human": fr["size_human"],
                "checks": {
                    name: {
                        "status": res.status,
                        "message": res.message,
                        "details": res.details,
                        "duration_ms": res.duration_ms,
                    }
                    for name, res in fr["checks"].items()
                },
            }
            for fr in results
        ],
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


def _print_last_audit(audit: dict) -> None:
    """Печатает последний аудит в рамке (Panel)."""
    import io
    from contextlib import redirect_stdout
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text

    buf = io.StringIO()
    with redirect_stdout(buf):
        _print_last_audit_body(audit)

    Console().print(Panel(
        Text(buf.getvalue(), style="bright_white"),
        title=Text("ПОСЛЕДНИЙ АУДИТ", style="bold white"),
        title_align="left",
        box=box.ROUNDED,
        border_style="grey50",
        padding=(0, 1),
    ))


def _print_last_audit_body(audit: dict) -> None:
    """Тело вывода report (без рамки) — вызывается из _print_last_audit."""
    print()
    print(f"  Начат:      {_format_last_audit(audit.get('started_at'))}")
    print(f"  Завершён:   {_format_last_audit(audit.get('finished_at'))}")
    print()

    summary = audit.get("summary", {})

    failures = summary.get("check_failures", [])
    if failures:
        print(f"🚨 ПРОВАЛЫ ПРОВЕРОК ({len(failures)}):")
        for f in failures:
            print(f"    - {f['path']} [{f['check']}] — {f['message']}")
        print()

    modified = summary.get("modified", [])
    if modified:
        print(f"ИЗМЕНЁННЫЕ ({len(modified)}):")
        for m in modified:
            print(f"    - {m['path']} | {m['reason']}")
        print()

    added = summary.get("added", [])
    if added:
        print(f"ДОБАВЛЕННЫЕ ({len(added)}):")
        for a in added:
            print(f"    - {a}")
        print()

    removed = summary.get("removed", [])
    if removed:
        print(f"УДАЛЁННЫЕ ({len(removed)}):")
        for r in removed:
            print(f"    - {r}")
        print()

    quarantined = summary.get("quarantined", [])
    if quarantined:
        print(f"В КАРАНТИНЕ ({len(quarantined)}):")
        for q in quarantined:
            print(f"    - {q}")
        print()

    if not any([failures, modified, added, removed, quarantined]):
        print("  Замечаний нет.")
        print()



def compute_checks_status(state_entry: dict | None, file_size: int) -> dict:
    if state_entry is None:
        return {}

    checks = state_entry.get("checks", {})
    result = {}

    if state_entry.get("size") != file_size:
        for name in checks:
            result[name] = "stale"
    else:
        for name, check_res in checks.items():
            result[name] = check_res.get("status", "unknown")

    return result


STATUS_LABELS = {
    "pass": "[green][OK][/green]",
    "fail": "[red][!][/red]",
    "fail_closed": "[orange3][!~][/orange3]",   # P0-hotfix-label: fail-closed
    "verdict_not_valid": "[magenta][??][/magenta]",  # P0-2.1: вердикт невалиден
    "warn": "[yellow][?][/yellow]",
    "skip": "[dim][--][/dim]",
    "stale": "[yellow][/][/yellow]",
    "unknown": "[dim][?][/dim]",
}

REGISTRY_LABELS = {
    "verified": "[green][OK][/green]",
    "modified": "[yellow][!][/yellow]",
    "new":      "[dim][ ][/dim]",
}

IN_ETALON_LABELS = {
    True:  "[green][+][/green]",
    False: "[dim][-][/dim]",
}

PRESENCE_LABELS = {
    True:  "[green][+][/green]",
    False: "[dim][-][/dim]",
}


def _format_duration_ms(ms: int) -> str:
    """Форматирует миллисекунды в читаемый вид: 0.1s, 1.2s, 1m 5s."""
    if not ms:
        return "—"
    sec = ms / 1000
    if sec < 60:
        return f"{sec:.1f}s"
    m = int(sec // 60)
    s = int(sec % 60)
    return f"{m}m {s}s"


def _print_list_table(models_dir, models, summary):
    console = Console()
    console.print(f"\n📁 Реестр проверенных моделей\n")
    console.print(f"Всего записей: {summary['total']}\n")

    if not models:
        console.print("[yellow]Реестр пуст. Запусти init или audit.[/yellow]")
        return

    all_checks = set()
    for m in models:
        all_checks.update(m["checks"].keys())
    check_names = sorted(all_checks)

    table = Table(
        show_header=True, header_style="bold",
        box=box.SIMPLE, border_style='dim',
        expand=True,
    )
    table.add_column("#", style="dim", width=3, no_wrap=True)
    table.add_column("Имя", ratio=3, no_wrap=True, overflow="ellipsis")
    table.add_column("Размер", justify="right", no_wrap=True)
    table.add_column("Наличие", justify="center", no_wrap=True)
    table.add_column("Эталон", justify="center", no_wrap=True)
    for name in check_names:
        table.add_column(name, justify="center", no_wrap=True)
    table.add_column("Time", justify="right", no_wrap=True)
    table.add_column("Последняя проверка", justify="right", no_wrap=True)

    for i, m in enumerate(models, 1):
        row = [
            str(i),
            m["name"],
            m["size_human"],
            PRESENCE_LABELS[m["present"]],
            IN_ETALON_LABELS[m["in_etalon"]],
        ]
        for name in check_names:
            status = m["checks"].get(name, "unknown")
            # P0-hotfix-label: fail + fail_reason=fail_closed -> [!~]
            if (name == "pickle" and status == "fail"
                    and m.get("pickle_fail_reason") == "fail_closed"):
                row.append(STATUS_LABELS["fail_closed"])
            elif (name == "pickle"
                    and m.get("pickle_fail_mode") == "verdict_not_valid"):
                row.append(STATUS_LABELS["verdict_not_valid"])
            else:
                row.append(STATUS_LABELS.get(status, status))
        row.append(_format_duration_ms(m.get("file_duration_ms", 0)))
        row.append(_format_last_audit(m.get("last_audit")))
        table.add_row(*row)

    console.print(table)

    console.print(
        f"\nИтого: {summary['total']} записей, "
        f"{summary['present']} на диске, {summary['absent']} отсутствуют"
    )
    if summary.get("in_etalon") is not None:
        console.print(
            f"[dim]В эталоне: {summary['in_etalon']}, "
            f"не в эталоне: {summary['not_in_etalon']}[/dim]"
        )

    tips = []
    has_stale = any(
        "stale" in m["checks"].values()
        for m in models
    )
    if has_stale:
        tips.append("Есть устаревшие записи — запусти: auditllm audit")

    if summary.get("not_in_etalon", 0) > 0:
        tips.append("Добавь проверенные в эталон: auditllm promote (без пересканирования)")

    _print_tips(tips)
    console.print(
        "Статусы pickle: [OK] — pass; [?] — warn (major/minor); "
        "[!] — fail (critical); [!~] — fail-closed (major, V1a: "
        "truncated_stream/budget_exceeded/...); [--] — skip; "
        "[/] — stale (файл изменился после проверки); "
        "[??] — verdict_not_valid (unpickler override рядом; не «чисто»)",
        markup=False,
    )


def _print_list_json(models_dir, models, summary):
    output = {
        "models_dir": str(models_dir),
        "summary": summary,
        "models": models,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


def _print_tips(tips: list[str]) -> None:
    if not tips:
        return
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text
    text = "\n".join(f"• {tip}" for tip in tips)
    Console().print(Panel(
        Text(text, style="bright_white"),
        title="💡",
        title_align="left",
        box=box.ROUNDED,
        border_style="grey50",
        padding=(0, 1),
    ))


def _print_inbox_table(models_dir, models, summary):
    console = Console()
    console.print(f"\n📁 Inbox: {models_dir}\n")
    console.print(
        f"Найдено: {summary['total']} "
        f"({'файл' if summary['total'] == 1 else 'файлов'}), "
        f"{summary['total_size_human']}\n"
    )

    if not models:
        console.print("[yellow]Файлов не найдено[/yellow]")
        _print_tips([f"Положи модели в {models_dir}"])
        return

    table = Table(
        show_header=True, header_style="bold",
        box=box.SIMPLE, border_style='dim',
        expand=True,
    )
    table.add_column("#", style="dim", width=3, no_wrap=True)
    table.add_column("Имя", ratio=3, no_wrap=True, overflow="ellipsis")
    table.add_column("Размер", justify="right", no_wrap=True)
    table.add_column("Реестр", justify="center", no_wrap=True)
    table.add_column("Эталон", justify="center", no_wrap=True)

    for i, m in enumerate(models, 1):
        table.add_row(
            str(i),
            m["name"],
            m["size_human"],
            REGISTRY_LABELS[m["registry_status"]],
            IN_ETALON_LABELS[m["in_etalon"]],
        )

    console.print(table)

    parts = []
    if summary["verified"]:
        parts.append(f"{summary['verified']} проверено")
    if summary["new"]:
        parts.append(f"{summary['new']} новых")
    if summary["modified"]:
        parts.append(f"{summary['modified']} изменено")
    if parts:
        console.print(f"\nИтого: {', '.join(parts)}")

    etalon_info = f"В эталоне: {summary['in_etalon']}, не в эталоне: {summary['not_in_etalon']}"
    console.print(f"[dim]{etalon_info}[/dim]")

    tips = []
    if summary["new"] > 0 and summary["not_in_etalon"] > 0:
        tips.append("Проверь новые: auditllm audit --new-only")
        tips.append("Затем добавь в эталон: auditllm promote (без пересканирования)")
    elif summary["new"] > 0:
        tips.append("Проверь новые: auditllm audit --new-only")

    if summary["modified"] > 0:
        tips.append("Есть изменённые файлы — запусти: auditllm audit")

    if summary["total"] == 0:
        tips.append(f"Положи модели в {models_dir}")

    if summary["verified"] == summary["total"] and summary["total"] > 0:
        tips.append("Всё проверено. Периодически запускай: auditllm audit")

    _print_tips(tips)


def _print_inbox_json(models_dir, models, summary):
    output = {
        "models_dir": str(models_dir),
        "summary": summary,
        "models": models,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))


def _format_last_audit(iso_str: str | None) -> str:
    if not iso_str:
        return "—"
    try:
        dt = datetime.fromisoformat(iso_str)
        return dt.strftime("%Y-%m-%d %H:%M")
    except (ValueError, TypeError):
        return str(iso_str)


# ─── run_checks ─────────────────────────────────────────

def run_checks(
    models_dir: Path,
    checks: list,
    logger: logging.Logger,
    etalon: dict | None = None,
    progress: "ProgressReporter | None" = None,
    exclude_dirs: list[Path] | None = None,
    files: list[Path] | None = None,
    min_size: int = 1 * 1024 * 1024,
    include_ext: set[str] | None = None,
    exclude_ext: set[str] | None = None,
    cancel_check: "Callable[[], bool] | None" = None,
) -> dict:
    """Запускает проверки для всех файлов. Возвращает {path: {check_name: CheckResult}}."""
    if not models_dir.is_dir():
        logger.error('models_dir_not_found', extra={'extra_data': {
            'path': str(models_dir)
        }})
        raise FileNotFoundError(f'Файл не найден: {models_dir}')
    skipped_small: list[Path] = []
    if files is None:
        files, skipped_small = find_model_files(
            models_dir, exclude_dirs=exclude_dirs,
            min_size=min_size,
            include_ext=include_ext,
            exclude_ext=exclude_ext,
            return_skipped=True,
        )
    if not files and not skipped_small:
        logger.warning('no_models_found', extra={'extra_data': {
            'path': str(models_dir)
        }})
        return {}
    logger.info('scan_started', extra={'extra_data': {'count': len(files)}})
    if progress:
        progress.start([(f.name, f.stat().st_size) for f in files])
    result = {}
    for i, file in enumerate(files):
        if cancel_check and cancel_check():
            logger.info('scan_cancelled', extra={'extra_data': {
                'at_file': str(file),
                'processed': len(result),
                'total': len(files),
            }})
            break

        relative = file.relative_to(models_dir)
        file_results = {}

        if progress:
            progress.start_file(i)

        for check in checks:
            if cancel_check and cancel_check():
                logger.info('scan_cancelled', extra={'extra_data': {
                    'at_file': str(file),
                    'at_check': check.name,
                }})
                break

            if progress:
                progress.start_check(check.name)

            if not check.supports(file):
                res = CheckResult(
                    status='skip',
                    message=f'Not supported for {file.suffix}',
                )
            else:
                context = etalon.get(str(relative)) if etalon else None
                try:
                    res = check.run(file, context=context, progress=progress,
                                    cancel_check=cancel_check)
                except Exception as e:
                    res = CheckResult(status='fail', message=f'Check crashed: {e}')

            if progress:
                # P0-hotfix-label: fail_reason для pickle (fail_closed -> [~])
                fr = (res.details or {}).get("fail_reason") if check.name == "pickle" else None
                progress.finish_check(status=res.status, fail_reason=fr)

            file_results[check.name] = res
            check_done_data = {
                'path': str(relative),
                'check': check.name,
                'status': res.status,
                'duration_ms': res.duration_ms,
            }
            if check.name == 'pickle':
                # P0-2.1: fail_mode / unverified_reason для report --json
                check_done_data['fail_mode'] = (res.details or {}).get('fail_mode')
                check_done_data['unverified_reason'] = (
                    (res.details or {}).get('unverified_reason') or []
                )
            logger.debug('check_done', extra={'extra_data': check_done_data})
        result[str(relative)] = file_results
        if progress:
            progress.finish_file()
    # P0-1: skipped_too_small — pickle-расширения, отсечённые по min_size.
    # Не молча: audit даст код 1 (если не --min-size 0); inspect --min-size 0 — проверит.
    for file in skipped_small:
        rel = str(file.relative_to(models_dir))
        result[rel] = {
            "_skipped_too_small": {
                "size": file.stat().st_size if file.exists() else None,
                "min_size": min_size,
            },
        }
    if progress:
        progress.finish()
    logger.info('scan_finished', extra={'extra_data': {'count': len(result)}})
    return result


def extract_hash_size(results: dict) -> dict:
    flat = {}
    for path, checks_res in results.items():
        hash_res = checks_res.get("hash")
        if not hash_res:
            continue
        details = hash_res.details
        if "hash" in details and "size" in details:
            flat[path] = {"hash": details["hash"], "size": details["size"]}
        elif "actual" in details:
            flat[path] = {
                "hash": details["actual"].get("hash"),
                "size": details["actual"].get("size"),
            }
    return flat


def _aggregate_checks(results: dict) -> dict:
    agg = {}
    for path, checks_res in results.items():
        for check_name, check_res in checks_res.items():
            if check_name == "_skipped_too_small":
                continue  # P0-1: не CheckResult
            if check_name not in agg:
                agg[check_name] = {
                    "pass": 0, "fail": 0, "fail_closed": 0, "warn": 0, "skip": 0,
                }
            agg[check_name][check_res.status] += 1
            if (check_res.status == "fail"
                    and check_name == "pickle"
                    and (check_res.details or {}).get("fail_reason") == "fail_closed"):
                agg[check_name]["fail_closed"] += 1
    return agg


def _collect_issues(results: dict) -> tuple[dict, dict, dict]:
    critical_failures = {}
    major_failures = {}
    warnings = {}
    for path, checks_res in results.items():
        for check_name, check_res in checks_res.items():
            if check_name == "_skipped_too_small":
                continue  # P0-1: не CheckResult
            if check_res.status == "fail":
                bucket = major_failures if check_res.severity == "major" else critical_failures
                bucket.setdefault(check_name, []).append({
                    "path": path,
                    "message": check_res.message,
                    "suggestion": check_res.suggestion,
                    "details": check_res.details,
                })
            elif check_res.status == "warn":
                warnings.setdefault(check_name, []).append({
                    "path": path,
                    "message": check_res.message,
                    "suggestion": check_res.suggestion,
                    "details": check_res.details,
                })
    return critical_failures, major_failures, warnings


def _resolve_path(path: Path, models_dir: Path) -> Path | None:
    if path.is_file():
        return path
    if not path.is_absolute():
        candidate = models_dir / path
        if candidate.is_file():
            return candidate
        if path.parent == Path("."):
            matches = sorted(m for m in models_dir.rglob(path.name) if m.is_file())
            if len(matches) == 1:
                return matches[0]
            # b5: неоднозначность — возвращаем None
    return None



def _print_report_table(results: list) -> None:
    """Печатает детали из state."""
    for i, file_res in enumerate(results):
        if i > 0:
            print()

        if "error" in file_res:
            print(f"❌ {file_res['path']}")
            print(f"   {file_res['error']}")
            continue

        size_str = format_size(file_res["size"]) if file_res["size"] else "?"
        present_str = "[+]" if file_res["present"] else "[-]"
        stale_str = " ⚠️  изменился после проверки" if file_res["stale"] else ""

        print(f"📄 {file_res['name']} ({size_str})")
        print(f"   Path: {file_res['path']}")
        print(f"   Present: {present_str}{stale_str}")
        last_audit = _format_last_audit(file_res.get("last_audit"))
        print(f"   Last audit: {last_audit}")
        duration = _format_duration_ms(file_res.get("file_duration_ms", 0))
        print(f"   Time: {duration}")
        print()

        for check_name, check_res in file_res.get("checks", {}).items():
            status = check_res.get("status", "?")
            message = check_res.get("message", "")
            details = check_res.get("details", {})
            duration = check_res.get("duration_ms", 0)

            fail_reason = details.get("fail_reason") if check_name == "pickle" else None
            print(f"🔒 {check_name}: [{_status_short(status, fail_reason)}] — {message} ({duration} ms)")
            if check_name == "pickle" and status == "fail":
                if fail_reason == "fail_closed":
                    print("     fail-closed: major + V1a (truncated_stream/budget_exceeded/...) — не critical")
                elif fail_reason == "critical":
                    print("     critical: dangerous[] непуст — см. inspect --findings")
            if details:
                _print_details(details)
            print()


def _scanner_version() -> str:
    """P0-5: версия утилиты для compliance-отчёта."""
    try:
        import importlib.metadata
        return importlib.metadata.version("audit-llm")
    except Exception:  # noqa: BLE001
        return "unknown"


def _print_report_json(results: list, state: dict) -> None:
    """JSON-вывод."""
    # P0-5: summary для compliance — версия + fail_mode + unverified_reason
    fail_modes: dict[str, str] = {}
    unverified: set[str] = set()
    for file_res in results:
        pickle_res = (file_res.get("checks") or {}).get("pickle") or {}
        if not isinstance(pickle_res, dict):
            continue
        fm = pickle_res.get("fail_mode")
        if fm:
            fail_modes[file_res["path"]] = fm
        for r in (pickle_res.get("unverified_reason") or []):
            unverified.add(r)
    summary = {
        "scanner_version": _scanner_version(),
        "fail_mode": fail_modes,
        "unverified_reason": sorted(unverified),
    }
    output = {
        "count": len(results),
        "summary": summary,
        "files": results,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False))





    