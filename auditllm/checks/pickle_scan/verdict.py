"""VerdictAggregator: сборка CheckResult из findings с учётом политики.

Матрица политик:
  severity   | strict | balanced | permissive
  -----------+--------+----------+-----------
  critical   | fail   | fail     | fail
  major      | fail   | warn     | warn
  minor      | warn   | warn     | warn
  (нет)      | warn   | warn     | warn
"""
from __future__ import annotations

from auditllm.checks.base import CheckResult
from auditllm.checks.pickle_scan.rules import Finding, Policy, RuleContext
import re


_SEVERITY_ORDER = {"critical": 3, "major": 2, "minor": 1}


# P0-15: коды, которые не даунгрейдятся политикой (fail-closed).
_FAIL_CLOSED_CODES: frozenset[str] = frozenset({
    "taint_budget_exhausted",
    "parse_error_fail_closed",
    "memo_miss_fail_closed",
    "unknown_opcode_fail_closed",
    "data_plane_exec",
    # P0-17c: обрезанный/недораспакованный поток — fail-closed
    "truncated_stream",
    "budget_exceeded",
    # P0-17b (C): дубликат имени в ZIP — fail-closed (major + V1a)
    "container_duplicate_member",
    # P0-A: BUILD/OBJ на __main__-класс — fail-closed (major + V1a)
    "main_class_sink",
    # P0-3: SETITEM/BUILD на sys.modules — fail-closed (major + V1a)
    "sys_modules_override",
    # P1-fix: SETITEM/BUILD на copyreg.dispatch_table — fail-closed (major + V1a)
    "dispatch_table_override",
})

# P2-21 (G3): suggestion по типу warning (краткое действие)
_WARNING_SUGGESTIONS = {
    "truncated_stream": "увеличь --max-stream-bytes (auditllm inspect <file> --max-stream-bytes <N> --findings)",
    "budget_exceeded": "увеличь --max-unpack-budget-mb (auditllm inspect <file> --max-unpack-budget-mb <N> --findings)",
    "soft_major": "легитимный torch/numpy — ожидаемо для balanced; проверь module вручную",
    "many_reduces": "норма для state_dict (сотни тензоров) — ожидаемо",
    "unknown_import": "minor — не в allowlist; проверь SAFE_GLOBALS / --pickle-strict-allowlist",
    "sys_modules_override": "подмена резолвера — проверь SETITEM/BUILD в disasm",
    "unpickler_override_present": "проверь unpickler.py рядом — find_class/dispatch_table",
    "skipped_too_small": "--min-size 0 — проверить всё",
    # P1: добавить для всех type из rules.py
    "multi_stream": "несколько pickle-потоков — auditllm inspect <file> --container --findings",
    "too_many_streams": "слишком много потоков — auditllm inspect <file> --container --findings",
    "stack_underflow": "недостаток стека — auditllm inspect <file> --disasm",
    "sink_taint": "tainted-значение достигло стока — auditllm inspect <file> --disasm",
    "build_unknown_state": "BUILD на unknown-класс — auditllm inspect <file> --disasm",
    "reduce_build": "REDUCE→BUILD пара — auditllm inspect <file> --disasm",
    "reduce_chain_soft": "REDUCE-цепочка (soft) — auditllm inspect <file> --disasm",
    "reduce_chain": "REDUCE-цепочка — auditllm inspect <file> --disasm",
    "dynamic_global": "STACK_GLOBAL с не-строками — auditllm inspect <file> --disasm",
    "nested_pickle_possible": "вложенный pickle в BINBYTES — auditllm inspect <file> --container --findings",
    "nested_marshal_possible": "вложенный marshal в BINBYTES — auditllm inspect <file> --container --findings",
    "reconstructor_tainted": "BUILD на reconstructor с tainted state — auditllm inspect <file> --findings --pickle-policy permissive",
    "exfil_sink": "OBJ/BUILD на сетевой/сигнальный модуль — auditllm inspect <file> --findings --pickle-policy permissive",
    "container_duplicate_member": "дубликат имени в ZIP — auditllm inspect <file> --container --findings",
    "main_class_sink": "BUILD/OBJ на __main__-класс — auditllm inspect <file> --disasm",
    "dispatch_table_override": "подмена резолвера (dispatch_table) — проверь BUILD/SETITEM в disasm",
    "taint_budget_exhausted": "бюджет taint-анализа исчерпан — auditllm inspect <file> --max-stream-bytes <N> --findings",
    "unsupported_format": "dill — не pickle; не эмулируется как pickle-совместимый",
    "unknown_global_strict": "глобал не из SAFE_GLOBALS — проверь SAFE_GLOBALS / --pickle-strict-allowlist",
    "reduce_taint": "tainted REDUCE — auditllm inspect <file> --disasm",
    "data_plane_exec": "data-plane exec (payload в данных) — auditllm inspect <file> --disasm",
    "parse_error_fail_closed": "эмулятор разошёлся с CPython — auditllm inspect <file> --disasm",
    "unknown_opcode_fail_closed": "неизвестный опкод — auditllm inspect <file> --disasm",
    "memo_miss_fail_closed": "memo miss — auditllm inspect <file> --disasm",
}


def _recommend_bytes(file_size: int) -> int:
    """N = ceil(file_size * 1.2), вверх до 10 MB."""
    n = int(file_size * 1.2) + 1
    return ((n + 10 * 1024 * 1024 - 1) // (10 * 1024 * 1024)) * (10 * 1024 * 1024)


def _stopped_mb(details: dict) -> int | None:
    """stopped at N MB из budget_exceeded message (warnings[])."""
    for w in details.get("warnings") or []:
        m = re.search(r"stopped at (\d+) MB", w.get("message", ""))
        if m:
            return int(m.group(1))
    return None


def _recommend_mb(mb: int) -> int:
    """N = ceil(mb * 1.2), вверх до 10."""
    n = int(mb * 1.2) + 1
    return ((n + 9) // 10) * 10


class VerdictAggregator:
    """Собирает CheckResult из findings + метаданных обхода."""

    def build(
        self,
        findings: list[Finding],
        ctx: RuleContext,
        *,
        parse_warnings: list[dict],
        walk_info: dict,
        extra_details: dict | None = None,
    ) -> CheckResult:
        critical = [f for f in findings if f.severity == "critical"]
        major = [f for f in findings if f.severity == "major"]
        minor = [f for f in findings if f.severity == "minor"]

        policy: Policy = ctx.policy  # type: ignore[assignment]
        status = self._status_for(policy, critical, major, minor)

        dangerous = [self._finding_to_dict(f) for f in critical]
        # P2-21 (G3): группировка warnings[] по (type, module) — сжатие повторов.
        # parse_warnings (cancelled/no_pickle_stream/...) — не группируем.
        # dangerous[] (critical) — не группируем (каждый важен).
        _grouped: dict[tuple[str | None, str | None], dict] = {}
        for f in major + minor:
            d = self._finding_to_dict(f)
            key = (d["type"], d.get("module"))
            if key in _grouped:
                g = _grouped[key]
                g["count"] += 1
                if len(g["positions"]) < 5:
                    g["positions"].append(d.get("pos", -1))
            else:
                _grouped[key] = {
                    "type": d["type"],
                    "category": d.get("category"),
                    "severity": d.get("severity"),
                    "module": d.get("module"),
                    "count": 1,
                    "positions": [d.get("pos", -1)],
                    "message": d.get("message", ""),
                    "inner_file": d.get("inner_file"),
                    "suggestion": _WARNING_SUGGESTIONS.get(d["type"]),  # P2-21 (G3)
                }
        warnings = list(_grouped.values()) + list(parse_warnings)

        max_sev = "minor"
        for f in findings:
            if _SEVERITY_ORDER[f.severity] > _SEVERITY_ORDER[max_sev]:
                max_sev = f.severity

        details = {
            **walk_info,
            **(extra_details or {}),
            "policy": policy,
            "findings_count": len(findings),
            "dangerous": dangerous,
            "warnings": warnings,
        }
        # P0-hotfix-label: различать fail от critical vs fail от V1a-major
        # (truncated_stream/budget_exceeded/...): [!] vs [!~].
        if status == "fail":
            details["fail_reason"] = "critical" if critical else "fail_closed"
            # P0-5: fail_mode — различать «нашли» vs «не дошли»
            details["fail_mode"] = (
                "gadget_found" if critical else "stream_not_exhausted"
            )
        # P0-5: unverified_reason — fail-closed причины (truncated/budget)
        unverified: list[str] = []
        for w in warnings + list(parse_warnings):
            if isinstance(w, dict) and w.get("type") in (
                "truncated_stream", "budget_exceeded",
            ):
                unverified.append(w["type"])
        if unverified:
            details["unverified_reason"] = sorted(set(unverified))

        if status == "fail":
            if critical:
                suggestion = (
                    "⚠️ НЕ загружай файл: возможна RCE. "
                    "Удали или проверь в песочнице (inspect --search)"
                )
            else:
                ur = details.get("unverified_reason") or []
                if "truncated_stream" in ur:
                    fs = details.get("file_size") or 0
                    n = _recommend_bytes(fs) if fs else None
                    cmd = (
                        f"auditllm inspect <file> --max-stream-bytes {n} --findings"
                        if n else
                        "auditllm inspect <file> --max-stream-bytes <N> --findings"
                    )
                    suggestion = (
                        "⚠️ fail-closed: поток > 50 MB обрезан — не проверен до конца. "
                        f"Рекомендуется: {cmd} "
                        "(N — размер файла + запас, напр. file_size * 1.2). "
                        "Альтернатива: auditllm inspect <file> --disasm (ручной разбор; "
                        "поток всё равно обрезан)"
                    )
                elif "budget_exceeded" in ur:
                    mb = _stopped_mb(details) or 0
                    n = _recommend_mb(mb) if mb else None
                    cmd = (
                        f"auditllm inspect <file> --max-unpack-budget-mb {n} --findings"
                        if n else
                        "auditllm inspect <file> --max-unpack-budget-mb <N> --findings"
                    )
                    suggestion = (
                        "⚠️ fail-closed: бюджет распаковки 200 MB исчерпан — "
                        f"остановлено на {mb} MB. Рекомендуется: {cmd} "
                        "(N — stopped_mb * 1.2, напр. 600). Плюс --max-stream-bytes, "
                        "если поток > 50 MB. Альтернатива: auditllm inspect <file> --disasm"
                    )
                else:
                    suggestion = (
                        "⚠️ fail-closed: major + V1a — не critical, но fail: "
                        "promote откажет без --force. "
                        "Проверь вручную: auditllm inspect <file> --findings"
                    )
            return CheckResult(
                status="fail",
                message=(
                    f"Pickle safety issues: {len(critical)} critical, "
                    f"{len(major)} major, {len(minor)} minor"
                ),
                severity=max_sev,
                suggestion=suggestion,
                details=details,
            )

        if status == "warn":
            return CheckResult(
                status="warn",
                message=(
                    f"Pickle parsed, {len(warnings)} warnings "
                    f"(policy={policy}, pickle is never fully safe)"
                ),
                severity=max_sev,
                suggestion="Проверь warnings вручную (inspect --search) — возможна обфускация",
                details=details,
            )

        # pass (в текущей матрице недостижим, но оставляем для будущего)
        return CheckResult(
            status="pass",
            message=f"Pickle parsed, no issues (policy={policy})",
            severity=max_sev,
            details=details,
        )

    # ── матрица политик ────────────────────────────────────────
    def _status_for(
        self,
        policy: Policy,
        critical: list[Finding],
        major: list[Finding],
        minor: list[Finding],
    ) -> str:
        if critical:
            return "fail"
        if policy == "strict":
            if major or minor:
                return "fail"
            return "warn"
        # P0-15: fail-closed коды не даунгрейдятся политикой (ни balanced, ни
        # permissive). critical уже отсечён выше; здесь — major-носители
        # fail-closed (taint_budget_exhausted исторически major).
        if any(f.code in _FAIL_CLOSED_CODES for f in major):
            return "fail"
        if policy == "balanced":
            if major or minor:
                return "warn"
            return "warn"
        if policy == "permissive":
            # только critical/fail-closed → fail; всё остальное → warn
            return "warn"
        return "warn"

    @staticmethod
    def _finding_to_dict(f: Finding) -> dict:
        return {
            "type": f.code,
            "category": f.code,
            "severity": f.severity,
            "message": f.message,
            "pos": f.pos,
            "module": f.module_attr,
            "inner_file": f.inner_file,
            "suggestion": _WARNING_SUGGESTIONS.get(f.code),
        }





