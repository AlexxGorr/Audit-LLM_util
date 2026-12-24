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
})

# P2-21 (G3): suggestion по типу warning (краткое действие)
_WARNING_SUGGESTIONS = {
    "truncated_stream": "увеличь pickle_max_stream_bytes (inspect --max-stream-bytes) — проверить весь поток",
    "budget_exceeded": "увеличь pickle_unpack_budget_mb / pickle_max_stream_bytes",
    "soft_major": "легитимный torch/numpy — ожидаемо для balanced; проверь module вручную",
    "many_reduces": "норма для state_dict (сотни тензоров) — ожидаемо",
    "unknown_import": "minor — не в allowlist; проверь SAFE_GLOBALS",
    "sys_modules_override": "подмена резолвера — проверь SETITEM/BUILD в disasm",
    "unpickler_override_present": "проверь unpickler.py рядом — find_class/dispatch_table",
    "skipped_too_small": "--min-size 0 — проверить всё",
}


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
                    suggestion = (
                        "⚠️ fail-closed: поток обрезан (truncated_stream) — "
                        "не проверен до конца. Увеличь pickle_max_stream_bytes "
                        "(context / inspect --max-stream-bytes) или проверь вручную: "
                        "auditllm inspect <file> --disasm"
                    )
                elif "budget_exceeded" in ur:
                    suggestion = (
                        "⚠️ fail-closed: бюджет распаковки исчерпан (budget_exceeded) — "
                        "увеличь pickle_unpack_budget_mb / pickle_max_stream_bytes "
                        "или проверь вручную: auditllm inspect <file> --disasm"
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
        }


