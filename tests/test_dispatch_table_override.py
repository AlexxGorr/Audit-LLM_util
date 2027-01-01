"""P1-fix: copyreg.dispatch_table — подмена резолвера по объекту (fail-closed)."""
from __future__ import annotations

import pytest

from auditllm.checks.pickle_scan.rules import Finding, RuleContext
from auditllm.checks.pickle_scan.verdict import VerdictAggregator


def _build(findings, parse_warnings=None):
    return VerdictAggregator().build(
        findings=findings,
        ctx=RuleContext(policy="balanced"),
        parse_warnings=parse_warnings or [],
        walk_info={},
    )


def test_dispatch_table_override_fail_closed():
    """SETITEM на copyreg.dispatch_table (taint=CLEAN) → major fail-closed."""
    from auditllm.checks.pickle_scan.taint import Taint
    f = Finding(
        severity="major",
        code="dispatch_table_override",
        message="SETITEM on copyreg.dispatch_table (taint=CLEAN); подмена резолвера",
        pos=10,
        module_attr="copyreg.dispatch_table",
    )
    res = _build([f])
    assert res.status == "fail"          # balanced: major в _FAIL_CLOSED_CODES → fail
    assert res.severity == "major"
    assert res.details["dangerous"] == []  # не critical
    assert any(w.get("type") == "dispatch_table_override"
               for w in res.details["warnings"])


def test_dispatch_table_override_not_in_reconstructor():
    """copyreg.dispatch_table больше не reconstructor_tainted (отдельное правило)."""
    from auditllm.checks.pickle_scan.rules import _RECONSTRUCTOR_GLOBALS
    assert "copyreg.dispatch_table" not in _RECONSTRUCTOR_GLOBALS
    assert "copyreg._reconstructor" in _RECONSTRUCTOR_GLOBALS
    assert "copyreg.__newobj__" in _RECONSTRUCTOR_GLOBALS


def test_dispatch_table_override_in_fail_closed_codes():
    from auditllm.checks.pickle_scan.verdict import _FAIL_CLOSED_CODES
    assert "dispatch_table_override" in _FAIL_CLOSED_CODES


def test_dispatch_table_override_in_suggestions():
    from auditllm.checks.pickle_scan.verdict import _WARNING_SUGGESTIONS
    assert "dispatch_table_override" in _WARNING_SUGGESTIONS


def test_reconstructor_tainted_regress():
    """Регресс: BUILD на _reconstructor с tainted state → reconstructor_tainted."""
    from auditllm.checks.pickle_scan.taint import Taint
    f = Finding(
        severity="major",
        code="reconstructor_tainted",
        message="BUILD on copyreg._reconstructor with tainted state",
        pos=20,
        module_attr="copyreg._reconstructor",
    )
    res = _build([f])
    assert res.status == "warn"   # major не fail-closed → warn в balanced
    assert any(w.get("type") == "reconstructor_tainted"
               for w in res.details["warnings"])