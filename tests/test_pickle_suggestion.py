"""P2-21 (suggestion): конкретные действия по unverified_reason + warnings[]."""
from __future__ import annotations

from auditllm.checks.pickle_scan.rules import Finding, RuleContext
from auditllm.checks.pickle_scan.verdict import VerdictAggregator


def _build(findings, parse_warnings=None):
    return VerdictAggregator().build(
        findings=findings,
        ctx=RuleContext(policy="balanced"),
        parse_warnings=parse_warnings or [],
        walk_info={},
    )


def test_truncated_stream_suggestion():
    """truncated_stream → suggestion «увеличь pickle_max_stream_bytes»."""
    res = _build([
        Finding(severity="major", code="truncated_stream",
                message="stream > N bytes, truncated",
                pos=-1, module_attr=None),
    ])
    assert res.status == "fail"
    assert "pickle_max_stream_bytes" in (res.suggestion or "")


def test_budget_exceeded_suggestion():
    """budget_exceeded → suggestion «увеличь pickle_unpack_budget_mb»."""
    res = _build([
        Finding(severity="major", code="budget_exceeded",
                message="budget exceeded",
                pos=-1, module_attr=None),
    ])
    assert "pickle_unpack_budget_mb" in (res.suggestion or "")


def test_warnings_suggestion_present():
    """warnings[] — suggestion по type (truncated_stream)."""
    res = _build([
        Finding(severity="major", code="truncated_stream",
                message="stream > N bytes, truncated",
                pos=-1, module_attr=None),
    ])
    w = res.details["warnings"]
    tr = [x for x in w if x.get("type") == "truncated_stream"]
    assert tr and "pickle_max_stream_bytes" in (tr[0].get("suggestion") or "")