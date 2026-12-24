"""P2-21 (G3): группировка warnings[] по (type, module)."""
from __future__ import annotations

from auditllm.checks.pickle_scan.rules import Finding, RuleContext
from auditllm.checks.pickle_scan.verdict import VerdictAggregator


def test_warnings_grouped_by_type_module():
    """3 soft_major с одним module → 1 запись count=3."""
    findings = [
        Finding(severity="major", code="soft_major", message="torch",
                pos=10, module_attr="torch._utils._rebuild_tensor_v2"),
        Finding(severity="major", code="soft_major", message="torch",
                pos=15, module_attr="torch._utils._rebuild_tensor_v2"),
        Finding(severity="major", code="soft_major", message="torch",
                pos=20, module_attr="torch._utils._rebuild_tensor_v2"),
    ]
    res = VerdictAggregator().build(
        findings=findings,
        ctx=RuleContext(policy="balanced"),
        parse_warnings=[],
        walk_info={},
    )
    w = res.details["warnings"]
    soft = [x for x in w if x.get("type") == "soft_major"]
    assert len(soft) == 1
    assert soft[0]["count"] == 3
    assert soft[0]["module"] == "torch._utils._rebuild_tensor_v2"
    assert len(soft[0]["positions"]) == 3


def test_warnings_not_grouped_across_modules():
    """2 soft_major с разными module → 2 записи count=1."""
    findings = [
        Finding(severity="major", code="soft_major", message="torch",
                pos=10, module_attr="torch._utils._rebuild_tensor_v2"),
        Finding(severity="major", code="soft_major", message="torch",
                pos=15, module_attr="torch.FloatStorage"),
    ]
    res = VerdictAggregator().build(
        findings=findings,
        ctx=RuleContext(policy="balanced"),
        parse_warnings=[],
        walk_info={},
    )
    soft = [x for x in res.details["warnings"] if x.get("type") == "soft_major"]
    assert len(soft) == 2


def test_dangerous_not_grouped():
    """critical findings — не группируются (каждый важен)."""
    findings = [
        Finding(severity="critical", code="hard_block", message="os.system",
                pos=10, module_attr="os.system"),
        Finding(severity="critical", code="hard_block", message="os.system",
                pos=20, module_attr="os.system"),
    ]
    res = VerdictAggregator().build(
        findings=findings,
        ctx=RuleContext(policy="balanced"),
        parse_warnings=[],
        walk_info={},
    )
    assert len(res.details["dangerous"]) == 2


def test_parse_warnings_not_grouped():
    """parse_warnings (cancelled/no_pickle_stream) — не группируются."""
    res = VerdictAggregator().build(
        findings=[],
        ctx=RuleContext(policy="balanced"),
        parse_warnings=[{"type": "cancelled", "message": "x", "pos": -1}],
        walk_info={},
    )
    w = res.details["warnings"]
    assert any(x.get("type") == "cancelled" for x in w)