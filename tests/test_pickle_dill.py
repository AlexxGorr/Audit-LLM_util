"""P0-2.2: dill — unsupported_format + unknown_global_strict (warnings, не dangerous)."""
from __future__ import annotations

from pathlib import Path

import pytest

from auditllm.checks.pickle_check import PickleCheck

FX = Path(__file__).parent / "fixtures" / "pickle"


def test_legit_dill_unsupported_format():
    """legit.dill -> warn/major, unsupported_format в warnings[], dangerous пуст."""
    p = FX / "legit.dill"
    if not p.exists():
        pytest.skip("legit.dill fixture missing")
    res = PickleCheck().run(p)
    assert res.status == "warn"
    assert res.severity == "major"
    items = list(res.details.get("dangerous", [])) + list(res.details.get("warnings", []))
    types = [f.get("type") for f in items]
    assert "unsupported_format" in types, types
    assert res.details.get("dangerous", []) == [], res.details.get("dangerous")


def test_malicious_dill_gadget_unknown_global_strict():
    """malicious_dill.pth -> warn/major, unknown_global_strict в warnings[], dangerous пуст."""
    p = FX / "malicious_dill.pth"
    if not p.exists():
        pytest.skip("malicious_dill.pth fixture missing")
    res = PickleCheck().run(p)
    assert res.status == "warn"
    assert res.severity == "major"
    items = list(res.details.get("dangerous", [])) + list(res.details.get("warnings", []))
    types = [f.get("type") for f in items]
    assert "unknown_global_strict" in types, types
    assert res.details.get("dangerous", []) == [], res.details.get("dangerous")


def test_malicious_dill_with_unpickler_verdict_not_valid(tmp_path):
    """malicious_dill.pth + unpickler.py -> verdict_not_valid (P0-2.1)."""
    p = tmp_path / "malicious_dill.pth"
    p.write_bytes((FX / "malicious_dill.pth").read_bytes())
    (tmp_path / "unpickler.py").write_text(
        "def find_class(self, m, n):\n    return super().find_class(m, n)\n"
    )
    res = PickleCheck().run(p)
    assert res.details.get("unpickler_override_present") is True
    assert res.details.get("fail_mode") == "verdict_not_valid"
    assert res.details.get("unverified_reason") == ["unpickler_override_present"]


def test_dill_gadget_unknown_global_strict_not_in_dangerous():
    """unknown_global_strict — major -> warnings[], не dangerous[] (поправка ТЗ)."""
    p = FX / "malicious_dill.pth"
    if not p.exists():
        pytest.skip("malicious_dill.pth fixture missing")
    res = PickleCheck().run(p)
    dangerous_types = [f.get("type") for f in res.details.get("dangerous", [])]
    assert "unknown_global_strict" not in dangerous_types
    warnings_types = [f.get("type") for f in res.details.get("warnings", [])]
    assert "unknown_global_strict" in warnings_types