"""Taint-стоки (P0.2, S2a): finding на достижении tainted-значением REDUCE."""
import pickle
from pathlib import Path

import pytest

from auditllm.checks.pickle_check import PickleCheck
from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEmulator
from auditllm.checks.pickle_scan.rules import RuleContext, RuleEngine


def _u(s: str) -> bytes:
    b = s.encode("utf-8")
    assert len(b) < 256
    return b"\x8c" + bytes([len(b)]) + b


def _sg(module: str, attr: str) -> bytes:
    return _u(module) + _u(attr) + b"\x93"


def _findings(payload: bytes, ctx: RuleContext | None = None):
    res = OpcodeEmulator().run(payload)
    if ctx is None:
        ctx = RuleContext(
            reduce_count=res.reduce_count,
            reduce_build_count=res.reduce_build_count,
            stream_count=res.stream_count,
        )
    return RuleEngine().evaluate(res.events, ctx)


# ── REDUCE на HARD-callable с чистыми аргументами → critical ───

def test_reduce_taint_hard_callable_clean_args():
    payload = (
        b"\x80\x04"
        + _sg("os", "system")
        + _u("echo hi")
        + b"\x85"
        + b"R"
        + b"."
    )
    findings = _findings(payload)
    taint_f = [f for f in findings if f.code == "reduce_taint"]
    assert len(taint_f) == 1
    assert taint_f[0].severity == "critical"


# ── REDUCE на clean callable + HARD-аргумент → critical ────────

def test_reduce_taint_clean_callable_hard_arg():
    payload = (
        b"\x80\x04"
        + _u("json") + _u("loads") + b"\x93"   # UNKNOWN callable
        + _sg("os", "system")                   # HARD аргумент
        + b"\x85"
        + b"R"
        + b"."
    )
    findings = _findings(payload)
    taint_f = [f for f in findings if f.code == "reduce_taint"]
    assert len(taint_f) == 1
    assert taint_f[0].severity == "critical"


# ── дедуп: reduce_return_hard_block побеждает reduce_taint ─────

def test_reduce_taint_dedup_with_reduce_return():
    payload = (
        b"\x80\x04"
        b"\x8c\x07pkgutil\x8c\x0cresolve_name"
        b"\x93"
        b"\x8c\x09os:system"
        b"\x85"
        b"R"
        b"."
    )
    findings = _findings(payload)
    rr = [f for f in findings if f.code == "reduce_return_hard_block"]
    taint_f = [f for f in findings if f.code == "reduce_taint"]
    assert len(rr) == 1
    assert rr[0].severity == "critical"
    assert taint_f == [], f"reduce_taint must be deduped, got {taint_f}"


# ── REDUCE на clean callable + clean args → нет finding ────────

def test_reduce_taint_unknown_not_emitted():
    """UNKNOWN callable (json.loads) + CLEAN args → НЕ reduce_taint.

    После fix: reduce_taint только HARD; UNKNOWN покрыт unknown_import
    от module_attr (minor), без дублирования в reduce_taint.
    """
    payload = (
        b"\x80\x04"
        + _u("json") + _u("loads") + b"\x93"   # UNKNOWN callable
        + _u("{}")                               # CLEAN
        + b"\x85"
        + b"R"
        + b"."
    )
    findings = _findings(payload)
    assert not any(f.code == "reduce_taint" for f in findings)
    assert any(f.code == "unknown_import" for f in findings)


# ── taint_budget_exhausted: major + fail в balanced (V1a) ──────

def test_taint_budget_fail_closed_balanced(tmp_path: Path, monkeypatch):
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEmulator as OE
    monkeypatch.setattr(OE, "TAINT_BUDGET_OPS", 3)
    # поток длиннее бюджета: STACK_GLOBAL + много BINUNICODE
    payload = (
        b"\x80\x04"
        + _sg("os", "system")
        + _u("a") + _u("b") + _u("c") + _u("d") + _u("e")
        + b"."
    )
    p = tmp_path / "x.pkl"
    p.write_bytes(payload)
    r = PickleCheck().run(p, context={"pickle_policy": "balanced"})
    codes = {w.get("category") for w in r.details.get("warnings", [])}
    assert "taint_budget_exhausted" in codes
    assert r.status == "fail"

# ── S2b-3: os.system за POP → не critical (ТЗ) ────────────────

def test_os_system_behind_pop_not_critical():
    """ТЗ: os.system снят POP до REDUCE → hard_block minor, не critical.

    ВАЖНО: _findings пробрасывает reduce_count — иначе R1 (reduce_chain)
    отключён (reduce_count=0) и тест ложно-зелёный.
    """
    payload = (
        b"\x80\x04"
        b"\x8c\x02os" b"\x8c\x06system" b"\x93"   # STACK_GLOBAL os.system
        b"\x30"                                    # POP (не достигает стока)
        b"\x8c\x01x" b"\x85" b"R"                 # clean REDUCE
        b"."
    )
    findings = _findings(payload)
    hb = [f for f in findings if f.code == "hard_block"]
    assert hb, "hard_block finding must exist (name seen)"
    assert all(f.severity == "minor" for f in hb)
    assert not any(f.severity == "critical" for f in findings), findings


def test_reduce_taint_soft_major_not_emitted():
    """SOFT_MAJOR callable (torch.Tensor) + CLEAN args → НЕ reduce_taint.

    Закрывает шум на легитимных torch-моделях: soft_major покрыт
    отдельным finding'ом (major, warn), reduce_taint не дублирует.
    """
    payload = (
        b"\x80\x04"
        + _u("torch") + _u("Tensor") + b"\x93"   # SOFT_MAJOR callable
        + _u("x")                                 # CLEAN
        + b"\x85"
        + b"R"
        + b"."
    )
    findings = _findings(payload)
    assert not any(f.code == "reduce_taint" for f in findings)
    assert any(f.code == "soft_major" for f in findings)


def test_reduce_taint_hard_still_emitted():
    """HARD callable (os.system) + CLEAN args → reduce_taint critical (регресс)."""
    payload = (
        b"\x80\x04"
        + _u("os") + _u("system") + b"\x93"      # HARD
        + _u("echo hi")                            # CLEAN
        + b"\x85"
        + b"R"
        + b"."
    )
    findings = _findings(payload)
    taint_f = [f for f in findings if f.code == "reduce_taint"]
    assert len(taint_f) == 1
    assert taint_f[0].severity == "critical"