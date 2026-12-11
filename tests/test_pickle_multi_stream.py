"""P1.6: агрегация severity по потокам (multi-stream)."""
from pathlib import Path

from auditllm.checks.pickle_check import PickleCheck
from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEmulator
from auditllm.checks.pickle_scan.rules import RuleContext, RuleEngine

FIX = Path(__file__).parent / "fixtures" / "pickle"


def _u(s: str) -> bytes:
    b = s.encode("utf-8")
    return b"\x8c" + bytes([len(b)]) + b


def _sg(module: str, attr: str) -> bytes:
    return _u(module) + _u(attr) + b"\x93"


def test_multi_stream_global_rule_removed():
    """multi_stream_global больше не отдельное правило."""
    res = PickleCheck().run(FIX / "multi_stream.pkl")
    all_codes = (
        {d["category"] for d in res.details.get("dangerous", [])}
        | {w["type"] for w in res.details.get("warnings", [])}
    )
    assert "multi_stream_global" not in all_codes


def test_multi_stream_severity_from_tainted_sink():
    """Файл fail из-за tainted-стока во втором потоке (агрегация)."""
    res = PickleCheck().run(FIX / "multi_stream.pkl")
    assert res.status == "fail"
    all_codes = (
        {d["category"] for d in res.details.get("dangerous", [])}
        | {w["type"] for w in res.details.get("warnings", [])}
    )
    assert "reduce_taint" in all_codes  # сток второго потока


def test_multi_stream_clean_second_no_critical():
    """Второй поток без стока → не critical (нет ложного multi_stream_global)."""
    # поток 1: {"a": 1}; поток 2: {"b": 2} — оба CLEAN
    payload = (
        b"\x80\x04" + b"}" + _u("a") + b"K\x01" + b"s" + b"."
        + b"\x80\x04" + b"}" + _u("b") + b"K\x02" + b"s" + b"."
    )
    res = OpcodeEmulator().run(payload)
    findings = RuleEngine().evaluate(res.events, RuleContext())
    assert not any(f.severity == "critical" for f in findings), findings