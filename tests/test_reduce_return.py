"""Тесты резолва REDUCE-гаджетов (pkgutil.resolve_name и др.)."""
from pathlib import Path

from auditllm.checks.pickle_check import PickleCheck
from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEmulator
from auditllm.checks.pickle_scan.rules import RuleContext, RuleEngine


def _payload_pkgutil_os_system() -> bytes:
    return (
        b"\x80\x04"
        b"\x8c\x07pkgutil\x8c\x0cresolve_name"
        b"\x93"
        b"\x8c\x09os:system"
        b"\x85"
        b"R"
        b"."
    )


def test_emulator_resolves_pkgutil_resolve_name() -> None:
    res = OpcodeEmulator().run(_payload_pkgutil_os_system())
    returns = [e.reduce_return for e in res.events if e.reduce_return]
    assert "os.system" in returns


def test_rules_reduce_return_hard_block_critical() -> None:
    res = OpcodeEmulator().run(_payload_pkgutil_os_system())
    findings = RuleEngine().evaluate(res.events, RuleContext())
    hard = [f for f in findings if f.code == "reduce_return_hard_block"]
    assert len(hard) == 1
    assert hard[0].severity == "critical"
    assert "os.system" in hard[0].message


def test_pickle_check_reports_reduce_return(tmp_path: Path) -> None:
    p = tmp_path / "x.pkl"
    p.write_bytes(_payload_pkgutil_os_system())
    r = PickleCheck().run(p)
    dangerous = r.details.get("dangerous", [])
    codes = {d.get("category") for d in dangerous}
    assert "reduce_return_hard_block" in codes