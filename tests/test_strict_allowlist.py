"""Тесты strict_allowlist: правило, safe/hard глобалы, проброс через PickleCheck."""
import pickle
from pathlib import Path

from auditllm.checks.pickle_check import PickleCheck
from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
from auditllm.checks.pickle_scan.rules import RuleContext, RuleEngine


def test_unknown_import_default_minor() -> None:
    ev = OpcodeEvent("STACK_GLOBAL", 0, module_attr="some.random.Thing")
    f = RuleEngine().evaluate([ev], RuleContext())[0]
    assert f.code == "unknown_import"
    assert f.severity == "minor"


def test_unknown_import_strict_allowlist_major() -> None:
    ev = OpcodeEvent("STACK_GLOBAL", 0, module_attr="some.random.Thing")
    f = RuleEngine().evaluate([ev], RuleContext(strict_allowlist=True))[0]
    assert f.code == "unknown_global_strict"
    assert f.severity == "major"


def test_safe_global_passes_allowlist() -> None:
    ev = OpcodeEvent("STACK_GLOBAL", 0, module_attr="collections.OrderedDict")
    f = RuleEngine().evaluate([ev], RuleContext(strict_allowlist=True))[0]
    assert f.code == "unknown_import"
    assert f.severity == "minor"


def test_hard_block_unchanged_by_allowlist() -> None:
    ev = OpcodeEvent("STACK_GLOBAL", 0, module_attr="os.system")
    f = RuleEngine().evaluate([ev], RuleContext(strict_allowlist=True))[0]
    assert f.code == "hard_block"
    assert f.severity == "critical"


def test_pickle_check_propagates_strict_allowlist(tmp_path: Path) -> None:
    p = tmp_path / "x.pkl"
    # pickle со STACK_GLOBAL на неизвестный модуль
    payload = (
        b"\x80\x04"
        b"\x8c\x0bsome.random\x8c\x05Thing"
        b"\x93"
        b"."
    )
    p.write_bytes(payload)
    r0 = PickleCheck().run(p)
    r1 = PickleCheck().run(p, context={"pickle_strict_allowlist": True})
    codes0 = {w.get("category") for w in r0.details.get("warnings", [])}
    codes1 = {w.get("category") for w in r1.details.get("warnings", [])}
    assert "unknown_global_strict" not in codes0
    assert "unknown_global_strict" in codes1