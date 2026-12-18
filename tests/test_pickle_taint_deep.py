"""P1-19a: reduce_build по паре _ReduceObj + BUILD (только не-SAFE callable)."""
from __future__ import annotations

import pickle
import pytest

from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEmulator, EmulatorResult


def _run_process(ops):
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult
    emu = OpcodeEmulator()
    res = EmulatorResult()
    stack, taint, memo, taint_memo, memo_gen = [], [], {}, {}, {}
    state = {"taint_budget_exhausted": False}
    for i, (name, arg) in enumerate(ops):
        emu._process(name, arg, i, stack, taint, memo, taint_memo,
                     memo_gen, res, state)
    return res


def test_reduce_build_adjacent_nonsafe():
    """P1-19a: REDUCE (non-SAFE os.system) → state → BUILD → reduce_build == 1."""
    res = _run_process([
        ("SHORT_BINUNICODE", "os.system"),
        ("EMPTY_TUPLE", None),
        ("REDUCE", None),
        ("EMPTY_DICT", None),
        ("BUILD", None),
    ])
    assert res.reduce_build_count == 1, res.reduce_build_count


def test_reduce_build_safe_callable_not_counted():
    """P1-19a: REDUCE SAFE_GLOBALS (OrderedDict) → state → BUILD → reduce_build == 0."""
    res = _run_process([
        ("SHORT_BINUNICODE", "collections.OrderedDict"),
        ("EMPTY_TUPLE", None),
        ("REDUCE", None),
        ("EMPTY_DICT", None),
        ("BUILD", None),
    ])
    assert res.reduce_build_count == 0, res.reduce_build_count


def test_reduce_build_with_pop_between():
    """P1-19a: REDUCE → POP → state → BUILD — объект снят, reduce_build == 0."""
    res = _run_process([
        ("SHORT_BINUNICODE", "os.system"),
        ("EMPTY_TUPLE", None),
        ("REDUCE", None),
        ("POP", None),
        ("EMPTY_DICT", None),
        ("BUILD", None),
    ])
    assert res.reduce_build_count == 0, res.reduce_build_count


def test_reduce_build_with_dup_between():
    """P1-19a: REDUCE → DUP → state → BUILD — объект на стеке, reduce_build == 1."""
    res = _run_process([
        ("SHORT_BINUNICODE", "os.system"),
        ("EMPTY_TUPLE", None),
        ("REDUCE", None),
        ("DUP", None),
        ("EMPTY_DICT", None),
        ("BUILD", None),
    ])
    assert res.reduce_build_count == 1, res.reduce_build_count


def test_reduce_build_with_memoize_between():
    """P1-19a: REDUCE → MEMOIZE → state → BUILD — объект на стеке, reduce_build == 1."""
    res = _run_process([
        ("SHORT_BINUNICODE", "os.system"),
        ("EMPTY_TUPLE", None),
        ("REDUCE", None),
        ("MEMOIZE", None),
        ("EMPTY_DICT", None),
        ("BUILD", None),
    ])
    assert res.reduce_build_count == 1, res.reduce_build_count


def test_newobj_build_not_reduce_build():
    """P1-19a: NEWOBJ → state → BUILD — не REDUCE, reduce_build == 0."""
    res = _run_process([
        ("SHORT_BINUNICODE", "os.system"),
        ("EMPTY_TUPLE", None),
        ("NEWOBJ", None),
        ("EMPTY_DICT", None),
        ("BUILD", None),
    ])
    assert res.reduce_build_count == 0, res.reduce_build_count


def test_reconstructor_tainted():
    """P1-19b: BUILD на copyreg._reconstructor с UNKNOWN state → reconstructor_tainted."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    from auditllm.checks.pickle_scan.rules import RuleEngine, RuleContext
    ev = [OpcodeEvent(
        "TAINT_SINK", 0, taint=Taint.UNKNOWN, sink_kind="BUILD",
        module_attr="copyreg._reconstructor",
    )]
    findings = RuleEngine().evaluate(ev, RuleContext(policy="balanced"))
    codes = {f.code for f in findings}
    assert "reconstructor_tainted" in codes, findings
    assert any(f.severity == "major" for f in findings if f.code == "reconstructor_tainted")


def test_reconstructor_safe_clean_not_tainted():
    """P1-19b: BUILD на _reconstructor с CLEAN state → не reconstructor_tainted."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    from auditllm.checks.pickle_scan.rules import RuleEngine, RuleContext
    ev = [OpcodeEvent(
        "TAINT_SINK", 0, taint=Taint.CLEAN, sink_kind="BUILD",
        module_attr="copyreg._reconstructor",
    )]
    findings = RuleEngine().evaluate(ev, RuleContext(policy="balanced"))
    assert not any(f.code == "reconstructor_tainted" for f in findings), findings


def test_build_memo_taint_flows():
    """P1-19b: BUILD с tainted state → BINPUT → BINGET → taint (t_sink)."""
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult
    emu = OpcodeEmulator()
    res = EmulatorResult()
    stack, taint, memo, taint_memo, memo_gen = [], [], {}, {}, {}
    state = {"taint_budget_exhausted": False}
    # объект + tainted state (EXT1 → UNKNOWN) → BUILD → BINPUT 0 → BINGET 0
    emu._process("SHORT_BINUNICODE", "foo.Bar", 0, stack, taint, memo, taint_memo, memo_gen, res, state)
    emu._process("EXT1", 0, 1, stack, taint, memo, taint_memo, memo_gen, res, state)  # UNKNOWN state
    emu._process("BUILD", None, 2, stack, taint, memo, taint_memo, memo_gen, res, state)
    emu._process("BINPUT", 0, 3, stack, taint, memo, taint_memo, memo_gen, res, state)
    emu._process("BINGET", 0, 4, stack, taint, memo, taint_memo, memo_gen, res, state)
    from auditllm.checks.pickle_scan.taint import Taint
    assert taint and taint[-1] >= Taint.UNKNOWN, taint


def test_exfil_sink_obj_smtplib_unknown():
    """P1-20c: OBJ на smtplib с UNKNOWN args → exfil_sink (critical)."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    from auditllm.checks.pickle_scan.rules import RuleEngine, RuleContext
    ev = [OpcodeEvent(
        "TAINT_SINK", 0, taint=Taint.UNKNOWN, sink_kind="OBJ",
        module_attr="smtplib.SMTP",
    )]
    findings = RuleEngine().evaluate(ev, RuleContext(policy="balanced"))
    ex = [f for f in findings if f.code == "exfil_sink"]
    assert ex and ex[0].severity == "critical", findings


def test_exfil_sink_build_socket_hard():
    """P1-20c: BUILD на socket с HARD args → exfil_sink (critical)."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    from auditllm.checks.pickle_scan.rules import RuleEngine, RuleContext
    ev = [OpcodeEvent(
        "TAINT_SINK", 0, taint=Taint.HARD, sink_kind="BUILD",
        module_attr="socket.socket",
    )]
    findings = RuleEngine().evaluate(ev, RuleContext(policy="permissive"))
    ex = [f for f in findings if f.code == "exfil_sink"]
    assert ex and ex[0].severity == "critical", findings


def test_exfil_sink_sqlite_signal():
    """P1-20c: sqlite3/signal — exfil_sink (critical)."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    from auditllm.checks.pickle_scan.rules import RuleEngine, RuleContext
    for mod in ("sqlite3.connect", "signal.signal"):
        ev = [OpcodeEvent(
            "TAINT_SINK", 0, taint=Taint.UNKNOWN, sink_kind="OBJ",
            module_attr=mod,
        )]
        findings = RuleEngine().evaluate(ev, RuleContext(policy="balanced"))
        assert any(f.code == "exfil_sink" for f in findings), (mod, findings)


def test_exfil_sink_soft_taint_not_critical():
    """P1-20c: smtplib с SOFT_MAJOR (не UNKNOWN) → не exfil_sink."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    from auditllm.checks.pickle_scan.rules import RuleEngine, RuleContext
    ev = [OpcodeEvent(
        "TAINT_SINK", 0, taint=Taint.SOFT_MAJOR, sink_kind="OBJ",
        module_attr="smtplib.SMTP",
    )]
    findings = RuleEngine().evaluate(ev, RuleContext(policy="balanced"))
    assert not any(f.code == "exfil_sink" for f in findings), findings


def test_non_exfil_module_not_exfil_sink():
    """P1-20c: не-сетевой модуль (collections.OrderedDict) — не exfil_sink."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    from auditllm.checks.pickle_scan.rules import RuleEngine, RuleContext
    ev = [OpcodeEvent(
        "TAINT_SINK", 0, taint=Taint.UNKNOWN, sink_kind="BUILD",
        module_attr="collections.OrderedDict",
    )]
    findings = RuleEngine().evaluate(ev, RuleContext(policy="balanced"))
    assert not any(f.code == "exfil_sink" for f in findings), findings