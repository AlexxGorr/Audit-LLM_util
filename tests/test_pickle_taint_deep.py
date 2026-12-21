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


def test_reconstructor_tainted_dispatch_table():
    """P1-19b (C): BUILD на copyreg.dispatch_table с UNKNOWN state →
    reconstructor_tainted major (не fail-closed)."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    from auditllm.checks.pickle_scan.rules import RuleEngine, RuleContext
    ev = [OpcodeEvent(
        "TAINT_SINK", 0, taint=Taint.UNKNOWN, sink_kind="BUILD",
        module_attr="copyreg.dispatch_table",
    )]
    findings = RuleEngine().evaluate(ev, RuleContext(policy="balanced"))
    codes = {f.code for f in findings}
    assert "reconstructor_tainted" in codes, findings
    assert any(
        f.severity == "major" for f in findings if f.code == "reconstructor_tainted"
    )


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


# ── P0-A: __main__ + BUILD/OBJ → main_class_sink ──────────────

def test_main_class_build_clean_state_major():
    """GLOBAL __main__ MyClass + BUILD (clean state) → main_class_sink major
    (независимо от taint)."""
    payload = (
        b"\x80\x04"                     # PROTO 4
        b"\x8c\x08__main__"             # SHORT_BINUNICODE "__main__"
        b"\x8c\x07MyClass"              # SHORT_BINUNICODE "MyClass"
        b"\x93"                         # STACK_GLOBAL
        b"}"                            # EMPTY_DICT
        b"\x85"                         # TUPLE1
        b"b"                            # BUILD
        b"."                            # STOP
    )
    res = _run_payload(payload)  # см. helper в файле
    codes = {f.code for f in res.findings}
    assert "main_class_sink" in codes
    f = next(x for x in items if x.get("type") == "main_class_sink")
    assert f["severity"] == "major"


def test_main_class_no_build_minor():
    """GLOBAL __main__ MyClass без BUILD → unknown_import minor,
    НЕ main_class_sink."""
    payload = (
        b"\x80\x04"
        b"\x8c\x08__main__"
        b"\x8c\x07MyClass"
        b"\x93"                         # STACK_GLOBAL
        b"."                            # STOP
    )
    res = _run_payload(payload)
    codes = {f.code for f in res.findings}
    assert "main_class_sink" not in codes
    assert "unknown_import" in codes


def test_non_main_build_clean_no_main_class_sink():
    """GLOBAL some_module.SomeClass + BUILD (clean) → НЕ main_class_sink
    (остаётся unknown_import minor; clean → build_unknown_state не срабатывает)."""
    payload = (
        b"\x80\x04"
        b"\x8c\x0bsome_module"          # SHORT_BINUNICODE "some_module"
        b"\x8c\x09SomeClass"            # SHORT_BINUNICODE "SomeClass"
        b"\x93"                         # STACK_GLOBAL
        b"}"                            # EMPTY_DICT
        b"\x85"                         # TUPLE1
        b"b"                            # BUILD
        b"."                            # STOP
    )
    res = _run_payload(payload)
    codes = {f.code for f in res.findings}
    assert "main_class_sink" not in codes


# ── P0-A: __main__ + BUILD/OBJ → main_class_sink ──────────────

def _write_payload(tmp_path, payload: bytes):
    p = tmp_path / "p0a.pkl"
    p.write_bytes(payload)
    return p


def _codes(res) -> set[str]:
    """Все коды findings из details (dangerous + warnings)."""
    d = res.details
    items = list(d.get("dangerous", [])) + list(d.get("warnings", []))
    return {f["type"] for f in items if isinstance(f, dict) and "type" in f}


def test_main_class_build_clean_state_emits_taint_sink():
    """P0-A (эмулятор): GLOBAL __main__ MyClass + BUILD (state clean,
    но объект __main__.MyClass — UNKNOWN taint) → TAINT_SINK с
    sink_kind=BUILD, module_attr=__main__.MyClass, taint=UNKNOWN.
    main_class_sink срабатывает на __main__+BUILD независимо от taint."""
    from auditllm.checks.pickle_scan.rules import Taint
    res = _run_process([
        ("SHORT_BINUNICODE", "__main__"),
        ("SHORT_BINUNICODE", "MyClass"),
        ("STACK_GLOBAL", None),
        ("EMPTY_DICT", None),
        ("TUPLE1", None),
        ("BUILD", None),
    ])
    sinks = [e for e in res.events
             if e.opcode == "TAINT_SINK" and e.sink_kind == "BUILD"]
    assert sinks, "BUILD должен эмитить TAINT_SINK"
    s = sinks[-1]
    assert s.module_attr == "__main__.MyClass", s.module_attr
    # taint = UNKNOWN (объект — unknown global), не CLEAN;
    # main_class_sink от taint не зависит.
    assert s.taint == Taint.UNKNOWN, s.taint


def test_main_class_build_clean_state_major(tmp_path):
    """P0-A (PickleCheck): GLOBAL __main__ MyClass + BUILD (clean state)
    → Finding(code=main_class_sink, severity=major) в warnings[];
    V1a: policy=balanced → status=fail, fail_reason=fail_closed."""
    from auditllm.checks.pickle_check import PickleCheck
    payload = (
        b"\x80\x04"
        b"\x8c\x08__main__"
        b"\x8c\x07MyClass"
        b"\x93"
        b"}"
        b"\x85"
        b"b"
        b"."
    )
    res = PickleCheck().run(_write_payload(tmp_path, payload))
    codes = _codes(res)
    assert "main_class_sink" in codes
    items = list(res.details.get("dangerous", [])) + list(res.details.get("warnings", []))
    f = next(x for x in items if x.get("type") == "main_class_sink")
    assert f["severity"] == "major"
    # V1a: fail-closed (не даунгрейдится политикой balanced)
    assert res.status == "fail"
    assert res.details.get("fail_reason") == "fail_closed"


def test_main_class_no_build_minor(tmp_path):
    """P0-A: GLOBAL __main__ MyClass без BUILD → unknown_import minor,
    НЕ main_class_sink."""
    from auditllm.checks.pickle_check import PickleCheck
    payload = (
        b"\x80\x04"
        b"\x8c\x08__main__"
        b"\x8c\x07MyClass"
        b"\x93"
        b"."
    )
    res = PickleCheck().run(_write_payload(tmp_path, payload))
    codes = _codes(res)
    assert "main_class_sink" not in codes
    assert "unknown_import" in codes


def test_non_main_build_clean_no_main_class_sink(tmp_path):
    """P0-A: GLOBAL some_module.SomeClass + BUILD (clean) → НЕ main_class_sink
    (остаётся unknown_import minor; clean → build_unknown_state не срабатывает)."""
    from auditllm.checks.pickle_check import PickleCheck
    payload = (
        b"\x80\x04"
        b"\x8c\x0bsome_module"
        b"\x8c\x09SomeClass"
        b"\x93"
        b"}"
        b"\x85"
        b"b"
        b"."
    )
    res = PickleCheck().run(_write_payload(tmp_path, payload))
    codes = _codes(res)
    assert "main_class_sink" not in codes


def test_main_class_obj_clean_emits_taint_sink():
    """P0-A: OBJ на __main__-класс (clean args) → TAINT_SINK sink_kind=OBJ
    (Diff 2: OBJ эмитит всегда, не только при taint != CLEAN)."""
    from auditllm.checks.pickle_scan.rules import Taint
    res = _run_process([
        ("SHORT_BINUNICODE", "__main__"),
        ("SHORT_BINUNICODE", "MyClass"),
        ("STACK_GLOBAL", None),
        ("MARK", None),
        ("OBJ", None),
    ])
    sinks = [e for e in res.events
             if e.opcode == "TAINT_SINK" and e.sink_kind == "OBJ"]
    assert sinks, "OBJ должен эмитить TAINT_SINK (clean args на __main__)"
    s = sinks[-1]
    assert s.module_attr == "__main__.MyClass", s.module_attr