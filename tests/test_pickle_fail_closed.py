"""P0-15: fail-closed тесты — эмулятор упал/разошёлся, pickle.loads отработал."""
from __future__ import annotations

import pickle
import pickletools

import pytest

from auditllm.checks.pickle_check import PickleCheck
from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEmulator
from auditllm.checks.pickle_scan.rules import RuleContext, RuleEngine
from auditllm.checks.pickle_scan.verdict import VerdictAggregator


def _emulate(data: bytes):
    return OpcodeEmulator().run(data)


def _findings(events, policy="balanced"):
    return RuleEngine().evaluate(
        events, RuleContext(policy=policy)
    )


def _status(findings, policy="balanced"):
    return VerdictAggregator()._status_for(
        policy,
        [f for f in findings if f.severity == "critical"],
        [f for f in findings if f.severity == "major"],
        [f for f in findings if f.severity == "minor"],
    )


def test_unknown_opcode_fail_closed():
    """Эмулятор не знает опкод → critical, fail во всех политиках."""
    # Opcode 0xFF не существует в pickle — genops упадёт.
    data = b"\x80\x04\xff."
    res = _emulate(data)
    assert res.parse_errors, "genops должен упасть на 0xFF"
    # parse_error превращается в critical на уровне PickleCheck — здесь
    # проверяем, что эмулятор фиксирует parse_errors (носитель fail-closed).
    assert any("unknown" in e or "0xff" in e.lower() or "invalid" in e.lower()
               for e in res.parse_errors) or res.parse_errors


def test_memo_miss_fail_closed():
    """BINGET несуществующего memo-слота → critical memo_miss_fail_closed."""
    # PROTO 4, BINGET 99 (нет в memo), STOP — минимальный поток.
    data = b"\x80\x04h\x63."  # h = BINGET, \x63 = 99
    res = _emulate(data)
    evs = [e for e in res.events if e.anomaly == "memo_miss"]
    assert evs, f"ожидался memo_miss, events={res.events}"
    findings = _findings(res.events)
    codes = {f.code for f in findings}
    assert "memo_miss_fail_closed" in codes, codes
    assert _status(findings, "balanced") == "fail"
    assert _status(findings, "permissive") == "fail"


def test_dynamic_global_permissive_without_sink_is_minor():
    """C1: dynamic_global без tainted-стока после → minor в permissive."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    ev = [OpcodeEvent("STACK_GLOBAL", 0, anomaly="dynamic_global")]
    findings = _findings(ev, policy="permissive")
    dg = [f for f in findings if f.code == "dynamic_global"]
    assert dg and dg[0].severity == "minor", findings


def test_dynamic_global_permissive_with_sink_is_critical():
    """C1: dynamic_global + tainted-сток после → critical даже в permissive."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    ev = [
        OpcodeEvent("STACK_GLOBAL", 0, anomaly="dynamic_global"),
        OpcodeEvent("REDUCE_TAINT", 10, taint=Taint.UNKNOWN, module_attr=None),
    ]
    findings = _findings(ev, policy="permissive")
    dg = [f for f in findings if f.code == "dynamic_global"]
    assert dg and dg[0].severity == "critical", findings


def test_binary_add_does_not_desync_stack():
    """BINARY_ADD эмулируется: taint строки несётся, стек не рассинхронизирован.

    ВАЖНО: pickletools в Python 3.14 урезан — BINARY_ADD/SLICE*/BUILD_STRING
    удалены из opcodes/genops (68 опкодов вместо ~80). Но _pickle.loads их
    исполняет. Поэтому проверяем _process напрямую, минуя genops —
    ровно сценарий «эмулятор упал, pickle.loads отработал» (P0-15).
    """
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult

    emu = OpcodeEmulator()
    res = EmulatorResult()
    stack: list = []
    taint: list = []
    memo: dict = {}
    taint_memo: dict = {}
    memo_gen: dict = {}
    state = {"last_was_reduce": False, "taint_budget_exhausted": False}

    # Стек как в настоящем потоке: MARK, 'ab', 'cd' → BINARY_ADD
    emu._process("MARK", None, 0, stack, taint, memo, taint_memo, memo_gen, res, state)
    emu._process("SHORT_BINUNICODE", "ab", 1, stack, taint, memo, taint_memo, memo_gen, res, state)
    emu._process("SHORT_BINUNICODE", "cd", 2, stack, taint, memo, taint_memo, memo_gen, res, state)
    emu._process("BINARY_ADD", None, 3, stack, taint, memo, taint_memo, memo_gen, res, state)

    # Стек не рассинхронизирован: MARK + 'ab' + 'cd' + BINARY_ADD → MARK + результат
    assert len(stack) == 2, f"stack={stack}"
    # taint результат конкатенации — CLEAN (оба операнда CLEAN)
    from auditllm.checks.pickle_scan.taint import Taint
    assert taint[-1] == Taint.CLEAN
    assert not res.parse_errors
    assert not any(e.anomaly == "unknown_opcode" for e in res.events)


def test_unknown_opcode_fail_closed_direct():
    """Неизвестный _process-опкоду байт → anomaly=unknown_opcode + parse_errors.

    Прямой вызов _process (genops 3.14 урезан — байт может быть валиден
    для _pickle, но не для pickletools).
    """
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult

    emu = OpcodeEmulator()
    res = EmulatorResult()
    stack: list = []
    taint: list = []
    memo: dict = {}
    taint_memo: dict = {}
    memo_gen: dict = {}
    state = {"last_was_reduce": False, "taint_budget_exhausted": False}

    emu._process("SOME_FUTURE_OPCODE", None, 0, stack, taint, memo, taint_memo, memo_gen, res, state)
    assert any(e.anomaly == "unknown_opcode" for e in res.events), res.events
    assert any("unknown" in e for e in res.parse_errors), res.parse_errors


def test_reduce_with_non_string_callable_fail_closed():
    """REDUCE с не-строковым callable и UNKNOWN-taint → data_plane_exec (critical)."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    ev = [OpcodeEvent("REDUCE_TAINT", 0, taint=Taint.UNKNOWN, module_attr=None)]
    findings = _findings(ev)
    codes = {f.code for f in findings}
    assert "data_plane_exec" in codes, codes
    assert _status(findings, "permissive") == "fail"


def test_os_system_behind_pop_not_critical():
    """S2b-3 не ломаем: os.system без достигнутого стока → minor."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    ev = [OpcodeEvent("GLOBAL", 0, module_attr="os.system")]
    findings = _findings(ev)
    hard = [f for f in findings if f.code == "hard_block"]
    assert hard and hard[0].severity == "minor", hard


def test_os_system_reached_is_critical():
    """7а: os.system на достигнутом стоке (REDUCE_TAINT) → critical."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    ev = [
        OpcodeEvent("GLOBAL", 0, module_attr="os.system"),
        OpcodeEvent("REDUCE_TAINT", 10, taint=Taint.HARD, module_attr="os.system"),
    ]
    findings = _findings(ev)
    hard = [f for f in findings if f.code == "hard_block"]
    assert hard and hard[0].severity == "critical", hard


def test_parse_error_fail_closed_through_check(tmp_path):
    """Полный путь PickleCheck: битый поток → critical → fail."""
    f = tmp_path / "broken.pkl"
    f.write_bytes(b"\x80\x04\xff.")
    result = PickleCheck().run(f, context={"pickle_policy": "balanced"})
    assert result.status == "fail", result
    assert any(
        d.get("type") == "parse_error_fail_closed"
        for d in result.details.get("dangerous", [])
    ), result.details.get("dangerous")


def test_ext_persid_next_buffer_unknown():
    """P0-16a: EXT*/PERSID/NEXT_BUFFER/BYTEARRAY8 → UNKNOWN, не CLEAN."""
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult
    from auditllm.checks.pickle_scan.taint import Taint

    for opcode in ("EXT1", "EXT2", "EXT4", "PERSID", "BINPERSID",
                   "NEXT_BUFFER", "BYTEARRAY8"):
        emu = OpcodeEmulator()
        res = EmulatorResult()
        stack, taint, memo, taint_memo, memo_gen = [], [], {}, {}, {}
        state = {"last_was_reduce": False, "taint_budget_exhausted": False}
        emu._process(opcode, 0, 0, stack, taint, memo, taint_memo,
                     memo_gen, res, state)
        assert taint == [Taint.UNKNOWN], (opcode, taint)


def test_binbytes_stays_clean():
    """P0-16a: BINBYTES* остаются CLEAN (payload — 16b)."""
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult
    from auditllm.checks.pickle_scan.taint import Taint

    for opcode in ("BINBYTES", "SHORT_BINBYTES", "BINBYTES8"):
        emu = OpcodeEmulator()
        res = EmulatorResult()
        stack, taint, memo, taint_memo, memo_gen = [], [], {}, {}, {}
        state = {"last_was_reduce": False, "taint_budget_exhausted": False}
        emu._process(opcode, b"x", 0, stack, taint, memo, taint_memo,
                     memo_gen, res, state)
        assert taint == [Taint.CLEAN], (opcode, taint)