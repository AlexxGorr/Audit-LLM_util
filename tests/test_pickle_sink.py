"""Taint-стоки BUILD/APPEND (P1.3, P1.7)."""
import pickle
from pathlib import Path

import pytest

from auditllm.checks.pickle_check import PickleCheck
from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEmulator
from auditllm.checks.pickle_scan.rules import RuleContext, RuleEngine

FIX = Path(__file__).parent / "fixtures" / "pickle"


def _u(s: str) -> bytes:
    b = s.encode("utf-8")
    assert len(b) < 256
    return b"\x8c" + bytes([len(b)]) + b


def _sg(module: str, attr: str) -> bytes:
    return _u(module) + _u(attr) + b"\x93"


def _findings(payload: bytes, ctx: RuleContext | None = None):
    res = OpcodeEmulator().run(payload)
    return RuleEngine().evaluate(res.events, ctx or RuleContext())


# ── APPEND: taint значения не теряется до BUILD ───────────────

def test_append_taint_flows_to_build():
    """APPEND tainted-значения → taint контейнера → BUILD-сток с HARD."""
    payload = (
        b"\x80\x04"
        + _sg("foo", "Bar")        # UNKNOWN class (объект)
        + b")\x81"                  # EMPTY_TUPLE + NEWOBJ → _OBJ
        + b"]"                      # EMPTY_LIST (контейнер)
        + _sg("os", "system")       # HARD значение
        + b"a"                      # APPEND → taint контейнера = HARD
        + b"b"                      # BUILD (state = контейнер)
        + b"."
    )
    res = OpcodeEmulator().run(payload)
    sinks = [e for e in res.events if e.opcode == "TAINT_SINK" and e.sink_kind == "BUILD"]
    assert sinks, f"no BUILD sink; events={[e.opcode for e in res.events]}"
    assert sinks[0].taint == 4  # Taint.HARD


# ── BUILD на unknown-класс с tainted state → major ───────────

def _codes(res) -> set[str]:
    """Все коды findings из details (dangerous + warnings)."""
    d = res.details
    items = list(d.get("dangerous", [])) + list(d.get("warnings", []))
    return {f["type"] for f in items if isinstance(f, dict) and "type" in f}


def test_build_unknown_state_fixture():
    """P0-A: __main__._BuildState + BUILD (tainted) → main_class_sink
    (специфичнее build_unknown_state; порядок ветвей — main_class_sink до
    build_unknown_state)."""
    res = PickleCheck().run(FIX / "build_unknown_state.pkl")
    codes = _codes(res)
    assert "main_class_sink" in codes
    assert "build_unknown_state" not in codes


def test_build_unknown_state_non_main_fixture():
    """P0-A: non-__main__ unknown + BUILD (tainted) → build_unknown_state
    (регрессия: код жив)."""
    res = PickleCheck().run(FIX / "build_unknown_state_non_main.pkl")
    codes = _codes(res)
    assert "build_unknown_state" in codes
    assert "main_class_sink" not in codes


# ── BUILD с CLEAN state не даёт sink_taint ────────────────────

def test_build_safe_class_no_unknown_state():
    """BUILD на SAFE_GLOBALS-класс (collections.OrderedDict) → не build_unknown_state.

    sink_taint (UNKNOWN) остаётся — это ожидаемо: класс из SAFE_GLOBALS,
    но NEWOBJ даёт UNKNOWN-taint; P1.7 не повышает до build_unknown_state.
    """
    payload = (
        b"\x80\x04"
        + _u("collections") + _u("OrderedDict") + b"\x93"   # SAFE_GLOBALS
        + b")\x81"                                            # NEWOBJ
        + b"}"                                                # EMPTY_DICT (CLEAN)
        + b"b"                                                # BUILD
        + b"."
    )
    findings = _findings(payload)
    assert not any(f.code == "build_unknown_state" for f in findings)
    assert any(f.code == "sink_taint" for f in findings)


# ── APPENDS: taint элементов поднимается в контейнер ────────

def test_appends_taint_flows_to_build():
    payload = (
        b"\x80\x04"
        + _sg("foo", "Bar")
        + b")\x81"                  # NEWOBJ
        + b"]"                      # EMPTY_LIST
        + b"("                      # MARK
        + _sg("os", "system")       # HARD
        + b"e"                      # APPENDS (снимает до MARK, taint → контейнер)
        + b"b"                      # BUILD
        + b"."
    )
    res = OpcodeEmulator().run(payload)
    sinks = [e for e in res.events if e.opcode == "TAINT_SINK" and e.sink_kind == "BUILD"]
    assert sinks, f"no BUILD sink; events={[e.opcode for e in res.events]}"
    assert sinks[0].taint == 4  # HARD


# ── SETITEM: tainted value → сток (P1.3) ─────────────────────

def _all_codes(res):
    return (
        {d["category"] for d in res.details.get("dangerous", [])}
        | {w["type"] for w in res.details.get("warnings", [])}
    )


def test_setitem_tainted_value_fixture():
    res = PickleCheck().run(FIX / "setitem_tainted_value.pkl")
    assert "sink_taint" in _all_codes(res)
    assert res.status == "fail"  # HARD-сток → critical → fail при balanced


def test_setitem_tainted_value_synthetic():
    payload = (
        b"\x80\x04"
        b"}"                                       # EMPTY_DICT
        + _u("k")                                  # CLEAN key
        + _sg("os", "system")                      # HARD value
        + b"s"                                     # SETITEM
        + b"."
    )
    res = OpcodeEmulator().run(payload)
    sinks = [e for e in res.events if e.opcode == "TAINT_SINK" and e.sink_kind == "SETITEM"]
    assert sinks and sinks[0].taint == 4  # Taint.HARD


# ── OBJ: tainted args/class → сток (P1.3) ────────────────────

def test_obj_tainted_fixture():
    res = PickleCheck().run(FIX / "obj_tainted_args.pkl")
    assert "sink_taint" in _all_codes(res)
    assert res.status == "fail"


# ── INST: покрыт кодом, фикстура хрупка — skip до надёжной сборки ─

def test_inst_tainted_synthetic():
    pytest.skip("INST: ручная сборка протокола 0/1 хрупка; OBJ покрывает класс")