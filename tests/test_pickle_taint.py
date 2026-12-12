"""Taint-инфраструктура pickle-эмулятора (Действие 2, P0.1)."""
import pickle

import pytest

from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEmulator
from auditllm.checks.pickle_scan.taint import Taint, max_taint, taint_of_global


def _emulate(data: bytes):
    return OpcodeEmulator().run(data)


def _u(s: str) -> bytes:
    """SHORT_BINUNICODE."""
    b = s.encode("utf-8")
    assert len(b) < 256
    return b"\x8c" + bytes([len(b)]) + b


def _sg(module: str, attr: str) -> bytes:
    """module + attr + STACK_GLOBAL."""
    return _u(module) + _u(attr) + b"\x93"


def _events(events, opcode):
    return [e for e in events if e.opcode == opcode]


def _reduce_taints(res):
    return [e.taint for e in res.events if e.opcode == "REDUCE_TAINT"]


# ── taint_of_global ────────────────────────────────────────────

def test_taint_of_global_hard():
    assert taint_of_global("os.system") == Taint.HARD
    assert taint_of_global("subprocess.Popen") == Taint.HARD


def test_taint_of_global_soft_major():
    assert taint_of_global("torch.Tensor") == Taint.SOFT_MAJOR
    assert taint_of_global("subprocess.anything") == Taint.SOFT_MAJOR


def test_taint_of_global_soft_minor():
    assert taint_of_global("sys.exit") == Taint.SOFT_MINOR


def test_taint_of_global_unknown():
    assert taint_of_global("foo.bar") == Taint.UNKNOWN


def test_max_taint_order():
    assert max_taint() == Taint.CLEAN
    assert max_taint(Taint.SOFT_MINOR, Taint.HARD, Taint.UNKNOWN) == Taint.HARD
    assert max_taint(Taint.CLEAN, Taint.SOFT_MAJOR) == Taint.SOFT_MAJOR


# ── REDUCE: taint = max(callable, args) ────────────────────────

def test_reduce_hard_callable_clean_args():
    """REDUCE на os.system с чистыми аргументами → HARD по callable."""
    data = (
        b"\x80\x04"
        + _sg("os", "system")          # HARD
        + _u("echo hi")                # CLEAN
        + b"\x85"                      # TUPLE1
        + b"R"                         # REDUCE
        + b"."                         # STOP
    )
    res = _emulate(data)
    assert not any(e.opcode == "MULTI_STREAM" for e in res.events), res.events
    taints = _reduce_taints(res)
    assert taints == [Taint.HARD]


def test_reduce_clean_callable_hard_arg():
    """REDUCE на clean callable + HARD-аргумент → taint = HARD."""
    data = (
        b"\x80\x04"
        + _u("json") + _u("loads") + b"\x93"  # UNKNOWN callable
        + _sg("os", "system")                  # HARD
        + b"\x85"                              # TUPLE1
        + b"R"                                 # REDUCE
        + b"."                                 # STOP
    )
    res = _emulate(data)
    assert not any(e.opcode == "MULTI_STREAM" for e in res.events), res.events
    taints = _reduce_taints(res)
    assert taints == [Taint.HARD], taints


def test_reduce_taint_emitted_for_unresolved_callable():
    """REDUCE_TAINT эмитится даже если reduce_return не резолвится."""
    data = (
        b"\x80\x04"
        + _u("json") + _u("loads") + b"\x93"
        + _u("{}")
        + b"\x85"
        + b"R"
        + b"."
    )
    res = _emulate(data)
    assert _reduce_taints(res) == [Taint.UNKNOWN]  # UNKNOWN callable + CLEAN args
    assert _events(res.events, "REDUCE_RETURN") == []  # резолвер не сработал


# ── memo: версии поколений ─────────────────────────────────────

def test_memo_tainted_then_clean_resets():
    """PUT HARD → PUT CLEAN в тот же слот → GET возвращает CLEAN.

    Проверяем через REDUCE на pkgutil.resolve_name (UNKNOWN callable):
    taint REDUCE = max(UNKNOWN, GET) = UNKNOWN, если GET CLEAN.
    Если бы GET вернул HARD (баг: не сбросился), taint был бы HARD.
    """
    data = (
        b"\x80\x04"
        + _sg("os", "system")     # HARD
        + b"q\x00"                # BINPUT 0
        + b"0"                    # POP
        + _u("hello")             # CLEAN
        + b"q\x00"                # BINPUT 0 (перезапись)
        + b"0"                    # POP
        + _u("pkgutil") + _u("resolve_name") + b"\x93"  # UNKNOWN callable
        + b"h\x00"                # BINGET 0 → CLEAN
        + b"\x85"                 # TUPLE1
        + b"R"                    # REDUCE
        + b"."                    # STOP
    )
    res = _emulate(data)
    assert not any(e.opcode == "MULTI_STREAM" for e in res.events), res.events
    assert _reduce_taints(res) == [Taint.UNKNOWN]


def test_memo_clean_then_tainted():
    """PUT CLEAN → PUT HARD в тот же слот → GET возвращает HARD."""
    data = (
        b"\x80\x04"
        + _u("hello")             # CLEAN
        + b"q\x00"                # BINPUT 0
        + b"0"                    # POP
        + _sg("os", "system")     # HARD
        + b"q\x00"                # BINPUT 0 (перезапись)
        + b"0"                    # POP
        + _u("pkgutil") + _u("resolve_name") + b"\x93"  # UNKNOWN callable
        + b"h\x00"                # BINGET 0 → HARD
        + b"\x85"                 # TUPLE1
        + b"R"                    # REDUCE → max(UNKNOWN, HARD) = HARD
        + b"."                    # STOP
    )
    res = _emulate(data)
    assert not any(e.opcode == "MULTI_STREAM" for e in res.events), res.events
    assert _reduce_taints(res) == [Taint.HARD]


# ── бюджет taint-анализа (fail-closed) ────────────────────────

def test_taint_budget_exhausted(monkeypatch):
    """Поток длиннее TAINT_BUDGET_OPS → флаг + событие TAINT_BUDGET."""
    monkeypatch.setattr(OpcodeEmulator, "TAINT_BUDGET_OPS", 3)
    data = (
        b"\x80\x04"
        + _u("a") + _u("b") + _u("c") + _u("d") + _u("e")
        + b"."
    )
    res = _emulate(data)
    assert res.taint_budget_exhausted is True
    assert any(e.opcode == "TAINT_BUDGET" for e in res.events)


# ── TUPLE2 с tainted-элементом ────────────────────────────────

def test_tuple2_taint_flows_into_reduce():
    """TUPLE2 с HARD-элементом → taint кортежа HARD → REDUCE с CLEAN callable = HARD."""
    data = (
        b"\x80\x04"
        + _u("json") + _u("loads") + b"\x93"  # UNKNOWN callable
        + _sg("os", "system")                  # HARD (элемент кортежа)
        + _u("x")                              # CLEAN (элемент кортежа)
        + b"\x86"                              # TUPLE2 → max(HARD, CLEAN) = HARD
        + b"R"                                 # REDUCE → max(UNKNOWN, HARD) = HARD
        + b"."                                 # STOP
    )
    res = _emulate(data)
    assert not any(e.opcode == "MULTI_STREAM" for e in res.events), res.events
    assert _reduce_taints(res) == [Taint.HARD]

def test_mark_does_not_break_taint_sync():
    """Протокол 0: GLOBAL + MARK + TUPLE + REDUCE → taint HARD.

    Регресс: MARK не должен пушить taint (сентинел в stack, в taint-стеке
    его нет); иначе taint-стек рассинхронизируется, и REDUCE_TAINT.taint=CLEAN.
    """
    data = b"cos\nsystem\n(S'echo pwned'\ntR."
    res = _emulate(data)
    assert _reduce_taints(res) == [Taint.HARD]

def test_taint_budget_context_override(tmp_path):
    """context['pickle_taint_budget_ops'] переопределяет TAINT_BUDGET_OPS."""
    from auditllm.checks.pickle_check import PickleCheck

    payload = (
        b"\x80\x04"
        b"\x8c\x02os" b"\x8c\x06system" b"\x93"   # STACK_GLOBAL
        b"\x30"                                    # POP
        b"\x8c\x01x" b"\x85" b"R"                 # REDUCE
        b"."
    )
    p = tmp_path / "x.pkl"
    p.write_bytes(payload)
    r = PickleCheck().run(p, context={"pickle_taint_budget_ops": 3})
    codes = {w.get("type") for w in r.details.get("warnings", [])}
    assert "taint_budget_exhausted" in codes


def test_taint_budget_default_50000():
    """Дефолт TAINT_BUDGET_OPS = 50000 (torch-модели: 1000+ REDUCE)."""
    assert OpcodeEmulator.TAINT_BUDGET_OPS == 50000