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