"""P0-2.3: taint-join на комбайнерах + BINBYTES с 0x80 -> UNKNOWN."""
from __future__ import annotations

from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult, OpcodeEmulator
from auditllm.checks.pickle_scan.rules import RuleContext, RuleEngine
from auditllm.checks.pickle_scan.taint import Taint


def _findings(events, policy="balanced"):
    return RuleEngine().evaluate(events, RuleContext(policy=policy))


def _process_seq(seq):
    """seq: [(opcode, arg), ...] -> (res, stack, taint, ...)."""
    emu = OpcodeEmulator()
    res = EmulatorResult()
    stack: list = []
    taint: list = []
    memo: dict = {}
    taint_memo: dict = {}
    memo_gen: dict = {}
    state = {"last_was_reduce": False, "taint_budget_exhausted": False}
    for i, (name, arg) in enumerate(seq):
        emu._process(name, arg, i, stack, taint, memo, taint_memo, memo_gen, res, state)
    return res, stack, taint


def test_binbytes_0x80_taint_unknown():
    """BINBYTES с 0x80 -> UNKNOWN; без 0x80 -> CLEAN."""
    _, _, t1 = _process_seq([("BINBYTES", b"\x80\x04abc")])
    assert t1[-1] == Taint.UNKNOWN
    _, _, t2 = _process_seq([("SHORT_BINBYTES", b"abc")])
    assert t2[-1] == Taint.CLEAN


def test_binary_add_join_unknown():
    """BINBYTES(0x80) + BINUNICODE -> BINARY_ADD -> UNKNOWN (join)."""
    _, stack, taint = _process_seq([
        ("MARK", None),
        ("SHORT_BINBYTES", b"\x80\x04abc"),
        ("SHORT_BINUNICODE", "xy"),
        ("BINARY_ADD", None),
    ])
    assert taint[-1] == Taint.UNKNOWN
    assert len(stack) == 2  # MARK + результат


def test_build_string_join_unknown():
    """BINBYTES(0x80) + BINUNICODE -> BUILD_STRING 2 -> UNKNOWN (join)."""
    _, _, taint = _process_seq([
        ("MARK", None),
        ("SHORT_BINBYTES", b"\x80\x04abc"),
        ("SHORT_BINUNICODE", "xy"),
        ("BUILD_STRING", 2),
    ])
    assert taint[-1] == Taint.UNKNOWN


def test_binbytes_0x80_binary_add_data_plane_exec():
    """Строка из кусков (BINBYTES 0x80 + BINUNICODE -> BINARY_ADD) ->
    REDUCE на pickle.loads -> DATA_PLANE_EXEC (critical)."""
    res, stack, taint = _process_seq([
        ("SHORT_BINUNICODE", "pickle"),
        ("SHORT_BINUNICODE", "loads"),
        ("STACK_GLOBAL", None),
        ("MARK", None),
        ("SHORT_BINBYTES", b"\x80\x04abc"),
        ("SHORT_BINUNICODE", "xy"),
        ("BINARY_ADD", None),
        ("REDUCE", None),
    ])
    findings = _findings(res.events)
    dp = [f for f in findings if f.code == "data_plane_exec"]
    assert dp and dp[0].severity == "critical", (res.events, findings)


def test_binbytes_no_0x80_no_data_plane_exec():
    """Регресс: BINBYTES без 0x80 -> CLEAN -> data_plane_exec не срабатывает."""
    res, _, _ = _process_seq([
        ("SHORT_BINUNICODE", "pickle"),
        ("SHORT_BINUNICODE", "loads"),
        ("STACK_GLOBAL", None),
        ("MARK", None),
        ("SHORT_BINBYTES", b"abc"),
        ("SHORT_BINUNICODE", "xy"),
        ("BINARY_ADD", None),
        ("REDUCE", None),
    ])
    findings = _findings(res.events)
    dp = [f for f in findings if f.code == "data_plane_exec"]
    assert not dp, (res.events, findings)