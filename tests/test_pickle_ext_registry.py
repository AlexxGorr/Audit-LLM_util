"""P0-F: EXT* -> ext_registry_unresolved (bool) в details.

EXT* (EXT1/EXT2/EXT4) — реестр расширений целевого unpickler'а неизвестен
(copyreg._extension_registry не резолвим — приватный, не гарантирован).
Флаг — честность отчёта: вердикт не гарантирован.
"""
from __future__ import annotations

from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEmulator, EmulatorResult


def _run_process(ops):
    emu = OpcodeEmulator()
    res = EmulatorResult()
    stack, taint, memo, taint_memo, memo_gen = [], [], {}, {}, {}
    state = {"taint_budget_exhausted": False}
    for i, (name, arg) in enumerate(ops):
        emu._process(name, arg, i, stack, taint, memo, taint_memo,
                     memo_gen, res, state)
    return res


def test_ext1_sets_ext_registry_unresolved():
    """EXT1 → res.ext_registry_unresolved == True."""
    res = _run_process([("EXT1", 1)])
    assert res.ext_registry_unresolved is True


def test_ext2_ext4_set_ext_registry_unresolved():
    """EXT2 / EXT4 → True."""
    for name in ("EXT2", "EXT4"):
        res = _run_process([(name, 1)])
        assert res.ext_registry_unresolved is True, name


def test_no_ext_ext_registry_unresolved_false():
    """Без EXT* → False."""
    res = _run_process([("SHORT_BINUNICODE", "os")])
    assert res.ext_registry_unresolved is False


def test_ext_in_pickle_check_details(tmp_path):
    """PickleCheck: payload EXT1 → details['ext_registry_unresolved'] == True;
    без EXT* → False."""
    from auditllm.checks.pickle_check import PickleCheck
    p_ext = tmp_path / "ext1.pkl"
    p_ext.write_bytes(b"\x80\x04\x82\x01.")  # PROTO 4, EXT1 1, STOP
    res_ext = PickleCheck().run(p_ext)
    assert res_ext.details.get("ext_registry_unresolved") is True

    p_clean = tmp_path / "clean.pkl"
    p_clean.write_bytes(b"\x80\x04\x8c\x02os.")  # PROTO 4, SHORT_BINUNICODE "os", STOP
    res_clean = PickleCheck().run(p_clean)
    assert res_clean.details.get("ext_registry_unresolved") is False