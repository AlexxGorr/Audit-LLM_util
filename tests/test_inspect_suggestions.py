"""P1: inspect --findings — подсказки с конкретными командами/значениями."""
from __future__ import annotations

from pathlib import Path

from auditllm.checks.pickle_scan.rules import Finding
from auditllm.checks.pickle_scan.verdict import (
    _WARNING_SUGGESTIONS,
    _recommend_bytes,
    _recommend_mb,
    _stopped_mb,
)


def test_warning_suggestions_cover_all_types():
    """Все type из rules.py — есть suggestion (кроме — проверить)."""
    # ключевые type, которые встречаются в warnings[]/dangerous[]
    expected = {
        "truncated_stream", "budget_exceeded", "soft_major", "many_reduces",
        "unknown_import", "sys_modules_override", "unpickler_override_present",
        "skipped_too_small", "multi_stream", "too_many_streams",
        "stack_underflow", "sink_taint", "build_unknown_state", "reduce_build",
        "reduce_chain_soft", "reduce_chain", "dynamic_global",
        "nested_pickle_possible", "nested_marshal_possible",
        "reconstructor_tainted", "exfil_sink", "container_duplicate_member",
        "main_class_sink", "taint_budget_exhausted", "unsupported_format",
        "unknown_global_strict", "reduce_taint", "data_plane_exec",
        "parse_error_fail_closed", "unknown_opcode_fail_closed",
        "memo_miss_fail_closed",
    }
    missing = expected - set(_WARNING_SUGGESTIONS)
    assert not missing, f"нет suggestion для: {missing}"


def test_recommend_bytes():
    """_recommend_bytes: ceil(file_size * 1.2), вверх до 10 MB."""
    n = _recommend_bytes(442_900_000)  # 442.9 MB
    assert n >= 442_900_000 * 1.2
    assert n % (10 * 1024 * 1024) == 0  # кратно 10 MB
    assert n <= 442_900_000 * 1.2 + 10 * 1024 * 1024


def test_recommend_mb():
    """_recommend_mb: ceil(mb * 1.2), вверх до 10."""
    assert _recommend_mb(441) == 530
    assert _recommend_mb(200) == 250   # 200 * 1.2 = 240 → +1 = 241 → вверх до 10 = 250
    assert _recommend_mb(1) == 10


def test_stopped_mb():
    """_stopped_mb: парсит 'stopped at N MB' из budget_exceeded."""
    details = {"warnings": [
        {"type": "budget_exceeded",
         "message": "unpack budget 200 MB exceeded, stopped at 441 MB"},
    ]}
    assert _stopped_mb(details) == 441
    assert _stopped_mb({"warnings": []}) is None


def test_finding_to_dict_has_suggestion():
    """_finding_to_dict: suggestion для critical (dangerous[])."""
    from auditllm.checks.pickle_scan.verdict import VerdictAggregator
    f = Finding(severity="critical", code="parse_error_fail_closed",
                message="at 25917: unknown opcode", pos=25917)
    d = VerdictAggregator._finding_to_dict(f)
    assert d["suggestion"] == _WARNING_SUGGESTIONS.get("parse_error_fail_closed")
    assert d["suggestion"] is not None