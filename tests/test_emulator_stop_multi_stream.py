"""P1-fix: хвост после STOP (не PROTO) — не поток, не parse_error."""
from __future__ import annotations

from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEmulator


def _proto2_short() -> bytes:
    """PROTO 2 + STOP — минимальный валидный поток."""
    return b"\x80\x02."


def test_tail_after_stop_not_parse_error():
    """Поток + хвост (float 1.0 = 00 00 80 3f) -> parse_errors пуст."""
    data = _proto2_short() + b"\x00\x00\x80\x3f"
    res = OpcodeEmulator().run(data)
    assert not res.parse_errors, res.parse_errors
    assert res.stream_count == 1
    assert not any(e.opcode == "MULTI_STREAM" for e in res.events)


def test_valid_multi_stream_still_detected():
    """Два PROTO-потока -> stream_count == 2, MULTI_STREAM есть (регресс)."""
    data = _proto2_short() + _proto2_short()
    res = OpcodeEmulator().run(data)
    assert not res.parse_errors, res.parse_errors
    assert res.stream_count == 2
    assert any(e.opcode == "MULTI_STREAM" for e in res.events)


def test_stop_then_proto_different_version():
    """STOP + PROTO 4 -> второй поток (0x80 0x04 — валидный PROTO)."""
    data = _proto2_short() + b"\x80\x04."
    res = OpcodeEmulator().run(data)
    assert not res.parse_errors, res.parse_errors
    assert res.stream_count == 2