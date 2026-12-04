"""Тесты magic-детекции safetensors (length-prefix, без fixed magic)."""
import json
import struct
from pathlib import Path

from auditllm.checks.magic_check import MagicCheck


def _write_safetensors(path: Path, payload: dict) -> None:
    js = json.dumps(payload).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(js)))
        f.write(js)


def test_safetensors_detected(tmp_path: Path) -> None:
    p = tmp_path / "m.safetensors"
    _write_safetensors(p, {"__metadata__": {"format": "pt"}})
    r = MagicCheck().run(p)
    assert r.status == "pass"
    assert r.details.get("format") == "safetensors"


def test_safetensors_empty_payload_still_pass(tmp_path: Path) -> None:
    p = tmp_path / "empty.safetensors"
    _write_safetensors(p, {})
    r = MagicCheck().run(p)
    assert r.status == "pass"
    assert r.details.get("format") == "safetensors"


def test_safetensors_bad_length_warn(tmp_path: Path) -> None:
    p = tmp_path / "bad.safetensors"
    p.write_bytes(b"\x00" * 16)
    r = MagicCheck().run(p)
    assert r.status == "warn"


def test_safetensors_huge_length_warn(tmp_path: Path) -> None:
    p = tmp_path / "huge.safetensors"
    p.write_bytes(struct.pack("<Q", 200_000_000) + b"{")
    r = MagicCheck().run(p)
    assert r.status == "warn"


def test_safetensors_no_brace_warn(tmp_path: Path) -> None:
    p = tmp_path / "nobrace.safetensors"
    p.write_bytes(struct.pack("<Q", 10) + b"X" * 8)
    r = MagicCheck().run(p)
    assert r.status == "warn"