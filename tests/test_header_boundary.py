"""P1: header boundary + architecture_override_present."""
from __future__ import annotations

import json
import struct
from pathlib import Path

from auditllm.checks.header_check import HeaderCheck


def _write_safetensors(path: Path, payload: dict) -> None:
    js = json.dumps(payload).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(js)))
        f.write(js)


def test_safetensors_header_boundary(tmp_path):
    """header pass — не валиден по спецификации: boundary назван."""
    p = tmp_path / "m.safetensors"
    _write_safetensors(p, {"__metadata__": {"format": "pt"}})
    r = HeaderCheck().run(p)
    assert r.status == "pass"
    assert "boundary" in r.details
    assert any("__metadata__" in b for b in r.details["boundary"])
    assert any("offsets" in b for b in r.details["boundary"])


def test_architecture_override_present(tmp_path):
    """safetensors + config.json с trust_remote_code -> warn/major."""
    p = tmp_path / "m.safetensors"
    _write_safetensors(p, {"__metadata__": {"format": "pt"}})
    (tmp_path / "config.json").write_text(
        '{"auto_map": {"AutoModel": "modeling.MyModel"}}'
    )
    r = HeaderCheck().run(p)
    assert r.status == "warn"
    assert r.severity == "major"
    assert r.details.get("architecture_override_present") is True


def test_architecture_override_absent(tmp_path):
    """safetensors без соседнего кода -> pass."""
    p = tmp_path / "m.safetensors"
    _write_safetensors(p, {"__metadata__": {"format": "pt"}})
    r = HeaderCheck().run(p)
    assert r.status == "pass"
    assert r.details.get("architecture_override_present") is False


def test_gguf_header_boundary(tmp_path):
    """GGUF header pass — boundary назван."""
    p = tmp_path / "m.gguf"
    p.write_bytes(
        b"GGUF" + struct.pack("<IQQ", 3, 1, 0) + b"\x00" * 16
    )
    r = HeaderCheck().run(p)
    assert r.details.get("boundary") is not None
    assert any("string_len" in b for b in r.details["boundary"])