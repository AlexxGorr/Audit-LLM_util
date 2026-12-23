"""P0-D: torch.load(weights_only=True) < 2.6.0 → critical (CVE-2025-32434)."""
from __future__ import annotations

import importlib.metadata
import pathlib
import pickle

import pytest

from auditllm.checks.pickle_check import PickleCheck


def _codes(res) -> set[str]:
    d = res.details
    items = list(d.get("dangerous", [])) + list(d.get("warnings", []))
    return {f["type"] for f in items if isinstance(f, dict) and "type" in f}


def _write(tmp_path, name: str, data: bytes) -> pathlib.Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def _payload() -> bytes:
    return (b"\x80\x04" b"\x8c\x08__main__" b"\x8c\x07MyClass"
            b"\x93" b"}" b"\x85" b"b" b".")


def test_torch_unsafe_version_critical(tmp_path, monkeypatch):
    """torch 2.5.4 < 2.6.0 + .pth → torch_weights_only_unsafe critical."""
    monkeypatch.setattr(importlib.metadata, "version",
                        lambda name: "2.5.4" if name == "torch" else None)
    res = PickleCheck().run(_write(tmp_path, "m.pth", _payload()))
    assert "torch_weights_only_unsafe" in _codes(res)
    items = list(res.details.get("dangerous", [])) + list(res.details.get("warnings", []))
    f = next(x for x in items if x.get("type") == "torch_weights_only_unsafe")
    assert f["severity"] == "critical"
    assert res.details.get("torch_version") == "2.5.4"
    assert res.details.get("torch_weights_only_unsafe") is True
    assert res.status == "fail"


def test_torch_safe_version_no_finding(tmp_path, monkeypatch):
    """torch 2.6.0 >= 2.6.0 + .pth → нет torch_weights_only_unsafe."""
    monkeypatch.setattr(importlib.metadata, "version",
                        lambda name: "2.6.0" if name == "torch" else None)
    res = PickleCheck().run(_write(tmp_path, "m.pth", _payload()))
    assert "torch_weights_only_unsafe" not in _codes(res)
    assert res.details.get("torch_version") == "2.6.0"
    assert res.details.get("torch_weights_only_unsafe") is False


def test_torch_plus_suffix_parsed(tmp_path, monkeypatch):
    """torch 2.5.4+cu124 < 2.6.0 → critical (парсинг +суффикса)."""
    monkeypatch.setattr(importlib.metadata, "version",
                        lambda name: "2.5.4+cu124" if name == "torch" else None)
    res = PickleCheck().run(_write(tmp_path, "m.ckpt", _payload()))
    assert "torch_weights_only_unsafe" in _codes(res)
    assert res.details.get("torch_version") == "2.5.4+cu124"


def test_torch_not_installed_skip(tmp_path, monkeypatch):
    """torch не установлен → skip (нет finding, torch_version=None)."""
    def _raise(name):
        raise importlib.metadata.PackageNotFoundError(name)
    monkeypatch.setattr(importlib.metadata, "version", _raise)
    res = PickleCheck().run(_write(tmp_path, "m.pth", _payload()))
    assert "torch_weights_only_unsafe" not in _codes(res)
    assert res.details.get("torch_version") is None
    assert res.details.get("torch_weights_only_unsafe") is False


def test_non_torch_extension_no_check(tmp_path, monkeypatch):
    """torch 2.5.4 + .pkl (не torch-расширение) → проверка не применяется."""
    monkeypatch.setattr(importlib.metadata, "version",
                        lambda name: "2.5.4" if name == "torch" else None)
    res = PickleCheck().run(_write(tmp_path, "m.pkl", _payload()))
    assert "torch_weights_only_unsafe" not in _codes(res)
    assert res.details.get("torch_version") is None


def test_torch_scanner_target_fields(tmp_path, monkeypatch):
    """P0-2: torch_version_scanner (чья версия) + torch_version_target=unknown."""
    import importlib.metadata
    from auditllm.checks.pickle_check import PickleCheck
    monkeypatch.setattr(importlib.metadata, "version",
                        lambda name: "2.5.4" if name == "torch" else None)
    p = tmp_path / "m.pth"
    p.write_bytes(b"\x80\x04.")
    res = PickleCheck().run(p)
    assert res.details.get("torch_version_scanner") == "2.5.4"
    assert res.details.get("torch_version_target") == "unknown"
    # deprecated alias — не ломаем
    assert res.details.get("torch_version") == "2.5.4"


def test_torch_unsafe_message_has_caveat(tmp_path, monkeypatch):
    """P0-2: message содержит оговорку «верно для окружения сканера;
    целевое окружение не проверено»."""
    import importlib.metadata
    from auditllm.checks.pickle_check import PickleCheck
    monkeypatch.setattr(importlib.metadata, "version",
                        lambda name: "2.5.4" if name == "torch" else None)
    p = tmp_path / "m.pth"
    p.write_bytes(b"\x80\x04.")
    res = PickleCheck().run(p)
    items = list(res.details.get("dangerous", [])) + list(res.details.get("warnings", []))
    f = next(x for x in items if x.get("type") == "torch_weights_only_unsafe")
    assert "окружения сканера" in f["message"]
    assert "целевое окружение не проверено" in f["message"]