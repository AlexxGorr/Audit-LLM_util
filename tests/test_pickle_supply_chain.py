"""P0-18: supply-chain — list/inbox с подменённым эталоном (18b')."""
from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from auditllm.config import Config
from auditllm.core import cmd_inbox, cmd_list
from auditllm.integrity import save_hashes_signed


def _make_config(tmp_path: Path) -> Config:
    models = tmp_path / "models"
    data = tmp_path / "data"
    models.mkdir()
    data.mkdir()
    (models / "a.gguf").write_bytes(b"GGUF" + b"x" * 100)
    (models / "b.pkl").write_bytes(b"\x80\x04.")
    return Config(
        models_dir=models,
        data_dir=data,
        quarantine_dir=tmp_path / "quarantine",
        etalon_path=data / "model_hashes.json",
        state_path=data / "models_state.json",
        log_path=data / "audit_log.jsonl",
    )


def _log():
    return logging.getLogger("test")


def test_list_verified_etalon_no_warning(tmp_path, capsys):
    """18b': валидный эталон → etalon_verified=True, warning НЕ печатается."""
    cfg = _make_config(tmp_path)
    key = b"k" * 32
    save_hashes_signed(
        {"a.gguf": {"hash": "h", "size": 104}},
        cfg.etalon_path, key,
    )
    rc = cmd_list(cfg, _log(), key, as_json=True)
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["etalon_verified"] is True


def test_list_tampered_etalon_json_false(tmp_path, capsys):
    """18b': подменённый эталон → etalon_verified=False в JSON."""
    cfg = _make_config(tmp_path)
    key = b"k" * 32
    cfg.etalon_path.write_text(
        json.dumps({"data": {"a.gguf": {"hash": "h", "size": 104}}}),
        encoding="utf-8",
    )
    rc = cmd_list(cfg, _log(), key, as_json=True)
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["etalon_verified"] is False


def test_list_tampered_etalon_prints_warning(tmp_path, capsys):
    """18b': подменённый эталон → warning в stdout."""
    cfg = _make_config(tmp_path)
    key = b"k" * 32
    cfg.etalon_path.write_text(json.dumps({"data": {}}), encoding="utf-8")
    cmd_list(cfg, _log(), key, as_json=False)
    out = capsys.readouterr().out
    assert "не проверен" in out, out


def test_inbox_tampered_etalon_prints_warning(tmp_path, capsys):
    """18b': inbox с подменённым эталоном → warning."""
    cfg = _make_config(tmp_path)
    key = b"k" * 32
    cfg.etalon_path.write_text(json.dumps({"data": {}}), encoding="utf-8")
    rc = cmd_inbox(cfg, _log(), key, as_json=False)
    assert rc == 0
    out = capsys.readouterr().out
    assert "не проверен" in out, out


def test_inbox_verified_etalon_no_warning(tmp_path, capsys):
    """18b': inbox с валидным эталоном → etalon_verified=True."""
    cfg = _make_config(tmp_path)
    key = b"k" * 32
    save_hashes_signed({}, cfg.etalon_path, key)
    rc = cmd_inbox(cfg, _log(), key, as_json=True)
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["etalon_verified"] is True


def test_list_no_key_fallback(tmp_path, capsys):
    """18b': key=None → fallback unverified, не падает, etalon_verified=False."""
    cfg = _make_config(tmp_path)
    key = b"k" * 32
    save_hashes_signed({}, cfg.etalon_path, key)
    rc = cmd_list(cfg, _log(), None, as_json=True)
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["etalon_verified"] is False


def test_list_tampered_etalon_json_stderr_warning(tmp_path, capsys):
    """18b': --json → stdout чистый JSON, warning в stderr."""
    cfg = _make_config(tmp_path)
    key = b"k" * 32
    cfg.etalon_path.write_text(json.dumps({"data": {}}), encoding="utf-8")
    rc = cmd_list(cfg, _log(), key, as_json=True)
    assert rc == 0
    cap = capsys.readouterr()
    data = json.loads(cap.out)  # stdout — чистый JSON
    assert data["summary"]["etalon_verified"] is False
    assert "не проверен" in cap.err  # warning — в stderr


def test_list_verified_etalon_json_no_stderr(tmp_path, capsys):
    """18b': валидный эталон + --json → stderr пуст."""
    cfg = _make_config(tmp_path)
    key = b"k" * 32
    save_hashes_signed({}, cfg.etalon_path, key)
    rc = cmd_list(cfg, _log(), key, as_json=True)
    assert rc == 0
    cap = capsys.readouterr()
    json.loads(cap.out)
    assert "не проверен" not in cap.err


def test_init_pickle_all_skip_warns(tmp_path, capsys):
    """18c: init на папке только с .gguf → warning (pickle: skip у всех)."""
    from auditllm.core import cmd_init
    models = tmp_path / "models"
    data = tmp_path / "data"
    models.mkdir(); data.mkdir()
    (models / "a.gguf").write_bytes(b"GGUF" + b"x" * (1024 * 1024))
    cfg = Config(
        models_dir=models, data_dir=data,
        quarantine_dir=tmp_path / "quarantine",
        etalon_path=data / "model_hashes.json",
        state_path=data / "models_state.json",
        log_path=data / "audit_log.jsonl",
    )
    rc = cmd_init(cfg, _log(), b"k" * 32)
    assert rc == 0
    out = capsys.readouterr().out
    assert "pickle-аудит не выполнялся" in out, out


def test_init_with_pickle_no_warning(tmp_path, capsys):
    """18c: init на папке с .pkl → pickle: warn (не skip), warning НЕТ."""
    from auditllm.core import cmd_init
    models = tmp_path / "models"
    data = tmp_path / "data"
    models.mkdir(); data.mkdir()
    # >= 1 MB, чтобы пройти min_size (default 1 MB)
    (models / "a.pkl").write_bytes(b"\x80\x04." + b"x" * (1024 * 1024))
    cfg = Config(
        models_dir=models, data_dir=data,
        quarantine_dir=tmp_path / "quarantine",
        etalon_path=data / "model_hashes.json",
        state_path=data / "models_state.json",
        log_path=data / "audit_log.jsonl",
    )
    rc = cmd_init(cfg, _log(), b"k" * 32)
    assert rc == 0
    out = capsys.readouterr().out
    assert "pickle-аудит не выполнялся" not in out, out


def test_init_empty_dir_no_warning(tmp_path, capsys):
    """18c: init на пустой папке → warning НЕТ (нечего аудитить)."""
    from auditllm.core import cmd_init
    models = tmp_path / "models"
    data = tmp_path / "data"
    models.mkdir(); data.mkdir()
    cfg = Config(
        models_dir=models, data_dir=data,
        quarantine_dir=tmp_path / "quarantine",
        etalon_path=data / "model_hashes.json",
        state_path=data / "models_state.json",
        log_path=data / "audit_log.jsonl",
    )
    rc = cmd_init(cfg, _log(), b"k" * 32)
    assert rc == 0
    out = capsys.readouterr().out
    assert "pickle-аудит не выполнялся" not in out, out


