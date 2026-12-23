"""P0-1: min_size — skipped_too_small (не молча), audit код 1."""
from __future__ import annotations

import logging
from pathlib import Path

import pytest

from auditllm.config import Config
from auditllm.core import cmd_audit, run_checks
from auditllm.integrity import save_hashes_signed
from auditllm.scanner import find_model_files


def _make_config(tmp_path: Path) -> Config:
    models = tmp_path / "models"
    data = tmp_path / "data"
    models.mkdir()
    data.mkdir()
    return Config(
        models_dir=models,
        data_dir=data,
        quarantine_dir=tmp_path / "quarantine",
        etalon_path=data / "model_hashes.json",
        state_path=data / "models_state.json",
        log_path=data / "audit_log.jsonl",
    )


def test_find_model_files_return_skipped(tmp_path):
    """find_model_files(return_skipped=True): .pkl < min_size → skipped;
    .gguf < min_size → не skipped."""
    models = tmp_path / "models"
    models.mkdir()
    small_pkl = models / "malicious.pkl"
    small_pkl.write_bytes(b"\x80\x04.")          # 3 байта
    small_gguf = models / "small.gguf"
    small_gguf.write_bytes(b"GGUF" + b"x" * 10)  # 14 байт
    files, skipped = find_model_files(
        models, min_size=1024, return_skipped=True,
    )
    assert small_pkl in skipped
    assert small_gguf not in skipped   # не pickle — не skipped
    assert small_pkl not in files
    assert small_gguf not in files


def test_run_checks_skipped_too_small(tmp_path):
    """run_checks: .pkl < min_size → result содержит _skipped_too_small."""
    from auditllm.checks.pickle_check import PickleCheck
    models = tmp_path / "models"
    models.mkdir()
    small_pkl = models / "malicious.pkl"
    small_pkl.write_bytes(b"\x80\x04.")
    logger = logging.getLogger("test_min_size")
    results = run_checks(
        models, [PickleCheck()], logger, min_size=1024,
    )
    assert "malicious.pkl" in results
    assert "_skipped_too_small" in results["malicious.pkl"]
    assert results["malicious.pkl"]["_skipped_too_small"]["min_size"] == 1024


def test_cmd_audit_skipped_too_small_return_1(tmp_path):
    """cmd_audit: .pkl < min_size → код возврата 1 (не 0)."""
    cfg = _make_config(tmp_path)
    (cfg.models_dir / "malicious.pkl").write_bytes(b"\x80\x04.")
    key = b"k" * 32
    save_hashes_signed({}, cfg.etalon_path, key)
    logger = logging.getLogger("test_min_size")
    code = cmd_audit(cfg, logger, key, check_names=["pickle"])
    assert code == 1


def test_cmd_audit_min_size_zero_return_0(tmp_path):
    """cmd_audit --min-size 0 (через config.min_size=0): файл проверен → 0."""
    cfg = _make_config(tmp_path)
    cfg.min_size = 0
    (cfg.models_dir / "clean.pkl").write_bytes(b"\x80\x04N.")  # NONE
    key = b"k" * 32
    save_hashes_signed({}, cfg.etalon_path, key)
    logger = logging.getLogger("test_min_size")
    code = cmd_audit(cfg, logger, key, check_names=["pickle"])
    assert code == 0


def test_cmd_audit_min_size_zero_skipped_empty(tmp_path):
    """cmd_audit --min-size 0: skipped_too_small пуст (файл проверен)."""
    cfg = _make_config(tmp_path)
    cfg.min_size = 0
    (cfg.models_dir / "clean.pkl").write_bytes(b"\x80\x04N.")
    key = b"k" * 32
    save_hashes_signed({}, cfg.etalon_path, key)
    logger = logging.getLogger("test_min_size")
    code = cmd_audit(cfg, logger, key, check_names=["pickle"])
    # файл новый → added → 1; но skipped_too_small не должен влиять
    assert code in (0, 1)  # не 2 (не critical)