"""P0-2.1: unpickler_override_present -> verdict_not_valid (код 1, не 0)."""
from __future__ import annotations

import json
import logging
from pathlib import Path
import hashlib

from auditllm.checks.pickle_check import PickleCheck
from auditllm.config import Config
from auditllm.core import _print_list_table, cmd_audit
from auditllm.integrity import save_hashes_signed
from auditllm.report import read_last_audit


def _hash_of(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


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


def _write_clean(tmp_path: Path) -> Path:
    p = tmp_path / "clean.pkl"
    p.write_bytes(b"\x80\x04N.")
    return p


def _add_unpickler(tmp_path: Path) -> None:
    (tmp_path / "unpickler.py").write_text(
        "def find_class(self, m, n):\n    return super().find_class(m, n)\n"
    )


def test_pickle_check_fail_mode_verdict_not_valid(tmp_path):
    """PickleCheck: unpickler.py рядом -> fail_mode + unverified_reason в details."""
    p = _write_clean(tmp_path)
    _add_unpickler(tmp_path)
    res = PickleCheck().run(p)
    assert res.details.get("unpickler_override_present") is True
    assert res.details.get("fail_mode") == "verdict_not_valid"
    assert res.details.get("unverified_reason") == ["unpickler_override_present"]


def test_pickle_check_no_override_no_fail_mode(tmp_path):
    """PickleCheck: без unpickler.py -> fail_mode None, unverified_reason []."""
    p = _write_clean(tmp_path)
    res = PickleCheck().run(p)
    assert res.details.get("unpickler_override_present") is False
    assert res.details.get("fail_mode") is None
    assert res.details.get("unverified_reason") == []


def test_read_last_audit_verdict_not_valid(tmp_path):
    """read_last_audit: check_done с fail_mode=verdict_not_valid -> summary."""
    log = tmp_path / "audit_log.jsonl"
    events = [
        {"event": "scan_started", "ts": "2026-01-01T00:00:00"},
        {"event": "check_done", "ts": "2026-01-01T00:00:01",
         "path": "clean.pkl", "check": "pickle", "status": "warn",
         "fail_mode": "verdict_not_valid",
         "unverified_reason": ["unpickler_override_present"]},
        {"event": "scan_finished", "ts": "2026-01-01T00:00:02"},
    ]
    log.write_text("\n".join(json.dumps(e) for e in events) + "\n")
    audit = read_last_audit(log)
    assert audit is not None
    assert audit["summary"]["fail_mode"] == {"clean.pkl": "verdict_not_valid"}
    assert audit["summary"]["unverified_reason"] == ["unpickler_override_present"]


def test_cmd_audit_override_return_1(tmp_path):
    """cmd_audit: unpickler.py рядом с clean.pkl в эталоне -> код 1."""
    cfg = _make_config(tmp_path)
    cfg.min_size = 0
    p = _write_clean(cfg.models_dir)
    _add_unpickler(cfg.models_dir)
    key = b"k" * 32
    save_hashes_signed(
        {"clean.pkl": {"hash": _hash_of(p), "size": p.stat().st_size}},
        cfg.etalon_path, key,
    )
    logger = logging.getLogger("test_verdict_not_valid")
    code = cmd_audit(cfg, logger, key, check_names=["hash", "pickle"])
    assert code == 1


def test_cmd_audit_no_override_return_0(tmp_path):
    """cmd_audit: без unpickler.py, clean.pkl в эталоне -> код 0."""
    cfg = _make_config(tmp_path)
    cfg.min_size = 0
    p = _write_clean(cfg.models_dir)
    key = b"k" * 32
    save_hashes_signed(
        {"clean.pkl": {"hash": _hash_of(p), "size": p.stat().st_size}},
        cfg.etalon_path, key,
    )
    logger = logging.getLogger("test_verdict_not_valid")
    code = cmd_audit(cfg, logger, key, check_names=["hash", "pickle"])
    assert code == 0


def test_list_verdict_not_valid_label(tmp_path, capsys):
    """_print_list_table: pickle_fail_mode=verdict_not_valid -> метка [??]."""
    models = [
        {
            "name": "clean.pkl", "path": "clean.pkl", "size": 4,
            "size_human": "4 B", "present": True,
            "last_audit": "2026-01-01T00:00:00", "file_duration_ms": 1,
            "checks": {"pickle": "warn"}, "in_etalon": True,
            "pickle_fail_reason": None,
            "pickle_fail_mode": "verdict_not_valid",
        },
    ]
    summary = {
        "total": 1, "present": 1, "absent": 0,
        "in_etalon": 1, "not_in_etalon": 0,
    }
    _print_list_table(tmp_path, models, summary)
    out = capsys.readouterr().out
    assert "[??]" in out, out
    assert "verdict_not_valid" in out, out