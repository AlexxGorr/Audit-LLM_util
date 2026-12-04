"""Регресс: HeaderCheck.run должен принимать cancel_check (контракт Check)."""
import json
import logging
import struct
from pathlib import Path

from auditllm.checks.header_check import HeaderCheck
from auditllm.config import Config
from auditllm.core import cmd_audit_file


def _write_safetensors(path: Path) -> None:
    js = json.dumps({
        "__metadata__": {},
        "t": {"dtype": "F16", "shape": [1], "data_offsets": [0, 2]},
    }).encode()
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(js)))
        f.write(js)


def test_header_run_accepts_cancel_check(tmp_path: Path) -> None:
    p = tmp_path / "m.safetensors"
    _write_safetensors(p)
    r = HeaderCheck().run(p, cancel_check=lambda: False)
    assert r.status == "pass"


def test_header_run_cancel_true_ignored(tmp_path: Path) -> None:
    p = tmp_path / "m.safetensors"
    _write_safetensors(p)
    r = HeaderCheck().run(p, cancel_check=lambda: True)
    assert r.status == "pass"


def test_audit_file_safetensors_header_not_crash(tmp_path: Path, monkeypatch) -> None:
    """cmd_audit_file прокидывает cancel_check во все чеки — header не должен падать."""
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    models = tmp_path / "models"
    models.mkdir()
    cfg = Config(
        models_dir=models,
        data_dir=data_dir,
        quarantine_dir=data_dir / "quarantine",
        etalon_path=data_dir / "model_hashes.json",
        log_path=data_dir / "audit_log.jsonl",
        state_path=data_dir / "models_state.json",
    )
    target = models / "m.safetensors"
    _write_safetensors(target)

    key = b"0" * 32
    from auditllm.integrity import save_hashes_signed
    save_hashes_signed({}, cfg.etalon_path, key)

    logger = logging.getLogger("test")
    code = cmd_audit_file(
        cfg, logger, key, target,
        no_quarantine=True,
        check_names=["hash", "header", "magic"],
    )
    assert code in (0, 1, 2)

    from auditllm.state import load_state
    state = load_state(cfg.state_path)
    entry = state.get("m.safetensors")
    assert entry is not None
    header = entry["checks"].get("header", {})
    assert header.get("status") != "fail", header.get("message")
    assert "unexpected keyword argument" not in header.get("message", "")