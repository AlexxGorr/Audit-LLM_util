"""Тесты shell-флага --container (inspect)."""
import io
import logging
import zipfile
from pathlib import Path

from auditllm.config import Config
from auditllm.shell import AuditShell


RB = (
    b"\x80\x04"
    b"\x8c\x0bcollections\x8c\x0bOrderedDict"
    b"\x93"
    b"\x8c\x01x"
    b"\x85"
    b"R"
    b"b"
    b"."
)


def _write_nested_zip(tmp_path: Path) -> Path:
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w") as zf:
        zf.writestr("data.pkl", RB)
    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w") as zf:
        zf.writestr("inner.zip", inner_buf.getvalue())
        zf.writestr("note.txt", b"hello")
    return outer


def _make_shell(tmp_path: Path) -> AuditShell:
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    config = Config(
        models_dir=tmp_path,
        data_dir=data_dir,
        quarantine_dir=data_dir / "quarantine",
        etalon_path=data_dir / "model_hashes.json",
        log_path=data_dir / "audit_log.jsonl",
        state_path=data_dir / "models_state.json",
    )
    logger = logging.getLogger("test")
    return AuditShell(config, logger, key=b"0" * 32)


def test_shell_container_prints_tree(tmp_path: Path, capsys) -> None:
    p = _write_nested_zip(tmp_path)
    shell = _make_shell(tmp_path)
    shell._cmd_inspect([str(p), "--container"])
    out = capsys.readouterr().out
    assert "outer.zip" in out
    assert "inner.zip" in out
    assert "data.pkl" in out


def test_shell_container_json_conflict(tmp_path: Path, capsys) -> None:
    p = _write_nested_zip(tmp_path)
    shell = _make_shell(tmp_path)
    shell._cmd_inspect([str(p), "--container", "--json"])
    out = capsys.readouterr().out
    assert "--container и --json" in out


def test_shell_container_disasm_conflict(tmp_path: Path, capsys) -> None:
    p = _write_nested_zip(tmp_path)
    shell = _make_shell(tmp_path)
    shell._cmd_inspect([str(p), "--container", "--disasm"])
    out = capsys.readouterr().out
    assert "--disasm и --container" in out