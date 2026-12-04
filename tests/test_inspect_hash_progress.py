"""Тесты прогресс-бара в inspect --show hash (CLI + shell)."""
import logging
from pathlib import Path

from typer.testing import CliRunner

from auditllm.cli import app
from auditllm.config import Config
from auditllm.shell import AuditShell


def _write_bin(tmp_path: Path, size: int = 1024 * 1024) -> Path:
    p = tmp_path / "big.bin"
    p.write_bytes(b"\x00" * size)
    return p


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


def test_cli_show_hash_no_progress_exit_zero(tmp_path: Path) -> None:
    p = _write_bin(tmp_path)
    runner = CliRunner()
    r = runner.invoke(app, ["inspect", str(p), "--show", "hash", "--no-progress"])
    assert r.exit_code == 0, r.output
    assert r.exception is None


def test_cli_show_hash_default_exit_zero(tmp_path: Path) -> None:
    p = _write_bin(tmp_path)
    runner = CliRunner()
    r = runner.invoke(app, ["inspect", str(p), "--show", "hash"])
    assert r.exit_code == 0, r.output
    assert r.exception is None


def test_cli_show_hash_json_exit_zero(tmp_path: Path) -> None:
    p = _write_bin(tmp_path)
    runner = CliRunner()
    r = runner.invoke(app, ["inspect", str(p), "--show", "hash", "--json"])
    assert r.exit_code == 0, r.output
    assert r.exception is None
    assert '"hash"' in r.output


def test_shell_show_hash_no_progress(tmp_path: Path, capsys) -> None:
    p = _write_bin(tmp_path)
    shell = _make_shell(tmp_path)
    shell._cmd_inspect([str(p), "--show", "hash", "--no-progress"])
    out = capsys.readouterr().out
    assert "hash" in out
    assert "No such option" not in out


def test_shell_show_hash_default(tmp_path: Path, capsys) -> None:
    p = _write_bin(tmp_path)
    shell = _make_shell(tmp_path)
    shell._cmd_inspect([str(p), "--show", "hash"])
    out = capsys.readouterr().out
    assert "hash" in out


def test_shell_help_text_has_no_progress() -> None:
    from auditllm.shell import HELP_TEXT
    assert "--no-progress" in HELP_TEXT