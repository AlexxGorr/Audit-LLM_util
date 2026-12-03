"""Тесты shell-флага --disasm (inspect)."""
import logging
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


def _write_pkl(tmp_path: Path) -> Path:
    p = tmp_path / "x.pkl"
    p.write_bytes(RB)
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


def test_shell_disasm_prints_opcodes(tmp_path: Path, capsys) -> None:
    p = _write_pkl(tmp_path)
    shell = _make_shell(tmp_path)
    shell._cmd_inspect([str(p), "--disasm"])
    out = capsys.readouterr().out
    assert "STACK_GLOBAL" in out
    assert "REDUCE" in out
    assert "BUILD" in out


def test_shell_disasm_json_conflict(tmp_path: Path, capsys) -> None:
    p = _write_pkl(tmp_path)
    shell = _make_shell(tmp_path)
    shell._cmd_inspect([str(p), "--disasm", "--json"])
    out = capsys.readouterr().out
    assert "--disasm и --json" in out


def test_shell_findings_disasm_conflict(tmp_path: Path, capsys) -> None:
    p = _write_pkl(tmp_path)
    shell = _make_shell(tmp_path)
    shell._cmd_inspect([str(p), "--findings", "--disasm"])
    out = capsys.readouterr().out
    assert "--findings и --disasm" in out