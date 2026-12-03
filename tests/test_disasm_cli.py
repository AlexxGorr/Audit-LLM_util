"""Тесты CLI-флага --disasm (inspect)."""
from pathlib import Path

import pytest
from typer.testing import CliRunner

from auditllm.cli import app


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


def test_disasm_prints_opcodes(tmp_path: Path) -> None:
    p = _write_pkl(tmp_path)
    runner = CliRunner()
    r = runner.invoke(app, ["inspect", str(p), "--disasm"])
    assert r.exit_code == 0, r.output
    assert "STACK_GLOBAL" in r.output
    assert "REDUCE" in r.output
    assert "BUILD" in r.output


def test_disasm_json_conflict(tmp_path: Path) -> None:
    p = _write_pkl(tmp_path)
    runner = CliRunner()
    r = runner.invoke(app, ["inspect", str(p), "--disasm", "--json"])
    assert r.exit_code == 1
    assert "--disasm и --json" in r.output


def test_disasm_findings_conflict(tmp_path: Path) -> None:
    p = _write_pkl(tmp_path)
    runner = CliRunner()
    r = runner.invoke(app, ["inspect", str(p), "--disasm", "--findings"])
    assert r.exit_code == 1
    assert "--findings и --disasm" in r.output