"""Тесты --findings в CLI (Шаг: отладка inspect)."""
from pathlib import Path

import pytest
from typer.testing import CliRunner

from auditllm.cli import app

FIX = Path(__file__).parent / "fixtures" / "pickle"
runner = CliRunner()


def test_findings_flag_in_help() -> None:
    result = runner.invoke(app, ["inspect", "--help"])
    assert result.exit_code == 0
    assert "--findings" in result.stdout


def test_findings_and_json_mutually_exclusive() -> None:
    result = runner.invoke(
        app,
        ["inspect", str(FIX / "os_system_v4.pkl"), "--findings", "--json"],
    )
    assert result.exit_code == 1
    combined = (result.stdout or "") + (result.stderr or "")
    assert "взаимоисключающие" in combined


def test_findings_shows_critical() -> None:
    result = runner.invoke(
        app,
        ["inspect", str(FIX / "os_system_v4.pkl"), "--findings"],
    )
    assert result.exit_code == 0
    assert "critical" in result.stdout
    assert "hard_block" in result.stdout
    assert "reduce_chain" in result.stdout


def test_findings_clean_file() -> None:
    result = runner.invoke(
        app,
        ["inspect", str(FIX / "clean_v4.pkl"), "--findings"],
    )
    assert result.exit_code == 0
    # clean_v4: warn, но без findings → "не обнаружены"
    assert "Findings не обнаружены" in result.stdout


def test_findings_skip_gguf(tmp_path: Path) -> None:
    # .gguf → pickle skip → нет findings
    p = tmp_path / "fake.gguf"
    p.write_bytes(b"GGUF" + b"\x00" * 64)
    result = runner.invoke(app, ["inspect", str(p), "--findings"])
    assert result.exit_code == 0
    assert "Findings не обнаружены" in result.stdout