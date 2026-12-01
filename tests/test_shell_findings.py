"""Тесты --findings в shell (REPL)."""
from pathlib import Path

import pytest
from typer.testing import CliRunner

from auditllm.cli import app
from auditllm.shell import HELP_TEXT

FIX = Path(__file__).parent / "fixtures" / "pickle"
runner = CliRunner()


def test_help_text_contains_findings() -> None:
    assert "--findings" in HELP_TEXT


def test_shell_findings_critical() -> None:
    result = runner.invoke(
        app, ["shell"],
        input=f"inspect {FIX / 'os_system_v4.pkl'} --findings\nexit\n",
    )
    assert result.exit_code == 0
    out = result.stdout
    assert "critical" in out
    assert "hard_block" in out
    assert "reduce_chain" in out


def test_shell_findings_clean() -> None:
    result = runner.invoke(
        app, ["shell"],
        input=f"inspect {FIX / 'clean_v4.pkl'} --findings\nexit\n",
    )
    assert result.exit_code == 0
    assert "Findings не обнаружены" in result.stdout


def test_shell_findings_json_mutually_exclusive() -> None:
    result = runner.invoke(
        app, ["shell"],
        input=f"inspect {FIX / 'os_system_v4.pkl'} --findings --json\nexit\n",
    )
    assert result.exit_code == 0  # shell не падает, просто печатает ошибку
    out = (result.stdout or "") + (result.stderr or "")
    assert "взаимоисключающие" in out