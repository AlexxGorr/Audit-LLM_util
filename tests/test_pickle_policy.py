"""Тесты --pickle-policy в inspect (CLI + shell)."""
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from auditllm.cli import app

FIX = Path(__file__).parent / "fixtures" / "pickle"
runner = CliRunner()


# ── CLI ────────────────────────────────────────────────────────
@pytest.mark.parametrize("policy", ["strict", "balanced", "permissive"])
def test_cli_policy_accepted(policy: str) -> None:
    result = runner.invoke(
        app,
        ["inspect", str(FIX / "os_system_v4.pkl"), "--pickle-policy", policy],
    )
    assert result.exit_code == 0, result.stdout


def test_cli_policy_invalid() -> None:
    result = runner.invoke(
        app,
        ["inspect", str(FIX / "os_system_v4.pkl"), "--pickle-policy", "paranoid"],
    )
    assert result.exit_code == 1
    combined = (result.stdout or "") + (result.stderr or "")
    assert "недопустимое значение" in combined


def test_cli_policy_in_help() -> None:
    result = runner.invoke(app, ["inspect", "--help"])
    assert "--pickle-policy" in result.stdout


def test_cli_policy_affects_dynamic_global() -> None:
    """balanced → fail (critical), permissive → warn (dynamic_global в warnings)."""
    r_bal = runner.invoke(
        app,
        ["inspect", str(FIX / "dynamic_global.pkl"), "--pickle-policy", "balanced", "--json"],
    )
    assert r_bal.exit_code == 0
    data_bal = json.loads(r_bal.stdout)
    p_bal = data_bal["files"][0]["checks"]["pickle"]
    assert p_bal["status"] == "fail"
    assert p_bal["details"]["policy"] == "balanced"

    r_perm = runner.invoke(
        app,
        ["inspect", str(FIX / "dynamic_global.pkl"), "--pickle-policy", "permissive", "--json"],
    )
    assert r_perm.exit_code == 0
    data_perm = json.loads(r_perm.stdout)
    p_perm = data_perm["files"][0]["checks"]["pickle"]
    assert p_perm["status"] == "warn"
    assert p_perm["details"]["policy"] == "permissive"
    dangerous_types = {
        d.get("type") or d.get("category")
        for d in p_perm["details"].get("dangerous", [])
    }
    assert "dynamic_global" not in dangerous_types


def test_cli_policy_default_is_balanced() -> None:
    """Без флага — balanced."""
    result = runner.invoke(
        app,
        ["inspect", str(FIX / "clean_v4.pkl"), "--json"],
    )
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    p = data["files"][0]["checks"]["pickle"]
    assert p["details"]["policy"] == "balanced"


# ── shell ──────────────────────────────────────────────────────
def test_shell_policy_accepted() -> None:
    result = runner.invoke(
        app, ["shell"],
        input=f"inspect {FIX / 'os_system_v4.pkl'} --pickle-policy permissive\nexit\n",
    )
    assert result.exit_code == 0


def test_shell_policy_invalid() -> None:
    result = runner.invoke(
        app, ["shell"],
        input=f"inspect {FIX / 'os_system_v4.pkl'} --pickle-policy paranoid\nexit\n",
    )
    assert result.exit_code == 0  # shell не падает, печатает ошибку
    combined = (result.stdout or "") + (result.stderr or "")
    assert "недопустимое значение" in combined


def test_shell_help_contains_policy() -> None:
    from auditllm.shell import HELP_TEXT
    assert "--pickle-policy" in HELP_TEXT