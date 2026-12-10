import io
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from auditllm import shell as shell_mod
from auditllm import core as core_mod


def _make_shell(monkeypatch, audit_code=1, audit_file_code=1):
    """AuditShell без prompt_toolkit и реального Config."""
    calls = {"audit": 0, "audit_file": 0}

    def fake_audit(*a, **kw):
        calls["audit"] += 1
        return audit_code

    def fake_audit_file(*a, **kw):
        calls["audit_file"] += 1
        return audit_file_code

    # cmd_audit — импортирован в shell как модульная ссылка
    monkeypatch.setattr(shell_mod, "cmd_audit", fake_audit)
    # cmd_audit_file — импортируется локально внутри метода из core
    monkeypatch.setattr(core_mod, "cmd_audit_file", fake_audit_file)

    sh = shell_mod.AuditShell.__new__(shell_mod.AuditShell)
    sh.config = None
    sh.logger = None
    sh.key = None
    sh._use_tty = False
    return sh, calls


def test_plain_audit_nonzero_no_update_message(monkeypatch):
    sh, calls = _make_shell(monkeypatch, audit_code=1)
    buf = io.StringIO()
    with redirect_stdout(buf):
        sh._cmd_audit(["--all"])
    out = buf.getvalue()
    assert "audit завершился с кодом 1" in out
    assert "--update-etalon" not in out
    assert "--new-only" not in out
    assert "--allow-partial-update" not in out
    assert calls["audit"] == 1, "cmd_audit должен вызываться ровно один раз"


def test_plain_audit_success_calls_once(monkeypatch):
    """Регресс на двойной вызов cmd_audit при code == 0."""
    sh, calls = _make_shell(monkeypatch, audit_code=0)
    buf = io.StringIO()
    with redirect_stdout(buf):
        sh._cmd_audit([])
    assert calls["audit"] == 1, f"cmd_audit вызван {calls['audit']} раз, ожидался 1"


def test_new_only_nonzero_no_update_message(monkeypatch):
    sh, calls = _make_shell(monkeypatch, audit_code=1)
    buf = io.StringIO()
    with redirect_stdout(buf):
        sh._cmd_audit(["--new-only"])
    out = buf.getvalue()
    assert "audit завершился с кодом 1" in out
    assert "--update-etalon" not in out
    assert calls["audit"] == 1


def test_update_etalon_new_only_still_warns(monkeypatch):
    """Существующая защита --update-etalon + --new-only сохранена."""
    sh, calls = _make_shell(monkeypatch, audit_code=1)
    buf = io.StringIO()
    with redirect_stdout(buf):
        sh._cmd_audit(["--update-etalon", "--new-only"])
    out = buf.getvalue()
    assert "--allow-partial-update" in out
    assert "завершился с кодом" not in out
    assert calls["audit"] == 0


def test_audit_file_nonzero_no_update_message(monkeypatch, tmp_path):
    sh, calls = _make_shell(monkeypatch, audit_file_code=1)
    p = tmp_path / "model.pkl"
    p.write_bytes(b"")
    buf = io.StringIO()
    with redirect_stdout(buf):
        sh._cmd_audit([str(p)])
    out = buf.getvalue()
    assert "audit завершился с кодом 1" in out
    assert "--update-etalon" not in out
    assert calls["audit_file"] == 1