"""P0-hotfix-label: [!] (critical) vs [!~] (fail-closed) в list/report/--findings."""
from __future__ import annotations

from pathlib import Path

from auditllm.core import _status_short


def test_status_short_fail_critical():
    assert _status_short("fail", "critical") == "!"


def test_status_short_fail_closed():
    assert _status_short("fail", "fail_closed") == "!~"


def test_status_short_fail_no_reason_defaults_critical():
    # старый state (без fail_reason) — [!] как раньше
    assert _status_short("fail", None) == "!"


def test_status_short_pass_warn_skip():
    assert _status_short("pass") == "OK"
    assert _status_short("warn") == "?"
    assert _status_short("skip") == "--"