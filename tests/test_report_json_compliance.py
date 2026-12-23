"""P0-5: report --json — scanner_version, fail_mode, unverified_reason."""
from __future__ import annotations

import json
import pathlib

from auditllm.core import _print_report_json, _scanner_version
from auditllm.report import read_last_audit


def test_scanner_version():
    """P0-5: _scanner_version() == 0.1.0."""
    assert _scanner_version() == "0.1.0"


def test_print_report_json_summary(capsys):
    """P0-5: _print_report_json — summary.scanner_version + fail_mode + unverified_reason."""
    results = [
        {
            "path": "evil.pkl",
            "checks": {
                "pickle": {
                    "fail_mode": "gadget_found",
                    "unverified_reason": None,
                },
            },
        },
        {
            "path": "trunc.pkl",
            "checks": {
                "pickle": {
                    "fail_mode": "stream_not_exhausted",
                    "unverified_reason": ["truncated_stream"],
                },
            },
        },
    ]
    _print_report_json(results, state={})
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["scanner_version"] == "0.1.0"
    assert data["summary"]["fail_mode"] == {
        "evil.pkl": "gadget_found",
        "trunc.pkl": "stream_not_exhausted",
    }
    assert data["summary"]["unverified_reason"] == ["truncated_stream"]


def test_read_last_audit_summary(tmp_path):
    """P0-5: read_last_audit — fail_reason в check_failures + summary поля."""
    log = tmp_path / "audit_log.jsonl"
    events = [
        {"event": "scan_started", "ts": "2026-01-01T00:00:00"},
        {"event": "check_failed", "ts": "2026-01-01T00:00:01",
         "path": "evil.pkl", "check": "pickle",
         "message": "os.system (system calls)", "fail_reason": "critical"},
        {"event": "check_failed", "ts": "2026-01-01T00:00:02",
         "path": "trunc.pkl", "check": "pickle",
         "message": "stream > N bytes, truncated", "fail_reason": "fail_closed"},
        {"event": "scan_finished", "ts": "2026-01-01T00:00:03"},
    ]
    log.write_text("\n".join(json.dumps(e) for e in events) + "\n")
    audit = read_last_audit(log)
    assert audit is not None
    cf = audit["summary"]["check_failures"]
    assert any(f.get("fail_reason") == "critical" for f in cf)
    assert audit["summary"]["scanner_version"] == "0.1.0"
    assert audit["summary"]["fail_mode"].get("evil.pkl") == "gadget_found"
    assert audit["summary"]["fail_mode"].get("trunc.pkl") == "stream_not_exhausted"
    assert audit["summary"]["unverified_reason"] == ["truncated_stream"]