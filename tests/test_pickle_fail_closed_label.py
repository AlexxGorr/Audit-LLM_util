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


def test_promote_skipped_fail_shows_fail_reason(tmp_path, capsys):
    """P0-hotfix-label: promote пропускает fail_closed -> показывает (fail_closed)."""
    import logging
    from auditllm.config import Config
    from auditllm.core import cmd_promote
    from auditllm.integrity import save_hashes_signed
    from auditllm.state import save_state
    models = tmp_path / "models"; data = tmp_path / "data"
    models.mkdir(); data.mkdir()
    (models / "a.ckpt").write_bytes(b"x" * 10)
    cfg = Config(models_dir=models, data_dir=data,
                 quarantine_dir=tmp_path / "quarantine",
                 etalon_path=data / "model_hashes.json",
                 state_path=data / "models_state.json",
                 log_path=data / "audit_log.jsonl")
    key = b"k" * 32
    save_hashes_signed({}, cfg.etalon_path, key)
    save_state({
        "a.ckpt": {
            "size": 10, "last_audit": "2026-01-01T00:00:00", "file_duration_ms": 1,
            "checks": {
                "hash": {"status": "pass", "message": "ok", "duration_ms": 1,
                         "details": {"hash": "h", "size": 10}},
                "magic": {"status": "pass", "message": "ZIP", "duration_ms": 0,
                          "details": {}},
                "pickle": {"status": "fail", "message": "truncated", "duration_ms": 1,
                           "details": {"fail_reason": "fail_closed"}},
            },
        },
    }, cfg.state_path)
    rc = cmd_promote(cfg, logging.getLogger("t"), key)
    assert rc == 0
    out = capsys.readouterr().out
    assert "a.ckpt (fail_closed)" in out, out


def test_promote_all_skipped_fail_message(tmp_path, capsys):
    """P0-hotfix-label: promote всё пропущено по fail -> «Все файлы пропущены (fail)»."""
    import logging
    from auditllm.config import Config
    from auditllm.core import cmd_promote
    from auditllm.integrity import save_hashes_signed
    from auditllm.state import save_state
    models = tmp_path / "models"; data = tmp_path / "data"
    models.mkdir(); data.mkdir()
    (models / "a.ckpt").write_bytes(b"x" * 10)
    cfg = Config(models_dir=models, data_dir=data,
                 quarantine_dir=tmp_path / "quarantine",
                 etalon_path=data / "model_hashes.json",
                 state_path=data / "models_state.json",
                 log_path=data / "audit_log.jsonl")
    key = b"k" * 32
    save_hashes_signed({}, cfg.etalon_path, key)
    save_state({
        "a.ckpt": {
            "size": 10, "last_audit": "2026-01-01T00:00:00", "file_duration_ms": 1,
            "checks": {
                "hash": {"status": "pass", "message": "ok", "duration_ms": 1,
                         "details": {"hash": "h", "size": 10}},
                "magic": {"status": "pass", "message": "ZIP", "duration_ms": 0,
                          "details": {}},
                "pickle": {"status": "fail", "message": "truncated", "duration_ms": 1,
                           "details": {"fail_reason": "fail_closed"}},
            },
        },
    }, cfg.state_path)
    rc = cmd_promote(cfg, logging.getLogger("t"), key)
    assert rc == 0
    out = capsys.readouterr().out
    assert "Все файлы пропущены (fail)" in out, out
    assert "Нечего добавлять в эталон" not in out, out


def test_progress_finish_check_fail_closed_marker():
    """P0-hotfix-label: finish_check(fail, fail_closed) -> маркер [~] (не [✗])."""
    import io
    from contextlib import redirect_stdout
    from auditllm.progress import ProgressReporter
    p = ProgressReporter(enabled=True, use_tty=False)
    p.start([("f.pkl", 10)])
    p.start_file(0)
    p.start_check("pickle")
    buf = io.StringIO()
    with redirect_stdout(buf):
        p.finish_check(status="fail", fail_reason="fail_closed")
    out = buf.getvalue()
    assert "[~]" in out, out
    assert "[✗]" not in out, out


def test_progress_finish_check_critical_marker():
    """P0-hotfix-label: finish_check(fail, critical/None) -> маркер [✗]."""
    import io
    from contextlib import redirect_stdout
    from auditllm.progress import ProgressReporter
    p = ProgressReporter(enabled=True, use_tty=False)
    p.start([("f.pkl", 10)])
    p.start_file(0)
    p.start_check("pickle")
    buf = io.StringIO()
    with redirect_stdout(buf):
        p.finish_check(status="fail", fail_reason="critical")
    out = buf.getvalue()
    assert "[✗]" in out, out


def test_verdict_suggestion_fail_closed(tmp_path):
    """P0-hotfix-label: suggestion fail_closed — без «RCE»."""
    import zipfile
    from auditllm.checks.pickle_check import PickleCheck
    z = tmp_path / "t.pth"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("archive/data.pkl", b"\x80\x02N.")
        zf.writestr("archive/data/0", b"x" * (50 * 1024 * 1024 + 1))
    r = PickleCheck().run(z, context={"pickle_policy": "balanced"})
    assert r.status == "fail"
    assert r.details.get("fail_reason") == "fail_closed"
    assert "RCE" not in (r.suggestion or ""), r.suggestion
    assert "fail-closed" in (r.suggestion or ""), r.suggestion


def test_verdict_suggestion_critical_keeps_rce(tmp_path):
    """P0-hotfix-label: suggestion critical — с «RCE»."""
    import zipfile
    from auditllm.checks.pickle_check import PickleCheck
    z = tmp_path / "c.pth"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("archive/data.pkl", b"\x80\x04cos\nsystem\n(S'echo hi'\ntR.")
    r = PickleCheck().run(z, context={"pickle_policy": "balanced"})
    assert r.status == "fail"
    assert r.details.get("fail_reason") == "critical"
    assert "RCE" in (r.suggestion or ""), r.suggestion


def test_print_report_fail_closed_note(tmp_path, capsys):
    """P0-hotfix-label: print_report поясняет fail-closed под таблицей."""
    from auditllm.core import print_report
    from auditllm.checks.base import CheckResult
    results = {
        "a.ckpt": {
            "pickle": CheckResult(
                status="fail",
                message="Pickle safety issues: 0 critical, 1 major, 0 minor",
                severity="major",
                suggestion="⚠️ fail-closed: ... — не critical.",
                details={"fail_reason": "fail_closed", "dangerous": [], "warnings": []},
            ),
        },
    }
    diff = {"unchanged": [], "modified": [], "added": ["a.ckpt"], "removed": []}
    print_report(diff, results)
    out = capsys.readouterr().out
    assert "fail-closed" in out, out
    assert "не critical" in out, out


def test_progress_fail_cl_clipped():
    """P0-hotfix-label: finish_check(fail, fail_closed) -> «fail_cl» в колонке."""
    import io
    from contextlib import redirect_stdout
    from auditllm.progress import ProgressReporter
    p = ProgressReporter(enabled=True, use_tty=False)
    p.start([("f.pkl", 10)])
    p.start_file(0)
    p.start_check("pickle")
    buf = io.StringIO()
    with redirect_stdout(buf):
        p.finish_check(status="fail", fail_reason="fail_closed")
    out = buf.getvalue()
    assert "fail_cl" in out, out
    assert "[~]" in out, out


def test_list_legend_no_rich_error(tmp_path, capsys):
    """P0-hotfix-label: легенда list не ломает rich (markup=False)."""
    from auditllm.core import _print_list_table
    models = [
        {
            "name": "a.ckpt", "path": "a.ckpt", "size": 10, "size_human": "10 B",
            "present": True, "last_audit": "2026-01-01T00:00:00",
            "file_duration_ms": 1, "checks": {"pickle": "fail"},
            "in_etalon": False, "pickle_fail_reason": "fail_closed",
        },
    ]
    summary = {
        "total": 1, "present": 1, "absent": 0,
        "in_etalon": 0, "not_in_etalon": 1,
    }
    _print_list_table(tmp_path, models, summary)
    out = capsys.readouterr().out
    assert "Статусы pickle" in out, out
    assert "[" in out, out


def test_inbox_sort_in_etalon_first(tmp_path, capsys):
    """P0-hotfix-label: inbox — в эталоне сверху, затем registry_status, path."""
    import logging, json
    from auditllm.config import Config
    from auditllm.core import cmd_inbox
    from auditllm.integrity import save_hashes_signed
    from auditllm.state import save_state
    models = tmp_path / "models"; data = tmp_path / "data"
    models.mkdir(); data.mkdir()
    # >= 1 MB, чтобы пройти min_size (default 1 MB)
    (models / "a_new.pkl").write_bytes(b"x" * (1024 * 1024))
    (models / "b_ver.pkl").write_bytes(b"x" * (1024 * 1024))
    (models / "c_et.pkl").write_bytes(b"x" * (1024 * 1024))
    cfg = Config(models_dir=models, data_dir=data,
                 quarantine_dir=tmp_path / "quarantine",
                 etalon_path=data / "model_hashes.json",
                 state_path=data / "models_state.json",
                 log_path=data / "audit_log.jsonl")
    key = b"k" * 32
    save_hashes_signed(
        {"c_et.pkl": {"hash": "h", "size": 1024 * 1024}},
        cfg.etalon_path, key,
    )
    save_state({
        "b_ver.pkl": {"size": 1024 * 1024, "last_audit": "2026-01-01T00:00:00",
                      "file_duration_ms": 1, "checks": {}},
    }, cfg.state_path)
    rc = cmd_inbox(cfg, logging.getLogger("t"), key, as_json=True)
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    names = [m["name"] for m in out["models"]]
    assert names[0] == "c_et.pkl", names
    assert names.index("b_ver.pkl") < names.index("a_new.pkl"), names


def test_audit_file_per_check_pickle_fail_cl(tmp_path, capsys):
    """P0-hotfix-label: audit <file> показывает per-check pickle [~] fail_cl."""
    import logging
    from auditllm.config import Config
    from auditllm.core import cmd_audit_file
    from auditllm.integrity import save_hashes_signed
    models = tmp_path / "models"; data = tmp_path / "data"
    models.mkdir(); data.mkdir()
    # ZIP с data.pkl + data/0 > 50MB -> truncated -> fail_closed
    import zipfile
    z = models / "a.pth"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("archive/data.pkl", b"\x80\x02N.")
        zf.writestr("archive/data/0", b"x" * (50 * 1024 * 1024 + 1))
    cfg = Config(models_dir=models, data_dir=data,
                 quarantine_dir=tmp_path / "quarantine",
                 etalon_path=data / "model_hashes.json",
                 state_path=data / "models_state.json",
                 log_path=data / "audit_log.jsonl")
    key = b"k" * 32
    save_hashes_signed({}, cfg.etalon_path, key)
    from auditllm.progress import ProgressReporter
    progress = ProgressReporter(enabled=True, use_tty=False)
    rc = cmd_audit_file(cfg, logging.getLogger("t"), key, z, progress=progress)
    out = capsys.readouterr().out
    assert "[~]" in out, out
    assert "fail_cl" in out, out


def test_audit_fail_closed_note_mentions_promote(tmp_path, capsys):
    """P0-hotfix-label: print_report note — fail-closed = fail, promote откажет."""
    from auditllm.core import print_report
    from auditllm.checks.base import CheckResult
    results = {
        "a.ckpt": {
            "pickle": CheckResult(
                status="fail",
                message="Pickle safety issues: 0 critical, 1 major, 0 minor",
                severity="major",
                suggestion="⚠️ fail-closed: ... — не critical, но fail: promote откажет без --force.",
                details={"fail_reason": "fail_closed", "dangerous": [], "warnings": []},
            ),
        },
    }
    diff = {"unchanged": [], "modified": [], "added": ["a.ckpt"], "removed": []}
    print_report(diff, results)
    out = capsys.readouterr().out
    assert "promote откажет" in out, out
    assert "не critical" in out, out