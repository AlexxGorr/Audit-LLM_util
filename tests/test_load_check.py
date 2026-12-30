"""P1: load-check — каркас (subprocess + timeout)."""
from __future__ import annotations

from pathlib import Path

from auditllm.load_check import detect_consumer, run_load_check


def test_detect_consumer():
    assert detect_consumer(Path("x.pth")) == "torch"
    assert detect_consumer(Path("x.pkl")) == "pickle"
    assert detect_consumer(Path("x.joblib")) == "joblib"
    assert detect_consumer(Path("x.dill")) == "dill"


def test_run_load_check_clean_pkl(tmp_path):
    import pickle
    p = tmp_path / "clean.pkl"
    p.write_bytes(pickle.dumps({"a": 1}))
    res = run_load_check(p, timeout=30)
    assert res["exit_code"] == 1  # strace нет -> «не проверено»
    assert res["reason"] == "strace_not_implemented"


def test_run_load_check_timeout(tmp_path, monkeypatch):
    p = tmp_path / "slow.pkl"
    p.write_bytes(b"\x80\x04N.")
    import subprocess
    orig = subprocess.run
    def fake(*a, **kw):
        raise subprocess.TimeoutExpired(cmd="x", timeout=1)
    monkeypatch.setattr(subprocess, "run", fake)
    res = run_load_check(p, timeout=1)
    assert res["exit_code"] == 1
    assert res["reason"] == "timeout"
    assert res["timed_out"] is True


def test_run_load_check_exception(tmp_path):
    p = tmp_path / "bad.pkl"
    p.write_bytes(b"\x80\x04\xff.")  # невалидный pickle
    res = run_load_check(p, timeout=30)
    assert res["exit_code"] == 1
    assert res["reason"] == "exception"


def test_run_load_check_unknown_consumer(tmp_path):
    p = tmp_path / "x.bin"
    res = run_load_check(p, consumer="nope")
    assert res["exit_code"] == 1
    assert res["reason"] == "unknown_consumer"