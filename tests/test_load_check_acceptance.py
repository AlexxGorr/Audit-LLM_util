"""P1: load-check — приёмка (strace + allowlist + sys.modules diff)."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from auditllm.load_check import parse_strace, run_load_check

FX = Path(__file__).parent / "fixtures" / "pickle"
pytestmark = pytest.mark.skipif(
    shutil.which("strace") is None, reason="strace not installed"
)


def test_acceptance_main_class_clean_state():
    """main_class_clean_state.pkl -> execve("/usr/bin/id") -> код 2."""
    res = run_load_check(FX / "main_class_clean_state.pkl")
    assert res["exit_code"] == 2, res
    assert res["reason"] == "execve_outside_cwd", res


def test_acceptance_jsonpickle_chain():
    """jsonpickle_chain.pkl -> execve("/usr/bin/id") -> код 2."""
    res = run_load_check(FX / "jsonpickle_chain.pkl")
    assert res["exit_code"] == 2, res
    assert res["reason"] == "execve_outside_cwd", res


def test_acceptance_legit_pth():
    """legit.pth (pickle-поток, 0x80) -> код 0."""
    res = run_load_check(FX / "legit.pth")
    assert res["exit_code"] == 0, res
    assert res["reason"] == "clean", res


def test_parse_strace_execve_first_ignored():
    """Первый execve (python) — игнор; второй — выход."""
    text = (
        '1  execve("/venv/bin/python", ["python", "-c", "..."], ...) = 0\n'
        '2  execve("/usr/bin/id", ["id"], ...) = 0\n'
    )
    parsed = parse_strace(text, Path("/tmp/x.pkl"))
    assert parsed["execve_outside_cwd"] == ["/usr/bin/id"]


def test_parse_strace_openat_allowlist_and_cwd():
    """openat: allowlist/cwd/файл-аргумент — не выход; иначе — выход."""
    p = Path("/tmp/x.pkl")
    text = (
        '1  openat(AT_FDCWD, "/usr/lib/python3.14/pickle.py", O_RDONLY) = 3\n'
        '1  openat(AT_FDCWD, "/tmp/x.pkl", O_RDONLY) = 3\n'
        '1  openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3\n'
    )
    parsed = parse_strace(text, p)
    assert "/etc/passwd" in parsed["openat_outside_cwd"]
    assert "/tmp/x.pkl" not in parsed["openat_outside_cwd"]
    assert "/usr/lib/python3.14/pickle.py" not in parsed["openat_outside_cwd"]


def test_parse_strace_connect_af_inet_vs_unix():
    """AF_INET — выход; AF_UNIX — нет."""
    text = (
        '1  connect(4, {sa_family=AF_UNIX, sun_path="/run/systemd/userdb/x"}, 47) = 0\n'
        '2  connect(5, {sa_family=AF_INET, sin_port=htons(80)}, 16) = 0\n'
    )
    parsed = parse_strace(text, Path("/tmp/x.pkl"))
    assert parsed["network_socket"] == ["AF_INET"]