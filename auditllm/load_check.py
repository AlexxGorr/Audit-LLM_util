"""load-check — верификация невидимых мест (тело __setstate__/__init__/__reduce__,
вложенная загрузка/eval в хосте после вердикта).

Отдельный режим (не checks/), свой контракт:
  exit 0 — загрузилось, след в cwd;
  exit 1 — не воспроизвелось (исключение/таймаут/OOM/strace недоступен);
  exit 2 — вышло за cwd (execve/openat вне cwd, сетевой сокет).

Шаг 1: subprocess + timeout + consumer-таблица. strace/sys.modules — шаг 2.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

# consumer по расширению+magic (уточняется на шаге 2 — по факту)
_TORCH_EXT = {".pt", ".pth", ".bin", ".ckpt"}
_PICKLE_EXT = {".pkl", ".pickle"}
_JOBLIB_EXT = {".joblib"}
_DILL_EXT = {".dill"}

_CONSUMER_CODE = {
    "pickle": (
        "import pickle, sys; "
        "pickle.load(open(sys.argv[1], 'rb'))"
    ),
    "torch": (
        "import torch, sys; "
        "torch.load(sys.argv[1], weights_only=True)"
    ),
    "joblib": (
        "import joblib, sys; "
        "joblib.load(sys.argv[1])"
    ),
    "dill": (
        "import dill, sys; "
        "dill.load(open(sys.argv[1], 'rb'))"
    ),
}


def detect_consumer(path: Path) -> str:
    """consumer по расширению (+ magic — шаг 2)."""
    ext = path.suffix.lower()
    if ext in _TORCH_EXT:
        return "torch"
    if ext in _PICKLE_EXT:
        return "pickle"
    if ext in _JOBLIB_EXT:
        return "joblib"
    if ext in _DILL_EXT:
        return "dill"
    return "pickle"  # дефолт — pickle (уточним)


def run_load_check(
    path: Path,
    consumer: str | None = None,
    timeout: int = 30,
) -> dict:
    """Шаг 1: subprocess + timeout. strace/sys.modules — шаг 2 (None)."""
    consumer = consumer or detect_consumer(path)
    code = _CONSUMER_CODE.get(consumer)
    result: dict = {
        "path": str(path),
        "consumer": consumer,
        "exit_code": 1,
        "reason": None,
        "returncode": None,
        "stdout": "",
        "stderr": "",
        "timed_out": False,
        "strace": None,          # шаг 2
        "sys_modules_diff": None,  # шаг 2
    }
    if code is None:
        result["reason"] = "unknown_consumer"
        return result
    if not path.is_file():
        result["reason"] = "file_not_found"
        return result
    try:
        proc = subprocess.run(
            [sys.executable, "-c", code, str(path)],
            capture_output=True, text=True, timeout=timeout,
            cwd=str(path.parent),
        )
    except subprocess.TimeoutExpired:
        result["timed_out"] = True
        result["reason"] = "timeout"
        return result
    except OSError as e:
        result["reason"] = f"os_error: {e}"
        return result
    result["returncode"] = proc.returncode
    result["stdout"] = proc.stdout[-4000:]
    result["stderr"] = proc.stderr[-4000:]
    if proc.returncode == 0:
        # загрузилось; strace нет -> «не проверено» (не «чисто»)
        result["exit_code"] = 1
        result["reason"] = "strace_not_implemented"
    else:
        result["exit_code"] = 1
        result["reason"] = "exception"
    return result



