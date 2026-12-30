"""load-check — верификация невидимых мест (тело __setstate__/__init__/__reduce__,
вложенная загрузка/eval в хосте после вердикта).

Отдельный режим (не checks/), свой контракт:
  exit 0 — загрузилось, след в cwd (allowlist/cwd, без execve/сети);
  exit 1 — не воспроизвелось (исключение/таймаут/OOM/strace недоступен);
  exit 2 — вышло за cwd (execve/openat вне cwd, сетевой сокет AF_INET/AF_INET6).

Шаг 2: strace -f -e trace=execve,openat,connect + allowlist + sys.modules diff.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# consumer по расширению+magic: magic (0x80/ZIP) приоритетнее расширения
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

# allowlist openat (фактически собран на legit_import.pkl / legit.dill)
_ALLOW_PREFIXES = (
    "/usr/", "/lib/", "/lib64/",
    "/etc/ld.so", "/etc/localtime", "/etc/locale",
    "/usr/lib/locale/", "/usr/lib/gconv/",
    "/proc/self/", "/proc/mounts",
    "/dev/null", "/dev/urandom",
    "/tmp/",
)

_SYS_MODULES_MARKER = "LC_SYS_MODULES_DIFF="


def detect_consumer(path: Path) -> str:
    """consumer: magic приоритетнее расширения (0x80 -> pickle; PK -> torch)."""
    try:
        head = path.read_bytes()[:4]
    except OSError:
        head = b""
    if head.startswith(b"\x80"):
        return "pickle"
    if head.startswith(b"PK\x03\x04"):
        return "torch"
    ext = path.suffix.lower()
    if ext in _PICKLE_EXT:
        return "pickle"
    if ext in _TORCH_EXT:
        return "torch"
    if ext in _JOBLIB_EXT:
        return "joblib"
    if ext in _DILL_EXT:
        return "dill"
    return "pickle"


def _build_consumer_code(consumer: str) -> str | None:
    """Код дочернего -c: before/after sys.modules + маркер diff в stderr."""
    base = _CONSUMER_CODE.get(consumer)
    if base is None:
        return None
    # base = "import pickle, sys; pickle.load(open(sys.argv[1], 'rb'))"
    # переписываем в блок с before/after
    imports, call = base.split(";", 1)
    return (
        "import sys, json; "
        f"{imports.strip()}; "
        "_before = set(sys.modules); "
        f"{call.strip()}; "
        "_after = set(sys.modules); "
        f"print('{_SYS_MODULES_MARKER}' + json.dumps(sorted(_after - _before)), "
        "file=sys.stderr)"
    )


def _in_allowlist(path_str: str, path: Path) -> bool:
    """openat-путь: allowlist или cwd или файл-аргумент — не выход.

    path_str может быть в strace-escape (\\320\\227 = 'З') — декодируем
    до сравнения с UTF-8 путями (path.resolve(), cwd, allowlist).
    """
    decoded = _decode_strace_path(path_str)
    resolved_arg = str(path.resolve())
    if decoded == resolved_arg:
        return True
    try:
        resolved = str(Path(decoded).resolve())
    except OSError:
        resolved = decoded
    for cwd in (str(path.parent.resolve()), os.getcwd()):
        if resolved == cwd or resolved.startswith(cwd + os.sep):
            return True
    for pref in _ALLOW_PREFIXES:
        if decoded.startswith(pref) or resolved.startswith(pref):
            return True
    if decoded.startswith(str(sys.prefix)):
        return True
    return False


_OCTAL_ESCAPE_RE = re.compile(r'\\([0-7]{1,3})')


def _decode_strace_path(s: str) -> str:
    """strace экранирует не-ASCII в путях (\\320\\227 = 'З').
    Декодируем октальные последовательности в байты -> UTF-8."""
    if "\\" not in s:
        return s
    out = bytearray()
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s) and s[i + 1] in "01234567":
            j = i + 1
            while j < len(s) and j < i + 4 and s[j] in "01234567":
                j += 1
            out.append(int(s[i + 1:j], 8))
            i = j
        else:
            out.extend(ch.encode("utf-8"))
            i += 1
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return s


_EXECVE_RE = re.compile(r'execve\("([^"]+)"')
_OPENAT_RE = re.compile(r'openat\(AT_FDCWD, "([^"]+)"')
_CONNECT_RE = re.compile(r'connect\(\d+, \{sa_family=(AF_\w+)')


def parse_strace(text: str, path: Path) -> dict:
    """Разбор strace -f -e trace=execve,openat,connect.

    execve: первый (запуск python) — игнор; остальные — выход.
    openat: файл-аргумент/allowlist/cwd — игнор; иначе — выход.
    connect: AF_INET/AF_INET6 — выход; AF_UNIX — игнор.
    """
    execve_outside: list[str] = []
    openat_outside: list[str] = []
    network: list[str] = []
    execve_seen = 0
    for line in text.splitlines():
        m = _EXECVE_RE.search(line)
        if m:
            execve_seen += 1
            if execve_seen > 1:
                execve_outside.append(_decode_strace_path(m.group(1)))
            continue
        m = _OPENAT_RE.search(line)
        if m:
            p = _decode_strace_path(m.group(1))
            if not _in_allowlist(p, path):
                openat_outside.append(p)
            continue
        m = _CONNECT_RE.search(line)
        if m:
            fam = m.group(1)
            if fam in ("AF_INET", "AF_INET6"):
                network.append(fam)
    return {
        "execve_outside_cwd": execve_outside,
        "openat_outside_cwd": openat_outside,
        "network_socket": network,
    }


def run_load_check(
    path: Path,
    consumer: str | None = None,
    timeout: int = 30,
) -> dict:
    """Шаг 2: strace + allowlist + sys.modules diff. Три кода 0/1/2."""
    consumer = consumer or detect_consumer(path)
    code = _build_consumer_code(consumer)
    result: dict = {
        "path": str(path),
        "consumer": consumer,
        "exit_code": 1,
        "reason": None,
        "returncode": None,
        "stdout": "",
        "stderr": "",
        "timed_out": False,
        "strace": None,
        "sys_modules_diff": None,
    }
    if code is None:
        result["reason"] = "unknown_consumer"
        return result
    if not path.is_file():
        result["reason"] = "file_not_found"
        return result
    if shutil.which("strace") is None:
        result["reason"] = "strace_unavailable"
        return result
    strace_file = tempfile.NamedTemporaryFile(prefix="lc_strace_", delete=False)
    strace_file.close()
    try:
        proc = subprocess.run(
            ["strace", "-f", "-e", "trace=execve,openat,connect",
             "-o", strace_file.name, sys.executable, "-c", code,
             str(path.resolve())],
            capture_output=True, text=True, timeout=timeout,
            cwd=str(path.parent.resolve()),
        )
    except subprocess.TimeoutExpired:
        result["timed_out"] = True
        result["reason"] = "timeout"
        return result
    except OSError as e:
        result["reason"] = f"os_error: {e}"
        return result
    finally:
        try:
            strace_text = Path(strace_file.name).read_text(errors="ignore")
        except OSError:
            strace_text = ""
        try:
            os.unlink(strace_file.name)
        except OSError:
            pass
    result["returncode"] = proc.returncode
    result["stdout"] = proc.stdout[-4000:]
    result["stderr"] = proc.stderr[-4000:]
    # strace_unavailable: ptrace/EPERM — strace не смог трассировать
    if "ptrace" in proc.stderr.lower() or "Operation not permitted" in proc.stderr:
        result["reason"] = "strace_unavailable"
        return result
    # sys.modules diff из stderr-маркера
    for line in proc.stderr.splitlines():
        if line.startswith(_SYS_MODULES_MARKER):
            try:
                result["sys_modules_diff"] = json.loads(
                    line[len(_SYS_MODULES_MARKER):]
                )
            except json.JSONDecodeError:
                pass
    parsed = parse_strace(strace_text, path)
    result["strace"] = parsed
    if parsed["execve_outside_cwd"]:
        result["exit_code"] = 2
        result["reason"] = "execve_outside_cwd"
    elif parsed["network_socket"]:
        result["exit_code"] = 2
        result["reason"] = "network_socket"
    elif parsed["openat_outside_cwd"]:
        result["exit_code"] = 2
        result["reason"] = "openat_outside_cwd"
    elif proc.returncode == 0:
        result["exit_code"] = 0
        result["reason"] = "clean"
    else:
        result["exit_code"] = 1
        result["reason"] = "exception"
    return result