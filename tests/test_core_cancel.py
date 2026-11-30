"""Тест Шага 3.3: run_checks уважает cancel_check."""
from pathlib import Path

import pytest

from auditllm.core import run_checks
from auditllm.checks.pickle_check import PickleCheck


class _NullLogger:
    """Минимальный logger-заглушка."""
    def __getattr__(self, name):
        return lambda *args, **kwargs: None


def _make_pkl(directory: Path, name: str) -> Path:
    import pickle
    p = directory / name
    p.write_bytes(pickle.dumps({"x": 1}, protocol=4))
    return p


def test_run_checks_no_cancel_processes_all(tmp_path: Path) -> None:
    for i in range(3):
        _make_pkl(tmp_path, f"m{i}.pkl")
    results = run_checks(
        tmp_path, [PickleCheck()], _NullLogger(),
        min_size=0,           # ← фикстуры крошечные
        cancel_check=None,
    )
    assert len(results) == 3, results


def test_run_checks_cancel_after_first(tmp_path: Path) -> None:
    for i in range(3):
        _make_pkl(tmp_path, f"m{i}.pkl")
    state = {"n": 0}

    def _cancel() -> bool:
        state["n"] += 1
        return state["n"] > 1

    results = run_checks(
        tmp_path, [PickleCheck()], _NullLogger(),
        min_size=0,
        cancel_check=_cancel,
    )
    # первый вызов False (обработали 1 файл), второй True (остановились)
    assert len(results) == 1, (state["n"], results)


def test_run_checks_cancel_immediately(tmp_path: Path) -> None:
    for i in range(3):
        _make_pkl(tmp_path, f"m{i}.pkl")
    results = run_checks(
        tmp_path, [PickleCheck()], _NullLogger(),
        min_size=0,
        cancel_check=lambda: True,
    )
    assert len(results) == 0, results


def test_run_checks_respects_check_break(tmp_path: Path) -> None:
    """Отмена между чеками внутри одного файла: второй чек не выполняется."""
    _make_pkl(tmp_path, "a.pkl")
    calls = {"n": 0}

    def _cancel() -> bool:
        calls["n"] += 1
        return calls["n"] > 1

    results = run_checks(
        tmp_path, [PickleCheck(), PickleCheck()], _NullLogger(),
        min_size=0,
        cancel_check=_cancel,
    )
    assert len(results) == 1, results
    assert len(results["a.pkl"]) < 2, results