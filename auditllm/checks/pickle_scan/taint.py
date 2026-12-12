"""Taint-решётка для pickle-эмулятора: анализ достижимости без выполнения.

Порядок: clean < soft_minor < soft_major < unknown < hard.
Taint возникает на источнике (STACK_GLOBAL/INST/OBJ/GLOBAL) и переносится
по стеку/memo. Finding формируется только когда tainted-значение достигает
стока (REDUCE/BUILD/SETITEM/...). В Действии 2 используется только REDUCE.
"""
from __future__ import annotations

from enum import IntEnum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from auditllm.checks.pickle_scan.rules import Severity


class Taint(IntEnum):
    CLEAN = 0
    SOFT_MINOR = 1
    SOFT_MAJOR = 2
    UNKNOWN = 3
    HARD = 4


def taint_of_global(full: str) -> Taint:
    """Taint резолвнутого module.attr по таблицам rules.py.

    Lazy import rules.py — разрывает цикл:
    opcode_emulator → taint → (lazy) rules → opcode_emulator.
    """
    from auditllm.checks.pickle_scan.rules import (
        HARD_BLOCK,
        SOFT_MODULES_MAJOR,
        SOFT_MODULES_MINOR,
    )
    if full in HARD_BLOCK:
        return Taint.HARD
    module = full.split(".")[0]
    if module in SOFT_MODULES_MAJOR:
        return Taint.SOFT_MAJOR
    if module in SOFT_MODULES_MINOR:
        return Taint.SOFT_MINOR
    return Taint.UNKNOWN


def max_taint(*taints: Taint) -> Taint:
    """Максимум по решётке; пусто → CLEAN."""
    if not taints:
        return Taint.CLEAN
    return max(taints)


def taint_to_severity(t: Taint) -> 'Severity':
    """Отображение taint → severity (используется в Действии 3)."""
    if t == Taint.HARD:
        return "critical"
    if t in (Taint.SOFT_MAJOR, Taint.UNKNOWN):
        return "major"
    return "minor"




