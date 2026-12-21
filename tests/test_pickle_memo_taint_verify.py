"""P0-B (верификация): memo-taint — PUT/BINGET/generation, не байпас.

Гипотеза из промпта: «обфускация через BINGET/LONG_BINGET из грязного слота,
записанного PUT до taint-источника, даёт clean-строку и минует dynamic_global».

Проверяем три сценария (P0-15 уже реализован — верификация, не новый код):
1. PUT 0 (clean) → STACK_GLOBAL os.system (HARD) → BINGET 0 (clean) →
   STACK_GLOBAL → REDUCE — НЕ critical (имя составное, clean); не байпас.
2. PUT 0 (tainted) → BINGET 0 → taint сохраняется (P0-15); REDUCE → critical.
3. PUT 0 (tainted) → PUT 0 (clean) → BINGET 0 → clean (generation 2);
   REDUCE → не critical.
"""
from __future__ import annotations

from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEmulator, EmulatorResult


def _run_process(ops):
    emu = OpcodeEmulator()
    res = EmulatorResult()
    stack, taint, memo, taint_memo, memo_gen = [], [], {}, {}, {}
    state = {"taint_budget_exhausted": False}
    for i, (name, arg) in enumerate(ops):
        emu._process(name, arg, i, stack, taint, memo, taint_memo,
                     memo_gen, res, state)
    return res


def _reduce_taints(res):
    """Все REDUCE_TAINT-события: (module_attr, taint)."""
    return [(e.module_attr, e.taint) for e in res.events
            if e.opcode == "REDUCE_TAINT"]


def test_memo_clean_put_then_hard_global_not_bypass():
    """Сценарий 1: PUT 0 (clean "os") → STACK_GLOBAL os.system (HARD) →
    BINGET 0 (clean "os") → STACK_GLOBAL ("os.system.os") → REDUCE.
    НЕ critical: имя составное (не os.system), taint < HARD.
    Это не байпас — обфускация через BINGET не даёт critical."""
    from auditllm.checks.pickle_scan.taint import Taint
    res = _run_process([
        ("SHORT_BINUNICODE", "os"),           # clean
        ("BINPUT", 0),                         # PUT 0 (clean "os")
        ("SHORT_BINUNICODE", "os"),           # clean
        ("SHORT_BINUNICODE", "system"),       # clean
        ("STACK_GLOBAL", None),                # "os.system" — HARD taint
        ("BINGET", 0),                         # BINGET 0 → clean "os"
        ("STACK_GLOBAL", None),                # module="os.system", attr="os" → "os.system.os"
        ("EMPTY_TUPLE", None),
        ("REDUCE", None),                      # callable="os.system.os", t_call=taint_of_global(...)
    ])
    reduces = _reduce_taints(res)
    assert reduces, "REDUCE_TAINT должен быть"
    mod, t = reduces[-1]
    assert mod != "os.system", f"имя составное, не os.system: {mod}"
    assert t < Taint.HARD, f"не critical: taint={t} (mod={mod})"


def test_memo_tainted_put_binget_taint():
    """Сценарий 2: PUT 0 (tainted HARD) → BINGET 0 → taint сохраняется
    (P0-15); REDUCE → critical (HARD)."""
    from auditllm.checks.pickle_scan.taint import Taint
    res = _run_process([
        ("SHORT_BINUNICODE", "os"),
        ("SHORT_BINUNICODE", "system"),
        ("STACK_GLOBAL", None),                # "os.system" — HARD
        ("BINPUT", 0),                         # PUT 0 (tainted HARD, gen=1)
        ("BINGET", 0),                         # BINGET 0 → HARD (P0-15)
        ("EMPTY_TUPLE", None),
        ("REDUCE", None),                      # callable="os.system", t_call=HARD → critical
    ])
    reduces = _reduce_taints(res)
    assert reduces, "REDUCE_TAINT должен быть"
    mod, t = reduces[-1]
    assert mod == "os.system", mod
    assert t == Taint.HARD, f"taint должен сохраниться HARD: {t}"


def test_memo_put_overwrite_taint_to_clean_generation():
    """Сценарий 3: PUT 0 (tainted HARD) → PUT 0 (clean) → BINGET 0 →
    clean (generation 2); REDUCE → не critical."""
    from auditllm.checks.pickle_scan.taint import Taint
    res = _run_process([
        ("SHORT_BINUNICODE", "os"),
        ("SHORT_BINUNICODE", "system"),
        ("STACK_GLOBAL", None),                # "os.system" — HARD
        ("BINPUT", 0),                         # PUT 0 (tainted HARD, gen=1)
        ("SHORT_BINUNICODE", "os.path"),       # clean
        ("BINPUT", 0),                         # PUT 0 (clean, gen=2) — перезапись
        ("BINGET", 0),                         # BINGET 0 → clean (gen=2)
        ("EMPTY_TUPLE", None),
        ("REDUCE", None),                      # callable="os.path", t_call=CLEAN → не critical
    ])
    reduces = _reduce_taints(res)
    assert reduces, "REDUCE_TAINT должен быть"
    mod, t = reduces[-1]
    assert mod == "os.path", mod
    assert t < Taint.HARD, f"generation: taint clean, не HARD: {t}"