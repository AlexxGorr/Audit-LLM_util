"""P0-15: fail-closed тесты — эмулятор упал/разошёлся, pickle.loads отработал."""
from __future__ import annotations

import pickle
import pickletools

import pytest

from auditllm.checks.pickle_check import PickleCheck
from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEmulator
from auditllm.checks.pickle_scan.rules import RuleContext, RuleEngine
from auditllm.checks.pickle_scan.verdict import VerdictAggregator


def _emulate(data: bytes):
    return OpcodeEmulator().run(data)


def _findings(events, policy="balanced"):
    return RuleEngine().evaluate(
        events, RuleContext(policy=policy)
    )


def _status(findings, policy="balanced"):
    return VerdictAggregator()._status_for(
        policy,
        [f for f in findings if f.severity == "critical"],
        [f for f in findings if f.severity == "major"],
        [f for f in findings if f.severity == "minor"],
    )


def test_unknown_opcode_fail_closed():
    """Эмулятор не знает опкод → critical, fail во всех политиках."""
    # Opcode 0xFF не существует в pickle — genops упадёт.
    data = b"\x80\x04\xff."
    res = _emulate(data)
    assert res.parse_errors, "genops должен упасть на 0xFF"
    # parse_error превращается в critical на уровне PickleCheck — здесь
    # проверяем, что эмулятор фиксирует parse_errors (носитель fail-closed).
    assert any("unknown" in e or "0xff" in e.lower() or "invalid" in e.lower()
               for e in res.parse_errors) or res.parse_errors


def test_memo_miss_fail_closed():
    """BINGET несуществующего memo-слота → critical memo_miss_fail_closed."""
    # PROTO 4, BINGET 99 (нет в memo), STOP — минимальный поток.
    data = b"\x80\x04h\x63."  # h = BINGET, \x63 = 99
    res = _emulate(data)
    evs = [e for e in res.events if e.anomaly == "memo_miss"]
    assert evs, f"ожидался memo_miss, events={res.events}"
    findings = _findings(res.events)
    codes = {f.code for f in findings}
    assert "memo_miss_fail_closed" in codes, codes
    assert _status(findings, "balanced") == "fail"
    assert _status(findings, "permissive") == "fail"


def test_dynamic_global_permissive_without_sink_is_minor():
    """C1: dynamic_global без tainted-стока после → minor в permissive."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    ev = [OpcodeEvent("STACK_GLOBAL", 0, anomaly="dynamic_global")]
    findings = _findings(ev, policy="permissive")
    dg = [f for f in findings if f.code == "dynamic_global"]
    assert dg and dg[0].severity == "minor", findings


def test_dynamic_global_permissive_with_sink_is_critical():
    """C1: dynamic_global + tainted-сток после → critical даже в permissive."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    ev = [
        OpcodeEvent("STACK_GLOBAL", 0, anomaly="dynamic_global"),
        OpcodeEvent("REDUCE_TAINT", 10, taint=Taint.UNKNOWN, module_attr=None),
    ]
    findings = _findings(ev, policy="permissive")
    dg = [f for f in findings if f.code == "dynamic_global"]
    assert dg and dg[0].severity == "critical", findings


def test_binary_add_does_not_desync_stack():
    """BINARY_ADD эмулируется: taint строки несётся, стек не рассинхронизирован.

    ВАЖНО: pickletools в Python 3.14 урезан — BINARY_ADD/SLICE*/BUILD_STRING
    удалены из opcodes/genops (68 опкодов вместо ~80). Но _pickle.loads их
    исполняет. Поэтому проверяем _process напрямую, минуя genops —
    ровно сценарий «эмулятор упал, pickle.loads отработал» (P0-15).
    """
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult

    emu = OpcodeEmulator()
    res = EmulatorResult()
    stack: list = []
    taint: list = []
    memo: dict = {}
    taint_memo: dict = {}
    memo_gen: dict = {}
    state = {"last_was_reduce": False, "taint_budget_exhausted": False}

    # Стек как в настоящем потоке: MARK, 'ab', 'cd' → BINARY_ADD
    emu._process("MARK", None, 0, stack, taint, memo, taint_memo, memo_gen, res, state)
    emu._process("SHORT_BINUNICODE", "ab", 1, stack, taint, memo, taint_memo, memo_gen, res, state)
    emu._process("SHORT_BINUNICODE", "cd", 2, stack, taint, memo, taint_memo, memo_gen, res, state)
    emu._process("BINARY_ADD", None, 3, stack, taint, memo, taint_memo, memo_gen, res, state)

    # Стек не рассинхронизирован: MARK + 'ab' + 'cd' + BINARY_ADD → MARK + результат
    assert len(stack) == 2, f"stack={stack}"
    # taint результат конкатенации — CLEAN (оба операнда CLEAN)
    from auditllm.checks.pickle_scan.taint import Taint
    assert taint[-1] == Taint.CLEAN
    assert not res.parse_errors
    assert not any(e.anomaly == "unknown_opcode" for e in res.events)


def test_unknown_opcode_fail_closed_direct():
    """Неизвестный _process-опкоду байт → anomaly=unknown_opcode + parse_errors.

    Прямой вызов _process (genops 3.14 урезан — байт может быть валиден
    для _pickle, но не для pickletools).
    """
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult

    emu = OpcodeEmulator()
    res = EmulatorResult()
    stack: list = []
    taint: list = []
    memo: dict = {}
    taint_memo: dict = {}
    memo_gen: dict = {}
    state = {"last_was_reduce": False, "taint_budget_exhausted": False}

    emu._process("SOME_FUTURE_OPCODE", None, 0, stack, taint, memo, taint_memo, memo_gen, res, state)
    assert any(e.anomaly == "unknown_opcode" for e in res.events), res.events
    assert any("unknown" in e for e in res.parse_errors), res.parse_errors


def test_reduce_with_non_string_callable_fail_closed():
    """REDUCE с не-строковым callable и UNKNOWN-taint → data_plane_exec (critical)."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    ev = [OpcodeEvent("REDUCE_TAINT", 0, taint=Taint.UNKNOWN, module_attr=None)]
    findings = _findings(ev)
    codes = {f.code for f in findings}
    assert "data_plane_exec" in codes, codes
    assert _status(findings, "permissive") == "fail"


def test_os_system_behind_pop_not_critical():
    """S2b-3 не ломаем: os.system без достигнутого стока → minor."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    ev = [OpcodeEvent("GLOBAL", 0, module_attr="os.system")]
    findings = _findings(ev)
    hard = [f for f in findings if f.code == "hard_block"]
    assert hard and hard[0].severity == "minor", hard


def test_os_system_reached_is_critical():
    """7а: os.system на достигнутом стоке (REDUCE_TAINT) → critical."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    ev = [
        OpcodeEvent("GLOBAL", 0, module_attr="os.system"),
        OpcodeEvent("REDUCE_TAINT", 10, taint=Taint.HARD, module_attr="os.system"),
    ]
    findings = _findings(ev)
    hard = [f for f in findings if f.code == "hard_block"]
    assert hard and hard[0].severity == "critical", hard


def test_parse_error_fail_closed_through_check(tmp_path):
    """Полный путь PickleCheck: битый поток → critical → fail."""
    f = tmp_path / "broken.pkl"
    f.write_bytes(b"\x80\x04\xff.")
    result = PickleCheck().run(f, context={"pickle_policy": "balanced"})
    assert result.status == "fail", result
    assert any(
        d.get("type") == "parse_error_fail_closed"
        for d in result.details.get("dangerous", [])
    ), result.details.get("dangerous")


def test_ext_persid_next_buffer_unknown():
    """P0-16a: EXT*/PERSID/NEXT_BUFFER/BYTEARRAY8 → UNKNOWN, не CLEAN."""
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult
    from auditllm.checks.pickle_scan.taint import Taint

    for opcode in ("EXT1", "EXT2", "EXT4", "PERSID", "BINPERSID",
                   "NEXT_BUFFER", "BYTEARRAY8"):
        emu = OpcodeEmulator()
        res = EmulatorResult()
        stack, taint, memo, taint_memo, memo_gen = [], [], {}, {}, {}
        state = {"last_was_reduce": False, "taint_budget_exhausted": False}
        emu._process(opcode, 0, 0, stack, taint, memo, taint_memo,
                     memo_gen, res, state)
        assert taint == [Taint.UNKNOWN], (opcode, taint)


def test_binbytes_stays_clean():
    """P0-16a: BINBYTES* остаются CLEAN (payload — 16b)."""
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult
    from auditllm.checks.pickle_scan.taint import Taint

    for opcode in ("BINBYTES", "SHORT_BINBYTES", "BINBYTES8"):
        emu = OpcodeEmulator()
        res = EmulatorResult()
        stack, taint, memo, taint_memo, memo_gen = [], [], {}, {}, {}
        state = {"last_was_reduce": False, "taint_budget_exhausted": False}
        emu._process(opcode, b"x", 0, stack, taint, memo, taint_memo,
                     memo_gen, res, state)
        assert taint == [Taint.CLEAN], (opcode, taint)


def _run_process(ops: list[tuple[str, object]]) -> "EmulatorResult":
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult
    emu = OpcodeEmulator()
    res = EmulatorResult()
    stack, taint, memo, taint_memo, memo_gen = [], [], {}, {}, {}
    state = {"last_was_reduce": False, "taint_budget_exhausted": False}
    for i, (name, arg) in enumerate(ops):
        emu._process(name, arg, i, stack, taint, memo, taint_memo,
                     memo_gen, res, state)
    return res


def test_binbytes_payload_in_args_detected():
    """P0-16b-1a: pickle.loads(<bytes>) → DATA_PLANE_EXEC."""
    res = _run_process([
        ("SHORT_BINUNICODE", "pickle.loads"),
        ("SHORT_BINBYTES", b"\x80\x04."),
        ("REDUCE", None),
    ])
    assert any(e.opcode == "DATA_PLANE_EXEC" for e in res.events), res.events


def test_marshal_loads_payload_detected():
    """P0-16b-1a: marshal.loads(<bytes>) → DATA_PLANE_EXEC."""
    res = _run_process([
        ("SHORT_BINUNICODE", "marshal.loads"),
        ("SHORT_BINBYTES", b"\xe3\x00\x00\x00"),
        ("REDUCE", None),
    ])
    assert any(e.opcode == "DATA_PLANE_EXEC" for e in res.events), res.events


def test_data_plane_tainted_args_detected():
    """P0-16b-1a (b): DATA_PLANE_CALLABLES + UNKNOWN args → DATA_PLANE_EXEC."""
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult
    emu = OpcodeEmulator()
    res = EmulatorResult()
    stack, taint, memo, taint_memo, memo_gen = [], [], {}, {}, {}
    state = {"last_was_reduce": False, "taint_budget_exhausted": False}
    emu._process("SHORT_BINUNICODE", "pickle.loads", 0, stack, taint, memo, taint_memo, memo_gen, res, state)
    emu._process("EXT1", 0, 1, stack, taint, memo, taint_memo, memo_gen, res, state)
    emu._process("REDUCE", None, 2, stack, taint, memo, taint_memo, memo_gen, res, state)
    assert any(e.opcode == "DATA_PLANE_EXEC" for e in res.events), res.events


def test_non_data_plane_bytes_not_detected():
    """P0-16b-1a: bytes в args у НЕ-data-plane callable — не DATA_PLANE_EXEC."""
    res = _run_process([
        ("SHORT_BINUNICODE", "collections.OrderedDict"),
        ("SHORT_BINBYTES", b"hello"),
        ("REDUCE", None),
    ])
    assert not any(e.opcode == "DATA_PLANE_EXEC" for e in res.events), res.events


def test_soft_major_args_not_data_plane():
    """P0-16b-1a: SOFT_MAJOR args (torch) не триггерит data-plane."""
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult
    emu = OpcodeEmulator()
    res = EmulatorResult()
    stack, taint, memo, taint_memo, memo_gen = [], [], {}, {}, {}
    state = {"last_was_reduce": False, "taint_budget_exhausted": False}
    emu._process("SHORT_BINUNICODE", "pickle.loads", 0, stack, taint, memo, taint_memo, memo_gen, res, state)
    emu._process("SHORT_BINUNICODE", "torch.Tensor", 1, stack, taint, memo, taint_memo, memo_gen, res, state)
    emu._process("REDUCE", None, 2, stack, taint, memo, taint_memo, memo_gen, res, state)
    assert not any(e.opcode == "DATA_PLANE_EXEC" for e in res.events), res.events


def test_data_plane_exec_finding_critical():
    """P0-16b-1b: DATA_PLANE_EXEC → Finding(critical, data_plane_exec)."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    ev = [OpcodeEvent("DATA_PLANE_EXEC", 0, module_attr="pickle.loads", taint=Taint.HARD)]
    findings = _findings(ev)
    dp = [f for f in findings if f.code == "data_plane_exec"]
    assert dp and dp[0].severity == "critical", findings
    assert _status(findings, "balanced") == "fail"
    assert _status(findings, "permissive") == "fail"


def test_data_plane_exec_dedup_with_reduce_taint():
    """P0-16b-1b: DATA_PLANE_EXEC на pos дедупит reduce_taint на том же pos."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    ev = [
        OpcodeEvent("DATA_PLANE_EXEC", 0, module_attr="pickle.loads", taint=Taint.HARD),
        OpcodeEvent("REDUCE_TAINT", 0, taint=Taint.HARD, module_attr="pickle.loads"),
    ]
    findings = _findings(ev)
    codes = [f.code for f in findings if f.pos == 0]
    assert "data_plane_exec" in codes, codes
    assert "reduce_taint" not in codes, codes


def test_nested_pickle_in_binbytes():
    """P0-16b-2 D1: BINBYTES с 0x80 → nested_pickle_possible (major)."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    ev = [OpcodeEvent("SHORT_BINBYTES", 0, payload=b"\x80\x04abc")]
    findings = _findings(ev)
    nested = [f for f in findings if f.code == "nested_pickle_possible"]
    assert nested and nested[0].severity == "major", findings


def test_nested_marshal_in_binbytes():
    """P0-16b-2 D2: BINBYTES с 0xe3 → nested_marshal_possible (major)."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    for magic in (b"\xe3", b"\x63"):
        ev = [OpcodeEvent("SHORT_BINBYTES", 0, payload=magic + b"\x00\x00")]
        findings = _findings(ev)
        nested = [f for f in findings if f.code == "nested_marshal_possible"]
        assert nested, (magic, findings)


def test_plain_bytes_not_nested():
    """P0-16b-2: обычные bytes (не magic) — без nested_*."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    ev = [OpcodeEvent("SHORT_BINBYTES", 0, payload=b"hello world")]
    findings = _findings(ev)
    assert not any(f.code.startswith("nested_") for f in findings), findings


def test_binbytes_payload_captured_in_process():
    """P0-16b-2: _process эмитит OpcodeEvent с payload для SHORT_BINBYTES."""
    res = _run_process([
        ("SHORT_BINBYTES", b"\x80\x04."),
    ])
    payloads = [e.payload for e in res.events if e.opcode == "SHORT_BINBYTES"]
    assert payloads and payloads[0] == b"\x80\x04.", res.events


def test_binbytes_payload_limit():
    """P0-16b-2: payload > MAX_BINBYTES_PAYLOAD не эмитится (не тащим в events)."""
    from auditllm.checks.pickle_scan.opcode_emulator import EmulatorResult
    emu = OpcodeEmulator()
    res = EmulatorResult()
    stack, taint, memo, taint_memo, memo_gen = [], [], {}, {}, {}
    state = {"last_was_reduce": False, "taint_budget_exhausted": False}
    big = b"\x80" + b"x" * (emu.MAX_BINBYTES_PAYLOAD + 10)
    emu._process("SHORT_BINBYTES", big, 0, stack, taint, memo, taint_memo,
                 memo_gen, res, state)
    # В стеке — bytes (REDUCE-детект работает), но в events — нет payload
    assert stack and isinstance(stack[0], bytes)
    assert not any(e.payload for e in res.events), res.events


def test_soft_major_dedup_with_data_plane_exec():
    """P0-16b-3: soft_major на pos с data_plane_exec не дублируется."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    from auditllm.checks.pickle_scan.taint import Taint
    ev = [
        OpcodeEvent("GLOBAL", 0, module_attr="pickle.loads"),
        OpcodeEvent("DATA_PLANE_EXEC", 10, module_attr="pickle.loads", taint=Taint.HARD),
    ]
    findings = _findings(ev)
    codes_at_10 = [f.code for f in findings if f.pos == 10]
    assert "data_plane_exec" in codes_at_10, findings
    assert "soft_major" not in codes_at_10, findings


def test_pickle_loads_without_payload_keeps_soft_major():
    """P0-16b-3: pickle.loads БЕЗ payload (легитимный) → soft_major остаётся."""
    from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEvent
    ev = [OpcodeEvent("GLOBAL", 0, module_attr="pickle.loads")]
    findings = _findings(ev)
    soft = [f for f in findings if f.code == "soft_major"]
    assert soft, findings


def test_zip_path_traversal_critical(tmp_path):
    """P0-17b (A): ZIP с ../evil.pkl → container_path_traversal (critical, fail)."""
    import zipfile
    z = tmp_path / "trav.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("../evil.pkl", b"\x80\x04.")
    r = PickleCheck().run(z, context={"pickle_policy": "balanced"})
    assert r.status == "fail", r
    assert any(
        d.get("type") == "container_path_traversal"
        for d in r.details.get("dangerous", [])
    ), r.details.get("dangerous")


def test_zip_abs_path_traversal_critical(tmp_path):
    """P0-17b (A): ZIP с абсолютным путём → container_path_traversal."""
    import zipfile
    z = tmp_path / "abs.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("/etc/evil.pkl", b"\x80\x04.")
    r = PickleCheck().run(z, context={"pickle_policy": "permissive"})
    assert r.status == "fail", r
    assert any(
        d.get("type") == "container_path_traversal"
        for d in r.details.get("dangerous", [])
    )


def test_zip_duplicate_member_fail_closed(tmp_path):
    """P0-17b (C): ZIP с дубликатом имени → container_duplicate_member (major, fail)."""
    import zipfile
    z = tmp_path / "dup.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("a.pkl", b"\x80\x04.")
        zf.writestr("a.pkl", b"\x80\x04.")  # дубликат
    r = PickleCheck().run(z, context={"pickle_policy": "balanced"})
    assert r.status == "fail", r
    assert any(
        w.get("type") == "container_duplicate_member"
        for w in r.details.get("warnings", [])
    ) or any(
        d.get("type") == "container_duplicate_member"
        for d in r.details.get("dangerous", [])
    )


def test_tar_path_traversal_critical(tmp_path):
    """P0-17b (A): TAR с ../../etc/passwd → container_path_traversal (critical)."""
    import tarfile, io
    t = tmp_path / "trav.tar"
    with tarfile.open(t, "w") as tf:
        info = tarfile.TarInfo("../../etc/passwd")
        data = b"x"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    r = PickleCheck().run(t, context={"pickle_policy": "balanced"})
    assert r.status == "fail", r
    assert any(
        d.get("type") == "container_path_traversal"
        for d in r.details.get("dangerous", [])
    )


def test_tar_dot_slash_ok(tmp_path):
    """P0-17b: ./model.pkl (легитимный tar -czf) — НЕ path traversal."""
    import tarfile, io
    t = tmp_path / "ok.tar"
    with tarfile.open(t, "w") as tf:
        info = tarfile.TarInfo("./model.pkl")
        data = b"\x80\x04."
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    r = PickleCheck().run(t, context={"pickle_policy": "balanced"})
    assert not any(
        d.get("type") == "container_path_traversal"
        for d in r.details.get("dangerous", [])
    ), r.details.get("dangerous")


def test_truncated_stream_fail_closed(tmp_path):
    """P0-17c: truncated_stream → major + _FAIL_CLOSED_CODES → fail в balanced."""
    from auditllm.checks.pickle_scan.container_walker import ContainerWalker
    # Прямой walker с маленьким лимитом — быстрее, чем 50 MB
    p = tmp_path / "big.pkl"
    p.write_bytes(b"\x80\x04" + b"x" * 200)
    w = ContainerWalker(max_stream_bytes=100)
    walk = w.walk(p)
    assert any(x.get("type") == "truncated_stream" for x in walk.warnings), walk.warnings


def test_budget_exceeded_fail_closed(tmp_path):
    """P0-17c: budget_exceeded → major + fail-closed."""
    import zipfile
    z = tmp_path / "many.zip"
    with zipfile.ZipFile(z, "w") as zf:
        for i in range(20):
            zf.writestr(f"f{i}.pkl", b"\x80\x04" + b"x" * 1000)
    from auditllm.checks.pickle_scan.container_walker import ContainerWalker
    w = ContainerWalker(budget_mb=0)  # 0 МБ → сразу exceeded
    walk = w.walk(z)
    assert any(x.get("type") == "budget_exceeded" for x in walk.warnings), walk.warnings


def test_truncated_stream_status_fail_closed():
    """P0-17c: Finding(major, truncated_stream) → fail в balanced/permissive."""
    from auditllm.checks.pickle_scan.rules import Finding
    f = Finding(severity="major", code="truncated_stream", message="x")
    assert VerdictAggregator()._status_for("balanced", [], [f], []) == "fail"
    assert VerdictAggregator()._status_for("permissive", [], [f], []) == "fail"


def test_torch_tensor_blob_0x80_not_pickle(tmp_path):
    """P0-hotfix: тензорный blob с 0x80-первым (не PROTO 2-5) — НЕ pickle."""
    import zipfile
    z = tmp_path / "model.pth"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("archive/data.pkl", b"\x80\x02ccollections\nOrderedDict\nq\x00.")
        zf.writestr("archive/data/93847567034864", b"\x80\xdaL\xbe\xff\xcd\xab")
        zf.writestr("archive/data/2", b"\x80?x?{?}")
    r = PickleCheck().run(z, context={"pickle_policy": "balanced"})
    dangerous = r.details.get("dangerous", [])
    assert not any(
        d.get("type") == "parse_error_fail_closed" for d in dangerous
    ), dangerous


def test_real_pickle_proto_4_still_detected(tmp_path):
    """P0-hotfix: настоящий pickle PROTO 4 всё ещё сканируется."""
    import zipfile
    z = tmp_path / "real.pth"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("archive/data.pkl", b"\x80\x04N.")
    r = PickleCheck().run(z, context={"pickle_policy": "balanced"})
    assert r.details.get("stream_count", 0) >= 1, r.details


def test_pickle_proto_1_still_detected(tmp_path):
    """P0-hotfix: PROTO 1 (0x80 0x01) — валидный pickle, сканируется."""
    import zipfile
    z = tmp_path / "proto1.pth"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("archive/data.pkl", b"\x80\x01N.")
    r = PickleCheck().run(z, context={"pickle_policy": "balanced"})
    assert r.details.get("stream_count", 0) >= 1, r.details


def test_tensor_blob_not_in_streams(tmp_path):
    """P0-hotfix: ContainerWalker не отдаёт 0x80-без-PROTO blob в streams."""
    import zipfile
    from auditllm.checks.pickle_scan.container_walker import ContainerWalker
    z = tmp_path / "model.pth"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("archive/data.pkl", b"\x80\x02N.")
        zf.writestr("archive/data/93847567034864", b"\x80\xdaL\xbe\xff\xcd\xab")
    walk = ContainerWalker().walk(z)
    paths = [s.inner_path for s in walk.streams]
    assert any("data.pkl" in p for p in paths), paths
    assert not any("93847567034864" in p for p in paths), paths