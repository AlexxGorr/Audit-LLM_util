"""RuleEngine: hard/soft правила и контекстные эвристики для pickle-потоков.

Severity:
- critical → fail при любой политике (кроме явного permissive для dynamic_global)
- major    → fail при strict, warn при balanced, warn при permissive
- minor    → warn при strict/balanced, warn/pass при permissive
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from auditllm.checks.pickle_scan.opcode_emulator import (
    DATA_PLANE_CALLABLES,
    OpcodeEvent,
)
from auditllm.checks.pickle_scan.taint import Taint, taint_to_severity


Severity = Literal["critical", "major", "minor"]
Policy = Literal["strict", "balanced", "permissive"]


@dataclass
class Finding:
    severity: Severity
    code: str
    message: str
    pos: int = -1
    module_attr: str | None = None
    inner_file: str | None = None


@dataclass
class RuleContext:
    policy: Policy = "balanced"
    reduce_count: int = 0
    reduce_build_count: int = 0
    stream_count: int = 0
    strict_allowlist: bool = False
    inner_file: str | None = None


# ── HARD_BLOCK: точные module.attr, всегда critical ────────────
HARD_BLOCK: dict[str, str] = {
    # System calls
    "os.system": "system calls",
    "os.popen": "system calls",
    "os.spawn": "process spawn",
    "os.spawnl": "process spawn",
    "os.spawnv": "process spawn",
    "posix.system": "system calls",
    "posix.popen": "system calls",
    "nt.system": "system calls",
    # Process spawn
    "subprocess.Popen": "process spawn",
    "subprocess.call": "process spawn",
    "subprocess.run": "process spawn",
    "subprocess.check_call": "process spawn",
    "subprocess.check_output": "process spawn",
    # Code execution
    "builtins.eval": "arbitrary eval",
    "builtins.exec": "arbitrary exec",
    "builtins.compile": "code compilation",
    "builtins.__import__": "dynamic import",
    "builtins.open": "file manipulation",
    # Trampolines
    "operator.attrgetter": "attribute access",
    "operator.methodcaller": "method call",
    "operator.itemgetter": "item access",
    "functools.partial": "partial call",
    "types.FunctionType": "dynamic code",
    "types.CodeType": "dynamic code",
    "types.LambdaType": "dynamic code",
    # Dynamic import (точный вызов)
    "importlib.import_module": "dynamic import",
    "importlib.__import__": "dynamic import",
    # Torch (точные вызовы)
    "torch.hub.load": "external load",
    "torch.serialization._load": "external load",
    "torch.jit.load": "external load",
    "torch.utils.bottleneck.__main__": "code execution",
    # Modelscan bypass
    "distutils.spawn": "process spawn",
}


# P0-15 (7а): RCE-подмножество HARD_BLOCK — critical на достигнутом стоке
# независимо от политики. Не-RCE (operator.*, functools.partial, types.*)
# остаются по S2b-3, чтобы «os.system за POP» не давал ложный critical.
_HARD_RCE: frozenset[str] = frozenset({
    "os.system", "os.popen", "os.spawn", "os.spawnl", "os.spawnv",
    "posix.system", "posix.popen", "nt.system",
    "subprocess.Popen", "subprocess.call", "subprocess.run",
    "subprocess.check_call", "subprocess.check_output",
    "builtins.eval", "builtins.exec", "builtins.compile",
    "builtins.__import__",
    "torch.hub.load", "torch.serialization._load", "torch.jit.load",
    "distutils.spawn",
})


# ── SOFT_INDICATORS: модуль, у которого опасен любой атрибут ───
# major — warn при balanced, fail при strict
SOFT_MODULES_MAJOR: dict[str, str] = {
    "posix": "system calls",
    "nt": "system calls",
    "subprocess": "process spawn",
    "commands": "shell commands",
    "popen2": "process spawn",
    "builtins": "arbitrary eval/exec",
    "__builtin__": "arbitrary eval/exec",
    "runpy": "code execution",
    "code": "interactive interpreter",
    "codeop": "code compilation",
    "compile": "code compilation",
    "compileall": "code compilation",
    "importlib": "dynamic import",       # generic importlib.*
    "socket": "network access",
    "urllib": "network access",
    "http": "network access",
    "ftplib": "network access",
    "telnetlib": "network access",
    "smtplib": "network access",
    "requests": "network access",
    "shutil": "file manipulation",
    "fileinput": "file manipulation",
    "tempfile": "file manipulation",
    "pathlib": "file manipulation",
    "glob": "file manipulation",
    "pty": "terminal control",
    "tty": "terminal control",
    "termios": "terminal control",
    "platform": "system info",
    "pickle": "recursive pickle",
    "dill": "recursive pickle",
    "joblib": "recursive pickle",
    "marshal": "serialization internals",
    "webbrowser": "browser control",
    "ctypes": "native code",
    "cffi": "native code",
    "multiprocessing": "process spawn",
    "threading": "thread manipulation",
    "signal": "signal manipulation",
    "resource": "resource manipulation",
    "distutils": "process spawn",
    "torch": "external load",           # generic torch.*
}

_DILL_GADGETS: frozenset[str] = frozenset({
    "__builtin__.__main__",
    "dill._dill._create_function",
    "dill._dill._create_code",
})

# minor — warning при balanced, не fail
SOFT_MODULES_MINOR: dict[str, str] = {
    "sys": "interpreter internals",
    "gc": "interpreter internals",
    "os": "system module (generic)",    # os.walk и т.п.
}


# ── SAFE_GLOBALS: allowlist для strict_allowlist ──────────────
# Минимальный белый список «безопасных» глобалов, встречающихся в
# легитимных pickle (torch/numpy/контейнеры). Всё, чего нет в списке,
# при strict_allowlist повышается до major (unknown_global_strict).
# Расширять по мере ложных срабатываний, не наоборот.
SAFE_GLOBALS: frozenset[str] = frozenset({
    # builtins: контейнеры и примитивы
    "builtins.set", "builtins.frozenset", "builtins.slice",
    "builtins.complex", "builtins.bytearray", "builtins.bytes",
    "builtins.int", "builtins.float", "builtins.str", "builtins.bool",
    "builtins.list", "builtins.tuple", "builtins.dict",
    # copyreg
    "copyreg._reconstructor", "copyreg.__newobj__",
    # codecs (используется в легитимных pickle)
    "_codecs.encode",
    # collections
    "collections.OrderedDict", "collections.defaultdict",
    # numpy (легитимные pickle от numpy)
    "numpy.core.multiarray._reconstruct",
    "numpy.ndarray", "numpy.dtype",
    "numpy.core.multiarray.scalar",
    # torch (легитимные pickle от torch)
    "torch.Tensor", "torch.nn.parameter.Parameter",
    "torch._utils._rebuild_tensor_v2",
    "torch._utils._rebuild_parameter",
    "torch.storage._load_from_bytes",
})


# P1-19b: reconstructor-глобалы — BUILD с tainted state → major
# (reconstructor_tainted). Они в SAFE_GLOBALS (легитимны для copyreg),
# но BUILD на них с tainted state — эксплуатация __setstate__/__new__.
_RECONSTRUCTOR_GLOBALS: frozenset[str] = frozenset({
    "copyreg._reconstructor",
    "copyreg.__newobj__",
    # P1-fix: copyreg.dispatch_table — отдельное правило dispatch_table_override
    # (fail-closed, по объекту, не по taint); здесь не нужен.
})


# P1-20c: сетевые/сигнальные модули — OBJ/BUILD с tainted args → critical
# (exfiltration/backdoor: сейчас soft_major major / sink_taint UNKNOWN major).
_EXFIL_MODULES: frozenset[str] = frozenset({
    "smtplib", "socket", "signal", "sqlite3",
})


class RuleEngine:
    """Применяет hard/soft правила и контекстные эвристики."""

    def evaluate(
            self,
            events: list[OpcodeEvent],
            ctx: RuleContext,
    ) -> list[Finding]:
        findings: list[Finding] = []

        # S2b-3: множество module_attr, реально достигших стока (REDUCE_TAINT ≥ HARD).
        reached: frozenset[str] = frozenset(
            ev.module_attr for ev in events
            if ev.opcode == "REDUCE_TAINT"
            and ev.taint is not None and ev.taint >= Taint.HARD
            and ev.module_attr
        )

        # P0-16b-3: pos, где эмитится data_plane_exec — для дедупа
        # soft_major на том же pos (data_plane_exec специфичнее).
        dp_positions: frozenset[int] = frozenset(
            ev.pos for ev in events if ev.opcode == "DATA_PLANE_EXEC"
        )

        # 1. По каждому module.attr
        for ev in events:
            if ev.anomaly:
                findings.append(self._anomaly_to_finding(ev, ctx))
                continue
            if ev.opcode == "REDUCE_TAINT":
                continue  # taint-носитель, не источник finding по имени
            if ev.opcode == "DATA_PLANE_EXEC":
                continue  # обрабатывается в _taint_findings (16b-1b)
            if not ev.module_attr and not ev.reduce_return:
                continue
            f = self._match_module_attr(ev, ctx, reached, dp_positions)
            if f is not None:
                findings.append(f)

        # 2. Taint-стоки: finding на достижении tainted-значением стока.
        #    Дедуп по pos с уже сгенерированными module_attr/reduce_return finding'ами.
        findings.extend(self._taint_findings(events, ctx, findings, dp_positions))

        # 2b. Taint-стоки BUILD/SETITEM/OBJ/INST (P1.3, P1.7).
        findings.extend(self._sink_findings(events, ctx, findings))

        # 2c. P0-16b-2: сканер BINBYTES-констант (D1/D2) — вложенный
        # pickle/marshal в данных, не в опкодах.
        findings.extend(self._scan_binbytes_constants(events, ctx))

        # 3. Контекстные правила (по всему потоку)
        findings.extend(self._contextual_rules(events, ctx))

        # 4. C1 (P0-15): dynamic_global → critical, только если этот _OBJ
        # реально достиг стока после него (REDUCE/BUILD/TAINT_SINK с
        # taint >= UNKNOWN). Иначе — базовая severity (minor в permissive).
        # Семантика «достижимость, а не имя» (S2b-3).
        findings = self._promote_dynamic_global(events, findings)

        return findings

    def _promote_dynamic_global(
            self, events: list[OpcodeEvent], findings: list[Finding],
    ) -> list[Finding]:
        """C1: dynamic_global после которого есть tainted-сток → critical."""
        dg_positions = [
            f.pos for f in findings
            if f.code == "dynamic_global" and f.severity != "critical"
        ]
        if not dg_positions:
            return findings
        sink_positions = {
            ev.pos for ev in events
            if (
                (ev.opcode in ("REDUCE_TAINT", "TAINT_SINK")
                 and ev.taint is not None and ev.taint >= Taint.UNKNOWN)
            )
        }
        if not sink_positions:
            return findings
        out: list[Finding] = []
        for f in findings:
            if f.code == "dynamic_global" and f.severity != "critical":
                if any(s > f.pos for s in sink_positions):
                    f = Finding(
                        severity="critical",
                        code="dynamic_global",
                        message=(
                            "STACK_GLOBAL with non-string stack "
                            "(tainted sink reached after)"
                        ),
                        pos=f.pos,
                        module_attr=f.module_attr,
                        inner_file=f.inner_file,
                    )
            out.append(f)
        return out

    # ── taint-стоки (P0.2, S2a) ────────────────────────────────
    _DEDUP_CODES = frozenset({
        "hard_block", "soft_major", "soft_minor",
        "reduce_return_hard_block", "reduce_return_soft_major",
        "reduce_return_soft_minor",
    })

    def _taint_findings(
            self,
            events: list[OpcodeEvent],
            ctx: RuleContext,
            prior: list[Finding],
            dp_positions: frozenset[int] = frozenset(),
    ) -> list[Finding]:
        """Finding на taint-стоке (REDUCE_TAINT).

        Дедуп: если на том же pos уже есть finding по имени/reduce_return,
        taint-сток не дублируется — приоритет у более специфичного кода.
        """
        covered_pos = {f.pos for f in prior if f.code in self._DEDUP_CODES}
        out: list[Finding] = []
        # P0-16b-1: DATA_PLANE_EXEC — payload в данных, не в опкодах.
        # Собираем pos, чтобы reduce_taint на том же pos не дублировался
        # (data_plane_exec специфичнее — приоритет у него).
        # dp_positions переданы из evaluate (16b-3): не пересчитываем.
        for ev in events:
            if ev.opcode != "DATA_PLANE_EXEC":
                continue
            out.append(Finding(
                severity="critical",
                code="data_plane_exec",
                message=(
                    f"data-plane exec: {ev.module_attr} called on "
                    f"embedded payload"
                ),
                pos=ev.pos,
                module_attr=ev.module_attr,
                inner_file=ctx.inner_file,
            ))
        for ev in events:
            if ev.opcode != "REDUCE_TAINT" or ev.taint is None:
                continue
            if ev.pos in covered_pos:
                continue
            if ev.pos in dp_positions:
                # data_plane_exec уже эмитирован на этом pos — не дублируем
                continue
            # Только HARD: SOFT_MAJOR/UNKNOWN уже покрыты soft_major/unknown_import
            # от module_attr. Иначе легитимные torch.*/OrderedDict дают сотни
            # reduce_taint major (шум на реальных моделях).
            if ev.taint != Taint.HARD:
                # P0-15 V1a: REDUCE с не-строковым callable (module_attr=None)
                # от tainted-глобала → сток достигнут, fail-closed.
                if ev.module_attr is None and ev.taint >= Taint.UNKNOWN:
                    out.append(Finding(
                        severity="critical",
                        code="data_plane_exec",
                        message=(
                            "REDUCE with non-string callable "
                            f"(taint={ev.taint.name}) — fail-closed"
                        ),
                        pos=ev.pos,
                        inner_file=ctx.inner_file,
                    ))
                continue
            out.append(Finding(
                severity="critical",
                code="reduce_taint",
                message=f"tainted value reaches REDUCE (taint={ev.taint.name})",
                pos=ev.pos,
                inner_file=ctx.inner_file,
            ))
        return out

    # ── taint-стоки BUILD/SETITEM/OBJ/INST (P1.3, P1.7) ────────
    _SINK_KINDS = frozenset({"BUILD", "SETITEM", "OBJ", "INST"})

    def _sink_findings(
            self,
            events: list[OpcodeEvent],
            ctx: RuleContext,
            prior: list[Finding],
    ) -> list[Finding]:
        """Finding на taint-стоке (TAINT_SINK).

        P1.7: BUILD на unknown-класс (не из SAFE_GLOBALS) с tainted state
        → минимум major (build_unknown_state).
        """
        covered = {(f.pos, f.code) for f in prior}
        out: list[Finding] = []
        for ev in events:
            if ev.opcode != "TAINT_SINK" or ev.taint is None:
                continue
            if ev.sink_kind not in self._SINK_KINDS:
                continue
            # P0-A: BUILD/OBJ на __main__-класс → major независимо от taint.
            # __setstate__/__init__ такого класса может вызвать os.system
            # даже при clean state (state не тащит taint, но код класса — да).
            # Специфичнее build_unknown_state — идёт раньше.
            if (
                ev.sink_kind in ("BUILD", "OBJ")
                and ev.module_attr is not None
                and ev.module_attr.split(".")[0] == "__main__"
            ):
                if (ev.pos, "main_class_sink") in covered:
                    continue
                out.append(Finding(
                    severity="major",
                    code="main_class_sink",
                    message=(
                        f"{ev.sink_kind} on __main__ class {ev.module_attr} "
                        f"(taint={ev.taint.name}); __setstate__/__init__ "
                        f"may execute arbitrary code"
                    ),
                    pos=ev.pos,
                    module_attr=ev.module_attr,
                    inner_file=ctx.inner_file,
                ))
                continue

            # P0-3: SETITEM/BUILD на sys.modules → major fail-closed
            # (подмена резолвера — «злая пара»; taint может быть CLEAN).
            if (
                    ev.sink_kind in ("SETITEM", "BUILD")
                    and ev.module_attr == "sys.modules"
            ):
                if (ev.pos, "sys_modules_override") in covered:
                    continue
                out.append(Finding(
                    severity="major",
                    code="sys_modules_override",
                    message=(
                        f"{ev.sink_kind} on sys.modules "
                        f"(taint={ev.taint.name}); подмена резолвера — "
                        f"«злая пара» двух чистых потоков"
                    ),
                    pos=ev.pos,
                    module_attr=ev.module_attr,
                    inner_file=ctx.inner_file,
                ))
                continue

            # P1-fix: SETITEM/BUILD на copyreg.dispatch_table → major fail-closed
            # (подмена резолвера — по объекту, не по taint; taint может быть CLEAN).
            # Тот же класс, что sys_modules_override / main_class_sink.
            if (
                    ev.sink_kind in ("SETITEM", "BUILD")
                    and ev.module_attr == "copyreg.dispatch_table"
            ):
                if (ev.pos, "dispatch_table_override") in covered:
                    continue
                out.append(Finding(
                    severity="major",
                    code="dispatch_table_override",
                    message=(
                        f"{ev.sink_kind} on copyreg.dispatch_table "
                        f"(taint={ev.taint.name}); подмена резолвера — "
                        f"по объекту, не по taint"
                    ),
                    pos=ev.pos,
                    module_attr=ev.module_attr,
                    inner_file=ctx.inner_file,
                ))
                continue

            if ev.taint == Taint.CLEAN:
                continue
            # P1-20c: OBJ/BUILD на сетевые модули (smtplib/socket/signal/sqlite3)
            # с tainted args (>= UNKNOWN) → critical (exfil/backdoor)
            if (
                    ev.sink_kind in ("OBJ", "BUILD")
                    and ev.module_attr is not None
                    and ev.module_attr.split(".")[0] in _EXFIL_MODULES
                    and ev.taint >= Taint.UNKNOWN
            ):
                if (ev.pos, "exfil_sink") in covered:
                    continue
                out.append(Finding(
                    severity="critical",
                    code="exfil_sink",
                    message=(
                        f"tainted value reaches {ev.sink_kind} on "
                        f"{ev.module_attr} (exfil/backdoor; taint={ev.taint.name})"
                    ),
                    pos=ev.pos,
                    module_attr=ev.module_attr,
                    inner_file=ctx.inner_file,
                ))
                continue
            
            # P1-19b: BUILD на _reconstructor/__newobj__ с tainted state → major
            # (они в SAFE_GLOBALS — build_unknown_state не сработает; отдельное правило)
            if (
                ev.sink_kind == "BUILD"
                and ev.module_attr in _RECONSTRUCTOR_GLOBALS
                and ev.taint >= Taint.UNKNOWN
            ):
                if (ev.pos, "reconstructor_tainted") in covered:
                    continue
                out.append(Finding(
                    severity="major",
                    code="reconstructor_tainted",
                    message=(
                        f"BUILD on {ev.module_attr} with tainted state "
                        f"(taint={ev.taint.name})"
                    ),
                    pos=ev.pos,
                    module_attr=ev.module_attr,
                    inner_file=ctx.inner_file,
                ))
                continue
            # P1.7: BUILD на unknown-класс с tainted state → major
            if (
                ev.sink_kind == "BUILD"
                and ev.module_attr is not None
                and ev.module_attr not in SAFE_GLOBALS
                and ev.taint >= Taint.SOFT_MINOR
            ):
                if (ev.pos, "build_unknown_state") in covered:
                    continue
                out.append(Finding(
                    severity="major",
                    code="build_unknown_state",
                    message=(
                        f"BUILD on unknown class {ev.module_attr} "
                        f"with tainted state (taint={ev.taint.name})"
                    ),
                    pos=ev.pos,
                    module_attr=ev.module_attr,
                    inner_file=ctx.inner_file,
                ))
                continue
            if (ev.pos, "sink_taint") in covered:
                continue
            out.append(Finding(
                severity=taint_to_severity(ev.taint),
                code="sink_taint",
                message=(
                    f"tainted value reaches {ev.sink_kind} "
                    f"(taint={ev.taint.name})"
                ),
                pos=ev.pos,
                module_attr=ev.module_attr,
                inner_file=ctx.inner_file,
            ))
        return out


    # ── P0-16b-2: сканер BINBYTES-констант (D1/D2) ─────────────
    # magic bytes: pickle (0x80), marshal code-object (0xe3 py3 / 0x63 py2)
    _NESTED_PICKLE_MAGIC = (b"\x80",)
    _NESTED_MARSHAL_MAGIC = (b"\xe3", b"\x63")

    def _scan_binbytes_constants(
            self, events: list[OpcodeEvent], ctx: RuleContext,
    ) -> list[Finding]:
        """D1/D2: BINBYTES*-константа с pickle/marshal-magic → nested_*_possible.

        Дёшево: проверка первых байтов payload, без декодирования base64/zlib
        (D3 — отдельно, калибруется на легитимных фикстурах).
        """
        out: list[Finding] = []
        for ev in events:
            payload = ev.payload
            if not payload:
                continue
            head = payload[:1]
            if head in self._NESTED_PICKLE_MAGIC:
                out.append(Finding(
                    severity="major",
                    code="nested_pickle_possible",
                    message=(
                        f"BINBYTES constant starts with pickle magic "
                        f"(0x80) at pos {ev.pos}"
                    ),
                    pos=ev.pos,
                    inner_file=ctx.inner_file,
                ))
            elif head in self._NESTED_MARSHAL_MAGIC:
                out.append(Finding(
                    severity="major",
                    code="nested_marshal_possible",
                    message=(
                        f"BINBYTES constant starts with marshal code-object "
                        f"magic ({head.hex()}) at pos {ev.pos}"
                    ),
                    pos=ev.pos,
                    inner_file=ctx.inner_file,
                ))
        return out


    # ── отдельный module.attr ──────────────────────────────────
    def _match_module_attr(
            self, ev: OpcodeEvent, ctx: RuleContext, reached: frozenset[str],
            dp_positions: frozenset[int] = frozenset(),
    ) -> Finding | None:
        full = ev.reduce_return or ev.module_attr or ""
        code_prefix = "reduce_return_" if ev.reduce_return else ""
        if full in HARD_BLOCK:
            # P0-15 (7а): RCE-подмножество всегда critical на достигнутом стоке.
            # REDUCE_RETURN — достигнут по определению; иначе — только если
            # REDUCE_TAINT с этим module_attr реально был (full in reached).
            # Не-RCE hard_block (operator.*, functools.partial, types.*) —
            # S2b-3: minor если not reached (не ломаем «os.system за POP»).
            is_rce = full in _HARD_RCE
            is_reached = bool(code_prefix) or full in reached
            if is_rce and (code_prefix or full in reached):
                return Finding(
                    severity="critical",
                    code=f"{code_prefix}hard_block" if code_prefix else "hard_block",
                    message=f"{full} ({HARD_BLOCK[full]})",
                    pos=ev.pos, module_attr=full, inner_file=ctx.inner_file,
                )
            return Finding(
                severity="critical" if is_reached else "minor",
                code=f"{code_prefix}hard_block" if code_prefix else "hard_block",
                message=(
                    f"{full} ({HARD_BLOCK[full]})"
                    if is_reached else
                    f"{full} ({HARD_BLOCK[full]}; not reached any sink)"
                ),
                pos=ev.pos, module_attr=full, inner_file=ctx.inner_file,
            )
        module = full.split(".")[0]
        # P0-16b-3: если на этом pos уже есть data_plane_exec (16b-1) —
        # не дублируем soft_major (data_plane_exec критичнее и в dangerous[]).
        # Только при dp_positions: pickle.loads БЕЗ payload (легитимный)
        # сохраняет soft_major.
        if full in DATA_PLANE_CALLABLES and ev.pos in dp_positions:
            return None
        # P0-2.2: dill — не pickle; не эмулируется как pickle-совместимый.
        # dill-гаджет (__main__-callable / _create_function / _create_code) —
        # unknown_global_strict (major, warnings[]); прочие dill.* — unsupported_format.
        _DILL_GADGETS = {
            "__builtin__.__main__",
            "dill._dill._create_function",
            "dill._dill._create_code",
        }
        if full in _DILL_GADGETS:
            return Finding(
                severity="major",
                code=f"{code_prefix}unknown_global_strict" if code_prefix else "unknown_global_strict",
                message=f"{full} (dill gadget; dill — не pickle)",
                pos=ev.pos,
                module_attr=full,
                inner_file=ctx.inner_file,
            )
        if module == "dill":
            return Finding(
                severity="major",
                code="unsupported_format",
                message="dill — не pickle; не эмулируется как pickle-совместимый",
                pos=ev.pos,
                module_attr=full,
                inner_file=ctx.inner_file,
            )
        if module in SOFT_MODULES_MAJOR:
            return Finding(
                severity="major",
                code=f"{code_prefix}soft_major" if code_prefix else "soft_major",
                message=f"{full} ({SOFT_MODULES_MAJOR[module]})",
                pos=ev.pos,
                module_attr=full,
                inner_file=ctx.inner_file,
            )
        if module in SOFT_MODULES_MINOR:
            return Finding(
                severity="minor",
                code=f"{code_prefix}soft_minor" if code_prefix else "soft_minor",
                message=f"{full} ({SOFT_MODULES_MINOR[module]})",
                pos=ev.pos,
                module_attr=full,
                inner_file=ctx.inner_file,
            )
        if ctx.strict_allowlist and full not in SAFE_GLOBALS:
            return Finding(
                severity="major",
                code="unknown_global_strict",
                message=f"{full} not in allowlist (strict_allowlist)",
                pos=ev.pos,
                module_attr=full,
                inner_file=ctx.inner_file,
            )
        return Finding(
            severity="minor",
            code=f"{code_prefix}unknown_import" if code_prefix else "unknown_import",
            message=f"imports {full}",
            pos=ev.pos,
            module_attr=full,
            inner_file=ctx.inner_file,
        )

    # ── аномалии эмулятора ─────────────────────────────────────
    def _anomaly_to_finding(self, ev: OpcodeEvent, ctx: RuleContext) -> Finding:
        anomaly = ev.anomaly or "unknown"
        if anomaly == "taint_budget_exhausted":
            # fail-closed: taint-анализ не завершён → major (V1a: fail в balanced)
            return Finding(
                severity="major", code="taint_budget_exhausted",
                message="taint budget exhausted; result is fail-closed (unknown→major)",
                pos=ev.pos, inner_file=ctx.inner_file,
            )
        if anomaly == "dynamic_global":
            # Базовая severity; C1-повышение до critical — в evaluate().
            sev: Severity = "minor" if ctx.policy == "permissive" else "critical"
            return Finding(
                severity=sev, code="dynamic_global",
                message=f"STACK_GLOBAL with non-string stack ({anomaly})",
                pos=ev.pos, inner_file=ctx.inner_file,
            )
        if anomaly == "multi_stream":
            return Finding(
                severity="major", code="multi_stream",
                message="multiple pickle streams in one file",
                pos=ev.pos, inner_file=ctx.inner_file,
            )
        if anomaly == "too_many_streams":
            return Finding(
                severity="major", code="too_many_streams",
                message="too many pickle streams",
                pos=ev.pos, inner_file=ctx.inner_file,
            )
        if anomaly == "stack_underflow":
            return Finding(
                severity="major", code="stack_underflow",
                message="STACK_GLOBAL with insufficient stack",
                pos=ev.pos, inner_file=ctx.inner_file,
            )
        if anomaly == "memo_miss":
            # P0-15: fail-closed — memo_miss = рассинхрон эмулятора с CPython
            return Finding(
                severity="critical", code="memo_miss_fail_closed",
                message="BINGET of unknown memo slot (fail-closed)",
                pos=ev.pos, inner_file=ctx.inner_file,
            )
        if anomaly in ("unknown_opcode", "bad_global_arg"):
            # P0-15: неизвестный/неисполнимый опкод = стек недостоверен
            return Finding(
                severity="critical", code="unknown_opcode_fail_closed",
                message=f"emulator could not process opcode ({anomaly})",
                pos=ev.pos, inner_file=ctx.inner_file,
            )
        # прочие аномалии — fail-closed
        return Finding(
            severity="critical", code="unknown_opcode_fail_closed",
            message=f"emulator anomaly: {anomaly}",
            pos=ev.pos, inner_file=ctx.inner_file,
        )

    # ── контекстные правила ────────────────────────────────────
    def _contextual_rules(
        self, events: list[OpcodeEvent], ctx: RuleContext,
    ) -> list[Finding]:
        out: list[Finding] = []

        # R1: REDUCE повышает severity, если вызывается опасный global.
        # Не добавляет critical сам по себе — иначе легитимный numpy.array даёт fail.
        has_stack_global = any(e.opcode == "STACK_GLOBAL" for e in events)
        if has_stack_global and ctx.reduce_count > 0:
            # S2b-3: reduce_chain только если hard-global реально достиг стока
            # (REDUCE_TAINT >= HARD). Иначе os.system за POP давал ложный critical.
            reached: frozenset[str] = frozenset(
                e.module_attr for e in events
                if e.opcode == "REDUCE_TAINT"
                and e.taint is not None and e.taint >= Taint.HARD
                and e.module_attr
            )
            hard_attrs = [
                e.module_attr for e in events
                if e.module_attr and e.module_attr in HARD_BLOCK
            ]
            hard_reached = [a for a in hard_attrs if a in reached]
            soft_attrs = [
                e.module_attr for e in events
                if e.module_attr and e.module_attr.split(".")[0] in SOFT_MODULES_MAJOR
            ]
            if hard_reached:
                out.append(Finding(
                    severity="critical",
                    code="reduce_chain",
                    message=f"REDUCE on hard-blocked global: {hard_reached[0]}",
                    pos=-1, inner_file=ctx.inner_file,
                ))
            elif soft_attrs:
                out.append(Finding(
                    severity="major",
                    code="reduce_chain_soft",
                    message=f"REDUCE on soft global: {soft_attrs[0]}",
                    pos=-1, inner_file=ctx.inner_file,
                ))

        # R2: >2 REDUCE в потоке → major
        if ctx.reduce_count > 2:
            out.append(Finding(
                severity="major",
                code="many_reduces",
                message=f"{ctx.reduce_count} REDUCE calls in one stream",
                pos=-1, inner_file=ctx.inner_file,
            ))

        # R3: REDUCE → BUILD подряд → major
        if ctx.reduce_build_count > 0:
            out.append(Finding(
                severity="major",
                code="reduce_build",
                message=f"{ctx.reduce_build_count} REDUCE→BUILD pair(s) in one stream",
                pos=-1, inner_file=ctx.inner_file,
            ))


        # P1.6: multi_stream_global удалён. Severity файла = max по потокам
        # (агрегация в VerdictAggregator: findings собираются по всем events,
        # critical в любом потоке → fail). Отдельное правило дублировало
        # reduce_taint/hard_block во втором потоке и давало ложный critical
        # при легитимном multi-stream без опасного стока.
        return out












