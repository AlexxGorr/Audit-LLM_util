"""Эмуляция стека pickle: резолв STACK_GLOBAL/INST/OBJ, memo, multi-stream.

Не исполняет pickle — только дизассемблирует и моделирует стек,
чтобы корректно разрешать module.attr в обход обфускации.
"""
from __future__ import annotations

import io
import pickletools
from dataclasses import dataclass, field
from typing import Any, Callable

from auditllm.checks.pickle_scan.taint import Taint, max_taint, taint_of_global


class _Mark:
    __slots__ = ()


class _Obj:
    __slots__ = ()


class _ReduceObj(_Obj):
    """Результат REDUCE (отличается от _OBJ NEWOBJ/OBJ/INST).

    P1-19a: reduce_build по паре «объект — результат REDUCE» + BUILD,
    независимо от POP/DUP/MEMOIZE между ними (эксплойт уходит из
    last_was_reduce, который сбрасывается на любом опкоде).
    callable — module.attr REDUCE (для фильтра SAFE_GLOBALS: reduce_build
    только для не-SAFE callable — иначе _rebuild_tensor_v2/OrderedDict
    дают ложный reduce_build на легитимных torch-моделях).
    """
    __slots__ = ("callable",)

    def __init__(self, callable_: str | None = None) -> None:
        self.callable = callable_


_MARK = _Mark()
_OBJ = _Obj()


@dataclass
class OpcodeEvent:
    opcode: str
    pos: int
    module_attr: str | None = None
    reduce_return: str | None = None
    anomaly: str | None = None  # dynamic_global / stack_underflow / multi_stream / memo_miss
    taint: Taint | None = None  # taint значения на стеке после операции (для стоков)
    sink_kind: str | None = None  # BUILD / SETITEM / OBJ / INST — taint-сток
    payload: bytes | None = None  # P0-16b-2: BINBYTES* сырые байты (D1/D2 сканер)


@dataclass
class EmulatorResult:
    events: list[OpcodeEvent] = field(default_factory=list)
    reduce_count: int = 0
    reduce_build_count: int = 0
    stream_count: int = 0
    disassembly: list[dict] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)
    truncated: bool = False
    taint_budget_exhausted: bool = False
    # P0-F: EXT* встречен — реестр расширений целевого unpickler'а
    # неизвестен (copyreg._extension_registry не резолвим — приватный,
    # не гарантирован; вердикт не гарантирован).
    ext_registry_unresolved: bool = False


_STR_OPCODES = frozenset({
    "SHORT_BINUNICODE", "BINUNICODE", "UNICODE",
    "BINUNICODE8", "SHORT_BINSTRING", "BINSTRING", "STRING",
})
_STR_CONCAT_OPCODES = frozenset({"BINARY_ADD", "BUILD_STRING"})
_SLICE_OPCODES = frozenset({"SLICE1", "SLICE2", "SLICE3"})
_PUSH_OBJ = frozenset({
    "NONE", "NEWTRUE", "NEWFALSE", "INT", "BININT", "BININT1", "BININT2",
    "LONG", "LONG1", "LONG4", "FLOAT", "BINFLOAT",
    "BINBYTES", "SHORT_BINBYTES", "BINBYTES8",
    "EMPTY_LIST", "EMPTY_TUPLE", "EMPTY_DICT", "EMPTY_SET",
})
# P0-16a: out-of-band ссылки и payload-носители. Эмулятор их не резолвит:
# EXT* — copyreg._extension_registry, PERSID — persistent_load,
# NEXT_BUFFER — buffer_callback, BYTEARRAY8 — bytearray-payload.
# Резолвит их *целевой* unpickler, не эмулятор → UNKNOWN (не CLEAN),
# иначе тихий пропуск (EXT-registry обходит SOTA-сканеры с 100% FNR).
_PUSH_UNKNOWN = frozenset({
    "EXT1", "EXT2", "EXT4", "PERSID", "BINPERSID", "NEXT_BUFFER",
    "BYTEARRAY8",
})


# ── Статический резолв возвращаемого значения REDUCE ───────────
# callable (module.attr) -> функция(args: list[Any]) -> str | None
# Возвращает строковое представление "module.attr", которое вернёт вызов,
# или None, если разрешить статически нельзя.
def _resolve_pkgutil_resolve_name(args: list[Any]) -> str | None:
    """pkgutil.resolve_name('os:system') -> 'os.system'."""
    if not args or not isinstance(args[0], str):
        return None
    spec = args[0]
    if ":" in spec:
        module, _, attr = spec.partition(":")
        return f"{module}.{attr}" if module and attr else None
    return None


def _resolve_getattr(args: list[Any]) -> str | None:
    """getattr('module.attr', 'name') -> 'module.attr.name'."""
    if len(args) < 2 or not isinstance(args[0], str) or not isinstance(args[1], str):
        return None
    return f"{args[0]}.{args[1]}"


def _resolve_attrgetter(args: list[Any]) -> str | None:
    """operator.attrgetter('name')('module.attr') -> 'module.attr.name'.

    В pickle attrgetter сначала вызывается с именем атрибута (возвращает
    callable), потом результат вызывается с объектом. Первый REDUCE даёт
    callable — его статически не разрешить без промежуточного состояния.
    Поэтому ловим только паттерн, где args — уже объект (строка module.attr).
    """
    return None


def _resolve_operator_methodcaller(args: list[Any]) -> str | None:
    return None


_REDUCE_RESOLVERS: dict[str, Callable[[list[Any]], str | None]] = {
    "pkgutil.resolve_name": _resolve_pkgutil_resolve_name,
    "getattr": _resolve_getattr,
    "operator.attrgetter": _resolve_attrgetter,
    "operator.methodcaller": _resolve_operator_methodcaller,
}


# P0-16b-1: callables, исполняющие payload из данных (не из опкодов).
# REDUCE с таким callable и bytes-аргументом (или tainted args) —
# data-plane exec, critical во всех политиках.
DATA_PLANE_CALLABLES: frozenset[str] = frozenset({
    "pickle.loads", "pickle.load", "_pickle.loads",
    "marshal.loads", "marshal.load",
    "codecs.decode", "_codecs.decode",
    "zlib.decompress", "zlib.decompressobj",
    "gzip.decompress",
    "bz2.decompress", "lzma.decompress",
    "builtins.compile",
    "types.FunctionType", "types.CodeType",
    "dill._create_function", "dill.loads",
    "cloudpickle.loads",
})


class OpcodeEmulator:
    MAX_STREAMS = 8
    MAX_DISASSEMBLY = 1000
    TAINT_BUDGET_OPS = 50000  # default; override via __init__
    MAX_BINBYTES_PAYLOAD = 64 * 1024  # P0-16b-2: лимит payload для сканера констант
    _PICKLE_PROTO_BYTES = (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")

    def __init__(self, taint_budget_ops: int | None = None) -> None:
        if (
            taint_budget_ops is not None
            and isinstance(taint_budget_ops, int)
            and taint_budget_ops > 0
        ):
            self.taint_budget_ops = taint_budget_ops
        else:
            self.taint_budget_ops = self.TAINT_BUDGET_OPS


    # P1-fix: валидные начала потоков (PROTO 1..5 + protocol 0/1).
    # Хвост после STOP (данные тензора) — не поток: не parse_error, не MULTI_STREAM.
    _PICKLE_PROTO_BYTES = (b"\x80\x01", b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05")
    _PICKLE_V0_STARTS = (b"(", b"c", b"I", b"F", b"L", b"S", b"V", b"d", b"l", b"p", b"g")
    _PICKLE_V1_STARTS = (b"}", b"]", b")", b"K", b"G", b"J", b"T", b"U", b"X", b"q", b"h", b"B")

    def run(self, data: bytes, truncated: bool = False) -> EmulatorResult:
        res = EmulatorResult(truncated=truncated)
        offset = 0
        n = len(data)
        while offset < n:
            if res.stream_count >= self.MAX_STREAMS:
                res.events.append(OpcodeEvent("MULTI_STREAM", offset, anomaly="too_many_streams"))
                break
            if not self._is_stream_start(data, offset):
                break
            stop_pos = self._run_one(data, offset, res)
            if stop_pos is None:
                break
            res.stream_count += 1
            offset = stop_pos + 1
            # MULTI_STREAM — только если следующий поток валиден;
            # хвост (данные тензора) — не поток
            if offset < n and self._is_stream_start(data, offset):
                res.events.append(OpcodeEvent("MULTI_STREAM", offset, anomaly="multi_stream"))
        return res

    def _is_stream_start(self, data: bytes, offset: int) -> bool:
        """PROTO 1..5 (0x80 + версия) или protocol 0/1 (первый байт-опкод)."""
        if data[offset:offset + 2] in self._PICKLE_PROTO_BYTES:
            return True
        if data[offset:offset + 1] in self._PICKLE_V0_STARTS:
            return True
        if data[offset:offset + 1] in self._PICKLE_V1_STARTS:
            return True
        return False

    # ── один поток ──────────────────────────────────────────────
    def _run_one(self, data: bytes, offset: int, res: EmulatorResult) -> int | None:
        stack: list[Any] = []
        taint: list[Taint] = []
        memo: dict[int, Any] = {}
        taint_memo: dict[int, tuple[Taint, int]] = {}
        memo_gen: dict[int, int] = {}
        ops_seen = 0
        state: dict[str, Any] = {
            "taint_budget_exhausted": False,
        }
        stop_pos: int | None = None
        try:
            for opcode, arg, pos in pickletools.genops(io.BytesIO(data[offset:])):
                abs_pos = offset + pos
                ops_seen += 1
                if ops_seen > self.taint_budget_ops:
                    state["taint_budget_exhausted"] = True
                self._record(res, opcode.name, arg, abs_pos)
                self._process(
                    opcode.name, arg, abs_pos, stack, taint,
                    memo, taint_memo, memo_gen, res, state,
                )
                if opcode.name == "STOP":
                    stop_pos = abs_pos
                    break
        except Exception as e:  # noqa: BLE001 — любой сбой парсинга = сигнал
            res.parse_errors.append(f"at {offset}: {e}")
            return None
        if state["taint_budget_exhausted"]:
            res.taint_budget_exhausted = True
            res.events.append(OpcodeEvent(
                "TAINT_BUDGET", stop_pos or offset,
                anomaly="taint_budget_exhausted",
            ))
        return stop_pos

    # ── дизассемблер ────────────────────────────────────────────
    def _record(self, res: EmulatorResult, name: str, arg: Any, pos: int) -> None:
        if len(res.disassembly) >= self.MAX_DISASSEMBLY:
            return
        arg_repr = repr(arg) if arg is not None else ""
        res.disassembly.append({"pos": pos, "opcode": name, "arg": arg_repr[:80]})

    # ── семантика опкодов ───────────────────────────────────────
    def _process(self, name, arg, pos, stack: list, taint: list,
                 memo: dict, taint_memo: dict, memo_gen: dict,
                 res: EmulatorResult, state: dict) -> None:
        off = state["taint_budget_exhausted"]

        def t_push(t: Taint) -> None:
            if not off:
                taint.append(t)

        def t_pop() -> Taint:
            if not off and taint:
                return taint.pop()
            return Taint.CLEAN

        def t_peek() -> Taint:
            if not off and taint:
                return taint[-1]
            return Taint.CLEAN

        def t_drain(n: int) -> list[Taint]:
            if off or n <= 0:
                return []
            return [taint.pop() for _ in range(min(n, len(taint)))]

        if name in _STR_OPCODES and isinstance(arg, str):
            stack.append(arg)
            t_push(Taint.CLEAN)
        elif name in _PUSH_OBJ:
            # P0-16b-1: BINBYTES* кладут сырые байты (payload), не _OBJ —
            # иначе REDUCE не видит data-plane-аргумент.
            if name in ("BINBYTES", "SHORT_BINBYTES", "BINBYTES8") and isinstance(arg, (bytes, bytearray)):
                stack.append(bytes(arg))
                # P0-16b-2: эмитим payload для сканера констант (D1/D2).
                # Лимит: не тащим в events гигантские bytes (torch-тензоры).
                if len(arg) <= self.MAX_BINBYTES_PAYLOAD:
                    res.events.append(OpcodeEvent(
                        name, pos, payload=bytes(arg),
                    ))
                # P0-2.3: BINBYTES с pickle magic (0x80) -> UNKNOWN (не CLEAN):
                # строка из кусков (BINBYTES 0x80 + BINUNICODE -> BINARY_ADD)
                # должна нести taint до data_plane_exec.
                t_push(Taint.UNKNOWN if bytes(arg).startswith(b"\x80") else Taint.CLEAN)
            else:
                stack.append(_OBJ)
                t_push(Taint.CLEAN)
        elif name in _PUSH_UNKNOWN:
            # P0-16a: резолв отложен на целевой unpickler → taint неизвестен
            stack.append(_OBJ)
            t_push(Taint.UNKNOWN)
            # P0-F: EXT* — реестр расширений целевого unpickler'а неизвестен
            if name in ("EXT1", "EXT2", "EXT4"):
                res.ext_registry_unresolved = True
        elif name == "MARK":
            stack.append(_MARK)
            # MARK — сентинел в stack, в taint-стеке его нет (синхронизация
            # через len(items) в _pop_mark/t_drain).
        elif name == "POP":
            if stack:
                stack.pop()
                t_pop()
        elif name == "POP_MARK":
            items = self._pop_mark(stack)
            t_drain(len(items))
        elif name == "DUP":
            if stack:
                stack.append(stack[-1])
                t_push(t_peek())
        elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
            if stack and isinstance(arg, int):
                memo[arg] = stack[-1]
                if not off:
                    memo_gen[arg] = memo_gen.get(arg, 0) + 1
                    taint_memo[arg] = (t_peek(), memo_gen[arg])
        elif name == "MEMOIZE":
            if stack:
                key = len(memo)
                memo[key] = stack[-1]
                if not off:
                    memo_gen[key] = memo_gen.get(key, 0) + 1
                    taint_memo[key] = (t_peek(), memo_gen[key])
        elif name in ("GET", "BINGET", "LONG_BINGET"):
            if isinstance(arg, int) and arg in memo:
                stack.append(memo[arg])
                if not off:
                    cell = taint_memo.get(arg)
                    t_push(cell[0] if cell else Taint.UNKNOWN)
            else:
                res.events.append(OpcodeEvent(name, pos, anomaly="memo_miss"))
                t_push(Taint.UNKNOWN)
        elif name == "GLOBAL":
            full = self._emit_module_attr(name, arg, pos, res)
            # A: кладём резолвнутый full (str), чтобы REDUCE_TAINT.module_attr
            # видел источник и reached срабатывал для протокола 0/1.
            stack.append(full if full else _OBJ)
            t_push(taint_of_global(full) if full else Taint.UNKNOWN)
        elif name == "INST":
            full = self._emit_module_attr(name, arg, pos, res)
            items = self._pop_mark(stack)
            t_items = t_drain(len(items))
            t_cls = taint_of_global(full) if full else Taint.UNKNOWN
            t_sink = max_taint(t_cls, *t_items) if t_items else t_cls
            if t_sink != Taint.CLEAN:
                res.events.append(OpcodeEvent(
                    "TAINT_SINK", pos, taint=t_sink, sink_kind="INST",
                    module_attr=full,
                ))
            stack.append(full if full else _OBJ)
            t_push(t_cls)
        elif name == "STACK_GLOBAL":
            if len(stack) < 2:
                res.events.append(OpcodeEvent(name, pos, anomaly="stack_underflow"))
                return
            attr = stack.pop()
            module = stack.pop()
            t_pop()
            t_pop()
            if not isinstance(module, str) or not isinstance(attr, str):
                res.events.append(OpcodeEvent(name, pos, anomaly="dynamic_global"))
                stack.append(_OBJ)
                t_push(Taint.UNKNOWN)
            else:
                full = f"{module}.{attr}"
                res.events.append(OpcodeEvent(name, pos, module_attr=full))
                stack.append(full)
                t_push(taint_of_global(full))
        elif name in ("TUPLE", "LIST", "DICT", "SET", "FROZENSET"):
            items = self._pop_mark(stack)
            t_items = t_drain(len(items))
            stack.append(_OBJ)
            t_push(max_taint(*t_items))
        elif name in ("APPENDS", "SETITEMS", "ADDITEMS"):
            items = self._pop_mark(stack)
            t_items = t_drain(len(items))
            # P1.3: taint элементов поднимается в контейнер (верх taint-стека).
            if not off and taint and t_items:
                taint[-1] = max_taint(taint[-1], *t_items)
        elif name in ("TUPLE1", "TUPLE2", "TUPLE3"):
            n = {"TUPLE1": 1, "TUPLE2": 2, "TUPLE3": 3}[name]
            items = []
            t_items = []
            for _ in range(n):
                if stack:
                    items.append(stack.pop())
                    t_items.append(t_pop())
            items.reverse()
            t_items.reverse()
            stack.append(tuple(items))
            t_push(max_taint(*t_items))
        elif name == "APPEND":
            if stack:
                stack.pop()
                val_t = t_pop()
                # P1.3: taint значения не теряется — поднимаем taint контейнера.
                if not off and taint:
                    taint[-1] = max_taint(taint[-1], val_t)
        elif name == "SETITEM":
            # P1.3: tainted-ключ/значение → SETITEM-сток.
            t_val = t_pop()
            t_key = t_pop()
            for _ in range(2):
                if stack:
                    stack.pop()
            # P0-3: module_attr — dict на стеке (после pop key/val) — для
            # sys.modules (подмена резолвера — «злая пара»).
            module_attr = stack[-1] if stack and isinstance(stack[-1], str) else None
            t_sink = max_taint(t_key, t_val)
            # P0-3: sys.modules — сток независимо от taint (подмена резолвера,
            # значение может быть clean).
            if t_sink != Taint.CLEAN or module_attr == "sys.modules":
                res.events.append(OpcodeEvent(
                    "TAINT_SINK", pos, taint=t_sink, sink_kind="SETITEM",
                    module_attr=module_attr,
                ))
        elif name == "REDUCE":
            res.reduce_count += 1
            args = stack.pop() if stack else None
            t_args = t_pop()
            callable_ = stack.pop() if stack else None
            t_call = t_pop()
            reduce_return = self._resolve_reduce_return(callable_, args, pos, res)
            # P1-19a: результат REDUCE — _ReduceObj (с callable для фильтра SAFE)
            stack.append(_ReduceObj(callable_ if isinstance(callable_, str) else None))
            state["last_reduce_callable"] = callable_ if isinstance(callable_, str) else None
            t_reduce = max_taint(t_call, t_args)
            t_push(t_reduce)
            res.events.append(OpcodeEvent(
                "REDUCE_TAINT", pos, taint=t_reduce,
                module_attr=callable_ if isinstance(callable_, str) else None,
            ))
            if reduce_return:
                res.events.append(OpcodeEvent(
                    "REDUCE_RETURN", pos, reduce_return=reduce_return,
                    taint=t_reduce,
                ))
            # P0-16b-1: data-plane exec — payload в аргументе, не в опкоде.
            if isinstance(callable_, str) and callable_ in DATA_PLANE_CALLABLES:
                if isinstance(args, (bytes, bytearray)):
                    res.events.append(OpcodeEvent(
                        "DATA_PLANE_EXEC", pos, module_attr=callable_,
                        taint=Taint.HARD,
                    ))
                elif t_args >= Taint.UNKNOWN:
                    res.events.append(OpcodeEvent(
                        "DATA_PLANE_EXEC", pos, module_attr=callable_,
                        taint=Taint.HARD,
                    ))
        elif name == "BUILD":
            # P1-19a: reduce_build по паре «_ReduceObj (результат REDUCE) +
            # BUILD» — независимо от POP/DUP/MEMOIZE между ними.
            # Только для не-SAFE_GLOBALS callable: _rebuild_tensor_v2/OrderedDict
            # (SAFE) дают ложный reduce_build на легитимных torch-моделях.
            if stack and len(stack) >= 2 and isinstance(stack[-2], _ReduceObj):
                _cb = stack[-2].callable
                _safe = False
                if _cb is not None:
                    from auditllm.checks.pickle_scan.rules import SAFE_GLOBALS
                    _safe = _cb in SAFE_GLOBALS
                if not _safe:
                    res.reduce_build_count += 1
            if stack:
                obj = stack[-2] if len(stack) >= 2 else None
                # A: если объект — _OBJ после REDUCE, берём callable из state.
                module_attr = obj if isinstance(obj, str) else state.get("last_reduce_callable")
                state_t = t_pop()
                t_obj = t_peek()
                stack.pop()
                t_sink = max_taint(t_obj, state_t)
                # P1-19b: BUILD — объект получил tainted state → taint объекта
                # = t_sink (memo-taint от BUILD: BINPUT после BUILD видит t_sink)
                if not off and taint:
                    taint[-1] = t_sink
                res.events.append(OpcodeEvent(
                    "TAINT_SINK", pos, taint=t_sink, sink_kind="BUILD",
                    module_attr=module_attr if isinstance(module_attr, str) else None,
                ))
        elif name == "NEWOBJ":
            # A: класс под args; если резолвнут в full (str) — сохраняем как
            # module_attr для BUILD-стока (P1.7).
            cls = stack[-2] if len(stack) >= 2 else None
            for _ in range(2):
                if stack:
                    stack.pop()
                    t_pop()
            stack.append(cls if isinstance(cls, str) else _OBJ)
            t_push(Taint.UNKNOWN)
        elif name == "NEWOBJ_EX":
            cls = stack[-3] if len(stack) >= 3 else None
            for _ in range(3):
                if stack:
                    stack.pop()
                    t_pop()
            stack.append(cls if isinstance(cls, str) else _OBJ)
            t_push(Taint.UNKNOWN)
        elif name == "OBJ":
            items = self._pop_mark(stack)
            t_items = t_drain(len(items))
            cls = stack[-1] if stack else None
            t_cls = t_pop() if stack else Taint.CLEAN
            if stack:
                stack.pop()  # class
            t_sink = max_taint(t_cls, *t_items) if t_items else t_cls
            # P0-A: эмитим всегда (как BUILD), чтобы __main__+OBJ с clean
            # args доходил до _sink_findings (main_class_sink).
            res.events.append(OpcodeEvent(
                "TAINT_SINK", pos, taint=t_sink, sink_kind="OBJ",
                module_attr=cls if isinstance(cls, str) else None,
            ))
            stack.append(_OBJ)
            t_push(Taint.UNKNOWN)
        elif name == "READONLY_BUFFER":
            if stack:
                stack.pop()
                t_pop()
            stack.append(_OBJ)
            t_push(Taint.CLEAN)
        elif name in _STR_CONCAT_OPCODES:
            if name == "BUILD_STRING" and isinstance(arg, int) and arg > 0:
                t_items = t_drain(arg)
                for _ in range(arg):
                    if stack:
                        stack.pop()
                stack.append("")
                t_push(max_taint(*t_items) if t_items else Taint.CLEAN)
            else:
                t_right = t_pop()
                t_left = t_pop()
                for _ in range(2):
                    if stack:
                        stack.pop()
                stack.append("")
                t_push(max_taint(t_left, t_right))
        elif name in _SLICE_OPCODES:
            n_args = {"SLICE1": 1, "SLICE2": 2, "SLICE3": 3}[name]
            t_args = t_drain(n_args)
            for _ in range(n_args):
                if stack:
                    stack.pop()
            t_obj = t_pop() if stack else Taint.CLEAN
            if stack:
                stack.pop()
            stack.append(_OBJ)
            t_push(max_taint(t_obj, *t_args) if t_args else t_obj)
        elif name in ("PROTO", "FRAME", "STOP"):
            pass  # без изменений стека
        else:
            res.events.append(OpcodeEvent(name, pos, anomaly="unknown_opcode"))
            res.parse_errors.append(f"unknown opcode {name} at {pos}")

    def _resolve_reduce_return(
            self, callable_: Any, args: Any, pos: int, res: EmulatorResult,
    ) -> str | None:
        """Статически разрешить возвращаемое значение REDUCE для известных гаджетов."""
        if not isinstance(callable_, str):
            return None
        resolver = _REDUCE_RESOLVERS.get(callable_)
        if resolver is None:
            return None
        # args должен быть списком/кортежем; в эмуляторе это _OBJ или список строк
        if isinstance(args, (list, tuple)):
            arg_list = list(args)
        else:
            arg_list = []
        try:
            return resolver(arg_list)
        except Exception:  # noqa: BLE001
            return None


    def _emit_module_attr(self, name: str, arg: Any, pos: int,
                          res: EmulatorResult) -> str | None:
        if isinstance(arg, tuple) and len(arg) == 2:
            module, attr = arg
        elif isinstance(arg, str):
            module, _, attr = arg.replace("\n", " ").partition(" ")
            attr = attr.strip()
        else:
            res.events.append(OpcodeEvent(name, pos, anomaly="bad_global_arg"))
            return None
        if module and attr:
            full = f"{module}.{attr}"
            res.events.append(OpcodeEvent(name, pos, module_attr=full))
            return full
        res.events.append(OpcodeEvent(name, pos, anomaly="bad_global_arg"))
        return None

    @staticmethod
    def _pop_mark(stack: list) -> list:
        items: list[Any] = []
        while stack:
            x = stack.pop()
            if x is _MARK:
                return items
            items.append(x)
        return items  # MARK не найден — малформированный поток, caller решит




    