"""Эмуляция стека pickle: резолв STACK_GLOBAL/INST/OBJ, memo, multi-stream.

Не исполняет pickle — только дизассемблирует и моделирует стек,
чтобы корректно разрешать module.attr в обход обфускации.
"""
from __future__ import annotations

import io
import pickletools
from dataclasses import dataclass, field
from typing import Any, Callable


class _Mark:
    __slots__ = ()


class _Obj:
    __slots__ = ()


_MARK = _Mark()
_OBJ = _Obj()


@dataclass
class OpcodeEvent:
    opcode: str
    pos: int
    module_attr: str | None = None
    reduce_return: str | None = None
    anomaly: str | None = None  # dynamic_global / stack_underflow / multi_stream / memo_miss


@dataclass
class EmulatorResult:
    events: list[OpcodeEvent] = field(default_factory=list)
    reduce_count: int = 0
    reduce_build_count: int = 0
    stream_count: int = 0
    disassembly: list[dict] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)
    truncated: bool = False


_STR_OPCODES = frozenset({
    "SHORT_BINUNICODE", "BINUNICODE", "UNICODE",
    "BINUNICODE8", "SHORT_BINSTRING", "BINSTRING", "STRING",
})
_PUSH_OBJ = frozenset({
    "NONE", "NEWTRUE", "NEWFALSE", "INT", "BININT", "BININT1", "BININT2",
    "LONG", "LONG1", "LONG4", "FLOAT", "BINFLOAT",
    "BINBYTES", "SHORT_BINBYTES", "BINBYTES8", "BYTEARRAY8",
    "EMPTY_LIST", "EMPTY_TUPLE", "EMPTY_DICT", "EMPTY_SET",
    "EXT1", "EXT2", "EXT4", "PERSID", "BINPERSID", "NEXT_BUFFER",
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


class OpcodeEmulator:
    MAX_STREAMS = 8
    MAX_DISASSEMBLY = 1000

    def run(self, data: bytes, truncated: bool = False) -> EmulatorResult:
        res = EmulatorResult(truncated=truncated)
        offset = 0
        n = len(data)
        while offset < n:
            if res.stream_count >= self.MAX_STREAMS:
                res.events.append(OpcodeEvent("MULTI_STREAM", offset, anomaly="too_many_streams"))
                break
            stop_pos = self._run_one(data, offset, res)
            if stop_pos is None:
                break
            res.stream_count += 1
            offset = stop_pos + 1
            if offset < n:
                res.events.append(OpcodeEvent("MULTI_STREAM", offset, anomaly="multi_stream"))
        return res

    # ── один поток ──────────────────────────────────────────────
    def _run_one(self, data: bytes, offset: int, res: EmulatorResult) -> int | None:
        stack: list[Any] = []
        memo: dict[int, Any] = {}
        state: dict[str, bool] = {"last_was_reduce": False}
        stop_pos: int | None = None
        try:
            for opcode, arg, pos in pickletools.genops(io.BytesIO(data[offset:])):
                abs_pos = offset + pos
                self._record(res, opcode.name, arg, abs_pos)
                self._process(opcode.name, arg, abs_pos, stack, memo, res, state)
                if opcode.name not in ("REDUCE", "BUILD"):
                    state["last_was_reduce"] = False
                if opcode.name == "STOP":
                    stop_pos = abs_pos
                    break
        except Exception as e:  # noqa: BLE001 — любой сбой парсинга = сигнал
            res.parse_errors.append(f"at {offset}: {e}")
            return None
        return stop_pos

    # ── дизассемблер ────────────────────────────────────────────
    def _record(self, res: EmulatorResult, name: str, arg: Any, pos: int) -> None:
        if len(res.disassembly) >= self.MAX_DISASSEMBLY:
            return
        arg_repr = repr(arg) if arg is not None else ""
        res.disassembly.append({"pos": pos, "opcode": name, "arg": arg_repr[:80]})

    # ── семантика опкодов ───────────────────────────────────────
    def _process(self, name, arg, pos, stack: list, memo: dict, res: EmulatorResult,
                 state: dict[str, bool]) -> None:
        if name in _STR_OPCODES and isinstance(arg, str):
            stack.append(arg)
        elif name in _PUSH_OBJ:
            stack.append(_OBJ)
        elif name == "MARK":
            stack.append(_MARK)
        elif name == "POP":
            if stack:
                stack.pop()
        elif name == "POP_MARK":
            self._pop_mark(stack)
        elif name == "DUP":
            if stack:
                stack.append(stack[-1])
        elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
            if stack and isinstance(arg, int):
                memo[arg] = stack[-1]
        elif name == "MEMOIZE":
            if stack:
                memo[len(memo)] = stack[-1]
        elif name in ("GET", "BINGET", "LONG_BINGET"):
            if isinstance(arg, int) and arg in memo:
                stack.append(memo[arg])
            else:
                res.events.append(OpcodeEvent(name, pos, anomaly="memo_miss"))
        elif name == "GLOBAL":
            self._emit_module_attr(name, arg, pos, res)
            stack.append(_OBJ)
        elif name == "INST":
            self._emit_module_attr(name, arg, pos, res)
            self._pop_mark(stack)
            stack.append(_OBJ)
        elif name == "STACK_GLOBAL":
            if len(stack) < 2:
                res.events.append(OpcodeEvent(name, pos, anomaly="stack_underflow"))
                return
            attr = stack.pop()
            module = stack.pop()
            if not isinstance(module, str) or not isinstance(attr, str):
                res.events.append(OpcodeEvent(name, pos, anomaly="dynamic_global"))
                stack.append(_OBJ)
            else:
                full = f"{module}.{attr}"
                res.events.append(OpcodeEvent(name, pos, module_attr=full))
                stack.append(full)
        elif name in ("TUPLE", "LIST", "DICT", "SET", "FROZENSET"):
            self._pop_mark(stack)
            stack.append(_OBJ)
        elif name in ("APPENDS", "SETITEMS", "ADDITEMS"):
            self._pop_mark(stack)
        elif name in ("TUPLE1", "TUPLE2", "TUPLE3"):
            n = {"TUPLE1": 1, "TUPLE2": 2, "TUPLE3": 3}[name]
            items = []
            for _ in range(n):
                if stack:
                    items.append(stack.pop())
            items.reverse()
            stack.append(tuple(items))
        elif name == "APPEND":
            if stack:
                stack.pop()
        elif name == "SETITEM":
            for _ in range(2):
                if stack:
                    stack.pop()
        elif name == "REDUCE":
            res.reduce_count += 1
            state["last_was_reduce"] = True
            args = stack.pop() if stack else None
            callable_ = stack.pop() if stack else None
            reduce_return = self._resolve_reduce_return(callable_, args, pos, res)
            stack.append(_OBJ)
            if reduce_return:
                # дополнительное событие, чтобы RuleEngine увидел результат
                res.events.append(OpcodeEvent(
                    "REDUCE_RETURN", pos, reduce_return=reduce_return,
                ))
        elif name == "BUILD":
            if state.get("last_was_reduce"):
                res.reduce_build_count += 1
            state["last_was_reduce"] = False
            if stack:
                stack.pop()
        elif name == "NEWOBJ":
            for _ in range(2):
                if stack:
                    stack.pop()
            stack.append(_OBJ)
        elif name == "NEWOBJ_EX":
            for _ in range(3):
                if stack:
                    stack.pop()
            stack.append(_OBJ)
        elif name == "OBJ":
            self._pop_mark(stack)
            if stack:
                stack.pop()  # class
            stack.append(_OBJ)
        elif name == "READONLY_BUFFER":
            if stack:
                stack.pop()
            stack.append(_OBJ)
        # PROTO / FRAME / STOP — без изменений стека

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


    def _emit_module_attr(self, name: str, arg: Any, pos: int, res: EmulatorResult) -> None:
        if isinstance(arg, tuple) and len(arg) == 2:
            module, attr = arg
        elif isinstance(arg, str):
            module, _, attr = arg.replace("\n", " ").partition(" ")
            attr = attr.strip()
        else:
            res.events.append(OpcodeEvent(name, pos, anomaly="bad_global_arg"))
            return
        if module and attr:
            res.events.append(OpcodeEvent(name, pos, module_attr=f"{module}.{attr}"))
        else:
            res.events.append(OpcodeEvent(name, pos, anomaly="bad_global_arg"))

    @staticmethod
    def _pop_mark(stack: list) -> list:
        items: list[Any] = []
        while stack:
            x = stack.pop()
            if x is _MARK:
                return items
            items.append(x)
        return items  # MARK не найден — малформированный поток, caller решит




    