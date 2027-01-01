"""Статический анализ pickle-файлов (без выполнения)."""
import importlib.metadata
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from auditllm.checks.base import Check, CheckResult
from auditllm.checks.pickle_scan.container_walker import ContainerWalker
from auditllm.checks.pickle_scan.opcode_emulator import OpcodeEmulator
from auditllm.checks.pickle_scan.rules import Finding, RuleContext, RuleEngine
from auditllm.checks.pickle_scan.verdict import VerdictAggregator

# P0-D: torch.load(weights_only=True) не гарантия на torch < 2.6.0
# (CVE-2025-32434, RCE). Расширения torch-checkpoint'ов.
_TORCH_EXTS = frozenset({".pt", ".pth", ".bin", ".ckpt"})
_TORCH_WEIGHTS_ONLY_MIN = (2, 6, 0)  # weights_only=True безопасен с 2.6.0

if TYPE_CHECKING:
    from auditllm.progress import ProgressReporter


class PickleCheck(Check):
    name = "pickle"
    description = "Static pickle safety scan (no execution)"

    SUPPORTED = {
        ".pkl", ".pickle", ".joblib", ".dill",
        ".pt", ".pth", ".bin", ".ckpt",
        ".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z",
        ".npy", ".npz",
    }

    MAX_PICKLE_STREAM_BYTES = 50 * 1024 * 1024
    DEFAULT_POLICY = "balanced"

    def __init__(self) -> None:
        self._rules = RuleEngine()
        self._verdict = VerdictAggregator()

    def supports(self, file_path: Path) -> bool:
        name = file_path.name.lower()
        return any(name.endswith(ext) for ext in self.SUPPORTED)

    def run(
        self,
        file_path: Path,
        context: dict[Any, Any] | None = None,
        progress: "ProgressReporter | None" = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> CheckResult:
        start = time.monotonic()
        ctx = context or {}

        max_depth = int(ctx.get("pickle_max_depth", 3))
        budget_mb = int(ctx.get("pickle_unpack_budget_mb", 200))
        policy = ctx.get("pickle_policy", self.DEFAULT_POLICY)
        strict_allowlist = bool(ctx.get("pickle_strict_allowlist", False))
        taint_budget_ops = ctx.get(
            "pickle_taint_budget_ops", OpcodeEmulator.TAINT_BUDGET_OPS,
        )

        max_stream_bytes = int(ctx.get(
            "pickle_max_stream_bytes", self.MAX_PICKLE_STREAM_BYTES,
        ))
        walker = ContainerWalker(
            max_depth=max_depth,
            budget_mb=budget_mb,
            max_stream_bytes=max_stream_bytes,
        )

        try:
            walk = walker.walk(file_path, cancel_check=cancel_check)
        except Exception as e:  # noqa: BLE001
            return CheckResult(
                status="fail",
                message=f"Pickle scan failed: {e}",
                details={"error": str(e)},
                duration_ms=int((time.monotonic() - start) * 1000),
            )

        duration_ms = int((time.monotonic() - start) * 1000)

        # P0-17b/17c: контейнерные аномалии → Finding (не только warnings[]).
        # fail-closed: path traversal — critical (A); дубликат/truncated/budget —
        # major + _FAIL_CLOSED_CODES (C/V1a). Собираем ДО early-return, иначе
        # «ZIP с ../evil без pickle» дал бы warn вместо fail.
        _CONTAINER_CRITICAL = frozenset({"container_path_traversal"})
        _CONTAINER_MAJOR_FAIL_CLOSED = frozenset({
            "container_duplicate_member",
            "truncated_stream",
            "budget_exceeded",
        })
        container_findings: list[Finding] = []
        # warnings, которые уже превращены в Finding — не дублируем в warnings[]
        consumed_warning_types: set[str] = set()
        for w in walk.warnings:
            wtype = w.get("type", "")
            if wtype in _CONTAINER_CRITICAL:
                container_findings.append(Finding(
                    severity="critical",
                    code=wtype,
                    message=w.get("message", wtype),
                    pos=w.get("pos", -1),
                ))
                consumed_warning_types.add(wtype)
            elif wtype in _CONTAINER_MAJOR_FAIL_CLOSED:
                container_findings.append(Finding(
                    severity="major",
                    code=wtype,
                    message=w.get("message", wtype),
                    pos=w.get("pos", -1),
                ))
                consumed_warning_types.add(wtype)

        dill_findings: list[Finding] = []
        if file_path.suffix.lower() == ".dill":
            dill_findings.append(Finding(
                severity="major",
                code="unsupported_format",
                message="dill — не pickle; не эмулируется как pickle-совместимый",
                pos=-1,
            ))
        if not walk.streams:
            torch_findings, torch_version, torch_unsafe = self._check_torch_version(file_path)
            unpickler_findings, unpickler_override = self._check_unpickler_override(file_path)
            return self._verdict.build(
                findings=list(container_findings) + torch_findings + unpickler_findings + dill_findings,
                ctx=RuleContext(policy=policy, strict_allowlist=strict_allowlist),
                parse_warnings=[
                                   w for w in walk.warnings
                                   if w.get("type", "") not in consumed_warning_types
                               ] or [{
                    "type": "no_pickle_stream",
                    "message": "no pickle-like stream found in container",
                    "pos": -1,
                }],
                walk_info={
                    "inner_files": walk.inner_files,
                    "container_truncated": walk.truncated,
                    "reduce_count": 0,
                    "stream_count": 0,
                    "disassembly": [],
                    "containers": [],
                },
                extra_details={
                    "torch_version": torch_version,  # deprecated alias (если есть)
                    "torch_version_scanner": torch_version,  # P0-2: чья версия
                    "torch_version_target": "unknown",  # P0-2: целевое окружение не проверено
                    "torch_weights_only_unsafe": torch_unsafe,
                    "ext_registry_unresolved": False,  # P0-F: EXT* не встречен (нет потоков)
                    "unpickler_override_present": unpickler_override,  # P0-4: соседний .py
                    "file_size": file_path.stat().st_size if file_path.exists() else None,
                    # P0-2.1: unpickler override -> вердикт невалиден (не «чисто»)
                    "fail_mode": ("verdict_not_valid" if unpickler_override else None),
                    "unverified_reason": (
                        ["unpickler_override_present"] if unpickler_override else []
                    ),
                },
            )

        all_findings = list(container_findings)
        torch_findings, torch_version, torch_unsafe = self._check_torch_version(file_path)
        all_findings.extend(torch_findings)
        ext_unresolved = False
        parse_warnings: list[dict] = [
            w for w in walk.warnings
            if w.get("type", "") not in consumed_warning_types
        ]
        reduce_total = 0
        stream_total = 0
        disassembly: list[dict] = []
        containers: list[dict] = []

        emulator = OpcodeEmulator(taint_budget_ops=taint_budget_ops)

        for ref in walk.streams:
            if cancel_check and cancel_check():
                parse_warnings.append({
                    "type": "cancelled", "message": "scan cancelled", "pos": -1,
                })
                break
            emu = emulator.run(ref.data, truncated=False)
            reduce_total += emu.reduce_count
            stream_total += emu.stream_count
            ext_unresolved = ext_unresolved or emu.ext_registry_unresolved
            containers.append({
                "path": ref.inner_path,
                "chain": list(ref.container_chain),
            })
            for d in emu.disassembly:
                d["inner_file"] = ref.inner_path
                disassembly.append(d)
            for err in emu.parse_errors:
                # P0-15: parse_error = эмулятор разошёлся с CPython → fail-closed.
                # Finding (critical), не warning: critical → fail во всех политиках.
                all_findings.append(Finding(
                    severity="critical",
                    code="parse_error_fail_closed",
                    message=err,
                    pos=-1,
                    inner_file=ref.inner_path,
                ))

            rctx = RuleContext(
                policy=policy,
                reduce_count=emu.reduce_count,
                reduce_build_count=emu.reduce_build_count,
                stream_count=emu.stream_count,
                strict_allowlist=strict_allowlist,
                inner_file=ref.inner_path,
            )
            all_findings.extend(self._rules.evaluate(emu.events, rctx))

        unpickler_findings, unpickler_override = self._check_unpickler_override(file_path)
        all_findings.extend(unpickler_findings)
        all_findings.extend(dill_findings)
        result = self._verdict.build(
            findings=all_findings,
            ctx=RuleContext(policy=policy, strict_allowlist=strict_allowlist),
            parse_warnings=parse_warnings,
            walk_info={
                "inner_files": walk.inner_files,
                "container_truncated": walk.truncated,
                "reduce_count": reduce_total,
                "stream_count": stream_total,
                "disassembly": disassembly,
                "containers": containers,
            },
            extra_details={
                "torch_version": torch_version,  # deprecated alias (если есть)
                "torch_version_scanner": torch_version,  # P0-2: чья версия
                "torch_version_target": "unknown",  # P0-2: целевое окружение не проверено
                "torch_weights_only_unsafe": torch_unsafe,
                "ext_registry_unresolved": ext_unresolved,  # P0-F: EXT* встречен
                "unpickler_override_present": unpickler_override,  # P0-4: соседний .py
                "file_size": file_path.stat().st_size if file_path.exists() else None,
                # P0-2.1: unpickler override -> вердикт невалиден (не «чисто»)
                "fail_mode": ("verdict_not_valid" if unpickler_override else None),
                "unverified_reason": (
                    ["unpickler_override_present"] if unpickler_override else []
                ),
            },
        )
        result.duration_ms = duration_ms
        return result

    @staticmethod
    def _check_torch_version(
            file_path: Path,
    ) -> tuple[list[Finding], str | None, bool]:
        """P0-D: torch.load(weights_only=True) небезопасен на torch < 2.6.0
        (CVE-2025-32434, RCE). Проверяем версию установленного torch.

        Возвращает (findings, torch_version, torch_weights_only_unsafe).
        - не torch-расширение → ([], None, False)
        - torch не установлен → ([], None, False) — skip
        - torch >= 2.6.0 → ([], "2.6.0", False)
        - torch < 2.6.0 → ([Finding(critical, torch_weights_only_unsafe)], version, True)
        """
        if file_path.suffix.lower() not in _TORCH_EXTS:
            return [], None, False
        try:
            ver_str = importlib.metadata.version("torch")
        except importlib.metadata.PackageNotFoundError:
            return [], None, False  # torch не установлен — skip
        try:
            ver_str_clean = ver_str.split("+")[0]
            ver = tuple(int(x) for x in ver_str_clean.split(".")[:3])
        except (ValueError, IndexError):
            return [], ver_str, False  # не парсится — не гадаем
        if ver < _TORCH_WEIGHTS_ONLY_MIN:
            return [
                Finding(
                    severity="critical",
                    code="torch_weights_only_unsafe",
                    message=(
                        f"torch {ver_str} < 2.6.0: torch.load(weights_only=True) "
                        f"небезопасен (CVE-2025-32434, RCE). "
                        f"Обнови torch до >= 2.6.0 или не используй weights_only=True. "
                        f"Верно для окружения сканера (torch {ver_str}); "
                        f"целевое окружение не проверено."
                    ),
                    pos=-1,
                ),
            ], ver_str, True
        return [], ver_str, False


    @staticmethod
    def _check_unpickler_override(
        file_path: Path,
    ) -> tuple[list[Finding], bool]:
        """P0-4: unpickler override рядом с pickle-файлом.

        find_class override / copyreg.dispatch_table / кастомный Unpickler —
        не в потоке, а в соседнем .py. Вердикт «поток чист» читается как
        «файл безопасен» — но unpickler.py рядом исполняет гаджет.
        Эвристика: grep по find_class/dispatch_table/Unpickler в *.py того же
        каталога (file_path.parent). Не анализ — флаг наличия.

        Возвращает (findings, unpickler_override_present).
        """
        findings: list[Finding] = []
        parent = file_path.parent
        try:
            py_files = list(parent.glob("*.py"))
        except OSError:
            return [], False
        if not py_files:
            return [], False
        needles = ("find_class", "dispatch_table", "Unpickler")
        hit: Path | None = None
        for py in py_files:
            try:
                text = py.read_text(errors="ignore")
            except OSError:
                continue
            if any(n in text for n in needles):
                hit = py
                break
        if hit is None:
            return [], False
        findings.append(Finding(
            severity="major",
            code="unpickler_override_present",
            message=(
                f"unpickler override рядом с pickle-файлом: {hit.name} "
                f"(find_class/dispatch_table/Unpickler). "
                f"Поток чист, но вердикт не валиден — гаджет в соседнем .py."
            ),
            pos=-1,
        ))
        return findings, True


