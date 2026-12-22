"""P2-21 (G4/G5): pickle_max_stream_bytes в context; cancel_check в cmd_inspect."""
from __future__ import annotations

import pathlib

import pytest


def test_pickle_max_stream_bytes_context(tmp_path):
    """G4: context["pickle_max_stream_bytes"]=16 → поток > 16 байт →
    container_truncated=True + truncated_stream в warnings[]."""
    from auditllm.checks.pickle_check import PickleCheck
    payload = (b"\x80\x04" b"\x8c\x08__main__" b"\x8c\x07MyClass"
               b"\x93" b"}" b"\x85" b"b" b".")
    p = tmp_path / "m.pkl"
    p.write_bytes(payload)
    res = PickleCheck().run(p, context={"pickle_max_stream_bytes": 16})
    assert res.details.get("container_truncated") is True
    items = list(res.details.get("dangerous", [])) + list(res.details.get("warnings", []))
    codes = {f.get("type") for f in items}
    assert "truncated_stream" in codes


def test_pickle_max_stream_bytes_default(tmp_path):
    """G4: без context → дефолт MAX_PICKLE_STREAM_BYTES (50 MB) —
    маленький поток не truncated."""
    from auditllm.checks.pickle_check import PickleCheck
    payload = (b"\x80\x04" b"\x8c\x08__main__" b"\x8c\x07MyClass"
               b"\x93" b"}" b"\x85" b"b" b".")
    p = tmp_path / "m.pkl"
    p.write_bytes(payload)
    res = PickleCheck().run(p)
    assert res.details.get("container_truncated") is False


def test_cmd_inspect_passes_cancel_check(tmp_path, monkeypatch):
    """G5: cmd_inspect выводит cancel_check из progress и передаёт в check.run."""
    from auditllm import core
    from auditllm.config import Config
    from auditllm.progress import ProgressReporter

    # файл-заглушка (pickle), чтобы check.run вызывался
    p = tmp_path / "m.pkl"
    p.write_bytes(b"\x80\x04\x8c\x02os.")

    seen: dict = {}
    orig_get_all = core.get_all_checks

    def _fake_checks():
        class _FakeCheck:
            name = "pickle"
            def supports(self, fp):
                return True
            def run(self, file_path, context=None, progress=None, cancel_check=None):
                seen["cancel_check"] = cancel_check
                from auditllm.checks.base import CheckResult
                return CheckResult(status="ok", message="fake")
        return [_FakeCheck()]

    monkeypatch.setattr(core, "get_all_checks", _fake_checks)

    cfg = Config(
        models_dir=tmp_path,
        quarantine_dir=tmp_path / "q",
        etalon_path=tmp_path / "etalon.json",
        data_dir=tmp_path / "data",
        log_path=tmp_path / "audit.log",
        state_path=tmp_path / "state.json",
    )
    # минимальный logger
    import logging
    logger = logging.getLogger("test_g5")
    logger.addHandler(logging.NullHandler())

    progress = ProgressReporter(enabled=False)
    progress.cancel()
    core.cmd_inspect(cfg, logger, paths=[p], progress=progress)
    assert seen.get("cancel_check") is not None
    assert seen["cancel_check"]() is True