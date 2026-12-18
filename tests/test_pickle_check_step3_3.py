"""Тесты правила reduce_build (REDUCE → BUILD подряд)."""
from pathlib import Path

from auditllm.checks.pickle_check import PickleCheck


def _write_pkl(tmp_path: Path, payload: bytes) -> Path:
    p = tmp_path / "x.pkl"
    p.write_bytes(payload)
    return p


RB = (
    b"\x80\x04"
    b"\x8c\x02os\x8c\x06system"    # non-SAFE callable (HARD)
    b"\x93"
    b"\x8c\x01x"
    b"\x85"
    b"R"
    b"}"
    b"b"
    b"."
)

R_ONLY = (
    b"\x80\x04"
    b"\x8c\x0bcollections\x8c\x0bOrderedDict"
    b"\x93"
    b"\x8c\x01x"
    b"\x85"
    b"R"
    b"."
)


def test_reduce_build_pair_flagged_major(tmp_path: Path) -> None:
    p = _write_pkl(tmp_path, RB)
    res = PickleCheck().run(p)
    findings = res.details.get("warnings", [])
    rb = [f for f in findings if f.get("category") == "reduce_build"]
    assert len(rb) == 1
    assert rb[0]["severity"] == "major"
    assert "REDUCE→BUILD" in rb[0]["message"]


def test_reduce_without_build_not_flagged(tmp_path: Path) -> None:
    p = _write_pkl(tmp_path, R_ONLY)
    res = PickleCheck().run(p)
    findings = res.details.get("warnings", [])
    assert not [f for f in findings if f.get("category") == "reduce_build"]