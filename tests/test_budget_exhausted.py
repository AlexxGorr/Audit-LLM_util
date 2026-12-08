"""Тест: бюджет распаковки исчерпан -> ровно один budget_exceeded, обход остановлен."""
import io
import zipfile
from pathlib import Path

from auditllm.checks.pickle_scan.container_walker import ContainerWalker


def _big_zip(tmp_path: Path) -> Path:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for i in range(20):
            zf.writestr(f"data/part{i}.bin", b"\x00" * (400 * 1024))
        zf.writestr("data.pkl", b"\x80\x04N.")
    p = tmp_path / "big.zip"
    p.write_bytes(buf.getvalue())
    return p


def test_budget_exceeded_reported_once(tmp_path: Path) -> None:
    p = _big_zip(tmp_path)
    walker = ContainerWalker(max_depth=3, budget_mb=1, max_stream_bytes=50 * 1024 * 1024)
    res = walker.walk(p)
    budget = [w for w in res.warnings if w.get("type") == "budget_exceeded"]
    assert len(budget) == 1
    assert res.truncated is True


def test_budget_exhausted_stops_walk(tmp_path: Path) -> None:
    p = _big_zip(tmp_path)
    walker = ContainerWalker(max_depth=3, budget_mb=1, max_stream_bytes=50 * 1024 * 1024)
    res = walker.walk(p)
    assert walker._budget_exhausted is True
    # после исчерпания бюджета не должно быть inner_read_error/parse_error
    assert not [w for w in res.warnings if w.get("type") == "inner_read_error"]