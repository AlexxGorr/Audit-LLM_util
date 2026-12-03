"""Тесты CLI-флага --container (inspect)."""
import io
import zipfile
from pathlib import Path

from typer.testing import CliRunner

from auditllm.cli import app


RB = (
    b"\x80\x04"
    b"\x8c\x0bcollections\x8c\x0bOrderedDict"
    b"\x93"
    b"\x8c\x01x"
    b"\x85"
    b"R"
    b"b"
    b"."
)


def _write_nested_zip(tmp_path: Path) -> Path:
    inner_buf = io.BytesIO()
    with zipfile.ZipFile(inner_buf, "w") as zf:
        zf.writestr("data.pkl", RB)
    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w") as zf:
        zf.writestr("inner.zip", inner_buf.getvalue())
        zf.writestr("note.txt", b"hello")
    return outer


def test_container_prints_tree(tmp_path: Path) -> None:
    p = _write_nested_zip(tmp_path)
    runner = CliRunner()
    r = runner.invoke(app, ["inspect", str(p), "--container"])
    assert r.exit_code == 0, r.output
    assert "outer.zip" in r.output
    assert "inner.zip" in r.output
    assert "data.pkl" in r.output


def test_container_json_conflict(tmp_path: Path) -> None:
    p = _write_nested_zip(tmp_path)
    runner = CliRunner()
    r = runner.invoke(app, ["inspect", str(p), "--container", "--json"])
    assert r.exit_code == 1
    assert "--container и --json" in r.output


def test_container_disasm_conflict(tmp_path: Path) -> None:
    p = _write_nested_zip(tmp_path)
    runner = CliRunner()
    r = runner.invoke(app, ["inspect", str(p), "--container", "--disasm"])
    assert r.exit_code == 1
    assert "--disasm и --container" in r.output