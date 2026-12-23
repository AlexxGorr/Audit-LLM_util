"""P0-4: unpickler_override_present — соседний .py с find_class/dispatch_table/Unpickler."""
from __future__ import annotations

import pathlib

from auditllm.checks.pickle_check import PickleCheck


def _write_pickle(tmp_path: pathlib.Path) -> pathlib.Path:
    p = tmp_path / "m.pkl"
    p.write_bytes(b"\x80\x04.")
    return p


def test_unpickler_override_present_find_class(tmp_path):
    """Соседний .py с find_class → unpickler_override_present=True + major."""
    p = _write_pickle(tmp_path)
    (tmp_path / "unpickler.py").write_text(
        "class MyUnpickler(pickle.Unpickler):\n"
        "    def find_class(self, name): ...\n"
    )
    res = PickleCheck().run(p)
    assert res.details.get("unpickler_override_present") is True
    items = list(res.details.get("dangerous", [])) + list(res.details.get("warnings", []))
    hits = [f for f in items if f.get("type") == "unpickler_override_present"]
    assert hits, "major unpickler_override_present в warnings[]"
    assert hits[0]["severity"] == "major"


def test_unpickler_override_present_dispatch_table(tmp_path):
    """Соседний .py с dispatch_table → True."""
    p = _write_pickle(tmp_path)
    (tmp_path / "reg.py").write_text("copyreg.dispatch_table[type] = reduce_fn\n")
    res = PickleCheck().run(p)
    assert res.details.get("unpickler_override_present") is True


def test_unpickler_override_present_unpickler(tmp_path):
    """Соседний .py с Unpickler → True."""
    p = _write_pickle(tmp_path)
    (tmp_path / "u.py").write_text("class MyUnpickler(pickle.Unpickler): pass\n")
    res = PickleCheck().run(p)
    assert res.details.get("unpickler_override_present") is True


def test_unpickler_override_absent_no_py(tmp_path):
    """Нет соседних .py → unpickler_override_present=False."""
    p = _write_pickle(tmp_path)
    res = PickleCheck().run(p)
    assert res.details.get("unpickler_override_present") is False


def test_unpickler_override_absent_py_without_needles(tmp_path):
    """Соседний .py без find_class/dispatch_table/Unpickler → False."""
    p = _write_pickle(tmp_path)
    (tmp_path / "helper.py").write_text("def helper():\n    return 42\n")
    res = PickleCheck().run(p)
    assert res.details.get("unpickler_override_present") is False