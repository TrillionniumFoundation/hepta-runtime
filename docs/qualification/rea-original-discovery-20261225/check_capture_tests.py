#!/usr/bin/env python3
"""Tamper controls for the retained original single-executor capture."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("capture_check", HERE / "check_capture.py")
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)

class OriginalCaptureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="rea-original-capture-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in ("ENVIRONMENT.json", "original-probe.stdout", "original-probe.stderr", "original-probe.process.json"):
            target = self.root / capture.PREFIX / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((HERE / name).read_bytes())
        probe = self.root / capture.PROBE
        probe.parent.mkdir(parents=True, exist_ok=True)
        probe.write_bytes((ROOT / capture.PROBE).read_bytes())

    def rewrite(self, name, change):
        path = self.root / capture.PREFIX / name
        value = json.loads(path.read_text())
        change(value)
        path.write_text(json.dumps(value) + "\n")

    def rejected(self):
        with self.assertRaises(capture.CaptureError):
            capture.check(self.root)

    def test_original_complete_capture_passes(self):
        self.assertEqual(capture.check(self.root)["capture_check"], "PASS")

    def test_raw_stdout_edit_is_rejected(self):
        path = self.root / capture.PREFIX / "original-probe.stdout"
        path.write_bytes(path.read_bytes() + b" ")
        self.rejected()

    def test_inline_value_edit_is_rejected_even_with_the_original_stdout_hash(self):
        self.rewrite("ENVIRONMENT.json", lambda value: value["observations"][0]["observation"].update(platform="changed"))
        self.rejected()

    def test_process_stdout_binding_edit_is_rejected(self):
        self.rewrite("original-probe.process.json", lambda value: value["stdout"].update(sha256="0" * 64))
        self.rejected()

    def test_stderr_edit_is_rejected(self):
        (self.root / capture.PREFIX / "original-probe.stderr").write_bytes(b"new failure\n")
        self.rejected()

    def test_probe_source_change_is_rejected(self):
        path = self.root / capture.PROBE
        path.write_bytes(path.read_bytes() + b"\n")
        self.rejected()

    def test_incomplete_process_is_rejected(self):
        self.rewrite("original-probe.process.json", lambda value: value.update(output_complete=False))
        self.rejected()

    def test_raw_stdout_symlink_is_rejected(self):
        path = self.root / capture.PREFIX / "original-probe.stdout"
        alternative = self.root / "same-bytes"
        alternative.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(alternative)
        self.rejected()

    def test_component_qualification_inflation_is_rejected(self):
        def change(value):
            next(iter(value["components"].values()))["qualification"] = "QUALIFIED"
        self.rewrite("ENVIRONMENT.json", change)
        self.rejected()

if __name__ == "__main__":
    unittest.main()
