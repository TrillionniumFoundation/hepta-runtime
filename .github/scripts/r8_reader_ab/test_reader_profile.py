"""Exact source-hook and owned two-seal reset controls; no original gate runs."""
import ast
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
def local(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module
t = local("frozen_parallel_control_support", "test_parallel_reader.py")
sys.modules["parallel_reader"] = t.m
m = t.m
profile = local("reader_profile_control", "reader_profile.py")
driver = local("reader_ab_control", "observe_ab.py")
DISPATCHER = (ROOT / "dispatcher.py").read_bytes()
RUST = (ROOT / "frozen_rust_pipeline.py").read_bytes()


class HookControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="reader-hook-control-")
        self.root = Path(self.temp.name)
    def tearDown(self):
        signal.setitimer(signal.ITIMER_REAL, 0)
        self.temp.cleanup()
    def binding(self, evidence="evidence"):
        scripts = self.root / "source/scripts"; scripts.mkdir(parents=True)
        (scripts / "hia_native_rust_pipeline.py").write_bytes(RUST)
        path = scripts / "compare_hia_runtime_rust.py"; path.write_bytes(t.SOURCE)
        code = compile(t.SOURCE, str(path), "exec", dont_inherit=True, optimize=0)
        original = types.FunctionType(t.code_named(code, "check_input_pins"), {"Path": Path})
        checker = types.SimpleNamespace(__file__=str(path), check_input_pins=original)
        entry = types.SimpleNamespace(__file__=str(scripts / "hia_native_rust_pipeline.py"), r=checker)
        preparation = types.SimpleNamespace(__file__=str(ROOT / "prepare.py"), Owner=t.original_owner())
        binding = profile.Binding(entry, ["prepare"], scripts.parent, preparation, t.PLAN,
                                  self.root / evidence, time.monotonic() + 10, "parallel")
        return binding, checker, original

    def test_full_original_main_inverse_and_one_context_boundary(self):
        selected, receipt = profile.transformed_main(DISPATCHER)
        original = next(n for n in ast.parse(DISPATCHER).body if isinstance(n, ast.FunctionDef) and n.name == "main")
        current = next(n for n in ast.parse(selected).body if isinstance(n, ast.FunctionDef) and n.name == "main")
        removed = 0
        for node in ast.walk(current):
            if isinstance(node, ast.With):
                for i in range(len(node.body) - 1, -1, -1):
                    if ast.unparse(node.body[i]) == receipt["one_context_insertion"]:
                        self.assertEqual(ast.unparse(node.body[i+1]), "result = entry.main()")
                        node.body.pop(i); removed += 1
        self.assertEqual(removed, 1)
        self.assertEqual(m.full_ast(current), m.full_ast(original))

    def test_changed_original_dispatcher_is_refused(self):
        with self.assertRaisesRegex(ValueError, "dispatcher differs"):
            profile.transformed_main(DISPATCHER + b"\n")

    def test_generated_main_does_not_replace_original_function(self):
        code = compile(DISPATCHER, str(ROOT / "dispatcher.py"), "exec", dont_inherit=True, optimize=0)
        original = types.FunctionType(t.code_named(code, "main"), {"__name__": "actual_original"})
        module = types.SimpleNamespace(main=original)
        directory = m.Directory(self.root / "generated", create=True)
        try:
            selected, receipt, captured = profile.selected_main(
                module, DISPATCHER, t.PLAN, directory, self.root / "run", time.monotonic()+5, "parallel")
            self.assertIs(module.main, original)
            self.assertTrue(receipt["whole_inverse_equal"])
            self.assertFalse(captured)
            self.assertTrue(callable(selected))
            self.assertEqual(m.pin(directory.read("selected-dispatcher-main.py", limit=1 << 20)),
                             receipt["selected_main"])
        finally:
            directory.close()

    def test_exact_binding_returns_none_restores_and_does_not_extend_timer(self):
        binding, checker, original = self.binding()
        old = signal.getsignal(signal.SIGALRM)
        signal.signal(signal.SIGALRM, lambda *args: None)
        started = time.monotonic()
        signal.setitimer(signal.ITIMER_REAL, 5)
        seen = []
        def run(p, output, report, evidence, deadline, owner, raw, *, mode):
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
            self.assertLessEqual(deadline, started + 5.01)
            self.assertEqual(mode, "parallel")
            self.assertEqual(raw, t.OWNER)
            m.original_owner(owner, raw)
            seen.append(deadline)
            return {"status": "COMPLETE_ORIGINAL_READER_STATEMENTS", "fixture_only": True}
        try:
            with patch.object(m, "run", run):
                with binding:
                    self.assertIsNone(checker.check_input_pins(self.root, {}))
            self.assertIs(checker.check_input_pins, original)
            self.assertEqual(len(seen), 1)
            self.assertLessEqual(signal.getitimer(signal.ITIMER_REAL)[0], 5)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, old)

    def test_absent_inherited_clock_refuses_and_restores(self):
        binding, checker, original = self.binding()
        with self.assertRaisesRegex(ValueError, "active one-shot"):
            with binding:
                checker.check_input_pins(self.root, {})
        self.assertIs(checker.check_input_pins, original)

    def test_non_prepare_action_is_refused_before_entry_access(self):
        with self.assertRaisesRegex(ValueError, "prepare action"):
            profile.Binding(None, ["aggregate"], self.root, None, t.PLAN, self.root/"run", time.monotonic()+1, "parallel")

    def test_bootstrap_full_read_accepts_only_atime_change(self):
        path = self.root / "source"; path.write_bytes(b"exact")
        self.assertEqual(driver.bounded_raw(path, 5), b"exact")
        path.write_bytes(b"too-long")
        with self.assertRaisesRegex(ValueError, "bounded"):
            driver.bounded_raw(path, 5)


class SealResetControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="reader-reset-control-")
        self.root = Path(self.temp.name)
        self.output = m.Directory(self.root / "output", create=True)
        self.serial = m.Directory(self.root / "serial", create=True)
        self.name, self.raw = "original-native.json", b"original-generated-seal"
        self.output.save(self.name, self.raw)
        self.output.save("untouched-original", b"prior-input")
        self.serial.save(self.name + ".gz", gzip.compress(self.raw, mtime=0))
        self.previous = {"new_seal_stamps": {self.name:list(m.identity((self.output.path/self.name).stat()))}}
        self.expected = {self.name: {"bytes":len(self.raw), "sha256":hashlib.sha256(self.raw).hexdigest()}}
    def tearDown(self):
        self.output.close(); self.serial.close()
        self.temp.cleanup()
    def test_only_fully_retained_owned_seal_is_removed(self):
        driver.reset_generated_seals(m, self.output, self.serial, self.previous, self.expected)
        self.assertFalse((self.output.path/self.name).exists())
        self.assertEqual(self.output.read("untouched-original", limit=100), b"prior-input")
        self.assertEqual(gzip.decompress(self.serial.read(self.name+".gz", limit=1000)), self.raw)
    def test_same_bytes_replacement_inode_refuses_reset(self):
        path = self.output.path/self.name
        path.unlink(); path.write_bytes(self.raw)
        with self.assertRaisesRegex(ValueError, "changed or aliased"):
            driver.reset_generated_seals(m, self.output, self.serial, self.previous, self.expected)
        self.assertEqual(path.read_bytes(), self.raw)
    def test_incomplete_retained_copy_refuses_reset(self):
        path = self.serial.path/(self.name+".gz")
        path.write_bytes(gzip.compress(b"changed", mtime=0))
        with self.assertRaisesRegex(ValueError, "fully retained"):
            driver.reset_generated_seals(m, self.output, self.serial, self.previous, self.expected)
        self.assertEqual((self.output.path/self.name).read_bytes(), self.raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
