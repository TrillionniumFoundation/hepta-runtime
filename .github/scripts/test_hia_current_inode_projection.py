"""Finite admission controls for the separate current inode execution capsule.

These controls do not materialize a historical source graph or launch a product.
The existing 37 scanner controls are separate; this file tests their integration
boundary, explicit code pins, whole-function relation and original-module custody.
"""
import argparse
import builtins
import dis
import hashlib
from pathlib import Path
import sys
import tempfile
import types
import unittest


SELF = ".github/scripts/hia_current_inode_projection.py"
SCANNER = ".github/scripts/hia_fresh_source_snapshot.py"
ORIGINAL = "tests/hia_native/historical_public58/inode_source_projection.py"
INPUTS = None


def load(path):
    raw = path.read_bytes()
    module = types.ModuleType("hia_current_inode_control_subject")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


class CurrentExecutionControls(unittest.TestCase):
    def setUp(self):
        self.holder = tempfile.TemporaryDirectory(prefix="hia-current-inode-control-")
        self.root = Path(self.holder.name) / "source"
        self.root.mkdir()
        for name, raw in INPUTS.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o644)
        self.module = load(self.root / SELF)
        self.digest = hashlib.sha256(INPUTS[SELF]).hexdigest()

    def tearDown(self):
        self.holder.cleanup()

    def subject(self, digest=None):
        return self.module.CurrentInodeExecution(self.root, digest or self.digest)

    def test_exact_capsule_admits_full_forward_inverse_and_three_plus_two_calls(self):
        execution = self.subject()
        self.assertEqual(set(execution.relations), {"project", "verify"})
        self.assertTrue(all(row["whole_inverse_exact"] for row in execution.relations.values()))
        self.assertEqual([execution.relations[name]["original_snapshot_calls"]
                          for name in ("project", "verify")], [3, 2])
        self.assertEqual(execution.snapshots, [])

    def test_explicit_current_execution_digest_is_required(self):
        for digest in ("", "0" * 64, self.digest.upper(), None, 42):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                self.module.CurrentInodeExecution(self.root, digest)

    def test_all_project_and_verify_global_dependencies_are_bound(self):
        # A complete inverse can still preserve an unqualified helper name.
        # Check the actual compiled functions and nested comprehensions too.
        for name in ("_project_current", "_verify_current"):
            function = getattr(self.module, name)
            pending = [function.__code__]
            while pending:
                code = pending.pop()
                pending.extend(value for value in code.co_consts if isinstance(value, types.CodeType))
                for instruction in dis.get_instructions(code):
                    if instruction.opname in ("LOAD_GLOBAL", "LOAD_NAME"):
                        self.assertTrue(instruction.argval in function.__globals__ or
                                        hasattr(builtins, instruction.argval),
                                        (name, instruction.argval))

    def test_changed_scanner_is_rejected_before_its_body_can_execute(self):
        path = self.root / SCANNER
        path.write_bytes(path.read_bytes() + b"\nraise RuntimeError('must never execute')\n")
        with self.assertRaisesRegex(ValueError, "scanner bytes/blob/mode changed"):
            self.subject()

    def test_changed_original_reader_is_rejected_before_module_loading(self):
        path = self.root / ORIGINAL
        path.write_bytes(path.read_bytes() + b"\nraise RuntimeError('must never execute')\n")
        with self.assertRaisesRegex(ValueError, "reader or fresh scanner bytes/blob/mode changed"):
            self.subject()

    def test_current_project_cannot_drop_an_original_admission(self):
        path = self.root / SELF
        raw = path.read_bytes()
        old = b"profile, current, retained = execution.original.admit(source)"
        self.assertEqual(raw.count(old), 2)
        raw = raw.replace(old, b"profile, current, retained = None, None, None", 1)
        path.write_bytes(raw)
        changed = load(path)
        with self.assertRaisesRegex(ValueError, "whole function forward relation changed: project"):
            changed.CurrentInodeExecution(self.root, hashlib.sha256(raw).hexdigest())

    def test_current_verify_cannot_drop_a_terminal_snapshot(self):
        path = self.root / SELF
        raw = path.read_bytes()
        old = b"and execution.snapshot(output) == expected and receipt[\"source_files\"] == len(before)"
        self.assertEqual(raw.count(old), 1)
        raw = raw.replace(old, b"and receipt[\"source_files\"] == len(before)", 1)
        path.write_bytes(raw)
        changed = load(path)
        with self.assertRaisesRegex(ValueError, "whole function forward relation changed: verify"):
            changed.CurrentInodeExecution(self.root, hashlib.sha256(raw).hexdigest())

    def test_real_snapshot_dependency_is_fresh_and_original_module_is_unchanged(self):
        execution = self.subject()
        original_globals = dict(execution.original.__dict__)
        path = self.root / "Cargo.toml"
        path.write_bytes(b"first-source-bytes\n")
        first = execution.snapshot(self.root)
        self.assertEqual(first, execution.original.snapshot(self.root))
        path.write_bytes(b"other-source-bytes\n")
        second = execution.snapshot(self.root)
        self.assertEqual(second, execution.original.snapshot(self.root))
        self.assertNotEqual(first["Cargo.toml"], second["Cargo.toml"])
        self.assertEqual(len(execution.snapshots), 2)
        self.assertEqual(set(original_globals), set(execution.original.__dict__))
        self.assertTrue(all(value is execution.original.__dict__[name]
                            for name, value in original_globals.items()))
        self.assertEqual((self.root / ORIGINAL).read_bytes(), INPUTS[ORIGINAL])

    def test_terminal_code_change_is_refused_before_any_further_scan(self):
        execution = self.subject()
        path = self.root / SCANNER
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "execution sources changed"):
            execution.snapshot(self.root)
        self.assertEqual(execution.snapshots, [])

    def test_terminal_source_mode_change_is_refused(self):
        execution = self.subject()
        (self.root / ORIGINAL).chmod(0o600)
        with self.assertRaisesRegex(ValueError, "execution sources changed"):
            execution.terminal()

    def test_execution_source_symlink_is_refused(self):
        path = self.root / SCANNER
        target = path.with_name("retained-scanner-copy.py")
        path.rename(target)
        path.symlink_to(target.name)
        with self.assertRaises((OSError, ValueError)):
            self.subject()

    def test_execution_source_ancestor_symlink_is_refused(self):
        folder = self.root / "tests/hia_native/historical_public58"
        target = folder.with_name("original-reader-copy")
        folder.rename(target)
        folder.symlink_to(target.name, target_is_directory=True)
        with self.assertRaises((OSError, ValueError)):
            self.subject()

def main():
    global INPUTS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    args = parser.parse_args()
    root = args.source.absolute()
    INPUTS = {name: (root / name).read_bytes() for name in (SELF, SCANNER, ORIGINAL)}
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CurrentExecutionControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
