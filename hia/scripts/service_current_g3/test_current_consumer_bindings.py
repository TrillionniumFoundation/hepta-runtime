#!/usr/bin/env python3
"""Source and custody controls; no synthetic HIA compilation success.

Run with isolated Python and --compiler-root pointing to an unchanged compiler.
The actual receipt control launches one empty Python child under original 20/3.
"""
from __future__ import annotations
import argparse
import copy
import gc
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest

HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser()
parser.add_argument("--compiler-root", type=Path, required=True)
ARGS = parser.parse_args()
ROOT = ARGS.compiler_root.resolve(strict=True)
if sys.flags.isolated != 1 or not sys.dont_write_bytecode:
    raise ValueError("isolated source tests without bytecode writes required")
sys.path.insert(0, str(ROOT))
from experiments.hia_compiler_modules_v5_workspace import owner_selection as selection
from experiments.hia_compiler_modules_v5_workspace import compile_workspace as observer
from tools.hia_selfhost_process_owner import run_owned

a = types.ModuleType("_hia_current_g3_test_admission")
a.__file__ = str(HERE / "current_consumer_admission.py")
sys.modules[a.__name__] = a
exec(compile(Path(a.__file__).read_bytes(), a.__file__, "exec"), a.__dict__)

def consumer_request():
    return {"schema": a.REQUEST_SCHEMA, "source_root": str(ROOT), "driver_root": str(HERE),
        "entry": "f0", "namespace": "complete_source", "parts": 4, "budgets": dict(a.BUDGETS),
        **{key: "1" * 64 for key in a.BINDING_FIELDS}}

def bridge_request():
    return {"schema": a.BRIDGE_REQUEST_SCHEMA, "source_root": str(ROOT), "driver_root": str(HERE),
        "budgets": dict(a.BUDGETS), "target_image_bytes": 512, "target_entry_offset": 256,
        **{key: "2" * 64 for key in a.BRIDGE_BINDING_FIELDS}}

class CurrentConsumerBindings(unittest.TestCase):
    def test_closed_request_and_each_missing_binding(self):
        value = consumer_request()
        a.validate_request(value, ROOT)
        for key in value:
            with self.subTest(key=key):
                modified = dict(value)
                del modified[key]
                with self.assertRaises(ValueError):
                    a.validate_request(modified, ROOT)
        with self.assertRaises(ValueError):
            a.validate_request({**value, "ambient_image": "3" * 64}, ROOT)

    def test_request_original_budget_partition_and_source_root(self):
        value = consumer_request()
        for key, replacement in (("parts", True), ("parts", 0), ("parts", 65),
                ("namespace", "parent/path"), ("entry", "f1"), ("source_root", str(HERE)),
                ("driver_root", str(ROOT)), ("budgets", {**a.BUDGETS, "CPU_seconds": 11})):
            with self.subTest(key=key, replacement=replacement):
                with self.assertRaises(ValueError):
                    a.validate_request({**value, key: replacement}, ROOT)

    def test_each_digest_rejects_substitution(self):
        value = consumer_request()
        for key in a.BINDING_FIELDS:
            for invalid in (None, True, "1" * 63, "A" * 64, "g" * 64):
                with self.subTest(key=key, invalid=invalid), self.assertRaises(ValueError):
                    a.validate_request({**value, key: invalid}, ROOT)

    def test_bridge_closed_request_and_preceding_lineage(self):
        value = bridge_request()
        a.validate_bridge_request(value, ROOT)
        for key in value:
            with self.subTest(key=key):
                modified = dict(value)
                del modified[key]
                with self.assertRaises(ValueError):
                    a.validate_bridge_request(modified, ROOT)
        with self.assertRaises(ValueError):
            a.validate_bridge_request({**value, "development_compiler": "515c"}, ROOT)

    def test_bridge_rejects_untyped_or_outside_target(self):
        value = bridge_request()
        for key, replacement in (("target_image_bytes", True), ("target_image_bytes", 255),
                ("target_image_bytes", a.LIMIT), ("target_entry_offset", 255),
                ("target_entry_offset", 500), ("target_entry_offset", True),
                ("budgets", {**a.BUDGETS, "wall_seconds": 21})):
            with self.subTest(key=key), self.assertRaises(ValueError):
                a.validate_bridge_request({**value, key: replacement}, ROOT)

    def test_duplicate_json_and_nonfinite_number_rejected(self):
        for raw in (b'{"status": "HOLD", "status": "PASS"}', b'{"count": NaN}',
                    b'{"nested": {"x": 1, "x": 2}}', b'{"count": Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                a.document(raw)

    def test_complete_consumer_count_and_target_unexecuted(self):
        request = consumer_request()
        raw = observer.canonical(request)
        value = {"schema": a.CHILD_SCHEMA, "status": a.STATUS, "error": None,
            "request_sha256": a.digest(raw), **{key: request[key] for key in a.BINDING_FIELDS},
            "retained_inputs_unchanged": True, "target_image_loaded": False,
            "target_image_executed": False, "completed_native_calls": 10, "observations": [{}] * 10}
        a.validate_child(value, request, raw, observer)
        for key, replacement in (("completed_native_calls", 9), ("completed_native_calls", True),
                ("target_image_loaded", True), ("target_image_executed", True), ("status", "HOLD"),
                ("retained_inputs_unchanged", False), ("generations_report_sha256", "9" * 64)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                a.validate_child({**value, key: replacement}, request, raw, observer)

    def test_all_25_packer_cases_cannot_be_reduced_to_acceptance(self):
        request = bridge_request()
        value = {"schema": a.BRIDGE_CHILD_SCHEMA, "status": a.BRIDGE_STATUS, "error": None,
            "retained_inputs_unchanged": True, "target_image_loaded": False, "target_image_executed": False,
            "completed_native_calls": 2, "observations": [{}] * 2, "outcomes": [],
            **{key: request[key] for key in a.BRIDGE_BINDING_FIELDS}}
        with self.assertRaises(ValueError):
            a.reconcile_packer(Path("/unused"), value, request, b"", b"", {}, [], observer, selection, None)

    def test_custody_rejects_semantically_equal_json_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            path = folder / "report.json"
            path.write_bytes(b'{"a":1}\n')
            kept = a.EvidenceTree(folder, selection)
            path.write_bytes(b'{ "a": 1 }\n')
            self.assertEqual(a.document(path.read_bytes()), {"a": 1})
            with self.assertRaises(ValueError):
                kept.recheck()

    def test_each_custody_boundary_reads_actual_bytes_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            path = folder / "original.bin"
            path.write_bytes(b"complete original bytes" * 4096)
            reads = []

            def capture(path, maximum):
                reads.append(path)
                return selection.capture_file(path, maximum)

            provider = types.SimpleNamespace(capture_file=capture)
            kept = a.EvidenceTree(folder, provider)
            reads.clear()
            kept.recheck()
            kept.recheck()
            self.assertEqual(reads, [path, path])
            path.write_bytes(b"changed original bytes!" * 4096)
            with self.assertRaisesRegex(ValueError, "bytes or custody changed"):
                kept.recheck()

    def test_complete_bytes_are_checked_even_if_metadata_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            path = folder / "original.bin"
            path.write_bytes(b"original")
            changed = False

            def capture(path, maximum):
                value = selection.capture_file(path, maximum)
                return types.SimpleNamespace(identity=value.identity,
                    raw=b"modified" if changed else value.raw)

            kept = a.EvidenceTree(folder, types.SimpleNamespace(capture_file=capture))
            kept.recheck()
            changed = True
            with self.assertRaisesRegex(ValueError, "bytes or custody changed"):
                kept.recheck()

    def test_custody_inventory_is_immutable_and_cannot_be_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "original.bin").write_bytes(b"original")
            kept = a.EvidenceTree(folder, selection)
            with self.assertRaises(TypeError):
                kept.originals["original.bin"] = b"modified"
            kept.originals = dict(kept.originals)
            with self.assertRaisesRegex(ValueError, "immutable inventory was replaced"):
                kept.recheck()

    def test_custody_rejects_identical_bytes_in_replaced_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            path = folder / "original.bin"
            path.write_bytes(b"original")
            kept = a.EvidenceTree(folder, selection)
            replacement = folder / "replacement.bin"
            replacement.write_bytes(b"original")
            replacement.replace(path)
            with self.assertRaisesRegex(ValueError, "bytes or custody changed"):
                kept.recheck()

    def test_evidence_memory_budget_preserves_complete_digest_fallback(self):
        previous = a.EXACT_EVIDENCE_BYTES
        gc.collect()
        initial = a._evidence_bytes_used
        try:
            a.EXACT_EVIDENCE_BYTES = initial + 4
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                path = folder / "original.bin"
                path.write_bytes(b"original")
                kept = a.EvidenceTree(folder, selection)
                self.assertIsNone(kept.originals["original.bin"])
                self.assertEqual(a._evidence_bytes_used, initial)
                kept.recheck()
                path.write_bytes(b"modified")
                with self.assertRaisesRegex(ValueError, "bytes or custody changed"):
                    kept.recheck()
                del kept
        finally:
            a.EXACT_EVIDENCE_BYTES = previous
            gc.collect()
        self.assertEqual(a._evidence_bytes_used, initial)

    def test_evidence_memory_reservation_released_with_last_tree_reference(self):
        gc.collect()
        initial = a._evidence_bytes_used
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "original.bin").write_bytes(b"original")
            kept = a.EvidenceTree(folder, selection)
            self.assertEqual(a._evidence_bytes_used, initial + 8)
            del kept
        gc.collect()
        self.assertEqual(a._evidence_bytes_used, initial)

    def test_custody_rejects_missing_or_extra_file(self):
        for mutation in ("missing", "extra"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                path = folder / "immutable.bin"
                path.write_bytes(b"complete")
                kept = a.EvidenceTree(folder, selection)
                if mutation == "missing":
                    path.unlink()
                else:
                    (folder / "unadmitted.bin").write_bytes(b"extra")
                with self.assertRaises(ValueError):
                    kept.recheck()

    def test_custody_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            path = folder / "actual.bin"
            path.write_bytes(b"complete")
            (folder / "alias.bin").symlink_to(path)
            with self.assertRaises(ValueError):
                a.EvidenceTree(folder, selection)

    def test_driver_inventory_rejects_extra_python_and_cache(self):
        original_here = a.HERE
        try:
            for name in ("ambient.py", "__pycache__"):
                with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                    a.HERE = Path(tmp)
                    for source_name in a.DRIVER_FILES:
                        (a.HERE / source_name).write_bytes((HERE / source_name).read_bytes())
                    before, _captures = a.driver_snapshot(selection, observer)
                    self.assertEqual(set(a.document(before)["files"]), set(a.DRIVER_FILES))
                    if name == "__pycache__":
                        (a.HERE / name).mkdir()
                    else:
                        (a.HERE / name).write_bytes(b"# shadow\n")
                    with self.assertRaises(ValueError):
                        a.driver_snapshot(selection, observer)
        finally:
            a.HERE = original_here

    def test_noncontext_cannot_supply_unadmitted_images(self):
        with self.assertRaises(ValueError):
            a.check_context(types.SimpleNamespace(images={"object": b"caller native"}, recheck=lambda: None))

    def test_actual_owner_receipt_cannot_be_overridden_by_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            actual = run_owned([sys.executable, "-I", "-B", "-c", "pass"], cwd=folder,
                env={"PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1"},
                stdout_path=folder / "child.stdout.raw", stderr_path=folder / "child.stderr.raw",
                receipt_path=folder / "owner.json", qualification_seconds=20, cleanup_seconds=3)
            self.assertTrue(observer.owner_completed(actual))
            captures = a.bind_owner(folder, actual, observer, selection)
            self.assertEqual(len(captures), 3)
            modified = copy.deepcopy(actual)
            modified["cleanup"]["complete"] = False
            with self.assertRaises(ValueError):
                a.bind_owner(folder, modified, observer, selection)
            with self.assertRaises(ValueError):
                a.bind_owner(folder, actual, observer, selection, command_tail=[
                    "invented", "--compiler-root", str(ROOT), "--child",
                    str(folder / "request.json"), "--request-sha256", "1" * 64])
            request_path = folder / "owner.json.request.json"
            request_path.write_bytes(request_path.read_bytes() + b"\n")
            with self.assertRaises(ValueError):
                a.bind_owner(folder, actual, observer, selection)

if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(CurrentConsumerBindings))
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses:
        raise SystemExit("all source controls must actually execute")
    raise SystemExit(0 if result.wasSuccessful() else 1)

