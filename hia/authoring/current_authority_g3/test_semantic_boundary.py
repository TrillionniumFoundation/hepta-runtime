"""Data-boundary controls, including the actual refusal layer; no HIA/Rust."""
from __future__ import annotations
import concurrent.futures
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import readonly_capsule as cap


class SemanticRefusal(ValueError):
    pass


class SemanticBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-semantic-boundary-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.original = self.base / "producer.bin"
        self.raw = b"actual prefix\x00complete tail\xcc"
        self.original.write_bytes(self.raw)
        self.original.chmod(0o600)
        self.extra = self.base / "extra.bin"
        self.extra.write_bytes(b"another complete artifact")
        self.extra.chmod(0o600)
        self.collector = cap.Collector(self.base / "capsule")
        self.collector.add(self.original, "producer/full-output.bin")
        self.collector.add(self.extra, "producer/extra.bin")
        self.seal = self.collector.seal({"fixture": True})["source"]["sha256"]
        self.root = self.collector.root
        self.observed = {}
        self.kept = []

    def rebind_outer(self):
        path = self.root / cap.CAPTURE
        value = cap.document(path.read_bytes())
        for name in value["files"]:
            raw, stamp = cap.regular(self.root / name)
            value["files"][name] = cap.file_row(raw, stamp)
        path.write_bytes(cap.encode(value))

    def replace_same(self, path):
        raw, mode = path.read_bytes(), path.stat().st_mode & 0o777
        replacement = path.with_name(path.name + ".replacement")
        replacement.write_bytes(raw)
        replacement.chmod(mode)
        os.replace(replacement, path)

    def invoke(self, action):
        return cap.read_semantics(self.root, self.seal, action, observation=self.observed)

    def test_actual_semantic_result_returns_only_after_complete_admission(self):
        def action(view):
            self.kept.append(view)
            actual = view.read_path(self.root / "producer/full-output.bin")
            self.assertEqual(actual, self.raw)
            return {"tail": actual[-1], "extent": len(actual)}
        self.assertEqual(self.invoke(action), {"tail": 204, "extent": len(self.raw)})
        self.assertEqual(self.observed["status"], "PASS")
        self.assertTrue(self.observed["complete_capsule_admitted"])
        self.assertEqual(self.observed["actual_semantic_artifact_reads"], 1)
        self.assertFalse(self.observed["callback_semantics_qualified_by_this_helper"])
        self.assertFalse(self.kept[0].active)

    def test_mutated_raw_and_rebound_capture_reach_the_semantic_tail_guard(self):
        path = self.root / "producer/full-output.bin"
        path.write_bytes(self.raw[:-1] + b"\xcd")
        self.rebind_outer()
        refusal = SemanticRefusal("actual complete semantic tail differs")
        def action(view):
            self.kept.append(view)
            if view.read("producer/full-output.bin")[-1] != 204:
                raise refusal
        with self.assertRaises(SemanticRefusal) as result:
            self.invoke(action)
        self.assertIs(result.exception, refusal)
        self.assertEqual(self.observed["refusal_layer"], "semantic-reader")
        self.assertEqual(self.observed["actual_semantic_artifact_reads"], 1)
        self.assertFalse(self.kept[0].active)

    def test_ignored_semantic_difference_still_fails_complete_capsule(self):
        path = self.root / "producer/full-output.bin"
        path.write_bytes(self.raw[:-1] + b"\xcd")
        self.rebind_outer()
        with self.assertRaisesRegex(ValueError, "inner complete producer"):
            self.invoke(lambda view: view.read("producer/full-output.bin")[:6])
        self.assertTrue(self.observed["semantic_callback_completed"])
        self.assertEqual(self.observed["refusal_layer"], "complete-capsule")

    def test_rebound_inner_inventory_is_rejected_before_callback(self):
        path = self.root / cap.ARTIFACTS
        value = cap.document(path.read_bytes())
        value["files"]["producer/full-output.bin"]["sha256"] = "0" * 64
        path.write_bytes(cap.encode(value))
        self.rebind_outer()
        with self.assertRaisesRegex(ValueError, "inner producer or physical-origin"):
            self.invoke(lambda view: self.fail("callback executed"))
        self.assertEqual(self.observed["refusal_layer"], "fixed-metadata")

    def test_same_bytes_artifact_replacement_during_callback_fails_final_identity(self):
        def action(view):
            raw = view.read("producer/full-output.bin")
            self.replace_same(self.root / "producer/full-output.bin")
            return raw
        with self.assertRaisesRegex(ValueError, "semantic inputs changed"):
            self.invoke(action)
        self.assertEqual(self.observed["refusal_layer"], "semantic-input-readback")

    def test_same_bytes_source_seal_replacement_fails_final_identity(self):
        def action(view):
            raw = view.read("producer/full-output.bin")
            self.replace_same(self.root / cap.SOURCE)
            return raw
        with self.assertRaisesRegex(ValueError, "semantic inputs changed"):
            self.invoke(action)
        self.assertEqual(self.observed["refusal_layer"], "semantic-input-readback")

    def test_unread_artifact_change_is_checked_before_success(self):
        def action(view):
            raw = view.read("producer/full-output.bin")
            (self.root / "producer/extra.bin").write_bytes(b"changed unread artifact")
            return raw
        with self.assertRaisesRegex(ValueError, "inner complete producer"):
            self.invoke(action)
        self.assertEqual(self.observed["refusal_layer"], "complete-capsule")

    def test_original_callback_exception_identity_is_preserved(self):
        failure = RuntimeError("real reader refusal")
        def action(view):
            self.kept.append(view)
            view.read("producer/full-output.bin")
            raise failure
        with self.assertRaises(RuntimeError) as caught:
            self.invoke(action)
        self.assertIs(caught.exception, failure)
        self.assertFalse(self.kept[0].active)

    def test_closed_view_refuses_before_any_file_read(self):
        def action(view):
            self.kept.append(view)
            return view.read("producer/full-output.bin")
        self.invoke(action)
        with mock.patch.object(cap, "regular", side_effect=AssertionError("file opened")):
            with self.assertRaisesRegex(ValueError, "closed"):
                self.kept[0].read("producer/full-output.bin")

    def test_other_thread_cannot_reuse_current_read_window(self):
        def action(view):
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                with mock.patch.object(cap, "regular", side_effect=AssertionError("file opened")):
                    result = pool.submit(view.read, "producer/full-output.bin")
                    with self.assertRaisesRegex(ValueError, "another thread"):
                        result.result(timeout=3)
            return view.read("producer/full-output.bin")
        self.assertEqual(self.invoke(action), self.raw)

    def test_foreign_path_refuses_before_opening_an_origin(self):
        def action(view):
            with mock.patch.object(cap, "regular", side_effect=AssertionError("file opened")):
                with self.assertRaisesRegex(ValueError, "escaped"):
                    view.read_path(self.original)
            return view.read("producer/full-output.bin")
        self.assertEqual(self.invoke(action), self.raw)

    def test_success_without_any_actual_artifact_read_is_refused(self):
        with self.assertRaisesRegex(ValueError, "did not read an actual artifact"):
            self.invoke(lambda view: {"not_evidence": "PASS"})
        self.assertEqual(self.observed["refusal_layer"], "semantic-reader")

    def test_full_boundary_never_reads_an_original_path(self):
        original = cap.regular
        opened = []
        def check(path):
            actual = Path(path).absolute()
            self.assertTrue(actual.is_relative_to(self.root))
            opened.append(actual)
            return original(actual)
        with mock.patch.object(cap, "regular", side_effect=check):
            self.assertEqual(self.invoke(lambda view: view.read("producer/full-output.bin")), self.raw)
        self.assertTrue(opened)

    def test_observation_cannot_reuse_previous_pass_fields(self):
        self.observed["status"] = "PASS"
        with mock.patch.object(cap, "regular", side_effect=AssertionError("file opened")):
            with self.assertRaisesRegex(ValueError, "fresh semantic observation"):
                self.invoke(lambda view: None)


if __name__ == "__main__":
    unittest.main()
