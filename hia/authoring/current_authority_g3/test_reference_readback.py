# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Finite source and real process controls; these do not qualify HIA targets."""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

HERE = Path(__file__).absolute().parent


def source(name):
    path = HERE / name
    value = importlib.util.spec_from_file_location("_test_" + name.removesuffix(".py"), path)
    module = importlib.util.module_from_spec(value)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


reference = source("run_reference.py")
serial = source("serial_readback.py")
session = source("reader_session.py")


def fixture_factory(path):
    def factory():
        raw = path.read_bytes()
        identity = path.stat().st_ino
        def snapshot():
            if path.read_bytes() != raw or path.stat().st_ino != identity:
                raise ValueError("fixture full source bytes or inode changed")
            return {"whole_source": session.pin(raw), "identity": identity, "target_calls": 0}
        return snapshot
    return factory


class ProcessCustody(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.source.write_bytes(b"complete fixture source")
        self.sessions = []

    def tearDown(self):
        for item in self.sessions:
            if not item.closed:
                item.abort()
        self.temp.cleanup()

    def open(self, name="reader", factory=None, others=()):
        item = session.ReaderSession(factory or fixture_factory(self.source), self.root / name,
            {"fixture": name, "native_calls": 0}, other_sessions=others)
        self.sessions.append(item)
        return item

    def test_real_child_retains_complete_bytes_through_normal_reap(self):
        item = self.open()
        first = item.recheck()
        self.assertEqual(first, item.recheck())
        self.assertEqual(first, item.finish())
        self.assertNotEqual(item.pid, os.getpid())
        self.assertTrue(item.reaped)
        self.assertEqual(item.returncode, 0)
        self.assertEqual([row["operation"] for row in item.calls], ["recheck", "recheck", "close"])
        item.recheck_transcripts()

    def test_two_simultaneous_readers_keep_distinct_process_and_request(self):
        one = self.open("one")
        a = one.recheck()
        two = self.open("two", others=(one,))
        b = two.recheck()
        self.assertNotEqual(one.pid, two.pid)
        self.assertNotEqual(one.request, two.request)
        self.assertEqual(a, b)
        self.assertEqual(one.finish(), a)
        self.assertEqual(two.finish(), b)

    def test_same_length_source_mutation_rejected_on_later_snapshot(self):
        item = self.open()
        item.recheck()
        self.source.write_bytes(b"X" * len(self.source.read_bytes()))
        with self.assertRaisesRegex(ValueError, "source bytes or inode changed"):
            item.recheck()
        item.abort()
        self.assertTrue(item.reaped)
        self.assertNotEqual(item.returncode, 0)

    def test_same_bytes_inode_replacement_rejected_at_final_snapshot(self):
        item = self.open()
        item.recheck()
        replacement = self.root / "replacement"
        replacement.write_bytes(self.source.read_bytes())
        replacement.replace(self.source)
        with self.assertRaisesRegex(ValueError, "source bytes or inode changed"):
            item.finish()
        self.assertTrue(item.reaped)

    def test_factory_exception_is_not_a_successful_reader(self):
        def failure():
            raise ValueError("original source admission refused")
        item = self.open(factory=failure)
        with self.assertRaisesRegex(ValueError, "original source admission refused"):
            item.recheck()
        item.abort()
        self.assertEqual(item.returncode, 1)

    def test_complete_returned_transcript_is_checked_after_replay(self):
        item = self.open()
        item.recheck()
        path = item.output / "000.response.json"
        raw = path.read_bytes()
        path.write_bytes(raw.replace(b'"PASS"', b'"FAIL"'))
        with self.assertRaisesRegex(ValueError, "transcript physical identity"):
            item.recheck()

    def test_unclaimed_transcript_file_is_rejected(self):
        item = self.open()
        item.recheck()
        (item.output / "extra").write_bytes(b"x")
        with self.assertRaisesRegex(ValueError, "directory membership"):
            item.finish()

    def test_closed_call_refuses_before_socket_or_directory_action(self):
        item = self.open()
        item.recheck(); item.finish()
        before = sorted(path.name for path in item.output.iterdir())
        with mock.patch.object(session, "send", side_effect=AssertionError("socket used")):
            with self.assertRaisesRegex(ValueError, "closed"):
                item.recheck()
        self.assertEqual(before, sorted(path.name for path in item.output.iterdir()))

    def test_other_thread_cannot_use_live_session(self):
        item = self.open()
        item.recheck()
        results = []
        def action():
            try:
                item.recheck()
            except BaseException as exception:
                results.append(exception)
        thread = threading.Thread(target=action)
        thread.start(); thread.join()
        self.assertEqual(len(results), 1)
        self.assertIsInstance(results[0], ValueError)
        self.assertIn("another process/thread", str(results[0]))
        self.assertEqual(len(item.calls), 1)
        item.finish()

    def test_no_new_output_is_created_for_closed_parent_session(self):
        item = self.open()
        item.recheck(); item.finish()
        with self.assertRaisesRegex(ValueError, "closed"):
            self.open("never-created", others=(item,))
        self.assertFalse((self.root / "never-created").exists())

    def test_child_global_state_cannot_change_parent_or_sibling(self):
        key = "HIA_REFERENCE_FIXTURE_CHILD_ONLY"
        def factory():
            self.assertNotIn(key, os.environ)
            os.environ[key] = str(os.getpid())
            return lambda: {"value": os.environ[key]}
        one = self.open("one", factory)
        a = one.recheck()
        two = self.open("two", factory, (one,))
        b = two.recheck()
        self.assertNotIn(key, os.environ)
        self.assertNotEqual(a, b)
        one.finish(); two.finish()

    def test_abort_reaps_only_the_owned_unfinished_child(self):
        item = self.open()
        item.recheck()
        item.abort()
        self.assertTrue(item.closed and item.reaped)
        with self.assertRaises(ChildProcessError):
            os.waitpid(item.pid, os.WNOHANG)


class CompleteSourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # An explicit original source directory is supplied by the source gate.
        cls.root = Path(os.environ["HIA_REFERENCE_CONTROL_RUNTIME"]).absolute()
        original_root = Path(os.environ.get("HIA_REFERENCE_CONTROL_ORIGINAL", str(cls.root))).absolute()
        cls.original = (original_root / reference.ORIGINAL / "qualify_reference.py").read_bytes()
        cls.inputs = (original_root / reference.ORIGINAL / "INPUTS.json").read_bytes()
        cls.reader = (cls.root / serial.READER).read_bytes()

    def test_complete_reference_inverse_and_all_original_gates(self):
        derived, relation = reference.derive(self.original)
        restored = derived.decode()
        for previous, current in reversed(relation["edits"]):
            self.assertEqual(restored.count(current), 1)
            restored = restored.replace(current, previous, 1)
        self.assertEqual(restored.encode(), self.original)
        self.assertEqual(len(relation["edits"]), 9)
        self.assertIn('execution.LIMITS["cargo-build"] == 300', derived.decode())
        self.assertIn('all(execution.LIMITS[label] == 60', derived.decode())
        self.assertTrue(relation["original_243_rows_and_all_rust_deadlines_unchanged"])

    def test_changed_original_qualifier_is_refused(self):
        with self.assertRaisesRegex(ValueError, "complete original"):
            reference.derive(self.original.replace(b"== 300", b"== 301"))

    def test_29_input_projection_changes_only_current_comparison_source(self):
        value, proof = reference.input_profile(self.inputs)
        old = json.loads(self.inputs)
        changed = [name for name in old["files"] if old["files"][name] != value["files"][name]]
        self.assertEqual(changed, ["src/main.rs"])
        self.assertEqual(proof["unchanged_original_input_files"], 28)
        self.assertFalse(proof["current_rust_middleware_qualified"])
        self.assertTrue(proof["historical_rust_target_unchanged"])

    def test_changed_original_input_table_is_refused(self):
        with self.assertRaisesRegex(ValueError, "original reference input table"):
            reference.input_profile(self.inputs + b" ")

    def test_loaded_fixture_is_derived_from_all_actual_member_bytes(self):
        members = [{"manifest": str(i).encode(), "source": b"source" + bytes([i]),
                    "image": b"image" + bytes([i])} for i in range(9)]
        fixture = {"manifest": b"fixture-manifest", "source": b"original fixture", "image": b"actual fixture"}
        actual = serial.fixture_loaded(b"profile", b"graph", members, fixture)
        self.assertEqual(len(actual["members"]), 9)
        self.assertEqual(actual["members"][7]["image_sha256"], serial.pin(fixture["image"])["sha256"])
        self.assertEqual(actual["members"][8]["image_sha256"], serial.pin(members[8]["image"])["sha256"])
        members[0]["source"] = b"changed source"
        changed = serial.fixture_loaded(b"profile", b"graph", members, fixture)
        self.assertNotEqual(actual["members"][0], changed["members"][0])

    def test_missing_member_cannot_be_hidden_by_successful_summary(self):
        with self.assertRaisesRegex(ValueError, "nine complete"):
            serial.fixture_loaded(b"p", b"g", [], {})

    def test_original_legacy_reader_region_preserves_every_statement(self):
        tree, proof = serial.original_legacy_region(self.reader)
        self.assertEqual(len(tree.body[0].body), 5)
        self.assertEqual([ast.dump(node, include_attributes=False) for node in tree.body[0].body],
                         proof["complete_original_legacy_region_asts"])
        with self.assertRaisesRegex(ValueError, "complete original serial reader"):
            serial.original_legacy_region(self.reader.replace(b"legacy['tests_run']==8", b"legacy['tests_run']==7"))

    def test_same_source_comparison_never_collapses_separate_custody(self):
        value = {name: {"same": name} for name in ("runtime_source", "compiler_source", "compiler_mode",
            "compiler_source_manifest", "cold_compiler", "baseline_modular_chain", "recursive_bool_generations", "images")}
        one = dict(value, complete_original_producer_readback=True, complete_original_entropy_fixture_readback=True,
                   actual_compiler_custody={"record": "/serial/original-record"})
        two = dict(value, complete_original_producer_readback=True, complete_original_entropy_fixture_readback=False,
                   actual_compiler_custody={"record": "/packing/original-record"})
        reference.same_owner(one, two)
        self.assertNotEqual(one["actual_compiler_custody"], two["actual_compiler_custody"])
        two["images"] = {"different": "actual image"}
        with self.assertRaisesRegex(ValueError, "cohorts differ"):
            reference.same_owner(one, two)


class FrameControls(unittest.TestCase):
    def test_invalid_first_request_is_refused_before_factory(self):
        request = session.encode({"fixture": "first-command-order", "native_calls": 0})
        factory_calls, responses = [], []
        def factory():
            factory_calls.append(True)
            return lambda: {}
        with mock.patch.object(session, "receive", return_value=session.encode({"request_sha256": "wrong", "sequence": 0, "operation": "recheck"})), \
             mock.patch.object(session, "send", side_effect=lambda connection, raw, *args: responses.append(json.loads(raw))):
            self.assertEqual(session.child_loop(object(), request, factory), 1)
        self.assertEqual(factory_calls, [])
        self.assertEqual(len(responses), 1)
        self.assertEqual(responses[0]["status"], "FAIL")
        self.assertIn("reader command identity differs", responses[0]["error"])

    def test_oversize_header_is_refused_before_body_read(self):
        one, two = socket.socketpair()
        try:
            one.sendall(struct.pack("!Q", session.MAX_FRAME + 1))
            with self.assertRaisesRegex(ValueError, "frame bound"):
                session.receive(two, 0.5)
        finally:
            one.close(); two.close()

    def test_truncated_response_is_refused(self):
        one, two = socket.socketpair()
        try:
            one.sendall(struct.pack("!Q", 8) + b"short")
            one.close()
            with self.assertRaisesRegex(ValueError, "complete response"):
                session.receive(two, 0.5)
        finally:
            one.close(); two.close()


class GitSubdirectoryControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.hia = self.root / "hia"
        self.hia.mkdir()
        (self.root / "Cargo.lock").write_bytes(b"other enclosing repository lock\n")
        (self.hia / "Cargo.lock").write_bytes(b"complete retained HIA lock\n")
        for argv in (("init",), ("add", "."),
                     ("-c", "user.name=HIA source control", "-c", "user.email=hia-source@example.invalid",
                      "commit", "--no-gpg-sign", "-m", "independent Git subdirectory fixture")):
            subprocess.run(["git", "-C", str(self.root), *argv], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.commit = subprocess.check_output(["git", "-C", str(self.root), "rev-parse", "HEAD"]).decode().strip()
        path = Path(os.environ["HIA_REFERENCE_CONTROL_RUNTIME"]) / "authoring/current_authority/qualify_images.py"
        self.support = types.ModuleType("_actual_original_reference_git_control")
        self.support.__file__ = str(path)
        exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), self.support.__dict__)
        raw = (self.hia / "Cargo.lock").read_bytes()
        self.expected = {**reference.pin(raw), "mode": "100644", "git_blob": hashlib.sha1(
            b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

    def tearDown(self):
        self.temp.cleanup()

    def test_real_nested_git_member_is_distinct_from_root_shadow(self):
        wrong = subprocess.check_output(["git", "-C", str(self.hia), "rev-parse", "HEAD:Cargo.lock"]).decode().strip()
        self.assertNotEqual(wrong, self.expected["git_blob"])
        self.assertEqual(reference.input_git_blob(self.support, self.hia, self.commit, "Cargo.lock", self.expected),
                         self.expected["git_blob"])

    def test_changed_actual_subdirectory_bytes_are_refused(self):
        path = self.hia / "Cargo.lock"
        path.write_bytes(b"x" * path.stat().st_size)
        with self.assertRaisesRegex(ValueError, "physical source differs"):
            reference.input_git_blob(self.support, self.hia, self.commit, "Cargo.lock", self.expected)

    def test_changed_physical_mode_is_refused_before_return(self):
        (self.hia / "Cargo.lock").chmod(0o755)
        with self.assertRaisesRegex(ValueError, "physical source differs"):
            reference.input_git_blob(self.support, self.hia, self.commit, "Cargo.lock", self.expected)


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    if result.testsRun != 26 or not result.wasSuccessful() or result.skipped or result.expectedFailures or result.unexpectedSuccesses:
        raise SystemExit(1)
