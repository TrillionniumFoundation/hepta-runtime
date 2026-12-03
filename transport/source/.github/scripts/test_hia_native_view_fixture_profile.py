# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Physical source/receipt controls for the explicit view fixture profile.

These small controls do not execute a native workload or claim the original
three two-group suites. The latter remain required in the selected pipeline.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_prepare as preparation
import hia_native_filesystem_hex_profile as filesystem
import hia_native_view_fixture_profile as profile
import hia_native_observer_pipeline as dispatcher

ROOT = Path(__file__).resolve().parents[2]


def raw_hash(raw):
    return hashlib.sha256(raw).hexdigest()


def fixture_files():
    return set(profile.ORIGINAL) | set(profile.READERS) | {profile.HELPER}


def controls_from_original(name):
    raw = (ROOT / "scripts" / (profile.CHECKS[name][0] + ".py")).read_bytes()
    field = "PUBLIC_CONTROLS" if "public" in name else "CONTROLS"
    tree = ast.parse(raw)
    assignments = [node for node in tree.body if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == field for target in node.targets)]
    if len(assignments) != 1:
        raise AssertionError("one original controls constant required")
    namespace = {}
    exec(compile(ast.Module(body=assignments, type_ignores=[]), str(ROOT), "exec"), namespace)
    return namespace[field]


class FixtureProfileControls(unittest.TestCase):
    def setUp(self):
        self.owned = tempfile.TemporaryDirectory(prefix="view-fixture-profile-controls-")
        self.addCleanup(self.owned.cleanup)
        self.root = Path(self.owned.name).resolve()
        self.source, self.private, self.output = (self.root / name for name in ("source", "private", "output"))
        self.source.mkdir()
        self.output.mkdir()
        for name in fixture_files():
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
            target.chmod(0o644)
        extra = self.source / "scripts/untouched.py"
        extra.write_bytes(b"unchanged = True\n")
        self.inventory = preparation.snapshot(self.source)
        self.selection = profile.Selection(self.source, self.private, self.inventory, create=True)
        self.parent = {"source_sha256": {name: row["sha256"] for name, row in self.inventory.items()},
                       "checks": []}
        self.calls = []
        namespace = {"ROOT": self.source, "calls": self.calls}
        exec("def record_check(output, report, **options):\n"
             " calls.append((ROOT, output, report, options))\n return 'original-record-result'\n", namespace)
        self.q = types.SimpleNamespace(ROOT=self.source, record_check=namespace["record_check"],
            native_commands=lambda output, report, tests: {},
            completed_test_summary=lambda output, report, name: next(
                (row, row["summary"]) for row in report["checks"] if row["name"] == name))
        for _name, (_, function) in profile.CHECKS.items():
            setattr(self.q, function, lambda output, report: ("original-consumer", output, report))
        self.original_functions = {name: getattr(self.q, name) for name in
            ("record_check", "native_commands", *(item[1] for item in profile.CHECKS.values()))}
        self.previous_rust = sys.modules.pop("compare_hia_runtime_rust", None)
        self.addCleanup(self.restore_rust)

    def restore_rust(self):
        sys.modules.pop("compare_hia_runtime_rust", None)
        if self.previous_rust is not None:
            sys.modules["compare_hia_runtime_rust"] = self.previous_rust

    def make_completed(self, name=None):
        name = name or next(iter(profile.CHECKS))
        controls = controls_from_original(name)
        reader = types.SimpleNamespace(
            CONTROLS=controls, PUBLIC_CONTROLS=controls,
            digest=raw_hash, sha=raw_hash,
            canonical=lambda value: profile.encoded(value),
            compact=lambda value: profile.encoded(value)[:-1])
        native = {"original_complete_native_fixture": True}
        native_hash = raw_hash((reader.compact if "public" in name else reader.canonical)(native))
        schema = ("hepta.runtime.view-regex-search-public-evidence-tests.v1" if "public" in name else
                  "hepta.runtime.view-regex-search-evidence-tests.v1" if "regex" in name else
                  "hepta.runtime.view-search-evidence-tests.v1")
        source_path = "tests/hia_native/" + name
        summary = {
            "schema": schema, "status": "PASS", "groups": 2, "test_groups": 2,
            "refusal_controls": 12, "failures": 0, "errors": 0, "skipped": 0,
            "controls": list(controls), "native_evidence_sha256": native_hash,
            "reader_sha256": profile.READERS["scripts/" + profile.CHECKS[name][0] + ".py"]["sha256"],
            "test_sha256": profile.EXECUTION[source_path]["sha256"],
            "new_native_calls": 0, "new_rust_processes": 0, "native_cases_added_by_replay": 0,
            "relocated_source_and_output_replay": True, "live_fixture_directories_required": False,
            "process_receipts_rewritten": False, "whole_view_replaced": False,
            "whole_runtime_replaced": False,
        }
        stdout = profile.encoded(summary)
        stderr = b"test_first (OriginalControls) ... ok\ntest_second (OriginalControls) ... ok\n\nRan 2 tests in 0.025s\n\nOK\n"
        row = {"name": name, "command": self.selection.command(name), "exit_code": 0,
               "timed_out": False, "start_error": None, "timeout_seconds": 180,
               "elapsed_seconds": 0.025, "summary": summary,
               **{suffix + "_" + field: value for suffix, raw in (("stdout", stdout), ("stderr", stderr))
                  for field, value in profile.pin(raw).items()}}
        report = copy.deepcopy(self.parent)
        report["checks"] = [row]
        for suffix, raw in (("stdout", stdout), ("stderr", stderr)):
            (self.output / (name + "." + suffix)).write_bytes(raw)
        return name, report, native, reader

    def check_completed(self, name, report, native, reader, completed=None):
        return self.selection._completed(name, self.output, report, native, reader, completed)

    def rewrite_stdout(self, name, report, summary):
        raw = profile.encoded(summary)
        (self.output / (name + ".stdout")).write_bytes(raw)
        row = report["checks"][0]
        row.update(summary=summary, stdout_bytes=len(raw), stdout_sha256=raw_hash(raw))

    def test_three_exact_successors_have_full_inverse_and_original_methods(self):
        originals = {name: (ROOT / name).read_bytes() for name in profile.ORIGINAL}
        result = profile.successors(originals)
        self.assertEqual(set(result), set(profile.ORIGINAL))
        for name, raw in result.items():
            with self.subTest(name=name):
                self.assertEqual(profile.pin(raw), profile.EXECUTION[name])
                before, after = ast.parse(originals[name]), ast.parse(raw)
                def methods(tree):
                    return {node.name: ast.dump(node, include_attributes=False)
                            for cls in tree.body if isinstance(cls, ast.ClassDef)
                            for node in cls.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                            and node.name != "setUpClass"}
                self.assertEqual(methods(before), methods(after))
                self.assertEqual(len([key for key in methods(before) if key.startswith("test_")]), 2)
                self.assertEqual(raw.count(b"os.link(original,target)"), 1)
                self.assertIn(b"copy_evidence_files(ROOT,cls.source,cls.baseline['source_sha256'])", raw)
                self.assertNotIn(b"cls.source.mkdir()", raw)

    def test_changed_original_bytes_cannot_generate_a_successor(self):
        originals = {name: (ROOT / name).read_bytes() for name in profile.ORIGINAL}
        originals[next(iter(originals))] += b"\n"
        with self.assertRaisesRegex(ValueError, "original fixture differs"):
            profile.successors(originals)

    def test_four_member_selection_modes_receipt_and_original_inventory(self):
        self.assertEqual(set(profile.closure(self.private)), set(profile.MEMBERS))
        self.assertEqual(preparation.snapshot(self.source), self.inventory)
        for name in profile.MEMBERS:
            self.assertEqual(stat.S_IMODE((self.private / name).stat().st_mode), 0o400)
        self.assertFalse(self.selection.description["old_qualification_consumer_claimed_pass"])
        self.assertFalse(self.selection.description["whole_pipeline_qualified"])
        self.assertEqual(self.selection.description["per_suite_timeout_seconds"], 180)
        self.selection.verify()

    def test_reopen_same_four_files_binds_the_complete_original_inventory(self):
        actual = profile.Selection(self.source, self.private, self.inventory, create=False)
        self.assertEqual(actual.transport(), self.selection.transport())

    def test_omitted_original_inventory_member_refuses(self):
        wrong = copy.deepcopy(self.inventory)
        del wrong["scripts/untouched.py"]
        with self.assertRaisesRegex(ValueError, "complete original source"):
            profile.Selection(self.source, self.root / "other", wrong, create=True)

    def test_copy_helper_full_identity_is_required(self):
        (self.source / profile.HELPER).write_bytes((self.source / profile.HELPER).read_bytes() + b"\n")
        current = preparation.snapshot(self.source)
        with self.assertRaisesRegex(ValueError, "fixed original fixture dependency"):
            profile.Selection(self.source, self.root / "other", current, create=True)

    def test_original_source_hardlink_lifecycle_changes_ctime_and_is_refused(self):
        source = self.source / "scripts/untouched.py"
        before = source.stat()
        link = self.root / "temporary-source-alias"
        os.link(source, link)
        self.assertEqual(source.stat().st_nlink, 2)
        link.unlink()
        after = source.stat()
        self.assertEqual(after.st_nlink, 1)
        self.assertEqual(before.st_ino, after.st_ino)
        self.assertNotEqual(before.st_ctime_ns, after.st_ctime_ns)
        self.assertEqual(preparation.snapshot(self.source), self.inventory)
        with self.assertRaisesRegex(ValueError, "original source identity"):
            self.selection.verify()

    def test_real_original_copy_helper_preserves_source_stamp_and_bytes(self):
        helper = types.ModuleType("actual_copy_helper_control")
        helper.__file__ = str(self.source / profile.HELPER)
        exec(compile((self.source / profile.HELPER).read_bytes(), helper.__file__, "exec"), helper.__dict__)
        selected = {name: self.inventory[name]["sha256"] for name in
                    (*profile.ORIGINAL, "scripts/untouched.py")}
        before = filesystem._identities(self.source, selected)
        destination = self.root / "copied-source"
        actual = helper.copy_evidence_files(self.source, destination, selected)
        self.assertEqual(set(actual), set(selected))
        for name in selected:
            self.assertEqual((destination / name).read_bytes(), (self.source / name).read_bytes())
            self.assertNotEqual((destination / name).stat().st_ino, (self.source / name).stat().st_ino)
        self.assertEqual(filesystem._identities(self.source, selected), before)
        self.selection.verify()

    def test_selected_fixture_same_bytes_inode_replacement_refuses(self):
        path = self.private / next(iter(profile.ORIGINAL))
        raw = path.read_bytes()
        path.unlink()
        path.write_bytes(raw)
        path.chmod(0o400)
        with self.assertRaisesRegex(ValueError, "identity changed"):
            self.selection.verify()

    def test_selected_fixture_full_bytes_change_refuses(self):
        path = self.private / next(iter(profile.ORIGINAL))
        path.chmod(0o600)
        path.write_bytes(path.read_bytes() + b"\n")
        path.chmod(0o400)
        with self.assertRaises(ValueError):
            self.selection.verify()

    def test_missing_extra_symlink_hardlink_fifo_and_wrong_mode_refuse(self):
        values = self.selection.transport()
        for variant in ("missing", "extra", "symlink", "hardlink", "fifo", "mode"):
            with self.subTest(variant=variant):
                destination = self.root / ("transport-" + variant)
                profile.write_closure(destination, values)
                path = destination / next(iter(profile.ORIGINAL))
                if variant == "missing":
                    path.unlink()
                elif variant == "extra":
                    (destination / "unexpected").write_bytes(b"")
                elif variant == "symlink":
                    raw = path.read_bytes()
                    path.unlink()
                    external = self.root / "outside"
                    external.write_bytes(raw)
                    path.symlink_to(external)
                elif variant == "hardlink":
                    os.link(path, self.root / "extra-hardlink")
                elif variant == "fifo":
                    path.unlink()
                    os.mkfifo(path, 0o400)
                else:
                    path.chmod(0o600)
                with self.assertRaises((ValueError, OSError)):
                    profile.closure(destination)

    def test_receipt_extra_field_and_original_root_change_refuse_reopen(self):
        path = self.private / profile.RECEIPT
        for field, value in (("extra", True), ("original_source_root", str(self.root))):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.selection.description)
                changed[field] = value
                path.chmod(0o600)
                path.write_bytes(profile.encoded(changed))
                path.chmod(0o400)
                with self.assertRaises(ValueError):
                    profile.Selection(self.source, self.private, self.inventory, create=False)

    def test_duplicate_receipt_key_refuses(self):
        path = self.private / profile.RECEIPT
        raw = path.read_bytes()
        path.chmod(0o600)
        path.write_bytes(b'{"schema":"' + profile.PROFILE.encode() + b'",' + raw[1:])
        path.chmod(0o400)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            profile.closure(self.private)

    def test_selected_commands_keep_original_report_cwd_and_180_seconds(self):
        before = profile.encoded(self.parent)
        with self.selection.bind(self.q):
            commands = self.q.native_commands(self.output, self.parent, tuple(profile.CHECKS))
            for name in profile.CHECKS:
                self.assertEqual(commands[name], self.selection.command(name))
                result = self.q.record_check(self.output, self.parent, name=name,
                                            command=commands[name], timeout=180)
                self.assertEqual(result, "original-record-result")
                self.assertEqual(self.calls[-1][0], self.source)
                self.assertIs(self.calls[-1][2], self.parent)
            self.assertEqual(profile.encoded(self.parent), before)
        for name, value in self.original_functions.items():
            self.assertIs(getattr(self.q, name), value)

    def test_selected_case_cannot_use_original_or_misbound_argv(self):
        name = next(iter(profile.CHECKS))
        with self.selection.bind(self.q):
            commands = self.q.native_commands(self.output, self.parent, (name,))
            for argv in (
                [sys.executable, "-I", "-B", str(self.source / "tests/hia_native" / name)],
                commands[name][:-1] + [str(self.root)],
                commands[name] + ["extra"]):
                with self.subTest(argv=argv), self.assertRaisesRegex(ValueError, "arguments"):
                    self.q.record_check(self.output, self.parent, name=name, command=argv, timeout=180)
        self.assertEqual(self.calls, [])

    def test_unregistered_or_wrong_budget_execution_refuses(self):
        name = next(iter(profile.CHECKS))
        with self.selection.bind(self.q):
            with self.assertRaisesRegex(ValueError, "admitted parent"):
                self.q.record_check(self.output, self.parent, name=name,
                                    command=self.selection.command(name), timeout=180)
            self.q.native_commands(self.output, self.parent, (name,))
            for timeout in (181, 179, True, 180.0):
                with self.subTest(timeout=timeout), self.assertRaisesRegex(ValueError, "180 seconds"):
                    self.q.record_check(self.output, self.parent, name=name,
                                        command=self.selection.command(name), timeout=timeout)
        self.assertEqual(self.calls, [])

    def test_other_commands_delegate_unchanged(self):
        with self.selection.bind(self.q):
            command = ["/unchanged/tool", "argument"]
            self.assertEqual(self.q.record_check(self.output, self.parent, name="other",
                command=command, timeout=19), "original-record-result")
            self.assertEqual(self.calls[-1][3], {"name": "other", "command": command, "timeout": 19})

    def test_existing_and_late_rust_aliases_restore(self):
        names = set(self.original_functions) - {"native_commands"}
        for early in (True, False):
            with self.subTest(early=early):
                sys.modules.pop("compare_hia_runtime_rust", None)
                if early:
                    sys.modules["compare_hia_runtime_rust"] = types.SimpleNamespace(
                        **{name: self.original_functions[name] for name in names})
                with self.selection.bind(self.q):
                    if not early:
                        sys.modules["compare_hia_runtime_rust"] = types.SimpleNamespace(
                            **{name: getattr(self.q, name) for name in names})
                    for name in names:
                        self.assertIs(getattr(sys.modules["compare_hia_runtime_rust"], name),
                                      getattr(self.q, name))
                for name in names:
                    self.assertIs(getattr(sys.modules["compare_hia_runtime_rust"], name),
                                  self.original_functions[name])

    def test_unknown_rust_alias_refuses_before_changing_owners(self):
        rust = types.SimpleNamespace(**{name: value for name, value in self.original_functions.items()
                                      if name != "native_commands"})
        rust.view_search_evidence = lambda *_args: None
        sys.modules["compare_hia_runtime_rust"] = rust
        with self.assertRaisesRegex(ValueError, "unknown cached"):
            with self.selection.bind(self.q):
                self.fail("unreachable")
        for name, value in self.original_functions.items():
            self.assertIs(getattr(self.q, name), value)

    def test_all_three_consumers_accept_complete_actual_selected_streams(self):
        for name in profile.CHECKS:
            with self.subTest(name=name):
                values = self.make_completed(name)
                row, streams = self.check_completed(*values, self.q.completed_test_summary)
                self.assertEqual(row["timeout_seconds"], 180)
                self.assertEqual(set(streams), {"stdout", "stderr"})

    def test_original_test_hash_cannot_masquerade_as_executed_successor(self):
        name, report, native, reader = self.make_completed()
        summary = copy.deepcopy(report["checks"][0]["summary"])
        summary["test_sha256"] = profile.ORIGINAL["tests/hia_native/" + name]["sha256"]
        self.rewrite_stdout(name, report, summary)
        with self.assertRaisesRegex(ValueError, "actual selected fixture stdout"):
            self.check_completed(name, report, native, reader)

    def test_wrong_native_digest_reader_hash_or_case_inventory_refuse(self):
        for field, value in (("native_evidence_sha256", "0" * 64), ("reader_sha256", "0" * 64),
                             ("controls", []), ("groups", 1), ("refusal_controls", 11),
                             ("skipped", 1), ("new_native_calls", 1)):
            with self.subTest(field=field):
                name, report, native, reader = self.make_completed()
                summary = copy.deepcopy(report["checks"][0]["summary"])
                summary[field] = value
                self.rewrite_stdout(name, report, summary)
                with self.assertRaises(ValueError):
                    self.check_completed(name, report, native, reader)

    def test_actual_receipt_boolean_exit_wrong_budget_timeout_and_late_elapsed_refuse(self):
        for field, value in (("exit_code", False), ("exit_code", 1), ("timeout_seconds", 181),
                             ("timeout_seconds", 180.0), ("timed_out", True),
                             ("start_error", "failure"), ("elapsed_seconds", 180.000001),
                             ("elapsed_seconds", float("nan")), ("elapsed_seconds", True)):
            with self.subTest(field=field, value=value):
                name, report, native, reader = self.make_completed()
                report["checks"][0][field] = value
                with self.assertRaises(ValueError):
                    self.check_completed(name, report, native, reader)

    def test_duplicate_check_and_wrong_completed_callback_refuse(self):
        name, report, native, reader = self.make_completed()
        report["checks"].append(copy.deepcopy(report["checks"][0]))
        with self.assertRaisesRegex(ValueError, "one actual"):
            self.check_completed(name, report, native, reader)
        report["checks"].pop()
        with self.assertRaisesRegex(ValueError, "completed callback"):
            self.check_completed(name, report, native, reader, lambda *_args: [{}, {}])

    def test_changed_full_stream_even_with_same_summary_refuses(self):
        name, report, native, reader = self.make_completed()
        (self.output / (name + ".stdout")).write_bytes((self.output / (name + ".stdout")).read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "complete selected fixture stream"):
            self.check_completed(name, report, native, reader)

    def test_duplicate_json_summary_key_refuses_even_with_recomputed_raw_sha(self):
        name, report, native, reader = self.make_completed()
        path = self.output / (name + ".stdout")
        raw = b'{"status":"PASS",' + path.read_bytes()[1:]
        path.write_bytes(raw)
        report["checks"][0].update(stdout_bytes=len(raw), stdout_sha256=raw_hash(raw))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.check_completed(name, report, native, reader)

    def test_one_skipped_group_cannot_replace_two_original_groups(self):
        name, report, native, reader = self.make_completed()
        raw = b"test_first (Original) ... ok\ntest_second (Original) ... skipped\n\nRan 2 tests in 0.025s\n\nOK\n"
        (self.output / (name + ".stderr")).write_bytes(raw)
        report["checks"][0].update(stderr_bytes=len(raw), stderr_sha256=raw_hash(raw))
        with self.assertRaisesRegex(ValueError, "both original"):
            self.check_completed(name, report, native, reader)

    def test_required_original_root_argument_and_selected_file_sha_are_real(self):
        for name, raw in self.selection.successors.items():
            with self.subTest(name=name):
                namespace = {"__name__": "_source_control", "__file__": str(self.private / name)}
                module = ast.parse(raw)
                boundary = next(i for i, node in enumerate(module.body)
                                if isinstance(node, ast.Import) and any(alias.name.startswith("hia_native_view_")
                                                                       for alias in node.names))
                # Execute the real argument/root preamble. Importing the
                # original copy helper is safe; no test or native call runs.
                prefix = ast.Module(body=module.body[:boundary], type_ignores=[])
                saved = sys.path[:]
                try:
                    with mock.patch.object(sys, "argv", [str(self.private / name)]):
                        with self.assertRaisesRegex(ValueError, "one explicit"):
                            exec(compile(prefix, str(self.private / name), "exec"), dict(namespace))
                    with mock.patch.object(sys, "argv", [str(self.private / name), str(self.source)]):
                        actual = dict(namespace)
                        exec(compile(prefix, str(self.private / name), "exec"), actual)
                        self.assertEqual(actual["ROOT"], self.source)
                        self.assertEqual(raw_hash(Path(actual["__file__"]).read_bytes()),
                                         profile.EXECUTION[name]["sha256"])
                finally:
                    sys.path[:] = saved
                    sys.modules.pop("evidence_snapshot", None)


class TransportBindingControls(unittest.TestCase):
    def setUp(self):
        from test_hia_native_observer_pipeline import CombinedTransport
        self.fixture = CombinedTransport("runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        f = self.fixture
        shutil.rmtree(f.private)
        for name in fixture_files():
            f.write(f.source / name, (ROOT / name).read_bytes())
        f.inventory = preparation.snapshot(f.source)
        f.selection = filesystem.Selection(f.source, f.private, f.inventory, create=True)
        f.pipeline.partition_tests = lambda: {"view": ("test_filesystem_public.py", *profile.CHECKS),
                                              "shell": ("shell_process_transport.py",), "other": ("other.py",)}
        f.q.native_commands = lambda output, report, tests: {}
        f.q.completed_test_summary = lambda *_args: None
        for _name, (_, function) in profile.CHECKS.items():
            setattr(f.q, function, lambda *_args: {"original": True})
        self.view_private = f.output.with_name(f.output.name + ".view-fixture-copy-v1")
        self.selected = profile.Selection(f.source, self.view_private, f.inventory, create=True)

    def transported(self):
        f = self.fixture
        dispatcher.transport_filesystem(f.selection, f.output)
        dispatcher.transport_view_fixtures(self.selected, f.output)
        f.seal()
        f.receipt["binding"]["tests"] = list(f.pipeline.partition_tests()["view"])
        f.save_receipt()

    def binding(self, create=False):
        f = self.fixture
        return dispatcher.FilesystemBinding(f.pipeline, f.source, f.output, f.inventory,
                                             create=create, view_fixture_profile=True)

    def test_full_original_shard_reader_sees_selected_command_after_both_contexts_bind(self):
        f = self.fixture
        self.transported()
        parent = {"source_sha256": {name: row["sha256"] for name, row in f.inventory.items()}}
        original = f.pipeline.admit_shard
        observed = []
        def admit(*args, **kwargs):
            commands = f.q.native_commands(f.output, parent, tuple(profile.CHECKS))
            observed.append(commands)
            self.assertEqual(commands, {name: self.selected.command(name) for name in profile.CHECKS})
            return original(*args, **kwargs)
        f.pipeline.admit_shard = admit
        with self.binding() as binding:
            self.assertIs(f.admit(), f.sentinel)
            binding.require_output()
        self.assertEqual(len(observed), 1)
        self.assertIs(f.pipeline.admit_shard, admit)

    def test_four_transport_members_reopen_and_zip_modes_restore_through_held_fds(self):
        f = self.fixture
        self.transported()
        root = f.output / profile.TRANSPORT
        for name in profile.MEMBERS:
            (root / name).chmod(0o644)
        for name in ("tests/hia_native", "tests", ""):
            (root / name).chmod(0o755)
        with self.binding() as binding:
            self.assertIs(f.admit(), f.sentinel)
            binding.require_output()
            self.assertEqual(profile.closure(root), self.selected.transport())

    def test_selected_transport_mutation_refuses_before_original_full_reader(self):
        f = self.fixture
        self.transported()
        name = next(iter(profile.ORIGINAL))
        path = f.output / profile.TRANSPORT / name
        path.chmod(0o600)
        path.write_bytes(path.read_bytes() + b"\n")
        path.chmod(0o400)
        with self.binding(), self.assertRaises(ValueError):
            f.admit()
        self.assertFalse(any(row[0] == "admit" for row in f.calls))

    def test_declared_receipt_omission_and_extra_selected_member_refuse(self):
        f = self.fixture
        self.transported()
        name = profile.TRANSPORT + "/" + next(iter(profile.ORIGINAL))
        del f.receipt["files"][name]
        f.save_receipt()
        with self.binding(), self.assertRaisesRegex(ValueError, "omits or changes"):
            f.admit()

    def test_original_prepared_admission_precedes_fixture_selection(self):
        f = self.fixture
        shutil.rmtree(self.view_private)
        shutil.rmtree(f.private)
        with self.binding(create=True) as binding:
            self.assertIs(f.pipeline.admit_prepared(f.output, self.root if hasattr(self, "root") else f.root,
                                                   f.expected, f.invocation), f.sentinel)
            self.assertEqual(f.calls[0][0], "prepared")
            self.assertIsNotNone(binding.view_selection)
            self.assertIsNotNone(binding.selection)
        self.assertIs(f.q.record_check, f.original_record)

    def test_failed_prepared_admission_never_creates_selected_fixtures(self):
        f = self.fixture
        shutil.rmtree(self.view_private)
        shutil.rmtree(f.private)
        def refuse(*_args, **_kwargs):
            raise ValueError("original prepared refusal")
        f.pipeline.admit_prepared = refuse
        with self.binding(create=True), self.assertRaisesRegex(ValueError, "original prepared refusal"):
            f.pipeline.admit_prepared(f.output, f.root, f.expected, f.invocation)
        self.assertFalse(self.view_private.exists())
        self.assertFalse(f.private.exists())

    def test_versioned_dispatcher_cli_and_all_production_bindings_select_v2(self):
        raw = Path(dispatcher.__file__).read_bytes()
        tree = ast.parse(raw)
        self.assertEqual(dispatcher.PROFILE, "hepta.runtime.current-source-observers.v2")
        main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        selected = [node for node in ast.walk(main) if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id in ("PartitionBinding", "FilesystemBinding")]
        self.assertEqual(len(selected), 2)
        for node in selected:
            flags = [kw.value for kw in node.keywords if kw.arg == "view_fixture_profile"]
            self.assertEqual(len(flags), 1)
            self.assertIsInstance(flags[0], ast.Constant)
            self.assertIs(flags[0].value, True)
        self.assertIn("hia_native_view_fixture_profile.py", dispatcher.IMPLEMENTATIONS)


if __name__ == "__main__":
    unittest.main(verbosity=2)
