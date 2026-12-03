# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Portable source-transport controls; these do not qualify any native case."""
from __future__ import annotations

import ast
import errno
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_prepare as preparation
import hia_shell_process_observer_profile as profile
import hia_shell_process_observer_pipeline as adapter

ROOT = Path(__file__).resolve().parents[2]


def original_transport_primitives():
    raw = (ROOT / "scripts/hia_native_pipeline.py").read_bytes()
    if hashlib.sha256(raw).hexdigest() != adapter.HISTORICAL["scripts/hia_native_pipeline.py"]:
        raise ValueError("original transport primitive source differs")
    wanted = {"relative_path", "owned", "read_json", "verify_files", "verify_directories",
              "file_identity", "inventory"}
    nodes = [node for node in ast.parse(raw).body
             if isinstance(node, ast.FunctionDef) and node.name in wanted]
    if {node.name for node in nodes} != wanted or len(nodes) != len(wanted):
        raise ValueError("original transport primitive inventory differs")
    namespace = dict(Path=Path, PurePosixPath=PurePosixPath, os=os, stat=stat, json=json,
                     SHA256=re.compile(r"[0-9a-f]{64}\Z"))
    # The small fixtures use a complete-byte digest on Python 3.9 as well.
    # All seven transport functions themselves remain their exact original AST.
    namespace["digest"] = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(ROOT / "scripts/hia_native_pipeline.py"),
                 "exec"), namespace)
    return namespace


class PipelineTransport(unittest.TestCase):
    def setUp(self):
        self.owner = tempfile.TemporaryDirectory()
        self.addCleanup(self.owner.cleanup)
        self.root = Path(self.owner.name).resolve()
        self.source = self.root / "original"
        (self.source / "tests/hia_native").mkdir(parents=True)
        (self.source / "scripts").mkdir()
        for name in (profile.OBSERVER, profile.CASES):
            (self.source / name).write_bytes((ROOT / name).read_bytes())
        (self.source / "scripts/other.py").write_bytes(b"original = True\n")
        self.inventory = preparation.snapshot(self.source)
        self.output = self.root / "output"
        self.output.mkdir(mode=0o700)
        self.private = self.output.with_name(self.output.name + ".shell-observer-v2")
        self.selection = profile.Selection(self.source, self.private, self.inventory, create=True)
        self.calls = []
        self.sentinel = object()
        self.q = types.SimpleNamespace(
            ROOT=self.source,
            shell_process_test_commands=lambda output, report: {
                "shell_process_transport.py": self.command(), "untouched.py": ["original", "other"]},
            _shell_test_module=lambda name: self.sentinel)
        self.original_commands, self.original_modules = (self.q.shell_process_test_commands,
                                                        self.q._shell_test_module)
        self.primitives = original_transport_primitives()

        def export(*args):
            self.calls.append(("export", args))
            return self.sentinel

        def admit(*args, **kwargs):
            self.calls.append(("admit", args, kwargs))
            return self.sentinel

        def prepared(*args, **kwargs):
            self.calls.append(("prepared", args, kwargs))
            return self.sentinel

        self.original_export, self.original_admit, self.original_prepared = export, admit, prepared
        self.pipeline = types.SimpleNamespace(
            q=self.q, export_shard=export, admit_shard=admit, admit_prepared=prepared,
            partition_tests=lambda: {"shell": ("shell_process_transport.py",), "other": ("other.py",)},
            **{name: value for name, value in self.primitives.items()
               if name in {"digest", "read_json", "verify_files"}})
        self.prepared = {"unchanged": "prepared-value"}
        self.expected, self.invocation = "a" * 64, "source-control-only"
        self.report = self.root / "shard-report.json"
        self.report.write_bytes(b'{"source_control_only":true}\n')
        self.receipt_path = self.root / "shard.json"

    def command(self):
        return [sys.executable, "-I", "-B", str(self.source / profile.OBSERVER),
                "--native-manifest", "/original/native.json", "--output", "/original/transport"]

    def seal(self, data):
        files, directories = self.primitives["inventory"](data)
        self.receipt = {"schema": "hepta.runtime.native-shard.v2",
                        "binding": {"group": "shell", "invocation": self.invocation,
                                    "prepared_sha256": self.expected,
                                    "tests": ["shell_process_transport.py"]},
                        "files": files, "directories": directories,
                        "report_sha256": self.primitives["digest"](self.report)}
        self.save_receipt()
        return data

    def save_receipt(self):
        self.receipt_path.write_bytes(profile.encoded(self.receipt))

    def transported(self):
        adapter.transport(self.selection, self.output)
        return self.seal(self.output)

    def admit(self, data, *, exact_files=True, group="shell"):
        return self.pipeline.admit_shard(data, self.receipt_path, self.report, self.prepared,
                                         self.expected, self.invocation, group, exact_files=exact_files)

    def rewrite_transported(self, name, raw):
        path = self.output / adapter.TRANSPORT / name
        path.chmod(0o600)
        path.write_bytes(raw)
        path.chmod(0o400)

    def assert_restored(self):
        self.assertIs(self.pipeline.admit_prepared, self.original_prepared)
        self.assertIs(self.pipeline.export_shard, self.original_export)
        self.assertIs(self.pipeline.admit_shard, self.original_admit)
        self.assertIs(self.q.shell_process_test_commands, self.original_commands)
        self.assertIs(self.q._shell_test_module, self.original_modules)

    def test_three_complete_members_travel_with_original_bytes_and_modes(self):
        data = self.transported()
        self.assertEqual(adapter.closure(data / adapter.TRANSPORT), adapter.closure(self.private))
        self.assertEqual(len(self.receipt["files"]), 3)
        self.assertEqual(preparation.snapshot(self.source), self.inventory)

    def test_new_reader_reopens_complete_same_logical_source_after_transfer(self):
        data = self.transported()
        old_inode = (self.private / profile.RECEIPT).stat().st_ino
        retired = self.private.with_name(self.private.name + ".retired-control")
        self.private.rename(retired)
        reopened = adapter.reopen(self.source, self.private, self.inventory, data)
        self.assertNotEqual((self.private / profile.RECEIPT).stat().st_ino, old_inode)
        self.assertEqual(reopened.description, self.selection.description)
        self.assertEqual(adapter.closure(self.private), adapter.closure(retired))

    def test_original_export_receives_all_original_arguments_unchanged(self):
        destination = self.root / "shard"
        seal, report = {"original": 3}, {"qualification_shard": {"group": "shell"}}
        with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=True):
            self.pipeline.admit_prepared(self.output, self.root / "compiler", self.expected, self.invocation)
            self.calls.clear()
            self.assertIs(self.pipeline.export_shard(self.output, destination, seal, report), self.sentinel)
            self.assertEqual(self.calls, [("export", (self.output, destination, seal, report))])
        self.assert_restored()

    def test_original_admission_receives_all_original_arguments_unchanged(self):
        data = self.transported()
        with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False) as chosen:
            self.assertIs(self.admit(data), self.sentinel)
            chosen.require_output()
            self.assertEqual(self.q.shell_process_test_commands(None, {})["shell_process_transport.py"][3],
                             str(self.private / profile.OBSERVER))
            self.assertEqual(self.q._shell_test_module("shell_process_transport.py").SOURCE,
                             self.private / profile.OBSERVER)
            self.assertIs(self.q._shell_test_module("untouched.py"), self.sentinel)
        self.assertEqual(self.calls, [("admit",
            (data, self.receipt_path, self.report, self.prepared, self.expected, self.invocation, "shell"),
            {"exact_files": True})])
        self.assert_restored()

    def test_zip_mode_loss_restores_only_full_pinned_members_before_original_reader(self):
        data = self.transported()
        for name in adapter.MEMBERS:
            (data / adapter.TRANSPORT / name).chmod(0o644)
        for name in ("", "tests", "tests/hia_native"):
            (data / adapter.TRANSPORT / name).chmod(0o755)
        with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False) as chosen:
            self.assertIs(self.admit(data), self.sentinel)
            chosen.require_output()
        self.assertEqual(adapter.closure(data / adapter.TRANSPORT), adapter.closure(self.private))
        self.assert_restored()

    def test_receipt_content_and_modes_cannot_be_redeclared(self):
        data = self.transported()
        for field, value in (("mode", 0o644), ("bytes", len((self.private / profile.OBSERVER).read_bytes()) + 1),
                             ("sha256", "b" * 64)):
            saved = self.receipt["files"][adapter.TRANSPORT + "/" + profile.OBSERVER].copy()
            self.receipt["files"][adapter.TRANSPORT + "/" + profile.OBSERVER][field] = value
            self.save_receipt()
            with self.subTest(field=field), self.assertRaises(ValueError):
                with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False):
                    self.admit(data)
            self.receipt["files"][adapter.TRANSPORT + "/" + profile.OBSERVER] = saved
        self.assertEqual(self.calls, [])
        self.assert_restored()

    def test_type_confused_source_identity_is_rejected_before_original_admission(self):
        data = self.transported()
        row = self.receipt["files"][adapter.TRANSPORT + "/" + profile.OBSERVER]
        row["mode"] = float(row["mode"])
        self.save_receipt()
        with self.assertRaises(ValueError):
            with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False):
                self.admit(data)
        self.assertEqual(self.calls, [])

    def test_wrong_original_binding_and_report_digest_refuse(self):
        data = self.transported()
        for field, value in (("invocation", "wrong"), ("prepared_sha256", "c" * 64), ("group", "other")):
            original = self.receipt["binding"][field]
            self.receipt["binding"][field] = value
            self.save_receipt()
            with self.subTest(field=field), self.assertRaises(ValueError):
                with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False):
                    self.admit(data)
            self.receipt["binding"][field] = original
        self.receipt["report_sha256"] = "d" * 64
        self.save_receipt()
        with self.assertRaises(ValueError):
            with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False):
                self.admit(data)
        self.assertEqual(self.calls, [])

    def test_missing_any_one_private_member_refuses(self):
        data = self.transported()
        for name in adapter.MEMBERS:
            original = self.receipt["files"].pop(adapter.TRANSPORT + "/" + name)
            self.save_receipt()
            with self.subTest(name=name), self.assertRaises(ValueError):
                with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False):
                    self.admit(data)
            self.receipt["files"][adapter.TRANSPORT + "/" + name] = original
        self.assertEqual(self.calls, [])

    def test_extra_transported_file_refuses(self):
        data = self.transported()
        (data / adapter.TRANSPORT / "extra").write_bytes(b"unexpected")
        with self.assertRaises(ValueError):
            adapter.reopen(self.source, self.private, self.inventory, data)

    def test_transported_original_cases_cannot_be_changed(self):
        data = self.transported()
        self.rewrite_transported(profile.CASES, b"changed\n")
        with self.assertRaises(ValueError):
            adapter.reopen(self.source, self.private, self.inventory, data)

    def test_transported_profile_cannot_escalate_qualification(self):
        data = self.transported()
        value = json.loads((data / adapter.TRANSPORT / profile.RECEIPT).read_bytes())
        value["whole_pipeline_qualified"] = True
        self.rewrite_transported(profile.RECEIPT, profile.encoded(value))
        with self.assertRaises(ValueError):
            adapter.reopen(self.source, self.private, self.inventory, data)

    def test_transported_fifo_is_refused_without_waiting_for_writer(self):
        data = self.transported()
        path = data / adapter.TRANSPORT / profile.OBSERVER
        path.unlink()
        os.mkfifo(path, 0o400)
        with self.assertRaises(ValueError):
            adapter.reopen(self.source, self.private, self.inventory, data)

    def test_transported_symlink_and_hardlink_refuse(self):
        data = self.transported()
        path = data / adapter.TRANSPORT / profile.OBSERVER
        path.unlink()
        path.symlink_to(self.private / profile.OBSERVER)
        with self.assertRaises(OSError) as refused:
            adapter.reopen(self.source, self.private, self.inventory, data)
        self.assertEqual(refused.exception.errno, errno.ELOOP)
        path.unlink()
        os.link(self.private / profile.OBSERVER, path)
        with self.assertRaises(ValueError):
            adapter.reopen(self.source, self.private, self.inventory, data)

    def test_transported_ancestor_alias_refuses(self):
        data = self.transported()
        path = data / adapter.TRANSPORT / "tests"
        original = data / "retained-tests"
        path.rename(original)
        path.symlink_to(original, target_is_directory=True)
        with self.assertRaises(ValueError):
            adapter.reopen(self.source, self.private, self.inventory, data)

    def test_existing_different_private_closure_is_never_overwritten(self):
        data = self.transported()
        path = self.private / profile.RECEIPT
        path.chmod(0o600)
        path.write_bytes(b"{}\n")
        path.chmod(0o400)
        before = path.read_bytes()
        with self.assertRaises(ValueError):
            adapter.reopen(self.source, self.private, self.inventory, data)
        self.assertEqual(path.read_bytes(), before)

    def test_original_source_mutation_before_reopen_is_not_ignored(self):
        data = self.transported()
        (self.source / "scripts/other.py").write_bytes(b"original = False\n")
        with self.assertRaises(ValueError):
            adapter.reopen(self.source, self.private, self.inventory, data)

    def test_original_reader_failure_is_preserved_and_every_binding_restored(self):
        data = self.transported()
        failure = RuntimeError("original reader refused")
        with mock.patch.object(self.pipeline, "admit_shard", side_effect=failure) as old:
            with self.assertRaisesRegex(RuntimeError, "original reader refused"):
                with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False):
                    self.admit(data)
            self.assertIs(self.pipeline.admit_shard, old)
        self.assert_restored()

    def test_other_individual_shard_cannot_smuggle_selected_source(self):
        data = self.transported()
        with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False):
            with self.assertRaises(ValueError):
                self.admit(data, group="other", exact_files=True)
        self.assertEqual(self.calls, [])
        self.assert_restored()

    def test_aggregate_other_shard_recheck_keeps_shared_profile_and_original_reader(self):
        data = self.transported()
        with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False) as chosen:
            self.admit(data, group="shell", exact_files=False)
            self.assertIs(self.admit(data, group="other", exact_files=False), self.sentinel)
            chosen.require_output()
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.calls[-1][-1], {"exact_files": False})
        self.assert_restored()

    def test_original_admission_cannot_mutate_the_carried_profile(self):
        data = self.transported()

        def changed(*args, **kwargs):
            self.rewrite_transported(profile.RECEIPT, b"{}\n")
            return self.sentinel

        self.pipeline.admit_shard = changed
        with self.assertRaises(ValueError):
            with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False):
                self.admit(data)
        self.assertIs(self.pipeline.admit_shard, changed)
        self.assertIs(self.q.shell_process_test_commands, self.original_commands)

    def test_no_shell_admission_cannot_be_called_complete(self):
        with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False) as chosen:
            with self.assertRaises(ValueError):
                chosen.require_output()
        self.assert_restored()

    def test_final_output_omission_is_refused(self):
        data = self.transported()
        with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False) as chosen:
            self.admit(data)
            (data / adapter.TRANSPORT / profile.RECEIPT).unlink()
            with self.assertRaises(ValueError):
                chosen.require_output()


    def test_private_selection_is_after_original_prepared_success_with_same_arguments(self):
        self.private.rename(self.root / "prior-private-source")
        with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=True) as chosen:
            self.assertFalse(self.private.exists())
            self.assertIs(self.q.shell_process_test_commands, self.original_commands)
            result = self.pipeline.admit_prepared(self.output, self.root / "compiler",
                                                  self.expected, self.invocation, exact=True)
            self.assertIs(result, self.sentinel)
            self.assertIsNotNone(chosen.selection)
            self.assertTrue(self.private.is_dir())
            self.assertEqual(self.calls, [("prepared", (self.output, self.root / "compiler",
                              self.expected, self.invocation), {"exact": True})])
        self.assert_restored()

    def test_prepared_refusal_does_not_create_private_source_or_change_selection(self):
        self.private.rename(self.root / "prior-private-source")
        failure = RuntimeError("prepared original refused")
        with mock.patch.object(self.pipeline, "admit_prepared", side_effect=failure) as original:
            with self.assertRaisesRegex(RuntimeError, "prepared original refused"):
                with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=True):
                    self.pipeline.admit_prepared(self.output, self.root / "compiler",
                                                 self.expected, self.invocation)
            self.assertIs(self.pipeline.admit_prepared, original)
            self.assertFalse(self.private.exists())
            self.assertIs(self.q.shell_process_test_commands, self.original_commands)
        self.assert_restored()

    def test_partial_prepared_admission_cannot_create_the_new_execution_source(self):
        self.private.rename(self.root / "prior-private-source")
        with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=True):
            with self.assertRaises(ValueError):
                self.pipeline.admit_prepared(self.output, self.root / "compiler",
                                             self.expected, self.invocation, exact=False)
        self.assertFalse(self.private.exists())
        self.assert_restored()

    def test_original_source_change_during_prepared_admission_refuses_selection(self):
        self.private.rename(self.root / "prior-private-source")

        def changed(*args, **kwargs):
            (self.source / "scripts/other.py").write_bytes(b"original = False\n")
            return self.sentinel

        with mock.patch.object(self.pipeline, "admit_prepared", changed):
            with self.assertRaises(ValueError):
                with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=True):
                    self.pipeline.admit_prepared(self.output, self.root / "compiler",
                                                 self.expected, self.invocation)
        self.assertFalse(self.private.exists())
        self.assert_restored()

    def test_export_before_original_prepared_admission_is_refused(self):
        self.private.rename(self.root / "prior-private-source")
        with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=True):
            with self.assertRaises(ValueError):
                self.pipeline.export_shard(self.output, self.root / "shard", {},
                                           {"qualification_shard": {"group": "shell"}})
        self.assertFalse(self.private.exists())
        self.assertEqual(self.calls, [])
        self.assert_restored()


    def test_directory_swap_before_mode_restoration_never_chmods_the_alias_target(self):
        data = self.transported()
        target = data / adapter.TRANSPORT
        outside = self.root / "other-owned-directory"
        outside.mkdir(mode=0o751)
        outside.chmod(0o751)
        original = profile.directory_identity
        calls = []

        def swapped(path):
            value = original(path)
            if Path(path) == target:
                calls.append(value)
                if len(calls) == 2:
                    target.rename(data / "retired-private-source")
                    target.symlink_to(outside, target_is_directory=True)
            return value

        with mock.patch.object(profile, "directory_identity", side_effect=swapped):
            with self.assertRaises((ValueError, OSError)):
                with adapter.PipelineBinding(self.pipeline, self.source, self.output, self.inventory, create=False):
                    self.admit(data)
        self.assertEqual(len(calls), 2)
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o751)
        self.assertEqual(self.calls, [])
        self.assert_restored()

    def test_original_script_and_all_original_arguments_are_explicitly_bound(self):
        for kind, relative, phase in (("native", "scripts/hia_native_pipeline.py", "collect"),
                                     ("original", "scripts/hia_native_rust_pipeline.py", "prepare"),
                                     ("original", "scripts/hia_native_rust_pipeline.py", "shard"),
                                     ("original", "scripts/hia_native_rust_pipeline.py", "collect")):
            old = [phase, "--output", str(self.output), "--invocation", self.invocation]
            supplied = [str(self.source / relative), *old]
            self.assertEqual(adapter.selected_arguments(kind, self.source, supplied), old)
            self.assertEqual(supplied, [str(self.source / relative), *old])

    def test_wrong_script_or_mode_cannot_retarget_original_entry(self):
        original = str(self.source / "scripts/hia_native_pipeline.py")
        for kind, argv in (("native", [original + "-other", "collect"]),
                           ("original", [original, "collect"]), ("other", [original, "collect"]),
                           ("native", []), ("native", [original])):
            with self.subTest(kind=kind, argv=argv), self.assertRaises(ValueError):
                adapter.selected_arguments(kind, self.source, argv)

    def test_only_native_shell_or_collect_can_select_the_successor(self):
        original = str(self.source / "scripts/hia_native_pipeline.py")
        supplied = [original, "shard", "--group", "shell", "--output", str(self.output)]
        self.assertEqual(adapter.selected_arguments("native", self.source, supplied), supplied[1:])
        for argv in ([original, "prepare"], [original, "shard"],
                     [original, "shard", "--group"], [original, "shard", "--group", "system"],
                     [original, "shard", "--group", "shell", "--group", "shell"]):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                adapter.selected_arguments("native", self.source, argv)

    def test_output_argument_is_unique_absolute_and_not_alias(self):
        self.assertEqual(adapter.output_argument(["shard", "--output", str(self.output)]), self.output)
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        for argv in (["shard"], ["--output"], ["--output", "relative"],
                     ["--output", str(self.output), "--output", str(self.output)],
                     ["--output", str(alias / "output")]):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                adapter.output_argument(argv)


if __name__ == "__main__":
    unittest.main()
