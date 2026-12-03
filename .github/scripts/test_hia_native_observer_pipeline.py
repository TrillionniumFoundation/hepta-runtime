# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source/transport controls for the explicit combined dispatcher, not native gates."""
from __future__ import annotations

from contextlib import ExitStack
import copy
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
import hia_shell_process_observer_profile as shell_profile
import hia_shell_process_observer_pipeline as shell
import hia_native_observer_pipeline as dispatcher
from test_hia_shell_process_observer_pipeline import original_transport_primitives

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = b"""from pathlib import Path
import sys
def load(root, name, namespace):
 raise AssertionError("tiny combined fixture never loads SDK modules")
def producer_sources(root): return str(root)
def prepare_native(root,*args,**kwargs): return str(root),args,kwargs
def test_commands(root,output,report,**kwargs):
 return {"test_filesystem_public.py":[sys.executable,"-I","-B",str(Path(root)/"tests/hia_native/test_filesystem_public.py")]}
def native_evidence(root,output,report,completed): return {"root":str(root),"report":report}
def native_fixture_evidence(root,output,report,completed,**kwargs): return {"root":str(root),"report":report}
def original_command(root,*args,**kwargs): return str(root),args,kwargs
def full_original(root,*args,**kwargs): return str(root),args,kwargs
def retained_original(root,output,report,completed): return {"root":str(root),"report":report}
def execute_original(root,output,report,rustc,callback,completed): return {"control_only":True}
"""


class CombinedTransport(unittest.TestCase):
    def setUp(self):
        self.owned = tempfile.TemporaryDirectory(prefix="hia-combined-profile-control-")
        self.addCleanup(self.owned.cleanup)
        self.root = Path(self.owned.name).resolve()
        self.source, self.output = self.root / "source", self.root / "output"
        self.source.mkdir()
        self.output.mkdir(mode=0o700)
        for name in filesystem.ORIGINAL:
            self.write(self.source / name, (ROOT / name).read_bytes())
        for name in (shell_profile.OBSERVER, shell_profile.CASES):
            self.write(self.source / name, (ROOT / name).read_bytes())
        self.write(self.source / filesystem.PIPELINE, PIPELINE)
        self.write(self.source / filesystem.BUILD_PIPELINE,
                   (ROOT / filesystem.BUILD_PIPELINE).read_bytes())
        self.write(self.source / "scripts/untouched.py", b"original_private_source = True\n", mode=0o755)
        self.inventory = preparation.snapshot(self.source)
        self.private = self.output.with_name(self.output.name + ".filesystem-hex-v1")
        self.selection = filesystem.Selection(self.source, self.private, self.inventory, create=True)
        self.calls = []
        self.sentinel = object()
        namespace = {"ROOT": self.source}
        exec("def record_check(*args, **kwargs):\n return ROOT, args, kwargs\n", namespace)
        self.q = types.SimpleNamespace(
            ROOT=self.source, record_check=namespace["record_check"],
            shell_process_test_commands=lambda output, report: {
                "shell_process_transport.py": [sys.executable, "-I", "-B",
                    str(self.source / shell_profile.OBSERVER),
                    "--native-manifest", "/original/native.json", "--output", "/original/shell"]},
            _shell_test_module=lambda name: self.sentinel)
        self.original_record = self.q.record_check
        self.original_shell_commands = self.q.shell_process_test_commands
        self.original_shell_module = self.q._shell_test_module
        primitives = original_transport_primitives()
        self.primitives = primitives

        def prepared(*args, **kwargs):
            self.calls.append(("prepared", args, kwargs))
            return self.sentinel

        def export(*args):
            self.calls.append(("export", args))
            return self.sentinel

        def admit(*args, **kwargs):
            self.calls.append(("admit", args, kwargs))
            return self.sentinel

        self.original_prepared, self.original_export, self.original_admit = prepared, export, admit
        self.pipeline = types.SimpleNamespace(
            q=self.q, admit_prepared=prepared, export_shard=export, admit_shard=admit,
            partition_tests=lambda: {"view": ("test_filesystem_public.py",),
                                     "shell": ("shell_process_transport.py",), "other": ("other.py",)},
            **{name: value for name, value in primitives.items()
               if name in {"read_json", "digest", "verify_files"}})
        self.expected, self.invocation = "a" * 64, "combined-source-control-only"
        self.prepared = {"original": "unmodified"}
        self.receipt_path, self.report_path = self.root / "shard.json", self.root / "shard-report.json"
        self.report_path.write_bytes(b'{"source_control_only":true}\n')
        self.previous_fs_module = sys.modules.get(filesystem.MODULE)
        self.previous_rust = sys.modules.pop("compare_hia_runtime_rust", None)
        self.addCleanup(self.restore_modules)

    def restore_modules(self):
        if self.previous_fs_module is None:
            sys.modules.pop(filesystem.MODULE, None)
        else:
            sys.modules[filesystem.MODULE] = self.previous_fs_module
        if self.previous_rust is None:
            sys.modules.pop("compare_hia_runtime_rust", None)
        else:
            sys.modules["compare_hia_runtime_rust"] = self.previous_rust

    @staticmethod
    def write(path, raw, mode=0o644):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(mode)

    def seal(self):
        files, directories = self.primitives["inventory"](self.output)
        self.receipt = {
            "schema": "hepta.runtime.native-shard.v2",
            "binding": {"group": "view", "invocation": self.invocation,
                        "prepared_sha256": self.expected, "tests": ["test_filesystem_public.py"]},
            "files": files, "directories": directories,
            "report_sha256": self.primitives["digest"](self.report_path),
        }
        self.save_receipt()

    def save_receipt(self):
        self.receipt_path.write_bytes(shell_profile.encoded(self.receipt))

    def transported(self):
        dispatcher.transport_filesystem(self.selection, self.output)
        self.seal()
        return self.output

    def admit(self, *, group="view", exact_files=True):
        return self.pipeline.admit_shard(self.output, self.receipt_path, self.report_path,
            self.prepared, self.expected, self.invocation, group, exact_files=exact_files)

    def chosen(self, *, create=False):
        return dispatcher.FilesystemBinding(self.pipeline, self.source, self.output,
                                             self.inventory, create=create)

    def assert_restored(self):
        self.assertIs(self.pipeline.admit_prepared, self.original_prepared)
        self.assertIs(self.pipeline.export_shard, self.original_export)
        self.assertIs(self.pipeline.admit_shard, self.original_admit)
        self.assertIs(self.q.record_check, self.original_record)
        self.assertIs(self.q.shell_process_test_commands, self.original_shell_commands)
        self.assertIs(self.q._shell_test_module, self.original_shell_module)

    def test_all_seven_files_and_modes_travel_with_complete_source_identity(self):
        self.transported()
        values = dispatcher.filesystem_closure(self.output / dispatcher.FILESYSTEM_TRANSPORT, self.inventory)
        self.assertEqual(values, self.selection.transport())
        self.assertEqual(set(values), set(filesystem.MEMBERS))
        self.assertEqual(len(self.receipt["files"]), 7)
        self.assertEqual(preparation.snapshot(self.source), self.inventory)
        self.assertFalse(self.selection.description["whole_pipeline_qualified"])

    def test_full_original_inventory_is_recreated_at_same_private_path(self):
        self.transported()
        old = self.private.with_name(self.private.name + ".retired")
        self.private.rename(old)
        chosen = dispatcher.reopen_filesystem(self.source, self.private, self.inventory, self.output)
        self.assertEqual(chosen.description, self.selection.description)
        self.assertEqual(preparation.snapshot(self.private), preparation.snapshot(old))
        self.assertEqual((self.private / "scripts/untouched.py").read_bytes(),
                         (old / "scripts/untouched.py").read_bytes())

    def test_actual_export_runs_once_with_all_original_arguments_and_profile_bound(self):
        destination, seal = self.root / "export", {"original_seal": True}
        report = {"qualification_shard": {"group": "view"}}
        with self.chosen(create=True) as chosen:
            self.assertIs(self.pipeline.admit_prepared(self.output, self.root / "compiler",
                                                       self.expected, self.invocation), self.sentinel)
            self.calls.clear()
            self.assertIs(self.pipeline.export_shard(self.output, destination, seal, report), self.sentinel)
            self.assertEqual(self.calls, [("export", (self.output, destination, seal, report))])
            self.assertIsNot(self.q.record_check, self.original_record)
            chosen.require_output()
        self.assert_restored()

    def test_original_full_admission_arguments_return_and_record_binding_are_preserved(self):
        self.transported()
        with self.chosen() as chosen:
            self.assertIs(self.admit(), self.sentinel)
            self.assertEqual(self.calls, [("admit",
                (self.output, self.receipt_path, self.report_path, self.prepared,
                 self.expected, self.invocation, "view"), {"exact_files": True})])
            self.assertIsNot(self.q.record_check, self.original_record)
            chosen.require_output()
        self.assert_restored()

    def test_original_admission_failure_is_propagated_and_bindings_restore(self):
        self.transported()
        def refuse(*args, **kwargs):
            raise RuntimeError("original complete reader refusal")
        self.pipeline.admit_shard = refuse
        try:
            with self.chosen():
                with self.assertRaisesRegex(RuntimeError, "original complete reader refusal"):
                    self.admit()
            self.assertIs(self.pipeline.admit_shard, refuse)
            self.assertIs(self.q.record_check, self.original_record)
        finally:
            self.pipeline.admit_shard = self.original_admit

    def test_zip_mode_loss_restores_bound_member_bytes_before_original_admission(self):
        self.transported()
        root = self.output / dispatcher.FILESYSTEM_TRANSPORT
        for name in filesystem.MEMBERS:
            (root / name).chmod(0o644)
        for name in dispatcher.directories(filesystem.MEMBERS):
            (root / name).chmod(0o755)
        with self.chosen() as chosen:
            self.assertIs(self.admit(), self.sentinel)
            chosen.require_output()
        self.assertEqual(stat.S_IMODE((root / filesystem.RECEIPT).stat().st_mode), 0o400)
        self.assert_restored()

    def test_altered_complete_member_is_refused(self):
        self.transported()
        target = self.output / dispatcher.FILESYSTEM_TRANSPORT / filesystem.READER
        target.write_bytes(target.read_bytes() + b"\n")
        with self.chosen():
            with self.assertRaises(ValueError):
                self.admit()
        self.assertEqual(self.calls, [])
        self.assert_restored()

    def test_receipt_extra_field_is_refused_by_full_reopened_selection(self):
        self.transported()
        name = dispatcher.FILESYSTEM_TRANSPORT + "/" + filesystem.RECEIPT
        target = self.output / name
        value = filesystem.unique_json(target.read_bytes())
        value["unreviewed"] = True
        target.chmod(0o600)
        target.write_bytes(filesystem.encoded(value))
        target.chmod(0o400)
        self.receipt["files"][name].update(self.primitives["file_identity"](target))
        self.save_receipt()
        with self.chosen():
            with self.assertRaises(ValueError):
                self.admit()
        self.assertEqual(self.calls, [])

    def test_missing_extra_symlink_hardlink_and_fifo_are_refused(self):
        self.transported()
        root = self.output / dispatcher.FILESYSTEM_TRANSPORT
        target = root / filesystem.READER
        original = target.read_bytes()
        for kind in ("missing", "extra", "symlink", "hardlink", "fifo"):
            with self.subTest(kind=kind):
                outside = self.root / ("outside-" + kind)
                outside.write_bytes(original)
                if kind == "extra":
                    extra = root / "extra.json"
                    extra.write_bytes(b"{}\n")
                else:
                    target.unlink()
                    if kind == "symlink":
                        target.symlink_to(outside)
                    elif kind == "hardlink":
                        os.link(outside, target)
                    elif kind == "fifo":
                        os.mkfifo(target)
                try:
                    with self.assertRaises((ValueError, OSError)):
                        dispatcher.filesystem_closure(root, self.inventory)
                finally:
                    if kind == "extra":
                        extra.unlink()
                    else:
                        if target.exists() or target.is_symlink():
                            target.unlink()
                        self.write(target, original)

    def test_declared_member_mode_bool_is_not_integer_mode(self):
        self.transported()
        name = dispatcher.FILESYSTEM_TRANSPORT + "/" + filesystem.READER
        self.receipt["files"][name]["mode"] = True
        self.save_receipt()
        with self.chosen():
            with self.assertRaises(ValueError):
                self.admit()
        self.assertEqual(self.calls, [])

    def test_missing_declared_directory_is_refused(self):
        self.transported()
        self.receipt["directories"].remove(dispatcher.FILESYSTEM_TRANSPORT + "/tests")
        self.save_receipt()
        with self.chosen():
            with self.assertRaises(ValueError):
                self.admit()

    def test_other_exact_shard_cannot_smuggle_filesystem_profile(self):
        self.transported()
        with self.chosen():
            with self.assertRaises(ValueError):
                self.admit(group="other")
        self.assertEqual(self.calls, [])

    def test_aggregate_other_shard_still_calls_original_full_reader(self):
        self.transported()
        with self.chosen():
            self.assertIs(self.admit(group="other", exact_files=False), self.sentinel)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][-1], {"exact_files": False})
        self.assert_restored()

    def test_prepared_failure_creates_no_selection_or_transport(self):
        def refuse(*args, **kwargs):
            raise RuntimeError("original prepared admission refused")
        self.pipeline.admit_prepared = refuse
        try:
            with self.chosen(create=True):
                with mock.patch.object(filesystem, "Selection", side_effect=AssertionError("selected too early")):
                    with self.assertRaisesRegex(RuntimeError, "original prepared admission refused"):
                        self.pipeline.admit_prepared(self.output, self.root / "compiler", self.expected, self.invocation)
            self.assertFalse((self.output / dispatcher.FILESYSTEM_TRANSPORT).exists())
        finally:
            self.pipeline.admit_prepared = self.original_prepared

    def test_first_inexact_prepared_call_is_not_selection_admission(self):
        with self.chosen(create=True):
            with mock.patch.object(filesystem, "Selection", side_effect=AssertionError("selected too early")):
                with self.assertRaises(ValueError):
                    self.pipeline.admit_prepared(self.output, self.root / "compiler",
                                                self.expected, self.invocation, exact=False)
        self.assert_restored()

    def test_original_source_change_during_selection_is_refused(self):
        self.transported()
        (self.source / "scripts/untouched.py").write_bytes(b"changed original source\n")
        with self.chosen():
            with self.assertRaises(ValueError):
                self.admit()
        self.assertEqual(self.calls, [])

    def test_same_transport_but_extra_private_file_is_refused(self):
        self.transported()
        (self.private / "extra.txt").write_bytes(b"not in admitted complete source\n")
        with self.chosen():
            with self.assertRaises(ValueError):
                self.admit()

    def test_held_mode_restore_does_not_follow_directory_swap(self):
        self.transported()
        root = self.output / dispatcher.FILESYSTEM_TRANSPORT
        for name in dispatcher.directories(filesystem.MEMBERS):
            (root / name).chmod(0o755)
        target = root / "tests/hia_native/filesystem_public"
        outside = self.root / "outside-directory"
        outside.mkdir(mode=0o751)
        outside.chmod(0o751)
        original_identity = shell_profile.directory_identity
        swapped = False
        def identity(path):
            nonlocal swapped
            value = original_identity(path)
            if Path(path) == target and not swapped:
                swapped = True
                target.rename(target.with_name(target.name + ".retired"))
                target.symlink_to(outside, target_is_directory=True)
            return value
        with mock.patch.object(shell_profile, "directory_identity", side_effect=identity):
            with self.assertRaises((ValueError, OSError)):
                dispatcher.restore_directory_modes(self.output,
                    [dispatcher.FILESYSTEM_TRANSPORT + "/tests/hia_native/filesystem_public"])
        self.assertTrue(swapped)
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o751)

    def test_both_profile_contexts_restore_all_original_callbacks(self):
        shell_private = self.output.with_name(self.output.name + ".shell-observer-v2")
        selected_shell = shell_profile.Selection(self.source, shell_private, self.inventory, create=True)
        shell.transport(selected_shell, self.output)
        dispatcher.transport_filesystem(self.selection, self.output)
        with ExitStack() as contexts:
            selected_s = contexts.enter_context(shell.PipelineBinding(
                self.pipeline, self.source, self.output, self.inventory, create=False))
            selected_f = contexts.enter_context(self.chosen())
            selected_s.activate(selected_shell)
            selected_f.activate(self.selection)
            self.assertIsNot(self.q.record_check, self.original_record)
            self.assertIsNot(self.q.shell_process_test_commands, self.original_shell_commands)
            self.assertEqual(self.q.shell_process_test_commands(None, {})["shell_process_transport.py"][3],
                             str(shell_private / shell_profile.OBSERVER))
            selected_s.require_output()
            selected_f.require_output()
        self.assert_restored()
        self.assertEqual(preparation.snapshot(self.source), self.inventory)


class PartitionDispatch(unittest.TestCase):
    def setUp(self):
        self.owned = tempfile.TemporaryDirectory(prefix="hia-partition-dispatch-control-")
        self.addCleanup(self.owned.cleanup)
        self.source = Path(self.owned.name).resolve()
        path = ROOT / ".github/scripts/hia_native_partition.py"
        self.module = types.ModuleType("_original_partition_control")
        self.module.__file__ = str(path)
        exec(compile(path.read_bytes(), str(path), "exec"), self.module.__dict__)
        self.module.identity = lambda source: {"actual_original_identity_control": str(source)}
        self.output = self.source / "output"
        self.args = ["worker", "--source", str(self.source), "--group", "system",
                     "--output", str(self.output)]
        self.impl = dispatcher.implementation_identity()

    def binding(self, args=None):
        return dispatcher.PartitionBinding(self.module, self.source, args or self.args, {"control": True})

    def command(self, group="view"):
        return self.module.worker_command(self.source, self.source / "hepta", self.output,
            self.source / "export", self.source / "evidence", group, "original-invocation", "b" * 64,
            python="/original/python")

    def test_view_and_system_keep_every_original_worker_argument_after_explicit_prefix(self):
        for group in ("view", "system"):
            original = self.command(group)
            with self.binding():
                chosen = self.command(group)
            self.assertEqual(chosen[:3], original[:3])
            self.assertEqual(chosen[3:11], [str(Path(dispatcher.__file__).resolve()),
                "--profile", dispatcher.PROFILE, "--source", str(self.source), "--entry", "partition", "--"])
            self.assertEqual(chosen[11:], original[3:])

    def test_both_groups_use_same_full_implementation_and_original_owner_identity(self):
        original = self.module.identity(self.source)
        with self.binding():
            identity = self.module.identity(self.source)
            self.assertEqual(identity["original_partition"], original)
            self.assertEqual(identity["implementations"], self.impl)
            self.assertTrue(identity["original_owner_and_schedule_unchanged"])
            self.assertFalse(identity["whole_pipeline_qualified"])
        self.assertEqual(self.module.identity(self.source), original)

    def test_complete_selected_owner_identity_survives_the_actual_json_receipt_roundtrip(self):
        for selected in (False, True):
            with self.subTest(view_fixture_profile=selected):
                with dispatcher.PartitionBinding(self.module, self.source, self.args,
                        {"control": True}, view_fixture_profile=selected):
                    expected = self.module.identity(self.source)
                    recovered = json.loads(json.dumps(expected, sort_keys=True, allow_nan=False))
                    self.assertEqual(recovered, expected)
                    for value in expected["implementations"].values():
                        self.assertIs(type(value), list)
                        self.assertEqual(len(value), 2)
                        self.assertIs(type(value[0]), int)
                        self.assertIs(type(value[1]), str)

    def test_original_owner_scheduler_worker_and_whole_verifier_functions_are_never_replaced(self):
        names = ("worker", "supervise", "scheduled_checks", "verify_owners", "plan", "Checks", "main")
        before = {name: getattr(self.module, name) for name in names}
        with self.binding():
            self.assertTrue(all(getattr(self.module, name) is value for name, value in before.items()))
        self.assertTrue(all(getattr(self.module, name) is value for name, value in before.items()))

    def test_system_loader_has_no_filesystem_selection(self):
        sentinel = object()
        self.module.load_pipeline = lambda source: sentinel
        with self.binding() as bound:
            with mock.patch.object(dispatcher, "FilesystemBinding", side_effect=AssertionError("wrong group")):
                self.assertIs(self.module.load_pipeline(self.source), sentinel)
                bound.require_output()
            self.assertIsNone(bound.selection)

    def test_view_binding_encloses_worker_lifetime_and_restores_at_exit(self):
        events = []
        sentinel = object()
        self.module.load_pipeline = lambda source: sentinel
        args = [value if value != "system" else "view" for value in self.args]
        class Scope:
            def __init__(self, *values, **options):
                events.append(("create", values, options))
            def __enter__(self):
                events.append(("enter",))
                return self
            def require_output(self):
                events.append(("final",))
            def __exit__(self, *values):
                events.append(("exit",))
        with mock.patch.object(dispatcher, "FilesystemBinding", Scope):
            with self.binding(args) as bound:
                self.assertIs(self.module.load_pipeline(self.source), sentinel)
                self.assertEqual([event[0] for event in events], ["create", "enter"])
                bound.require_output()
                self.assertEqual(events[-1][0], "final")
            self.assertEqual(events[-1][0], "exit")
        self.assertEqual(events[0][2], {"create": True})

    def test_loader_cannot_admit_a_second_or_wrong_source(self):
        self.module.load_pipeline = lambda source: object()
        with self.binding():
            with self.assertRaises(ValueError):
                self.module.load_pipeline(self.source / "wrong")
            self.module.load_pipeline(self.source)
            with self.assertRaises(ValueError):
                self.module.load_pipeline(self.source)

    def test_changed_implementation_refuses_identity_and_final_output(self):
        with self.binding() as bound:
            with mock.patch.object(dispatcher, "implementation_identity", return_value={}):
                with self.assertRaises(ValueError):
                    self.module.identity(self.source)
                with self.assertRaises(ValueError):
                    bound.require_output()

    def test_exact_original_partition_path_action_and_source_are_required(self):
        path = str(Path(dispatcher.__file__).resolve().with_name("hia_native_partition.py"))
        original = [path, *self.args]
        self.assertEqual(dispatcher.selected_arguments("partition", self.source, original), self.args)
        for supplied in ([path + ".other", *self.args],
                         [path, "unknown", *self.args[1:]],
                         [path, *self.args, "--source", str(self.source)],
                         [path, *[value if value != str(self.source) else str(self.source / "other")
                                  for value in self.args]]):
            with self.subTest(supplied=supplied):
                with self.assertRaises(ValueError):
                    dispatcher.selected_arguments("partition", self.source, supplied)

    def test_native_shell_and_original_entries_preserve_existing_explicit_selector(self):
        for kind, script, args in (
            ("native", "scripts/hia_native_pipeline.py", ["shard", "--group", "shell", "--output", str(self.output)]),
            ("original", "scripts/hia_native_rust_pipeline.py", ["prepare", "--output", str(self.output)]),
        ):
            supplied = [str(self.source / script), *args]
            self.assertEqual(dispatcher.selected_arguments(kind, self.source, supplied), args)


if __name__ == "__main__":
    unittest.main(verbosity=2)
