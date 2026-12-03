# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source transport and original-call boundary controls; no native gate replacement."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_shell_real_os_profile as profile
import hia_native_shell_real_os_pipeline as adapter
import test_hia_native_shell_real_os_profile as source_controls

ORIGINAL_PIPELINE = None


class PipelineControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source_controls.RealOsProfileControls.setUpClass()
        cls.raw = source_controls.RealOsProfileControls.raw
        raw = ORIGINAL_PIPELINE.read_bytes()
        if profile.pin(raw) != (38080, "2b1ad75b1c7e3f60d4cca8a0c80e77e2cf3e8e21806800af2e1abbbdb9dc7665"):
            raise ValueError("full original pipeline input differs")
        parsed = ast.parse(raw)
        names = {"digest", "read_json", "relative_path", "owned", "verify_files"}
        selected = [node for node in parsed.body if isinstance(node, ast.FunctionDef) and node.name in names]
        if {node.name for node in selected} != names:
            raise ValueError("original whole-byte source functions missing")
        namespace = {"Path": Path, "PurePosixPath": PurePosixPath, "hashlib": hashlib, "json": json, "os": os, "stat": stat,
                     "SHA256": re.compile(r"[0-9a-f]{64}")}
        exec(compile(ast.Module(body=selected, type_ignores=[]), str(ORIGINAL_PIPELINE), "exec"), namespace)
        cls.original_readers = namespace

    setUp = source_controls.RealOsProfileControls.setUp
    selection = source_controls.RealOsProfileControls.selection
    qualification = source_controls.RealOsProfileControls.qualification
    argv = source_controls.RealOsProfileControls.argv

    def fake_pipeline(self):
        events = []
        pipeline = types.SimpleNamespace(q=self.qualification())
        for name in ("digest", "read_json", "verify_files"):
            setattr(pipeline, name, self.original_readers[name])
        pipeline.partition_tests = lambda: {"shell": ("original-first", "original-last")}
        def prepared(*args, **kwargs):
            events.append(("prepared", args, kwargs))
            return "ORIGINAL_PREPARED_RESULT"
        def export(*args, **kwargs):
            events.append(("export", args, kwargs))
            return "ORIGINAL_EXPORT_RESULT"
        def admit(*args, **kwargs):
            events.append(("admit", args, kwargs))
            return "ORIGINAL_ADMIT_RESULT"
        pipeline.admit_prepared, pipeline.export_shard, pipeline.admit_shard = prepared, export, admit
        return pipeline, events

    def transported(self):
        selected = self.selection()
        data = self.base / "shard"
        data.mkdir()
        adapter.transport(selected, data)
        pipeline, events = self.fake_pipeline()
        report_path = self.base / "shard-report.json"
        report_path.write_bytes(b'{"original_report":true}\n')
        files = {profile.TRANSPORT + "/" + name:
                 {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "mode": 0o400}
                 for name, raw in selected.transport().items()}
        receipt = {"schema": "hepta.runtime.native-shard.v2",
                   "binding": {"group": "shell", "invocation": "exact-invocation", "prepared_sha256": "a" * 64,
                               "tests": ["original-first", "original-last"]},
                   "files": files,
                   "directories": [profile.TRANSPORT + ("/" + name if name else "") for name in profile.DIRECTORIES],
                   "report_sha256": pipeline.digest(report_path)}
        receipt_path = self.base / "shard-receipt.json"
        receipt_path.write_bytes(profile.encoded(receipt))
        return selected, data, pipeline, events, receipt, receipt_path, report_path

    def admit(self, values, exact=True):
        selected, data, pipeline, events, receipt, receipt_path, report_path = values
        return adapter.admit_transport(pipeline, data, receipt_path, report_path,
                                       "a" * 64, "exact-invocation", exact_files=exact)

    def test_complete_five_member_transport_and_original_verifier(self):
        values = self.transported()
        self.assertEqual(self.admit(values), values[0].transport())
        self.assertEqual(len(values[4]["files"]), 5)

    def test_original_full_bytes_before_mode_restore(self):
        values = self.transported()
        root = values[1] / profile.TRANSPORT
        for name in profile.MEMBERS:
            (root / name).chmod(0o644)
        for name in profile.DIRECTORIES:
            (root / name).chmod(0o755)
        self.assertEqual(self.admit(values), values[0].transport())
        self.assertTrue(all(stat.S_IMODE((root / name).stat().st_mode) == 0o400 for name in profile.MEMBERS))
        self.assertTrue(all(stat.S_IMODE((root / name).stat().st_mode) == 0o700 for name in profile.DIRECTORIES))

    def test_aggregate_exact_false_does_not_restore_wrong_modes(self):
        values = self.transported()
        target = values[1] / profile.TRANSPORT / profile.RUNNER
        target.chmod(0o644)
        with self.assertRaises(ValueError):
            self.admit(values, exact=False)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)

    def test_receipt_omits_source_member_refuses(self):
        values = self.transported()
        values[4]["files"].pop(profile.TRANSPORT + "/" + profile.RUNNER)
        values[5].write_bytes(profile.encoded(values[4]))
        with self.assertRaises(ValueError):
            self.admit(values)

    def test_receipt_changes_source_digest_refuses(self):
        values = self.transported()
        values[4]["files"][profile.TRANSPORT + "/" + profile.RUNNER]["sha256"] = "0" * 64
        values[5].write_bytes(profile.encoded(values[4]))
        with self.assertRaises(ValueError):
            self.admit(values)

    def test_report_source_binding_refuses(self):
        values = self.transported()
        values[6].write_bytes(b'{"original_report":false}\n')
        with self.assertRaises(ValueError):
            self.admit(values)

    def test_changed_original_invocation_refuses(self):
        values = self.transported()
        values[4]["binding"]["invocation"] = "different"
        values[5].write_bytes(profile.encoded(values[4]))
        with self.assertRaises(ValueError):
            self.admit(values)

    def test_extra_transport_directory_refuses(self):
        values = self.transported()
        (values[1] / profile.TRANSPORT / "extra").mkdir()
        with self.assertRaises(ValueError):
            self.admit(values)

    def test_named_transport_symlink_refuses(self):
        values = self.transported()
        target = values[1] / profile.TRANSPORT / profile.RUNNER
        target.unlink()
        target.symlink_to(self.source / profile.RUNNER)
        with self.assertRaises((ValueError, OSError)):
            self.admit(values)

    def test_reopen_recreates_exact_same_logical_source_from_all_bytes(self):
        values = self.transported()
        expected = values[0].transport()
        shutil.rmtree(self.private)
        actual = adapter.reopen(self.source, self.private, self.expected, values[1])
        self.assertEqual(actual.transport(), expected)

    def test_reopen_other_private_location_cannot_relabel_receipt(self):
        values = self.transported()
        with self.assertRaises(ValueError):
            adapter.reopen(self.source, self.base / "other-private", self.expected, values[1])

    def test_reopen_changed_original_full_inventory_refuses(self):
        values = self.transported()
        (self.source / "scripts/unrelated.py").write_bytes(b"changed source\n")
        with self.assertRaises(ValueError):
            adapter.reopen(self.source, self.private, self.expected, values[1])

    def test_prepared_original_failure_prevents_private_creation(self):
        pipeline, events = self.fake_pipeline()
        def refuse(*args, **kwargs):
            raise ValueError("actual original prepared refusal")
        pipeline.admit_prepared = refuse
        output = self.base / "output"
        output.mkdir()
        with adapter.PipelineBinding(pipeline, self.source, output, self.expected, create=True) as bound:
            with self.assertRaisesRegex(ValueError, "actual original prepared refusal"):
                pipeline.admit_prepared(output, "compiler", "pin", "invocation")
            self.assertIsNone(bound.selection)
            self.assertFalse(bound.private.exists())

    def test_prepared_success_then_source_selection_and_export_preserve_original_calls(self):
        pipeline, events = self.fake_pipeline()
        output = self.base / "output"
        output.mkdir()
        originals = pipeline.admit_prepared, pipeline.export_shard, pipeline.admit_shard
        with adapter.PipelineBinding(pipeline, self.source, output, self.expected, create=True) as bound:
            self.assertEqual(pipeline.admit_prepared(output, "compiler", "pin", "invocation"),
                             "ORIGINAL_PREPARED_RESULT")
            self.assertIsNotNone(bound.selection)
            self.assertEqual(events[0][0], "prepared")
            result = pipeline.export_shard(output, "destination", "seal", {"qualification_shard": {"group": "shell"}})
            self.assertEqual(result, "ORIGINAL_EXPORT_RESULT")
            bound.require_output()
            self.assertEqual(profile.closure(output / profile.TRANSPORT), bound.selection.transport())
        self.assertEqual((pipeline.admit_prepared, pipeline.export_shard, pipeline.admit_shard), originals)

    def test_non_shell_export_cannot_supply_selected_source(self):
        pipeline, events = self.fake_pipeline()
        output = self.base / "output"
        output.mkdir()
        with adapter.PipelineBinding(pipeline, self.source, output, self.expected, create=True):
            pipeline.admit_prepared(output, "compiler", "pin", "invocation")
            with self.assertRaises(ValueError):
                pipeline.export_shard(output, "destination", "seal", {"qualification_shard": {"group": "view"}})
        self.assertEqual([row[0] for row in events], ["prepared"])

    def test_collect_original_reader_failure_is_preserved_after_reopen(self):
        values = self.transported()
        selected, data, pipeline, events, receipt, receipt_path, report_path = values
        def refuse(*args, **kwargs):
            events.append(("original-whole-shard-reader", args, kwargs))
            raise ValueError("actual original whole-shard refusal")
        pipeline.admit_shard = refuse
        output = self.base / "selected-output"
        output.mkdir()
        # Keep the exact originally recorded private location for reopening.
        with adapter.PipelineBinding(pipeline, self.source, output, self.expected, create=False) as bound:
            bound.private = self.private
            with self.assertRaisesRegex(ValueError, "actual original whole-shard refusal"):
                pipeline.admit_shard(data, receipt_path, report_path, "prepared", "a" * 64,
                                      "exact-invocation", "shell", exact_files=True)
            self.assertIsNotNone(bound.selection)
        self.assertEqual(events[-1][0], "original-whole-shard-reader")

    def test_collect_original_reader_still_runs_and_after_mutation_refuses(self):
        values = self.transported()
        selected, data, pipeline, events, receipt, receipt_path, report_path = values
        def mutate(*args, **kwargs):
            events.append(("original-whole-shard-reader", args, kwargs))
            target = data / profile.TRANSPORT / profile.RUNNER
            target.chmod(0o600)
            target.write_bytes(target.read_bytes() + b"\n")
            target.chmod(0o400)
            return "ORIGINAL_RESULT"
        pipeline.admit_shard = mutate
        output = self.base / "selected-output"
        output.mkdir()
        with adapter.PipelineBinding(pipeline, self.source, output, self.expected, create=False) as bound:
            bound.private = self.private
            with self.assertRaises(ValueError):
                pipeline.admit_shard(data, receipt_path, report_path, "prepared", "a" * 64,
                                      "exact-invocation", "shell", exact_files=True)
        self.assertEqual(events[-1][0], "original-whole-shard-reader")

    def test_other_group_cannot_smuggle_real_os_transport(self):
        values = self.transported()
        pipeline, events = values[2], values[3]
        output = self.base / "selected-output"
        output.mkdir()
        with adapter.PipelineBinding(pipeline, self.source, output, self.expected, create=False):
            with self.assertRaises(ValueError):
                pipeline.admit_shard(values[1], values[5], values[6], "prepared", "a" * 64,
                                      "exact-invocation", "view", exact_files=True)
        self.assertEqual(events, [])

    def test_original_exception_restores_all_pipeline_methods(self):
        pipeline, _events = self.fake_pipeline()
        before = pipeline.admit_prepared, pipeline.export_shard, pipeline.admit_shard
        output = self.base / "output"
        output.mkdir()
        with self.assertRaisesRegex(RuntimeError, "body failed"):
            with adapter.PipelineBinding(pipeline, self.source, output, self.expected, create=True):
                pipeline.admit_prepared(output, "compiler", "pin", "invocation")
                raise RuntimeError("body failed")
        self.assertEqual((pipeline.admit_prepared, pipeline.export_shard, pipeline.admit_shard), before)

    def test_mode_restore_parent_swap_never_chmods_outside_directory(self):
        values = self.transported()
        target = values[1] / profile.TRANSPORT / "scripts"
        outside = self.base / "outside"
        outside.mkdir(mode=0o751)
        retained = self.base / "held-scripts"
        original_open = os.open
        swapped = False
        def swap(path, flags, *args, **kwargs):
            nonlocal swapped
            if not swapped and Path(path) == target and flags & os.O_DIRECTORY:
                swapped = True
                target.rename(retained)
                target.symlink_to(outside, target_is_directory=True)
            return original_open(path, flags, *args, **kwargs)
        with mock.patch.object(adapter.os, "open", swap):
            with self.assertRaises((ValueError, OSError)):
                self.admit(values)
        self.assertTrue(swapped)
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o751)


def original_qualification_fixture(raw):
    """Exact current recording rows to the actual historical entry, only in this fixture."""
    current = (250887, "dec35bfe235c355cd4e6888f5e14c63a5219eccda964d943404345869bf1ec9c")
    original = (250617, "12c0841eff3743cb8b3a5527e1d5a7a3815fe894bbb21a587a5a36cb6cb3220f")
    if profile.pin(raw) == current:
        extra = (b'    {"key": "native_read_bootstrap", "name": "native-read-bootstrap",\n'
                 b'     "source": "native/native_read_bootstrap.hepta", "standalone": None,\n'
                 b'     "manifest_env": "HIA_BOOTSTRAP_MANIFEST", "test": "test_native_read_bootstrap_state.py"},\n')
        before = b'"test_file_info_guard.py", "test_file_info_ready_reap.py", "test_native_deadline_probe.py")},'
        after = b'"test_file_info_guard.py", "test_native_deadline_probe.py")},'
        if raw.count(extra) != 1 or raw.count(before) != 1:
            raise ValueError("current qualification fixture edits are not unique")
        raw = raw.replace(extra, b"").replace(before, after)
    if profile.pin(raw) != original:
        raise ValueError("complete original qualification fixture pin differs")
    return raw


class DispatcherControls(unittest.TestCase):
    """Real selector/context execution around a non-native stand-in entry body."""

    setUpClass = classmethod(PipelineControls.setUpClass.__func__)
    argv = PipelineControls.argv
    fake_pipeline = PipelineControls.fake_pipeline
    qualification = PipelineControls.qualification

    def setUp(self):
        source_controls.RealOsProfileControls.setUp(self)
        import hia_native_observer_pipeline as dispatcher
        self.dispatcher = dispatcher
        self.old = dispatcher.shell
        for name in (*self.old.HISTORICAL, dispatcher.shell_profile.OBSERVER):
            raw = (source_controls.ORIGINAL_SOURCE / name).read_bytes()
            if name == "scripts/qualify_hia_runtime_native.py":
                raw = original_qualification_fixture(raw)
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(0o644)
        self.expected = profile.preparation.snapshot(self.source)
        for name, expected in self.old.HISTORICAL.items():
            self.assertEqual(self.expected[name]["sha256"], expected)
        self.output = self.base / "output"
        self.output.mkdir(mode=0o700)
        self.pipeline, self.events = self.fake_pipeline()
        self.pipeline.__file__ = str(self.source / "scripts/hia_native_pipeline.py")
        commands = self.pipeline.q.shell_process_test_commands(None, {})
        commands["shell_process_transport.py"] = [sys.executable, "-I", "-B",
            str(self.source / dispatcher.shell_profile.OBSERVER), "--native-manifest", "/original/manifest"]
        self.pipeline.q.shell_process_test_commands = lambda output, report: dict(commands)
        self.before_owners = (self.pipeline.admit_prepared, self.pipeline.export_shard,
                              self.pipeline.admit_shard, self.pipeline.q.shell_process_test_commands,
                              self.pipeline.q._shell_test_module)
        self.before_reader = sys.modules.get(profile.READER_MODULE)

    def assert_restored(self):
        self.assertEqual((self.pipeline.admit_prepared, self.pipeline.export_shard,
                          self.pipeline.admit_shard, self.pipeline.q.shell_process_test_commands,
                          self.pipeline.q._shell_test_module), self.before_owners)
        self.assertIs(sys.modules.get(profile.READER_MODULE), self.before_reader)
        self.assertEqual(profile.preparation.snapshot(self.source), self.expected)

    def invoke(self, body, *, original=None):
        dispatcher = self.dispatcher
        self.pipeline.main = body
        entry = "native" if original is None else "original"
        relative = "scripts/hia_native_pipeline.py" if original is None else "scripts/hia_native_rust_pipeline.py"
        tail = ["shard", "--group", "shell", "--output", str(self.output)] if original is None else [
            "prepare", "--output", str(self.output)]

        def load(source, name, namespace):
            self.assertEqual(source, self.source)
            self.assertEqual(namespace, Path(name).stem)
            if name == "scripts/hia_native_pipeline.py":
                return self.pipeline
            self.assertEqual(name, "scripts/hia_native_rust_pipeline.py")
            self.assertIsNotNone(original)
            return original

        argv = [str(Path(dispatcher.__file__).resolve()), "--profile", dispatcher.PROFILE,
                "--shell-real-os-profile", profile.PROFILE, "--source", str(self.source),
                "--entry", entry, "--", str(self.source / relative), *tail]
        before_path = sys.path[:]
        with mock.patch.object(dispatcher.shell, "load_module", side_effect=load), mock.patch.object(sys, "argv", argv):
            try:
                return dispatcher.main()
            finally:
                self.assertEqual(sys.path, before_path)
                self.assertEqual(sys.argv, argv)

    def native_body(self):
        self.assertEqual(self.pipeline.admit_prepared(self.output, "compiler", "pin", "invocation"),
                         "ORIGINAL_PREPARED_RESULT")
        self.assertEqual(self.events[0][0], "prepared")
        selected = self.output.with_name(self.output.name + ".shell-real-os-esrch-v1")
        previous = self.output.with_name(self.output.name + ".shell-observer-v2")
        commands = self.pipeline.q.shell_process_test_commands(self.output, {})
        self.assertEqual(commands[Path(profile.RUNNER).name][3], str(selected / profile.RUNNER))
        self.assertEqual(commands[Path(profile.CONTROLS).name][3], str(selected / profile.CONTROLS))
        self.assertEqual(commands["shell_process_transport.py"][3],
                         str(previous / self.dispatcher.shell_profile.OBSERVER))
        self.assertEqual(self.pipeline.q._shell_test_module("shell_process_transport.py").SOURCE,
                         previous / self.dispatcher.shell_profile.OBSERVER)
        self.assertEqual(self.pipeline.q._shell_test_module(Path(profile.CONTROLS).name).SOURCE,
                         selected / profile.CONTROLS)
        self.assertEqual(sys.modules[profile.READER_MODULE].RUNNER, selected / profile.RUNNER)
        self.assertEqual(self.pipeline.q.ROOT, self.source)
        self.assertEqual(self.pipeline.export_shard(self.output, "destination", "seal",
                         {"qualification_shard": {"group": "shell"}}), "ORIGINAL_EXPORT_RESULT")
        self.assertEqual(set(profile.closure(self.output / profile.TRANSPORT)), set(profile.MEMBERS))
        self.assertEqual(set(self.old.closure(self.output / self.old.TRANSPORT)), set(self.old.MEMBERS))
        return 0

    def test_main_explicit_flag_composes_both_original_shell_contexts_and_transports(self):
        self.assertEqual(self.invoke(self.native_body), 0)
        self.assertEqual([row[0] for row in self.events], ["prepared", "export"])
        self.assert_restored()

    def test_main_original_body_failure_restores_all_aliases_and_preserves_refusal(self):
        def body():
            self.pipeline.admit_prepared(self.output, "compiler", "pin", "invocation")
            raise RuntimeError("actual original entry refusal")
        with self.assertRaisesRegex(RuntimeError, "actual original entry refusal"):
            self.invoke(body)
        self.assert_restored()

    def test_original_entry_reopens_same_five_members_before_binding_rust_comparison(self):
        self.assertEqual(self.invoke(self.native_body), 0)
        dispatcher = self.dispatcher
        events = []

        class ExistingFilesystemScope:
            def __init__(scope, *args, **kwargs):
                self.assertFalse(kwargs["create"])
            def __enter__(scope):
                scope.private, scope.view_private = self.base / "fs", self.base / "view"
                return scope
            def activate(scope, *args):
                events.append("existing-filesystem-reopened")
            def require_output(scope):
                events.append("existing-filesystem-final")
            def __exit__(scope, *args):
                events.append("existing-filesystem-restored")

        original_commands = {"shell-process-rust-compare": self.argv() + ["--oracle-executable", "/original/rust"],
                             "shell-process-rust-build": ["unchanged-rust-build"]}
        original = types.SimpleNamespace(ROOT=self.source,
            __file__=str(self.source / "scripts/hia_native_rust_pipeline.py"),
            shell_process_original_commands=lambda *args: dict(original_commands))
        prior = original.shell_process_original_commands

        def body():
            self.assertIn("existing-filesystem-reopened", events)
            commands = original.shell_process_original_commands(None, {}, None)
            selected = self.output.with_name(self.output.name + ".shell-real-os-esrch-v1")
            self.assertEqual(commands["shell-process-rust-compare"][3], str(selected / profile.RUNNER))
            commands["shell-process-rust-compare"][3] = original_commands["shell-process-rust-compare"][3]
            self.assertEqual(commands, original_commands)
            self.assertEqual(sys.modules[profile.READER_MODULE].RUNNER, selected / profile.RUNNER)
            return 0

        entry = types.SimpleNamespace(__file__=original.__file__, r=original, main=body)
        with mock.patch.object(dispatcher, "FilesystemBinding", ExistingFilesystemScope), \
                mock.patch.object(dispatcher, "reopen_filesystem", return_value=object()), \
                mock.patch.object(dispatcher, "reopen_view_fixtures", return_value=object()):
            self.assertEqual(self.invoke(self.native_body, original=entry), 0)
        self.assertIs(original.shell_process_original_commands, prior)
        self.assertEqual(events[-2:], ["existing-filesystem-final", "existing-filesystem-restored"])
        self.assert_restored()

    def partition(self):
        path = Path(self.dispatcher.__file__).with_name("hia_native_partition.py")
        module = types.ModuleType("_original_partition_explicit_real_os_control")
        module.__file__ = str(path)
        exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
        module.identity = lambda source: {"original-identity-control": str(source)}
        arguments = ["run", "--source", str(self.source), "--group", "view", "--output", str(self.output)]
        return module, arguments

    def test_partition_worker_prefix_and_complete_json_identity_bind_new_profile(self):
        module, arguments = self.partition()
        saved = module.identity, module.worker_command, module.load_pipeline
        for group in ("view", "system"):
            values = (self.source, self.base / "hepta", self.output, self.base / "export", self.base / "evidence",
                      group, "original-invocation", "b" * 64)
            command = module.worker_command(*values, python="/original/python")
            with self.dispatcher.PartitionBinding(module, self.source, arguments, self.expected,
                    view_fixture_profile=True, shell_real_os_profile=True) as bound:
                chosen = module.worker_command(*values, python="/original/python")
                position = chosen.index("--")
                self.assertEqual(chosen[position + 1:], command[3:])
                self.assertEqual(chosen[:3], command[:3])
                self.assertEqual(chosen[chosen.index("--shell-real-os-profile") + 1], profile.PROFILE)
                identity = module.identity(self.source)
                self.assertEqual(identity["shell_real_os_profile"], profile.PROFILE)
                self.assertEqual(identity, json.loads(json.dumps(identity)))
                self.assertEqual(set(identity["implementations"]),
                                 set(self.dispatcher.IMPLEMENTATIONS + self.dispatcher.REAL_OS_IMPLEMENTATIONS))
                bound.require_output()
            self.assertEqual((module.identity, module.worker_command, module.load_pipeline), saved)

    def test_partition_changed_new_implementation_refuses_identity_and_final_result(self):
        module, arguments = self.partition()
        with self.dispatcher.PartitionBinding(module, self.source, arguments, self.expected,
                shell_real_os_profile=True) as bound:
            initial = self.dispatcher.implementation_identity(shell_real_os_profile=True)
            changed = dict(initial)
            changed.pop("hia_native_shell_real_os_profile.py")
            with mock.patch.object(self.dispatcher, "implementation_identity", return_value=changed):
                with self.assertRaises(ValueError):
                    module.identity(self.source)
                with self.assertRaises(ValueError):
                    bound.require_output()

    def test_qualification_fixture_accepts_only_exact_original_or_current_full_source(self):
        name = "scripts/qualify_hia_runtime_native.py"
        original = (self.source / name).read_bytes()
        self.assertEqual(original_qualification_fixture(original), original)
        self.assertEqual(original_qualification_fixture((source_controls.ORIGINAL_SOURCE / name).read_bytes()), original)
        self.assertEqual(profile.pin(original),
                         (250617, "12c0841eff3743cb8b3a5527e1d5a7a3815fe894bbb21a587a5a36cb6cb3220f"))

    def test_qualification_fixture_corruption_is_not_projected_away(self):
        name = "scripts/qualify_hia_runtime_native.py"
        for raw in ((self.source / name).read_bytes(), (source_controls.ORIGINAL_SOURCE / name).read_bytes()):
            for changed in (raw + b"\n", raw.replace(b"def main(", b"def changed_main(", 1)):
                self.assertNotEqual(changed, raw)
                with self.assertRaisesRegex(ValueError, "complete original qualification fixture pin differs"):
                    original_qualification_fixture(changed)


def main():
    global ORIGINAL_PIPELINE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original-source", type=Path, required=True)
    parser.add_argument("--original-pipeline", type=Path, required=True)
    args = parser.parse_args()
    source_controls.ORIGINAL_SOURCE = args.original_source.resolve(strict=True)
    ORIGINAL_PIPELINE = args.original_pipeline.resolve(strict=True)
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(case)
                               for case in (PipelineControls, DispatcherControls))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({"tests_run": result.testsRun, "errors": len(result.errors),
                      "failures": len(result.failures), "skipped": len(result.skipped),
                      "whole_pipeline_qualified": False}, sort_keys=True), flush=True)
    return 0 if result.wasSuccessful() and not result.skipped else 1


if __name__ == "__main__":
    raise SystemExit(main())
