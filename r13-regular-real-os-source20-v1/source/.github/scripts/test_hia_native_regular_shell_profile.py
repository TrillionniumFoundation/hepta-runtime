# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise regular-only selection around physical original source closures.

The selected source, original five-member transport checks and alias contexts
are real. Entry bodies are source-only stand-ins; no native gate is claimed.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_regular_shell_profile as entry
import hia_native_shell_real_os_profile as profile
import hia_native_shell_real_os_pipeline as adapter
import test_hia_native_shell_real_os_profile as source_controls
import test_hia_native_shell_real_os_pipeline as existing

class RegularOnlyControls(unittest.TestCase):
    setUpClass = classmethod(existing.PipelineControls.setUpClass.__func__)
    fake_pipeline = existing.PipelineControls.fake_pipeline
    qualification = existing.PipelineControls.qualification
    argv = existing.PipelineControls.argv

    def setUp(self):
        source_controls.RealOsProfileControls.setUp(self)
        for name in entry.original_pipeline.HISTORICAL:
            raw = (source_controls.ORIGINAL_SOURCE / name).read_bytes()
            if name == "scripts/qualify_hia_runtime_native.py":
                raw = existing.original_qualification_fixture(raw)
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(0o644)
        self.expected = profile.preparation.snapshot(self.source)
        self.output = self.base / "output"
        self.output.mkdir(mode=0o700)
        self.pipeline, self.events = self.fake_pipeline()
        self.pipeline.__file__ = str(self.source / "scripts/hia_native_pipeline.py")
        self.before_aliases = (self.pipeline.admit_prepared, self.pipeline.export_shard,
                              self.pipeline.admit_shard, self.pipeline.q.shell_process_test_commands,
                              self.pipeline.q._shell_test_module)
        self.before_reader = sys.modules.get(profile.READER_MODULE)
        self.original_commands = self.pipeline.q.shell_process_test_commands(None, {})
        self.selected = self.output.with_name(self.output.name + ".shell-real-os-esrch-v1")

    def invoke(self, body, *, kind="native", action="shard", group="shell", original=None):
        self.pipeline.main = body
        relative = "scripts/hia_native_pipeline.py" if kind == "native" else "scripts/hia_native_rust_pipeline.py"
        arguments = [action, "--output", str(self.output), "--invocation", "exact-invocation"]
        if action == "shard":
            arguments += ["--group", group]
        supplied = [str(self.source / relative), *arguments]

        def loader(source, path, namespace):
            self.assertEqual(source, self.source)
            self.assertEqual(namespace, Path(path).stem)
            if path == "scripts/hia_native_pipeline.py":
                return self.pipeline
            self.assertEqual(path, "scripts/hia_native_rust_pipeline.py")
            self.assertIsNotNone(original)
            return original

        prior_path, prior_argv = sys.path[:], sys.argv[:]
        with mock.patch.object(entry.original_pipeline, "load_module", side_effect=loader):
            try:
                return entry.execute(self.source, kind, supplied)
            finally:
                self.assertEqual(sys.path, prior_path)
                self.assertEqual(sys.argv, prior_argv)

    def assert_restored(self):
        self.assertEqual((self.pipeline.admit_prepared, self.pipeline.export_shard,
                          self.pipeline.admit_shard, self.pipeline.q.shell_process_test_commands,
                          self.pipeline.q._shell_test_module), self.before_aliases)
        self.assertIs(sys.modules.get(profile.READER_MODULE), self.before_reader)
        self.assertEqual(profile.preparation.snapshot(self.source), self.expected)

    def assert_only_real_os(self):
        commands = self.pipeline.q.shell_process_test_commands(None, {})
        self.assertEqual(commands["shell_process_transport.py"],
                         self.original_commands["shell_process_transport.py"])
        self.assertEqual(self.pipeline.q._shell_test_module("shell_process_transport.py"),
                         ("original-module", "shell_process_transport.py"))
        for relative in (profile.RUNNER, profile.CONTROLS):
            name = Path(relative).name
            self.assertEqual(commands[name][3], str(self.selected / relative))
            restored = commands[name].copy()
            restored[3] = self.original_commands[name][3]
            self.assertEqual(restored, self.original_commands[name])
        self.assertEqual(sys.modules[profile.READER_MODULE].RUNNER,
                         self.selected / profile.RUNNER)
        for other in ("current-shell-observer-v2", "current-filesystem-hex-v1",
                      "current-view-fixture-copy-v1"):
            self.assertFalse((self.output / other).exists())

    def native_body(self):
        self.assertEqual(self.pipeline.admit_prepared(self.output, "compiler", "pin", "exact-invocation"),
                         "ORIGINAL_PREPARED_RESULT")
        self.assert_only_real_os()
        self.assertEqual(self.pipeline.export_shard(self.output, "destination", "seal",
                         {"qualification_shard": {"group": "shell"}}), "ORIGINAL_EXPORT_RESULT")
        self.assertEqual(set(profile.closure(self.output / profile.TRANSPORT)),
                         set(profile.MEMBERS))
        return 0

    def prepare_transport(self):
        self.assertEqual(self.invoke(self.native_body), 0)
        self.assert_restored()
        report = self.base / "shard-report.json"
        report.write_bytes(b'{"original_report":true}\n')
        values = profile.closure(self.output / profile.TRANSPORT)
        receipt = {
            "schema": "hepta.runtime.native-shard.v2",
            "binding": {"group": "shell", "invocation": "exact-invocation",
                        "prepared_sha256": "a" * 64,
                        "tests": list(self.pipeline.partition_tests()["shell"])},
            "files": {profile.TRANSPORT + "/" + name:
                      {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "mode": 0o400}
                      for name, raw in values.items()},
            "directories": [profile.TRANSPORT + ("/" + name if name else "")
                            for name in profile.DIRECTORIES],
            "report_sha256": self.pipeline.digest(report),
        }
        receipt_path = self.base / "shard-receipt.json"
        receipt_path.write_bytes(profile.encoded(receipt))
        return receipt, receipt_path, report

    def collect_body(self, receipt_path, report):
        def body():
            other = self.base / "unrelated-native-shard"
            other.mkdir()
            for group in ("view", "system", "text", "json", "storage", "config",
                          "execution", "view_components", "batch_planning", "batch_effects"):
                result = self.pipeline.admit_shard(
                    other, receipt_path, report, {}, "a" * 64, "exact-invocation",
                    group, exact_files=True)
                self.assertEqual(result, "ORIGINAL_ADMIT_RESULT")
            self.assertEqual(self.pipeline.admit_shard(
                self.output, receipt_path, report, {}, "a" * 64, "exact-invocation",
                "shell", exact_files=True), "ORIGINAL_ADMIT_RESULT")
            self.assert_only_real_os()
            return 0
        return body

    def original(self, body):
        commands = {
            "shell-process-rust-compare": self.argv() + ["--oracle-executable", "/original/rust"],
            "shell-process-rust-build": ["unchanged-rust-build"],
        }
        r = types.SimpleNamespace(ROOT=self.source,
            shell_process_original_commands=lambda *args: dict(commands))
        saved = r.shell_process_original_commands

        def run():
            selected = r.shell_process_original_commands(None, {}, None)
            self.assertEqual(selected["shell-process-rust-compare"][3],
                             str(self.selected / profile.RUNNER))
            selected["shell-process-rust-compare"][3] = commands["shell-process-rust-compare"][3]
            self.assertEqual(selected, commands)
            self.assert_only_real_os()
            return body()

        original = types.SimpleNamespace(
            __file__=str(self.source / "scripts/hia_native_rust_pipeline.py"), r=r, main=run)
        return original, saved

    def test_native_shell_preserves_all_commands_except_selected_real_os_sources(self):
        self.assertEqual(self.invoke(self.native_body), 0)
        self.assertEqual([row[0] for row in self.events], ["prepared", "export"])
        self.assert_restored()

    def test_native_collect_admits_all_other_groups_without_extra_profile_outputs(self):
        receipt, path, report = self.prepare_transport()
        self.events.clear()
        self.assertEqual(self.invoke(self.collect_body(path, report), action="collect"), 0)
        self.assertEqual(sum(row[0] == "admit" for row in self.events), 11)
        self.assert_restored()

    def test_native_collect_rejects_missing_fifth_member_in_original_receipt(self):
        receipt, path, report = self.prepare_transport()
        receipt["files"].pop(profile.TRANSPORT + "/" + profile.RECEIPT)
        path.write_bytes(profile.encoded(receipt))
        with self.assertRaisesRegex(ValueError, "omitted or changed"):
            self.invoke(self.collect_body(path, report), action="collect")
        self.assert_restored()

    def test_native_collect_rejects_wrong_actual_invocation(self):
        receipt, path, report = self.prepare_transport()
        receipt["binding"]["invocation"] = "foreign-invocation"
        path.write_bytes(profile.encoded(receipt))
        with self.assertRaisesRegex(ValueError, "binding differs"):
            self.invoke(self.collect_body(path, report), action="collect")
        self.assert_restored()

    def test_native_collect_keeps_original_full_bytes_before_restoring_modes(self):
        receipt, path, report = self.prepare_transport()
        root = self.output / profile.TRANSPORT
        for name in profile.MEMBERS:
            (root / name).chmod(0o644)
        for name in profile.DIRECTORIES:
            (root / name).chmod(0o755)
        self.assertEqual(self.invoke(self.collect_body(path, report), action="collect"), 0)
        self.assertEqual(set(profile.closure(root)), set(profile.MEMBERS))
        self.assert_restored()

    def test_original_prepare_reopens_complete_five_sources(self):
        self.prepare_transport()
        original, saved = self.original(lambda: 0)
        self.assertEqual(self.invoke(None, kind="original", action="prepare", original=original), 0)
        self.assertIs(original.r.shell_process_original_commands, saved)
        self.assert_restored()

    def test_original_all_eight_shards_reopen_same_sources_without_other_selectors(self):
        self.prepare_transport()
        for group in ("bytes", "state", "services", "json", "config", "system", "batch", "storage"):
            original, saved = self.original(lambda: 0)
            self.assertEqual(self.invoke(None, kind="original", action="shard",
                                        group=group, original=original), 0)
            self.assertIs(original.r.shell_process_original_commands, saved)
            self.assert_restored()

    def test_original_collect_reopens_same_sources_and_preserves_final_command(self):
        self.prepare_transport()
        original, saved = self.original(lambda: 0)
        self.assertEqual(self.invoke(None, kind="original", action="collect", original=original), 0)
        self.assertIs(original.r.shell_process_original_commands, saved)
        self.assert_restored()

    def test_original_entry_refuses_missing_transport_before_body(self):
        original, saved = self.original(lambda: self.fail("body ran without complete transport"))
        with self.assertRaises((ValueError, FileNotFoundError)):
            self.invoke(None, kind="original", action="prepare", original=original)
        self.assertIs(original.r.shell_process_original_commands, saved)
        self.assert_restored()

    def test_original_failure_restores_selected_commands_and_reader(self):
        self.prepare_transport()
        failure = RuntimeError("original reader refused")
        def body():
            raise failure
        original, saved = self.original(body)
        with self.assertRaises(RuntimeError) as caught:
            self.invoke(None, kind="original", action="collect", original=original)
        self.assertIs(caught.exception, failure)
        self.assertIs(original.r.shell_process_original_commands, saved)
        self.assert_restored()

    def test_native_nonzero_is_not_promoted(self):
        with self.assertRaisesRegex(ValueError, "pipeline entry failed"):
            self.invoke(lambda: 9)
        self.assert_restored()

    def test_bool_result_is_not_an_integer_success(self):
        with self.assertRaisesRegex(ValueError, "pipeline entry failed"):
            self.invoke(lambda: False)
        self.assert_restored()

    def test_native_non_shell_group_refuses_before_loading(self):
        with mock.patch.object(entry.original_pipeline, "load_module") as load:
            with self.assertRaisesRegex(ValueError, "only the shell"):
                entry.execute(self.source, "native", [
                    str(self.source / "scripts/hia_native_pipeline.py"), "shard",
                    "--group", "view", "--output", str(self.output)])
            load.assert_not_called()
        self.assert_restored()

    def test_native_prepare_still_uses_original_entry(self):
        with self.assertRaisesRegex(ValueError, "native prepare keeps"):
            self.invoke(lambda: self.fail("body ran"), action="prepare")
        self.assert_restored()

    def test_changed_original_source_pin_refuses_before_loading(self):
        name = next(iter(entry.original_pipeline.HISTORICAL))
        original = (self.source / name).read_bytes()
        (self.source / name).write_bytes(original + b"\n")
        with mock.patch.object(entry.original_pipeline, "load_module") as load:
            with self.assertRaisesRegex(ValueError, "qualification source changed"):
                entry.execute(self.source, "native", [
                    str(self.source / "scripts/hia_native_pipeline.py"), "shard",
                    "--group", "shell", "--output", str(self.output)])
            load.assert_not_called()

    def test_changed_implementation_after_entry_refuses(self):
        identity = entry.implementation_identity()
        with mock.patch.object(entry, "implementation_identity",
                               side_effect=[identity, {**identity, "foreign": [0, "0" * 64]}]):
            with self.assertRaisesRegex(ValueError, "implementation changed"):
                self.invoke(self.native_body)
        self.assert_restored()

    def test_first_business_error_survives_guard_failure_and_virtual_add_note(self):
        class OriginalFailure(RuntimeError):
            def add_note(self, value):
                raise AssertionError("virtual add_note must not run")
        failure = OriginalFailure("original business refusal")
        def body():
            raise failure
        with mock.patch.object(entry, "final_guard", side_effect=ValueError("later source refusal")):
            with self.assertRaises(OriginalFailure) as caught:
                self.invoke(body)
        self.assertIs(caught.exception, failure)
        self.assertTrue(any("later source refusal" in note for note in failure.__notes__))
        self.assert_restored()

    def test_first_business_error_survives_selected_scope_exit_failure(self):
        failure = RuntimeError("original after selection refusal")
        original_verify = profile.Selection.verify
        failing = False
        def verify(selection):
            if failing:
                raise ValueError("later selected scope refusal")
            return original_verify(selection)
        def body():
            nonlocal failing
            self.pipeline.admit_prepared(self.output, "compiler", "pin", "exact-invocation")
            failing = True
            raise failure
        with mock.patch.object(profile.Selection, "verify", verify):
            with self.assertRaises(RuntimeError) as caught:
                self.invoke(body)
        self.assertIs(caught.exception, failure)
        self.assertTrue(any("later selected scope refusal" in note for note in failure.__notes__))
        self.assert_restored()

    def test_wrong_physical_original_entry_is_refused(self):
        with self.assertRaisesRegex(ValueError, "exact original pipeline entry"):
            entry.execute(self.source, "native", ["/foreign/pipeline.py", "collect",
                                                  "--output", str(self.output)])
        self.assert_restored()

    def test_cli_requires_exact_explicit_profile(self):
        arguments = [entry.__file__, "--profile", "unknown-profile", "--source",
                     str(self.source), "--entry", "native", "--",
                     str(self.source / "scripts/hia_native_pipeline.py"), "collect",
                     "--output", str(self.output)]
        with mock.patch.object(sys, "argv", arguments), mock.patch.object(entry, "execute") as run:
            with self.assertRaises(SystemExit) as caught:
                entry.main()
            self.assertEqual(caught.exception.code, 2)
            run.assert_not_called()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original-source", type=Path, required=True)
    parser.add_argument("--original-pipeline", type=Path, required=True)
    args = parser.parse_args()
    source_controls.ORIGINAL_SOURCE = args.original_source.resolve(strict=True)
    existing.ORIGINAL_PIPELINE = args.original_pipeline.resolve(strict=True)
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(RegularOnlyControls))
    print(json.dumps({"tests_run": result.testsRun, "failures": len(result.failures),
                      "errors": len(result.errors), "skipped": len(result.skipped),
                      "whole_native_or_original_gate_qualified": False}, sort_keys=True), flush=True)
    return 0 if result.wasSuccessful() and result.testsRun == 20 and not result.skipped else 1


if __name__ == "__main__":
    raise SystemExit(main())

