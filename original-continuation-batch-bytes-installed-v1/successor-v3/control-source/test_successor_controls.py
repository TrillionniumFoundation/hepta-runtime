"""Existing 16 deployment controls plus five explicit profile-composition controls.

Only Python source/data fixtures run. Original native admission/proofs and API
observations are mocked in the composition fixture; no native/Rust PASS is claimed.
The actual original module pins, code identities, alias guards, selected
qualification reader, and physical source guards execute.
"""
from pathlib import Path
import ast
from contextlib import ExitStack
import copy
import hashlib
import json
import sys
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
WORK = ROOT.parent
sys.path.insert(0, str(HERE))
import hia_native_original_continuation as original
import hia_native_batch_fixture_copy_profile as profile
import hia_native_observer_pipeline as dispatcher
import continuation_identity as identity
import test_continuation_control as deployment
import test_continuation_profile as support

FIXTURE = WORK / "runtime-batch-fixture-execution-profile-v1"
fixture_path = FIXTURE / "test_batch_fixture_profile.py"
fixture_raw = fixture_path.read_bytes()
assert identity.pin(fixture_raw)["git_blob"] == "57cf0bdc8c2243b81ba792d6fb6560c618e11a24"
fixture = types.ModuleType("fixed_batch_fixture_source")
fixture.__file__ = str(fixture_path)
exec(compile(fixture_raw, str(fixture_path), "exec", dont_inherit=True), fixture.__dict__)
assert fixture.profile is profile
fixture_class = next(n for n in ast.parse(fixture_raw) if False) if False else next(
    n for n in ast.parse(fixture_raw).body if isinstance(n, ast.ClassDef) and n.name == "Fixture")
qualification = next(n for n in fixture_class.body if isinstance(n, ast.FunctionDef)
                     and n.name == "qualification_fixture")
assert [ast.unparse(n) for n in qualification.body[1:4]] == [
    "binding = self.binding()", "binding.__enter__()",
    "self.addCleanup(binding.__exit__, None, None, None)"]
qualification.body = qualification.body[:1] + qualification.body[4:]
qualification.args.args.append(ast.arg(arg="binding"))
ast.fix_missing_locations(qualification)
fixture_namespace = dict(fixture.__dict__)
exec(compile(ast.Module(body=[qualification], type_ignores=[]), str(Path(__file__)),
             "exec", dont_inherit=True), fixture_namespace)
qualification_fixture = fixture_namespace["qualification_fixture"]


class CompositionControls(unittest.TestCase):
    module = fixture.Fixture.module
    restore = fixture.Fixture.restore
    binding = fixture.Fixture.binding
    receipt = fixture.Fixture.receipt

    def setUp(self):
        fixture.Fixture.setUp(self)
        raw = (WORK / "runtime-r8-batch-continuation-v1/original" /
               original.COMPARISON_PATH).read_bytes()
        assert identity.pin(raw)["git_blob"] == original.COMPARISON_PIN["git_blob"]
        target = self.source / original.COMPARISON_PATH
        target.write_bytes(raw); target.chmod(0o644)
        self.r.__file__ = str(target)
        self.r.check_input_pins = types.FunctionType(
            original.function_from(raw, str(target), "check_input_pins"), self.r.__dict__)
        self.inventory = profile.preparation.snapshot(self.source)
        self.source_stamps = profile.view.filesystem._identities(self.source, self.inventory)
        self.before_aliases = {name: getattr(self.pipeline, name)
                               for name in ("admit_native", "admit_shard", "export")}
        self.before_check = self.r.check_input_pins

    def old_binding(self, selected):
        authority = {"native_invocation": "original-producer-1", "proof_files": {},
                     "native_files": {"original-native.json": {"sha256": "a" * 64}}}
        env, jobs, name = support.api_fixture()
        api = identity.encoded(jobs)
        current = {"schema": "hepta.runtime.actual-continuation-job.v1",
            "identity": identity.verify_current_api(jobs, env, env["GITHUB_SHA"], name),
            "complete_jobs_api": identity.pin(api), "request_seconds": .001,
            "request_budget_seconds": 15, "execution_qualified": False}
        with mock.patch.object(identity, "load_authority",
                return_value=(authority, identity.pin(identity.encoded(authority)))), \
             mock.patch.object(identity, "verify_origin",
                return_value={"source_control_only": True}), \
             mock.patch.object(identity, "capture_current", return_value=(current, api)):
            return original.Binding(self.pipeline, self.source, self.output, None,
                selected.arguments, proof_root=self.root / "not-used-empty-proof-fixture",
                job_name=name, observed_checkout=env["GITHUB_SHA"], token="source-control-no-network")

    def assert_restored(self):
        for name, value in self.before_aliases.items():
            self.assertIs(getattr(self.pipeline, name), value)
        self.assertIs(self.r.check_input_pins, self.before_check)
        self.assertEqual(profile.preparation.snapshot(self.source), self.inventory)
        self.assertEqual(profile.view.filesystem._identities(self.source, self.inventory),
                         self.source_stamps)

    def test_actual_two_bindings_accept_shard_and_collect_namespaces_and_restore(self):
        class Stop(RuntimeError):
            pass
        for phase, group in (("shard", "batch"), ("shard", "bytes"), ("collect", "batch")):
            selected = self.binding(phase, group)
            old = self.old_binding(selected)
            marker = Stop("source fixture stops before native admission")
            with self.subTest(phase=phase, group=group), self.assertRaises(Stop) as caught:
                with ExitStack() as stack:
                    stack.enter_context(old)
                    stack.enter_context(selected)
                    old.verify_implementation()
                    selected._verify_owner(complete=True)
                    self.assertIs(self.pipeline.export, old.wrappers["export"])
                    self.assertFalse(selected.selection.private.exists())
                    raise marker
            self.assertIs(caught.exception, marker)
            self.assert_restored()

    def test_selected_original_qualification_preserves_continuation_alias_owner(self):
        class Stop(RuntimeError):
            pass
        selected = self.binding()
        old = self.old_binding(selected)
        with self.assertRaises(Stop):
            with ExitStack() as stack:
                stack.enter_context(old)
                stack.enter_context(selected)
                for kind in profile.KINDS:
                    def evidence(_source, _output, kind=kind):
                        function, folder, capture, expected, selection = qualification_fixture(self, kind, selected)
                        value = selected._qualify(kind, function, self.source, folder)
                        self.assertEqual(value["fixture_execution_profile"], selection.evidence(kind))
                        self.assertEqual((value["test_groups"], value["refusal_controls"], value["relocations"]),
                                         (2, 12, 2))
                        return value
                    selected._call(kind, "execute_original", evidence, self.source, self.output)
                    old.verify_implementation()
                    selected._verify_owner(complete=True)
                self.assertEqual(selected.executed, set(profile.KINDS))
                self.assertEqual(selected.completed, set(profile.KINDS))
                with self.assertRaisesRegex(ValueError, "actual original entry"):
                    old.require_output()
                raise Stop("qualification fixture never claims original export/native admission")
        self.assert_restored()

    def test_first_error_survives_both_foreign_alias_failures(self):
        class First(RuntimeError):
            def add_note(self, _):
                raise AssertionError("virtual add_note must not run")
        selected = self.binding()
        old = self.old_binding(selected)
        primary = First("first business refusal")
        foreign = types.ModuleType("foreign_selected_module")
        with self.assertRaises(First) as caught:
            with ExitStack() as stack:
                stack.enter_context(old)
                stack.enter_context(selected)
                self.pipeline.export = lambda *_a, **_k: None
                sys.modules["hia_native_batch_diff_pipeline"] = foreign
                raise primary
        self.assertIs(caught.exception, primary)
        self.assertTrue(any("Batch fixture restoration" in n for n in primary.__notes__))
        self.assertTrue(any("continuation ownership" in n for n in primary.__notes__))
        self.assertIs(sys.modules["hia_native_batch_diff_pipeline"], foreign)
        self.assert_restored()

    def test_dispatcher_binds_whole_new_profile_only_when_explicit(self):
        base = dispatcher.implementation_identity(shell_real_os_profile=True)
        selected = dispatcher.implementation_identity(shell_real_os_profile=True, batch_fixture_profile=True)
        self.assertEqual(set(selected) - set(base), {"hia_native_batch_fixture_copy_profile.py"})
        self.assertEqual({k: selected[k] for k in base}, base)
        self.assertEqual(selected["hia_native_batch_fixture_copy_profile.py"],
                         [54035, "8bf3a23f7e825e94491535eae99d0c1c62423cafb4c6c3f078af3ab6f8f3f5c9"])
        self.assert_restored()

    def test_exact_workflow_inverse_preserves_original_commands_and_budgets(self):
        document = json.loads((ROOT / "exact-successor.json").read_bytes())
        actual = (ROOT / "after/.github/workflows/r8-original-batch-bytes-continuation.yml").read_bytes()
        restored = actual
        for row in reversed(document["workflow"]):
            before, after = row["before"].encode(), row["after"].encode()
            self.assertEqual(restored.count(after), row["count"])
            restored = restored.replace(after, before)
        self.assertEqual(restored, (ROOT / "before/candidate-workflow.yml").read_bytes())
        self.assertEqual(actual.count(b"--batch-fixture-profile hepta.runtime.batch-fixture-copy.v1"), 3)
        self.assertEqual(actual.count(b"--entry original --"), 3)
        manifest = json.loads((ROOT / "after/.github/scripts/r8_original_successor/deployment-manifest.json").read_bytes())
        self.assertEqual(len(manifest["observer"]), 9)
        for name, wanted in {**manifest["observer"], **manifest["runtime_support"]}.items():
            self.assertEqual(identity.pin((HERE / name).read_bytes()), wanted)
        self.assertFalse(manifest["budgets"]["original_collector_rerun"])
        self.assert_restored()


if __name__ == "__main__":
    suite = unittest.TestSuite()
    suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(deployment))
    suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(CompositionControls))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
