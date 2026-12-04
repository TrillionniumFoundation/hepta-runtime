"""Source-only controls for the explicit installed producer/current boundary."""
from __future__ import annotations
import ast
import copy
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import continuation_identity as identity
import batch_continuation_profile as batch
import hia_native_installed_continuation as target
import test_continuation_profile as support

ORIGINAL = HERE / "dependency-review/.github/scripts"
ENTRY_RAW = (ORIGINAL / "hia_current_native_run.py").read_bytes()
CI_RAW = (ORIGINAL / "hia_current_native_ci.py").read_bytes()


def capsule(name, number, *, run=991001):
    env, jobs, _ = support.api_fixture()
    env.update(GITHUB_RUN_ID=str(run), RUNNER_NAME="runner-" + str(number))
    row = jobs["jobs"][0]
    row.update(id=number, name=name, run_id=run, run_attempt=int(env["GITHUB_RUN_ATTEMPT"]),
        runner_name=env["RUNNER_NAME"],
        run_url="https://api.github.com/repos/" + env["GITHUB_REPOSITORY"] + "/actions/runs/" + str(run))
    raw = identity.encoded(jobs)
    value = {"schema": "hepta.runtime.actual-continuation-job.v1",
        "identity": identity.verify_current_api(jobs, env, env["GITHUB_SHA"], name),
        "complete_jobs_api": identity.pin(raw), "request_seconds": .001,
        "request_budget_seconds": 15, "execution_qualified": False}
    return value, raw, env


def aggregate_fixture():
    current, current_raw, env = capsule("Fresh current installed consumers with explicit continuation", 904)
    aggregate, aggregate_api, _ = capsule(target.AGGREGATE_NAME, 903)
    batch_job, batch_api, _ = capsule("Complete original batch group with explicit continuation", 901)
    bytes_job, bytes_api, _ = capsule("Complete original bytes group with explicit continuation", 902)
    jobs = identity.unique(current_raw)
    for raw in (aggregate_api, batch_api, bytes_api):
        row = identity.unique(raw)["jobs"][0]
        row.update(status="completed", conclusion="success", completed_at="2026-12-04T11:10:00Z")
        jobs["jobs"].append(row)
    jobs["total_count"] = len(jobs["jobs"])
    current_raw = identity.encoded(jobs)
    current["complete_jobs_api"] = identity.pin(current_raw)
    groups = ("batch", "bytes", "state", "services", "json", "config", "system", "storage")
    pins = {name: identity.pin(("actual-" + name).encode()) for name in groups}
    recipes = ["recipe-" + str(index) for index in range(81)]
    report = {"status": "PASS", "phase": "complete", "rust_comparison_status": "PASS",
        "original_rust_comparisons": {name: {"original": "complete"} for name in recipes},
        "original_qualification_pipeline": {"schema": "hepta.runtime.original-pipeline.v1",
            "invocation": target.EXPECTED["invocation"], "native_sha256": target.EXPECTED["native_sha256"],
            "shards": {name: pin["sha256"] for name, pin in pins.items()}, "recipes": recipes}}
    report_raw = identity.encoded(report)
    implementations = {name: identity.pin(("full-source-" + name).encode()) for name in target.AGGREGATE_IMPLEMENTATIONS}
    origin = {"native_files": {"original-native.json": identity.pin(b"original-native-complete")},
              "unit_scope": "no native execution"}
    profiles = {name: identity.pin(("complete-" + name + "-profile").encode()) for name in ("batch", "bytes")}
    shards = {name: {"seal": pins[name], "report": identity.pin(("complete-report-" + name).encode())}
              for name in groups}
    for name, job, api in (("batch", batch_job, batch_api), ("bytes", bytes_job, bytes_api)):
        shards[name]["context"] = {
            "schema": "hepta.runtime.original-continuation-context.v1", "group": name,
            "origin": origin, "native_invocation": target.EXPECTED["invocation"],
            "implementation": implementations, "native_files": origin["native_files"],
            "original_report": shards[name]["report"], "recipe_budget_seconds": 180,
            "original_values_modified": False, "native_gate_reexecuted": False,
            "old_failure_relabelled": False, "current_job": job, "current_jobs_api": api.decode(),
            "profile_receipt": profiles[name]}
    value = {"schema": "hepta.runtime.original-continuation-aggregate.v1",
        "current_job": aggregate, "current_jobs_api": aggregate_api.decode(),
        "original_shards": shards, "batch_profile": profiles["batch"], "public_profile": profiles["bytes"],
        "current_public_readback": {"unit_scope": "bound by original aggregate"},
        "implementation": implementations, "native_invocation": target.EXPECTED["invocation"],
        "original_report": identity.pin(report_raw), "native_gate_reexecuted": False,
        "installed_qualification_claimed": False}
    args = (report_raw, current, current_raw, implementations, origin)
    return value, args, env


class CompletionControls(unittest.TestCase):
    def test_complete_actual_predecessors_and_two_invocations(self):
        value, args, _ = aggregate_fixture()
        before = dict(os.environ)
        self.assertEqual(target.completed_aggregate(identity.encoded(value), *args)[0], value)
        self.assertNotEqual(value["native_invocation"], value["current_job"]["identity"]["invocation"])
        self.assertEqual(dict(os.environ), before)

    def test_all_original_groups_recipes_and_report_bytes_required(self):
        value, args, _ = aggregate_fixture()
        for mutate in (
            lambda v: v["original_shards"].pop("state"),
            lambda v: v["original_report"].update(sha256="0" * 64),
            lambda v: v["original_shards"]["config"]["seal"].update(sha256="0" * 64)):
            changed = copy.deepcopy(value); mutate(changed)
            with self.assertRaises(ValueError):
                target.completed_aggregate(identity.encoded(changed), *args)
        for field, replacement in (("status", "RUNNING"), ("rust_comparison_status", "PENDING"),
                                   ("original_rust_comparisons", {})):
            report = identity.unique(args[0]); report[field] = replacement
            raw = identity.encoded(report); changed = dict(value, original_report=identity.pin(raw))
            with self.assertRaises(ValueError):
                target.completed_aggregate(identity.encoded(changed), raw, *args[1:])

    def test_any_unproven_scope_or_implementation_refuses(self):
        value, args, _ = aggregate_fixture()
        for key, replacement in (("native_gate_reexecuted", True), ("installed_qualification_claimed", True),
                                  ("implementation", {}), ("native_invocation", "991001-1")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                target.completed_aggregate(identity.encoded(dict(value, **{key: replacement})), *args)
        with self.assertRaises(ValueError):
            target.completed_aggregate(identity.encoded(dict(value, unknown=True)), *args)

    def test_current_job_capsule_all_fields_are_bound(self):
        value, args, _ = aggregate_fixture()
        for key, replacement in (("request_budget_seconds", 16), ("request_seconds", 15),
                                  ("execution_qualified", True), ("complete_jobs_api", {})):
            changed = copy.deepcopy(value);changed["current_job"][key] = replacement
            with self.subTest(key=key), self.assertRaises(ValueError):
                target.completed_aggregate(identity.encoded(changed), *args)

    def test_each_predecessor_must_have_actual_terminal_success(self):
        value, args, _ = aggregate_fixture()
        for job in (901, 902, 903):
            for key, replacement in (("conclusion", "failure"), ("status", "in_progress"),
                ("head_sha", "0" * 40), ("run_id", 1), ("run_attempt", 2),
                ("runner_name", "another"), ("started_at", "2026-12-04T00:00:00Z"),
                ("completed_at", None)):
                jobs = identity.unique(args[2])
                row = next(row for row in jobs["jobs"] if row["id"] == job); row[key] = replacement
                with self.subTest(job=job, key=key), self.assertRaises(ValueError):
                    target.completed_aggregate(identity.encoded(value), args[0], args[1],
                                               identity.encoded(jobs), *args[3:])

    def test_missing_or_duplicate_actual_predecessor_refuses(self):
        value, args, _ = aggregate_fixture()
        for duplicate in (False, True):
            jobs = identity.unique(args[2])
            row = next(row for row in jobs["jobs"] if row["id"] == 901)
            if duplicate: jobs["jobs"].append(row)
            else: jobs["jobs"].remove(row)
            jobs["total_count"] = len(jobs["jobs"])
            with self.assertRaises(ValueError):
                target.completed_aggregate(identity.encoded(value), args[0], args[1],
                                           identity.encoded(jobs), *args[3:])

    def test_each_profile_context_and_full_profile_pin_required(self):
        value, args, _ = aggregate_fixture()
        for group in ("batch", "bytes"):
            for key, replacement in (("origin", {}), ("implementation", {}), ("recipe_budget_seconds", 181),
                ("native_files", {}), ("original_report", {}), ("profile_receipt", {}),
                ("original_values_modified", True), ("old_failure_relabelled", True)):
                changed = copy.deepcopy(value);changed["original_shards"][group]["context"][key] = replacement
                with self.subTest(group=group, key=key), self.assertRaises(ValueError):
                    target.completed_aggregate(identity.encoded(changed), *args)

    def test_mutated_raw_api_or_different_current_run_refuses(self):
        value, args, _ = aggregate_fixture()
        changed = copy.deepcopy(value);changed["current_jobs_api"] += " "
        with self.assertRaises(ValueError):
            target.completed_aggregate(identity.encoded(changed), *args)
        current = copy.deepcopy(args[1]);current["identity"]["run"] += 1
        with self.assertRaises(ValueError):
            target.completed_aggregate(identity.encoded(value), args[0], current, *args[2:])


class SourceBindingControls(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(prefix="hia-installed-continuation-controls-")
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name).resolve()
        self.source = self.root / "source"
        (self.source / ".github/scripts").mkdir(parents=True)
        (self.source / target.ENTRY).write_bytes(ENTRY_RAW)
        (self.source / target.CI).write_bytes(CI_RAW)
        self.entry = target.load_original(self.source)
        self.original = self.entry.original_outputs
        self.value, self.api, self.environment = capsule("installed-unit-job", 999)
        self.output = self.root / "output"; self.output.mkdir()
        self.args = types.SimpleNamespace(runtime_source=self.source, control_source=self.source,
            expected_runtime_source="6f91f697f1025281f428267b1a871d46bc71fdec", output=self.output,
            **target.EXPECTED)

    def binding(self):
        return target.Binding(self.entry, self.source, proof_root=self.root, native_root=self.root,
            aggregate_root=self.root, aggregate_sha256="1" * 64, report_sha256="2" * 64,
            job_name="installed-unit-job", observed_checkout=self.environment["GITHUB_SHA"],
            token="unit-token-never-used", private=self.root / "private",
            deadline=time.monotonic_ns() + 60_000_000_000)

    def test_original_same_run_function_still_refuses_old_producer(self):
        with mock.patch.dict(os.environ, self.environment, clear=True), self.assertRaisesRegex(ValueError, "actual workflow"):
            self.original(self.args)
        self.assertIs(self.entry.original_outputs, self.original)

    def test_exact_two_changes_inverse_and_every_other_original_function(self):
        revised = target.transform(ENTRY_RAW)
        reverse = revised.decode().replace(target.AFTER_TRANSPORT, target.BEFORE_TRANSPORT)
        reverse = reverse.replace(target.AFTER_GUARD, target.BEFORE_GUARD)
        self.assertEqual(reverse.encode(), ENTRY_RAW)
        def methods(raw):
            text=raw.decode()
            return {n.name: ast.get_source_segment(text,n) for n in ast.parse(raw).body
                    if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        old,new=methods(ENTRY_RAW),methods(revised)
        self.assertEqual(set(old), set(new))
        self.assertEqual({k:v for k,v in old.items() if k!="original_outputs"},
                         {k:v for k,v in new.items() if k!="original_outputs"})
        self.assertEqual(self.entry.OBSERVATION_SECONDS, 330*60)

    def test_explicit_success_keeps_real_environment_and_all_original_outputs(self):
        binding=self.binding()
        fixture_inputs={"unit_fixture":True,"native_executed":False}
        before=dict(os.environ)
        with mock.patch.object(identity,"capture_current",return_value=(self.value,self.api)), \
             mock.patch.object(binding,"inputs",return_value=fixture_inputs) as reader:
            with binding:
                result=self.entry.original_outputs(self.args)
                binding.verify(successful=True)
                self.assertEqual(result["invocation"], target.EXPECTED["invocation"])
                self.assertEqual({k:result[k] for k in target.EXPECTED},target.EXPECTED)
                self.assertEqual(result["transport"],"explicit sealed producer and completed current original aggregate")
                self.assertFalse(result["independent_archive_read_by_this_wrapper"])
                self.assertEqual(reader.call_count,2)
        self.assertEqual(dict(os.environ),before)
        self.assertIs(self.entry.original_outputs,self.original)
        self.assertNotIn("_explicit_original_continuation",vars(self.entry))
        self.assertEqual((self.output/target.RECEIPT).stat().st_mode & 0o777,0o400)
        self.assertEqual((self.source/target.ENTRY).read_bytes(),ENTRY_RAW)

    def test_each_original_output_argument_stays_exact(self):
        binding=self.binding()
        with binding:
            for key in target.EXPECTED:
                values=dict(target.EXPECTED);values[key]="0"
                with self.subTest(key=key), self.assertRaises(ValueError):
                    binding.admit(self.args,values)

    def test_partial_or_repeat_admission_cannot_be_success(self):
        binding=self.binding()
        with binding:
            with self.assertRaisesRegex(ValueError,"skipped"):
                binding.verify(successful=True)
        self.assertIs(self.entry.original_outputs,self.original)

    def test_private_source_is_complete_and_execution_positions_match(self):
        binding=self.binding()
        self.assertEqual(binding.selected_path.read_bytes(),target.transform(ENTRY_RAW))
        self.assertEqual(binding.selected.__code__.co_filename,str(binding.selected_path))
        with binding:
            binding.selected.__code__=binding.selected.__code__.replace(co_firstlineno=1)
            with self.assertRaisesRegex(ValueError,"actual code"):
                binding.verify(successful=False)
            binding.selected.__code__=target.function_code(binding.selected_raw,str(binding.selected_path),"original_outputs")

    def test_original_code_filename_substitution_refuses(self):
        self.entry.original_outputs.__code__=self.original.__code__.replace(co_filename="unknown.py")
        with self.assertRaisesRegex(ValueError,"actual code"):
            self.binding()

    def test_original_source_or_ci_whole_bytes_refuse(self):
        for name in (target.ENTRY,target.CI):
            path=self.source/name;before=path.read_bytes();path.write_bytes(before+b"\n")
            try:
                with self.subTest(name=name),self.assertRaises(ValueError):
                    target.load_original(self.source)
            finally:path.write_bytes(before)

    def test_preexisting_private_path_and_receipt_refuse(self):
        (self.root/"private").mkdir()
        with self.assertRaises(FileExistsError):
            self.binding()
        path=self.output/target.RECEIPT
        target.create_file(path,b"first")
        with self.assertRaises(FileExistsError):
            target.create_file(path,b"replacement")
        self.assertEqual(path.read_bytes(),b"first")

    def test_unchanged_owner_deadline_cannot_restart(self):
        binding=self.binding();binding.deadline=time.monotonic_ns()-1
        with self.assertRaisesRegex(ValueError,"330-minute"):
            binding.tick()

    def test_original_function_alias_ownership_refuses(self):
        binding=self.binding()
        with binding:
            original=self.entry.read_pass;self.entry.read_pass=lambda *a:None
            try:
                with self.assertRaisesRegex(ValueError,"wrapper alias"):
                    binding.verify(successful=False)
            finally:self.entry.read_pass=original

    def test_first_business_error_survives_late_owner_error_and_hostile_add_note(self):
        class FirstError(RuntimeError):
            def add_note(self,note):
                raise AssertionError("overridden add_note must not run")
        first=FirstError("original first error")
        binding=self.binding()
        try:
            with binding:
                self.entry.original_outputs=lambda *a:None
                raise first
        except FirstError as error:
            self.assertIs(error,first)
            self.assertIn("ownership also refused",error.__notes__[0])
        else:self.fail("first error lost")
        self.assertIs(self.entry.original_outputs,self.original)
        self.assertNotIn("_explicit_original_continuation",vars(self.entry))

    def test_source_only_controls_do_not_call_original_main_or_native(self):
        binding=self.binding()
        self.assertIs(self.entry.main,binding.functions["main"])
        self.assertIn(b"return int(report[\"status\"] != \"PASS\")", ENTRY_RAW)
        self.assertEqual(target.JOB_SECONDS,360*60)
        self.assertEqual(target.OBSERVATION_SECONDS,330*60)


if __name__=="__main__":
    unittest.main(verbosity=2)
