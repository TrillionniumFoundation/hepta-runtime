# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit completed-original provenance for unchanged current installed consumers.

The original wrapper, current source admission, SSH owner and both consumer
commands remain unchanged. Only original_outputs receives a private, reversible
successor. It binds the actual current job separately from the older sealed
native producer and the completed same-run original aggregate. No environment
value or original source/report is rewritten, and no prior installed PASS is
inherited. The original 330-minute owner and 360-minute job ceilings remain.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import sys
import time
import types

sys.path.insert(0, str(Path(__file__).absolute().parent))
import batch_continuation_profile as batch
import continuation_identity as identity

PROFILE = "hepta.runtime.installed-original-continuation.v1"
ENTRY = ".github/scripts/hia_current_native_run.py"
ENTRY_PIN = {"bytes": 14591, "sha256": "7a773e694eb1d347a9093679025fea4c1657ce51e0d3f2011cb411381dd01d14",
             "git_blob": "e2dbbcd15717815c36e65306a7886346924187b3"}
CI = ".github/scripts/hia_current_native_ci.py"
CI_PIN = {"bytes": 23956, "sha256": "e6496ef38a273674b9ebd6d0296630949de50a031927bafceb59baada18140d8",
          "git_blob": "728062d6a0035f2e3e84d26121bf476c52266f19"}
OBSERVATION_SECONDS = 330 * 60
JOB_SECONDS = 360 * 60
AGGREGATE_NAME = "Complete original aggregate with explicit continuation profiles"
AGGREGATE_IMPLEMENTATIONS = ("hia_native_original_continuation.py", "batch_continuation_profile.py",
    "continuation_identity.py", "hia_native_view_public_pipeline_profile.py",
    "hia_native_observer_pipeline.py", "authority.json")
EXPECTED = {
    "invocation": "47239181793-1",
    "prepared_sha256": "2f0350629f5c91a614d5b2c96c3858503a790f386219c84d38c52a47c450b425",
    "prepared_source_sha256": "5845dbf1f45382cbb368bb3d7c112dbb692197ea07caa0316768b1198404d9df",
    "toolchain_sha256": "81cdf7a629ef29bfa6e3f2510a82c052d82be386ef4042a1362feb0fa8beec58",
    "native_sha256": "8874e133ecdfaa1fa6a49d6c64a0c8f21dc2cf37aba52df1261d039a5cbfb0c0",
}
RECEIPT = "original-continuation-installed.json"
BEFORE_GUARD = '''    ci.require(result["invocation"] == os.environ["GITHUB_RUN_ID"] + "-" + os.environ["GITHUB_RUN_ATTEMPT"],
               "original Runtime outputs are not from this actual workflow invocation")
'''
AFTER_GUARD = '''    _explicit_original_continuation(args, result)
'''
BEFORE_TRANSPORT = '"transport": "same-run successful reusable workflow outputs"'
AFTER_TRANSPORT = '"transport": "explicit sealed producer and completed current original aggregate"'


def require(value, message):
    identity.require(value, "installed: " + message)


def same(actual, expected, message):
    identity.exact(actual, expected, "installed: " + message)


def transform(raw):
    value = raw.decode("utf-8")
    for before, after in ((BEFORE_GUARD, AFTER_GUARD), (BEFORE_TRANSPORT, AFTER_TRANSPORT)):
        same(value.count(before), 1, "one exact original_outputs transform")
        value = value.replace(before, after)
    changed = value.encode("utf-8")
    inverse = value
    for before, after in reversed(((BEFORE_GUARD, AFTER_GUARD), (BEFORE_TRANSPORT, AFTER_TRANSPORT))):
        same(inverse.count(after), 1, "one exact original_outputs inverse")
        inverse = inverse.replace(after, before)
    same(inverse.encode("utf-8"), raw, "whole original wrapper inverse")
    return changed


def function_code(raw, filename, name):
    code = compile(raw, filename, "exec", dont_inherit=True)
    matches = [item for item in code.co_consts if type(item) is types.CodeType and item.co_name == name]
    same(len(matches), 1, "one original function " + name)
    return matches[0]


def create_file(path, raw):
    with batch.held_directory(path.parent) as parent:
        batch.write_member(parent, path.name, raw)
        os.fsync(parent)
    same(identity.held_read(path), raw, "complete independent write/readback")


def current_capsule(value, api_raw):
    same(set(value), {"schema", "identity", "complete_jobs_api", "request_seconds",
                     "request_budget_seconds", "execution_qualified"}, "complete current capsule")
    same(value["schema"], "hepta.runtime.actual-continuation-job.v1", "current schema")
    same(value["complete_jobs_api"], identity.pin(api_raw), "current full API pin")
    same(value["request_budget_seconds"], 15, "current request budget")
    same(value["execution_qualified"], False, "API cannot qualify execution")
    require(type(value["request_seconds"]) in (int, float)
            and 0 <= value["request_seconds"] < 15, "current request completion")
    observed = value["identity"]
    environment = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": observed["repository"],
        "GITHUB_RUN_ID": str(observed["run"]), "GITHUB_RUN_ATTEMPT": str(observed["attempt"]),
        "GITHUB_SHA": observed["head"], "RUNNER_NAME": observed["runner_name"]}
    same(identity.verify_current_api(identity.unique(api_raw), environment,
         observed["head"], observed["job_name"]), observed, "whole immutable current job capsule")
    return observed


def completed_job(observed, current, jobs):
    actual = current["identity"]
    for key in ("repository", "run", "attempt", "head"):
        same(observed[key], actual[key], "same current predecessor " + key)
    same(jobs["total_count"], len(jobs["jobs"]), "complete current attempt job set")
    matches = [row for row in jobs["jobs"] if row.get("id") == observed["job"]]
    same(len(matches), 1, "one actual predecessor completion")
    row = matches[0]
    for key, expected in {
        "name": observed["job_name"], "run_id": actual["run"], "run_attempt": actual["attempt"],
        "head_sha": actual["head"], "status": "completed", "conclusion": "success",
        "runner_id": observed["runner_id"], "runner_name": observed["runner_name"],
        "started_at": observed["started_at"],
    }.items():
        same(row.get(key), expected, "actual completed predecessor " + key)
    require(type(row.get("completed_at")) is str and bool(row["completed_at"]),
            "actual predecessor terminal timestamp")
    return row


def completed_aggregate(receipt_raw, report_raw, current, current_api, implementations, origin):
    """Require the actual same-run aggregate job and its complete admitted result."""
    value = identity.unique(receipt_raw)
    expected_keys = {"schema", "current_job", "current_jobs_api", "original_shards",
        "batch_profile", "public_profile", "current_public_readback", "implementation",
        "native_invocation", "original_report", "native_gate_reexecuted",
        "installed_qualification_claimed"}
    same(set(value), expected_keys, "complete aggregate receipt fields")
    same(value["schema"], "hepta.runtime.original-continuation-aggregate.v1", "aggregate schema")
    same(value["native_invocation"], EXPECTED["invocation"], "aggregate native producer")
    same(value["native_gate_reexecuted"], False, "aggregate native scope")
    same(value["installed_qualification_claimed"], False, "aggregate is not installed qualification")
    same(value["implementation"], implementations, "actual aggregate whole implementation closure")
    same(value["original_report"], identity.pin(report_raw), "complete actual original aggregate report")
    report = identity.unique(report_raw)
    for key, expected in (("status", "PASS"), ("phase", "complete"), ("rust_comparison_status", "PASS")):
        same(report.get(key), expected, "actual original aggregate " + key)
    provenance = report["original_qualification_pipeline"]
    same(provenance["schema"], "hepta.runtime.original-pipeline.v1", "original aggregate schema")
    same(provenance["invocation"], EXPECTED["invocation"], "original native invocation remains old")
    same(provenance["native_sha256"], EXPECTED["native_sha256"], "original complete native seal")
    groups = {"batch", "bytes", "state", "services", "json", "config", "system", "storage"}
    same(set(value["original_shards"]), groups, "all eight complete original shards")
    same(set(provenance["shards"]), groups, "all eight original expected shard pins")
    same(len(provenance["recipes"]), 81, "all original recipes")
    same(set(provenance["recipes"]), set(report["original_rust_comparisons"]),
         "complete original comparison domain")
    for group in groups:
        same(value["original_shards"][group]["seal"]["sha256"], provenance["shards"][group],
             "original aggregate shard " + group)
    observed = current_capsule(value["current_job"], value["current_jobs_api"].encode())
    same(observed["job_name"], AGGREGATE_NAME, "exact original aggregate job name")
    jobs = identity.unique(current_api)
    row = completed_job(observed, current, jobs)
    require(observed["invocation"] != EXPECTED["invocation"], "distinct native and continuation invocations")
    for group in ("batch", "bytes"):
        record = value["original_shards"][group]
        context = record["context"]
        for key, expected in {"schema": "hepta.runtime.original-continuation-context.v1",
            "group": group, "origin": origin, "native_invocation": EXPECTED["invocation"],
            "implementation": implementations, "native_files": origin["native_files"],
            "original_report": record["report"], "recipe_budget_seconds": 180,
            "original_values_modified": False, "native_gate_reexecuted": False,
            "old_failure_relabelled": False}.items():
            same(context[key], expected, "actual completed " + group + " context " + key)
        predecessor = current_capsule(context["current_job"], context["current_jobs_api"].encode())
        same(predecessor["job_name"], "Complete original " + group + " group with explicit continuation",
             "exact original " + group + " job name")
        completed_job(predecessor, current, jobs)
        same(context["profile_receipt"], value["batch_profile" if group == "batch" else "public_profile"],
             "actual complete transported " + group + " profile receipt")
    return value, row


class Binding:
    def __init__(self, entry, runtime_source, *, proof_root, native_root, aggregate_root,
                 aggregate_sha256, report_sha256, job_name, observed_checkout, token,
                 private, deadline):
        self.entry, self.runtime_source = entry, Path(runtime_source)
        self.entry_path, self.ci_path = self.runtime_source / ENTRY, self.runtime_source / CI
        self.entry_raw = identity.held_read(self.entry_path, ENTRY_PIN)
        self.ci_raw = identity.held_read(self.ci_path, CI_PIN)
        require(entry.__file__ == str(self.entry_path) and entry.ci.__file__ == str(self.ci_path),
                "actual original wrapper and admission paths")
        same(entry.OBSERVATION_SECONDS, OBSERVATION_SECONDS, "original 330-minute owner")
        self.functions = {}
        for name, value in vars(entry).items():
            if type(value) is types.FunctionType and value.__globals__ is vars(entry):
                wanted = function_code(self.entry_raw, entry.__file__, name)
                same(batch.code_identity(value.__code__), batch.code_identity(wanted),
                     "whole original wrapper actual code " + name)
                self.functions[name] = value
        require("original_outputs" in self.functions and "main" in self.functions,
                "whole original wrapper function set")
        self.authority, self.authority_pin = identity.load_authority(
            Path(__file__).absolute().with_name("authority.json"))
        self.proof_root, self.native_root, self.aggregate_root = map(Path,
            (proof_root, native_root, aggregate_root))
        require(all(path.is_absolute() for path in (self.proof_root, self.native_root, self.aggregate_root)),
                "complete absolute input domains")
        for digest in (aggregate_sha256, report_sha256):
            require(type(digest) is str and len(digest) == 64
                    and all(ch in "0123456789abcdef" for ch in digest), "actual aggregate full pin required")
        self.aggregate_sha256, self.report_sha256 = aggregate_sha256, report_sha256
        self.job_name, self.observed_checkout, self.token = job_name, observed_checkout, token
        self.private, self.deadline = Path(private), deadline
        self.current = self.current_api = self.receipt = self.output = None
        self.called = False
        self.implementation = {name: identity.pin(identity.held_read(
            Path(__file__).absolute().with_name(name))) for name in
            ("hia_native_installed_continuation.py", "continuation_identity.py",
             "batch_continuation_profile.py", "authority.json")}
        self.aggregate_implementations = {name: identity.pin(identity.held_read(
            Path(__file__).absolute().with_name(name))) for name in AGGREGATE_IMPLEMENTATIONS}
        self.selected_raw = transform(self.entry_raw)
        with batch.held_directory(self.private.parent) as parent:
            os.mkdir(self.private.name, 0o700, dir_fd=parent)
        self.selected_path = self.private / "selected-current-native-run.py"
        create_file(self.selected_path, self.selected_raw)
        self.selected = types.FunctionType(function_code(self.selected_raw,
            str(self.selected_path), "original_outputs"), vars(entry), "original_outputs")
        self.selected.__defaults__ = self.functions["original_outputs"].__defaults__
        self.selected.__kwdefaults__ = self.functions["original_outputs"].__kwdefaults__
        self.selected.__annotations__ = dict(self.functions["original_outputs"].__annotations__)
        self.guard = self.admit
        self.entered = False

    def tick(self):
        require(time.monotonic_ns() < self.deadline,
                "same original 330-minute observation includes continuation verification")

    def inputs(self):
        self.tick()
        same(identity.held_read(self.entry_path, ENTRY_PIN), self.entry_raw, "original wrapper changed")
        same(identity.held_read(self.ci_path, CI_PIN), self.ci_raw, "original source admission changed")
        same(identity.held_read(self.selected_path), self.selected_raw, "actual selected source changed")
        for name, expected in self.implementation.items():
            identity.held_read(Path(__file__).absolute().with_name(name), expected)
        for name, expected in self.aggregate_implementations.items():
            identity.held_read(Path(__file__).absolute().with_name(name), expected)
        proof = {name: identity.held_read(self.proof_root / name, expected)
                 for name, expected in self.authority["proof_files"].items()}
        origin = identity.verify_origin(self.authority, proof)
        native = {name: identity.held_read(self.native_root / name, expected)
                  for name, expected in self.authority["native_files"].items()}
        mapping = identity.unique(proof["transport-map.json"])
        binding = mapping["binding"]
        for key, expected in {
            "runtime_source": self.authority["runtime"], "invocation": EXPECTED["invocation"],
            "prepared_sha256": EXPECTED["prepared_sha256"], "native_sha256": EXPECTED["native_sha256"],
        }.items():
            same(binding[key], expected, "complete original transport " + key)
        report = identity.unique(native["original-native-report.json"])
        same(report["qualification_pipeline"]["invocation"], EXPECTED["invocation"], "sealed producer invocation")
        same(report["status"], "NATIVE_COMPONENTS_PASS", "sealed original native scope")
        aggregate_raw = identity.held_read(self.aggregate_root / "aggregate-reader.json")
        report_raw = identity.held_read(self.aggregate_root / "result.json")
        same(hashlib.sha256(aggregate_raw).hexdigest(), self.aggregate_sha256, "actual aggregate whole receipt")
        same(hashlib.sha256(report_raw).hexdigest(), self.report_sha256, "actual aggregate whole report")
        complete, completed = completed_aggregate(aggregate_raw, report_raw, self.current, self.current_api,
                                                 self.aggregate_implementations, origin)
        self.tick()
        return {"origin": origin, "native_files": {k: identity.pin(v) for k, v in native.items()},
                "aggregate_receipt": identity.pin(aggregate_raw), "aggregate_report": identity.pin(report_raw),
                "actual_aggregate_job": completed, "aggregate_current_job": complete["current_job"]}

    def admit(self, args, values):
        require(self.entered and not self.called, "one actual original_outputs admission required")
        same(values, EXPECTED, "all unchanged original producer output arguments")
        same(str(args.runtime_source), str(self.runtime_source), "actual Runtime source root")
        same(args.expected_runtime_source, self.authority["runtime"], "actual Runtime source identity")
        self.tick()
        self.current, self.current_api = identity.capture_current(dict(os.environ), self.observed_checkout,
                                                                 self.job_name, self.token)
        current_capsule(self.current, self.current_api)
        require(self.current["identity"]["invocation"] != EXPECTED["invocation"],
                "actual current execution cannot masquerade as the native producer")
        observed = self.inputs()
        self.output = Path(args.output)
        self.receipt = {"schema": PROFILE, "current_job": self.current,
            "current_jobs_api": self.current_api.decode(), "producer_outputs": values,
            "source_runtime": self.authority["runtime"], "historical_compiler": self.authority["compiler"],
            "original_wrapper": ENTRY_PIN, "original_admission": CI_PIN,
            "selected_original_outputs_source": identity.pin(self.selected_raw),
            "selected_function": batch.code_identity(self.selected.__code__),
            "implementation": self.implementation, "aggregate_implementation": self.aggregate_implementations,
            "inputs": observed,
            "same_run_original_consumer_claimed_pass": False, "current_environment_rewritten": False,
            "old_native_or_original_results_relabelled": False, "installed_qualification_inherited": False,
            "observation_seconds": OBSERVATION_SECONDS, "job_seconds": JOB_SECONDS}
        create_file(self.output / RECEIPT, identity.encoded(self.receipt))
        self.called = True
        self.tick()

    def __enter__(self):
        require("_explicit_original_continuation" not in vars(self.entry),
                "unknown existing installed continuation binding")
        require(self.entry.original_outputs is self.functions["original_outputs"],
                "original_outputs alias ownership changed before binding")
        self.entry._explicit_original_continuation = self.guard
        self.entry.original_outputs = self.selected
        self.entered = True
        return self

    def verify(self, *, successful):
        self.tick()
        require(self.entry.original_outputs is self.selected
                and self.entry._explicit_original_continuation is self.guard,
                "selected original_outputs alias ownership changed")
        for name, function in self.functions.items():
            if name != "original_outputs":
                require(getattr(self.entry, name) is function, "unchanged original wrapper alias " + name)
                same(batch.code_identity(function.__code__),
                     batch.code_identity(function_code(self.entry_raw, self.entry.__file__, name)),
                     "unchanged original wrapper code " + name)
        same(batch.code_identity(self.selected.__code__), batch.code_identity(function_code(
            self.selected_raw, str(self.selected_path), "original_outputs")), "selected function actual code")
        if successful:
            require(self.called, "actual installed entry skipped explicit producer admission")
            same(identity.unique(identity.held_read(self.output / RECEIPT)), self.receipt,
                 "independent installed provenance receipt changed")
            same(self.inputs(), self.receipt["inputs"], "all physical source/proof/aggregate bytes rechecked")
        self.tick()

    def __exit__(self, kind, error, trace):
        failure = None
        try:
            self.verify(successful=False)
        except BaseException as caught:
            failure = caught
        finally:
            self.entry.original_outputs = self.functions["original_outputs"]
            vars(self.entry).pop("_explicit_original_continuation", None)
            self.entered = False
        if failure is not None:
            if error is None:
                raise failure
            BaseException.add_note(error, "installed continuation ownership also refused: "
                                   + type(failure).__name__ + ": " + str(failure))
        return False


def load_original(source):
    path = Path(source) / ENTRY
    raw = identity.held_read(path, ENTRY_PIN)
    identity.held_read(Path(source) / CI, CI_PIN)
    module = types.ModuleType("_actual_original_current_native_run")
    module.__file__ = str(path)
    exec(compile(raw, module.__file__, "exec", dont_inherit=True), vars(module))
    same(identity.held_read(path, ENTRY_PIN), raw, "original wrapper changed during import")
    return module


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=(PROFILE,), required=True)
    for name in ("runtime-source", "proof-root", "native-root", "aggregate-root", "private"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("aggregate-sha256", "report-sha256", "job-name", "observed-checkout"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "original Python -I -B profile required")
    arguments = args.arguments[1:] if args.arguments[:1] == ["--"] else args.arguments
    require(bool(arguments) and arguments[0] == str(args.runtime_source / ENTRY),
            "actual unchanged original wrapper entry required")
    started = time.monotonic_ns()
    deadline = started + OBSERVATION_SECONDS * 1_000_000_000
    entry = load_original(args.runtime_source)
    previous = sys.argv[:]
    try:
        with Binding(entry, args.runtime_source, proof_root=args.proof_root, native_root=args.native_root,
             aggregate_root=args.aggregate_root, aggregate_sha256=args.aggregate_sha256,
             report_sha256=args.report_sha256, job_name=args.job_name,
             observed_checkout=args.observed_checkout, token=os.environ.get("CONTINUATION_ACTIONS_TOKEN", ""),
             private=args.private, deadline=deadline) as binding:
            sys.argv = arguments
            result = entry.main(arguments[1:])
            require(type(result) is int, "actual original wrapper exit status")
            binding.verify(successful=result == 0)
            return result
    finally:
        sys.argv = previous


if __name__ == "__main__":
    raise SystemExit(main())
