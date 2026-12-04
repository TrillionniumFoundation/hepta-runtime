# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit batch/public-view continuation around unchanged original entries.

The original native admission runs before any new output file is created.
The original shard export inventories every independent profile artifact.
Collection first admits all original shard bytes, then reopens both profiles
from their actual transported receipts before the unchanged semantic reader.
No old invocation, native report, seal, current environment or result is edited.
"""
from __future__ import annotations

from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import sys
import types

import batch_continuation_profile as batch
import continuation_identity as identity
import hia_native_view_public_pipeline_profile as public_view

PROFILE = "hepta.runtime.original-continuation.v1"
DIRECTORY = "original-continuation"
BATCH_RECEIPT = DIRECTORY + "/batch-profile.json"
BATCH_CONTEXT = DIRECTORY + "/batch-context.json"
BYTES_CONTEXT = DIRECTORY + "/bytes-context.json"
AGGREGATE_RECEIPT = DIRECTORY + "/aggregate-reader.json"
CONTEXTS = {"batch": BATCH_CONTEXT, "bytes": BYTES_CONTEXT}
RECEIPTS = {"batch": BATCH_RECEIPT, "bytes": public_view.RECEIPT}
ENTRY_PATH = "scripts/hia_native_rust_pipeline.py"
ENTRY_PIN = {'bytes': 51789, 'sha256': 'fd8077ee6406caaea16ee5be5b8275c54390500239db388d0b41b3bdb5635dbd', 'git_blob': '2e719ae0470debd3d147e9dc86d70f8db5b4b046'}
COMPARISON_PATH = "scripts/compare_hia_runtime_rust.py"
COMPARISON_PIN = {"bytes": 199224, "git_blob": "ece45fb8dc961397c394270e1f3328618e51f328"}
IMPLEMENTATIONS = ("hia_native_original_continuation.py", "batch_continuation_profile.py",
                   "continuation_identity.py", "hia_native_view_public_pipeline_profile.py",
                   "hia_native_observer_pipeline.py", "authority.json")
CONTEXT_SCHEMA = "hepta.runtime.original-continuation-context.v1"


def require(value, message):
    identity.require(value, message)


def same(actual, expected, message):
    identity.exact(actual, expected, message)


def one(arguments, flag):
    same(arguments.count(flag), 1, "one original argument required: " + flag)
    index = arguments.index(flag)
    require(index + 1 < len(arguments), "original argument lacks value: " + flag)
    return arguments[index + 1]


def function_from(raw, filename, name):
    code = compile(raw, filename, "exec", dont_inherit=True)
    found = [value for value in code.co_consts
             if type(value) is types.CodeType and value.co_name == name]
    same(len(found), 1, "one original function required: " + name)
    return found[0]


def original_function(module, raw, name):
    function = getattr(module, name, None)
    wanted = function_from(raw, module.__file__, name)
    require(type(function) is types.FunctionType and function.__closure__ is None
            and function.__globals__ is module.__dict__
            and batch.code_identity(function.__code__) == batch.code_identity(wanted),
            "actual original function differs: " + name)
    return function


def verify_module(module, path, expected):
    require(type(module) is types.ModuleType and Path(module.__file__) == path,
            "actual original module source differs")
    raw = identity.held_read(path)
    actual = identity.pin(raw)
    same({name: actual[name] for name in expected}, expected, "actual original module whole pin")
    return raw


def write_receipt(output, relative, raw):
    """Create-only independent receipt, held parents and no path chmod."""
    path = Path(relative)
    require(path.parent == Path(DIRECTORY) and path.name
            in {Path(name).name for name in (*CONTEXTS.values(), *RECEIPTS.values(), AGGREGATE_RECEIPT)},
            "unknown independent receipt")
    with batch.held_directory(output) as parent:
        try:
            os.mkdir(DIRECTORY, 0o700, dir_fd=parent)
        except FileExistsError:
            pass
    with batch.held_directory(Path(output) / DIRECTORY) as descriptor:
        allowed = {Path(name).name for name in (*CONTEXTS.values(), *RECEIPTS.values(), AGGREGATE_RECEIPT)}
        require(set(os.listdir(descriptor)) <= allowed, "unknown original continuation receipt member")
        batch.write_member(descriptor, path.name, raw)
        os.fsync(descriptor)


def verify_context(raw, *, group, source, output, authority, origin, implementations, report):
    value = identity.unique(raw)
    same(set(value), {"schema", "group", "source", "output", "origin", "native_invocation",
         "implementation", "current_job", "current_jobs_api", "profile_receipt", "native_files",
         "original_report", "original_entry", "original_comparison", "recipe_budget_seconds",
         "original_values_modified", "native_gate_reexecuted", "old_failure_relabelled"},
         "complete continuation context fields")
    for key, expected in {
        "schema": CONTEXT_SCHEMA, "group": group, "source": str(source), "output": str(output),
        "origin": origin, "native_invocation": authority["native_invocation"],
        "implementation": implementations, "native_files": authority["native_files"],
        "original_entry": ENTRY_PIN, "original_comparison": COMPARISON_PIN,
        "recipe_budget_seconds": 180, "original_values_modified": False,
        "native_gate_reexecuted": False, "old_failure_relabelled": False,
    }.items():
        same(value[key], expected, "retained context " + key)
    current = value["current_job"]
    raw_api = value["current_jobs_api"].encode("utf-8")
    same(current["complete_jobs_api"], identity.pin(raw_api), "retained complete current API")
    same(current["schema"], "hepta.runtime.actual-continuation-job.v1", "actual current job schema")
    same(current["execution_qualified"], False, "current API is not a gate result")
    same(current["request_budget_seconds"], 15, "original bounded identity request")
    require(type(current["request_seconds"]) in (int, float)
            and 0 <= current["request_seconds"] < 15, "actual bounded request duration")
    observed = current["identity"]
    environment = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": observed["repository"],
        "GITHUB_RUN_ID": str(observed["run"]), "GITHUB_RUN_ATTEMPT": str(observed["attempt"]),
        "GITHUB_SHA": observed["head"], "RUNNER_NAME": observed["runner_name"]}
    # This is validation of an immutable producer capsule, never an environment
    # assignment or authority to execute in the aggregate's different job.
    same(identity.verify_current_api(identity.unique(raw_api), environment,
         observed["head"], observed["job_name"]), observed, "complete retained current job identity")
    require(observed["invocation"] != authority["native_invocation"],
            "explicit producer and continuation identities must remain distinct")
    same(value["original_report"], identity.pin(report), "exact original completed shard report")
    return value


def verify_public_receipt(raw, selection, output, qualified):
    value = identity.unique(raw)
    expected = {
        "schema": public_view.PROFILE, "source_root": str(selection.source),
        "output_root": str(output),
        "observer_implementation": {"name": Path(public_view.__file__).name,
            **public_view.view.pin(identity.held_read(Path(public_view.__file__).absolute()))},
        "original_pipeline": {"path": public_view.PIPELINE, **selection.expected[public_view.PIPELINE]},
        "view_fixture_profile": public_view.view.PROFILE,
        "view_fixture_receipt": public_view.view.pin(public_view.view.encoded(selection.description)),
        "original_inventory_files": len(selection.expected),
        "original_inventory_sha256": hashlib.sha256(public_view.view.encoded(selection.expected)).hexdigest(),
        "original_pipeline_function_bodies_unchanged": True,
        "original_native_binding_regex_keyword_used": True,
        "old_qualification_consumer_claimed_pass": False,
        "native_report_rewritten": False, "native_seal_rewritten": False,
        "view_fixture_receipt_rewritten": False, "original_source_rewritten": False,
        "new_native_calls": 0, "new_rust_processes": 0, "whole_pipeline_qualified": False,
    }
    same(set(value), set(expected) | {"calls"}, "complete retained public profile fields")
    for key, wanted in expected.items():
        same(value[key], wanted, "retained public profile " + key)
    calls = value["calls"]
    require(type(calls) is list and bool(calls), "no actual retained public binding calls")
    fields = {"sequence", "case", "actual_command", "complete_qualified_value",
              "fixture_execution_profile", "precomputed_regex_compared",
              "original_native_binding_completed", "native_argument_supplied",
              "literal_argument_supplied", "completed_callback_supplied", "native_report_rewritten"}
    for index, row in enumerate(calls):
        same(set(row), fields, "retained public call fields")
        for key, wanted in {
            "sequence": index, "case": public_view.CASE,
            "actual_command": selection.command(public_view.CASE),
            "complete_qualified_value": public_view.view.pin(public_view.view.encoded(qualified)),
            "fixture_execution_profile": qualified["fixture_execution_profile"],
            "original_native_binding_completed": True, "native_report_rewritten": False,
        }.items():
            same(row[key], wanted, "retained complete public call " + key)
        for key in ("precomputed_regex_compared", "native_argument_supplied",
                    "literal_argument_supplied", "completed_callback_supplied"):
            require(type(row[key]) is bool, "retained actual argument flag")
    return value


class Binding:
    """One actual original shard or read-only original aggregate context."""
    def __init__(self, entry, source, output, view_selection, arguments, *,
                 proof_root, job_name, observed_checkout, token):
        self.entry, self.source, self.output = entry, Path(source), Path(output)
        self.view_selection, self.arguments = view_selection, list(arguments)
        require(self.arguments and self.arguments[0] in ("shard", "collect"),
                "only original shard/collect continuation is supported")
        self.action = self.arguments[0]
        self.group = one(self.arguments, "--group") if self.action == "shard" else None
        require(self.group in (None, "batch", "bytes"), "only the two explicitly revised original groups")
        self.entry_raw = verify_module(entry, self.source / ENTRY_PATH, ENTRY_PIN)
        self.comparison_raw = verify_module(entry.r, self.source / COMPARISON_PATH, COMPARISON_PIN)
        self.original = {name: original_function(entry, self.entry_raw, name)
                         for name in ("admit_native", "admit_shard", "export")}
        self.original_check = original_function(entry.r, self.comparison_raw, "check_input_pins")
        self.authority, self.authority_pin = identity.load_authority(
            Path(__file__).absolute().with_name("authority.json"))
        self.proof_root = Path(proof_root).absolute()
        self.proof_paths = {name: self.proof_root / name for name in self.authority["proof_files"]}
        self.proof = {name: identity.held_read(self.proof_paths[name], pin)
                      for name, pin in self.authority["proof_files"].items()}
        self.origin = identity.verify_origin(self.authority, self.proof)
        same(one(self.arguments, "--invocation"), self.authority["native_invocation"],
             "unchanged original native invocation")
        same(one(self.arguments, "--native-sha256"),
             self.authority["native_files"]["original-native.json"]["sha256"],
             "unchanged original native seal")
        same(one(self.arguments, "--output"), str(self.output), "same exact original output")
        self.current, self.current_api = identity.capture_current(
            dict(os.environ), observed_checkout, job_name, token)
        self.implementations = self.implementation()
        self.contexts = ExitStack()
        self.batch_selection, self.public_binding = None, None
        self.native_admitted = self.active = self.exported = self.complete = False
        self.admitted = {}
        self.receipt_pins = {}
        self.wrappers = {}

    def implementation(self):
        root = Path(__file__).absolute().parent
        return {name: identity.pin(identity.held_read(root / name)) for name in IMPLEMENTATIONS}

    def verify_implementation(self):
        same(self.implementation(), self.implementations, "actual continuation implementation changed")
        same(identity.held_read(self.source / ENTRY_PATH), self.entry_raw, "original entry changed")
        same(identity.held_read(self.source / COMPARISON_PATH), self.comparison_raw,
             "original comparison changed")
        for name, wrapper in self.wrappers.items():
            actual = getattr(self.entry.r, name) if name == "check_input_pins" else getattr(self.entry, name)
            require(actual is wrapper, "continuation alias ownership changed: " + name)

    def activate(self, report):
        require(self.native_admitted, "original complete native admission must precede selection")
        self.verify_implementation()
        if self.active:
            return
        if self.action == "collect":
            same(set(self.admitted), set(self.entry.groups()),
                 "all eight actual original shards must be admitted before profile reopening")
            selected = identity.held_read(self.output / batch.FOLDER / batch.SELECTION)
            self.batch_selection = batch.Selection.reopen(
                self.output / batch.FOLDER / batch.SELECTION,
                hashlib.sha256(selected).hexdigest(), execution=False)
            self.batch_selection.verify_saved_receipt(identity.held_read(self.output / BATCH_RECEIPT))
        elif self.group == "batch":
            self.batch_selection = batch.Selection(
                self.source, self.output,
                identity_path=Path(identity.__file__).absolute(),
                authority_path=Path(__file__).absolute().with_name("authority.json"),
                proof_paths=self.proof_paths, current=self.current, current_api=self.current_api,
                expected_job_name=self.current["identity"]["job_name"],
                observed_checkout=self.current["identity"]["head"])
            self.batch_selection.ensure()
        if self.batch_selection is not None:
            self.contexts.enter_context(batch.bind(self.batch_selection, self.entry))
        if self.action == "collect" or self.group == "bytes":
            self.public_binding = self.contexts.enter_context(
                public_view.Binding(self.view_selection, self.output))
        self.active = True
        if self.action == "collect":
            self.verify_retained(report)

    def verify_retained(self, report):
        require(self.action == "collect" and self.active, "readonly aggregate context required")
        self.batch_selection.verify_saved_receipt(identity.held_read(self.output / BATCH_RECEIPT))
        qualified = self.view_selection.qualified(
            public_view.CASE, self.output, report, self.entry.q.completed_test_summary)
        verify_public_receipt(identity.held_read(self.output / public_view.RECEIPT),
                              self.view_selection, self.output, qualified)
        for group in CONTEXTS:
            stored = self.output / "original-qualification-shards" / group / self.entry.SHARD_REPORT
            value = verify_context(identity.held_read(self.output / CONTEXTS[group]), group=group,
                source=self.source, output=self.output, authority=self.authority, origin=self.origin,
                implementations=self.implementations, report=identity.held_read(stored))
            same(value, self.admitted[group]["context"], "retained context changed during collection")
            same(identity.pin(identity.held_read(self.output / RECEIPTS[group])),
                 value["profile_receipt"], "complete transported profile receipt")
        same(self.batch_selection.current, self.admitted["batch"]["context"]["current_job"],
             "actual batch wrapper and shard job capsules differ")
        self.verify_implementation()

    def __enter__(self):
        self.contexts.__enter__()
        def admit_native(output, hepta, expected, invocation, *, exact):
            result = self.original["admit_native"](output, hepta, expected, invocation, exact=exact)
            require(Path(output) == self.output, "original native output changed")
            same(invocation, self.authority["native_invocation"], "original native invocation changed")
            same(expected, self.authority["native_files"]["original-native.json"]["sha256"],
                 "original native seal argument changed")
            if exact:
                require(not self.native_admitted, "original complete native admission repeated")
                self.native_admitted = True
            return result

        def check_input_pins(output, report):
            require(Path(output) == self.output, "original reader output changed")
            self.activate(report)
            result = self.original_check(output, report)
            if self.action == "collect":
                self.verify_retained(report)
            elif self.batch_selection is not None:
                self.batch_selection.verify()
            self.verify_implementation()
            return result

        def export(output, destination, seal, report):
            require(self.action == "shard" and self.active and not self.exported
                    and Path(output) == self.output
                    and report.get("original_shard", {}).get("group") == self.group
                    and report.get("status") == "ORIGINAL_SHARD_PASS",
                    "only the completed selected original shard may export")
            self.verify_implementation()
            if self.group == "batch":
                raw = identity.encoded(self.batch_selection.receipt())
            else:
                raw = self.public_binding.receipt_bytes()
            report_raw = identity.held_read(self.output / "result.json")
            same(identity.unique(report_raw), report, "actual complete original report before export")
            context = {
                "schema": CONTEXT_SCHEMA, "group": self.group, "source": str(self.source),
                "output": str(self.output), "origin": self.origin,
                "native_invocation": self.authority["native_invocation"],
                "implementation": self.implementations, "current_job": self.current,
                "current_jobs_api": self.current_api.decode("utf-8"),
                "profile_receipt": identity.pin(raw), "native_files": self.authority["native_files"],
                "original_report": identity.pin(report_raw), "original_entry": ENTRY_PIN,
                "original_comparison": COMPARISON_PIN, "recipe_budget_seconds": 180,
                "original_values_modified": False, "native_gate_reexecuted": False,
                "old_failure_relabelled": False,
            }
            context_raw = identity.encoded(context)
            verify_context(context_raw, group=self.group, source=self.source, output=self.output,
                authority=self.authority, origin=self.origin,
                implementations=self.implementations, report=report_raw)
            write_receipt(self.output, RECEIPTS[self.group], raw)
            write_receipt(self.output, CONTEXTS[self.group], context_raw)
            self.receipt_pins = {RECEIPTS[self.group]: identity.pin(raw),
                                 CONTEXTS[self.group]: identity.pin(context_raw)}
            # Original export owns the complete new data inventory, exact modes,
            # report and SHA. No report field or existing file is replaced.
            result = self.original["export"](output, destination, seal, report)
            exported = self.entry.p.read_json(Path(destination) / self.entry.SHARD_SEAL)
            for name, pin in self.receipt_pins.items():
                expected = {key: pin[key] for key in ("bytes", "sha256")}
                same({key: exported["files"][name][key] for key in expected}, expected,
                     "original export omitted an independent complete receipt")
                same(identity.held_read(Path(destination) / "data" / name), identity.held_read(self.output / name),
                     "independent receipt complete export differs")
            self.exported = True
            return result

        def admit_shard(data, seal_path, report_path, baseline, native_sha, invocation, group,
                        expected_sha, *, native_files, exact):
            result = self.original["admit_shard"](data, seal_path, report_path, baseline, native_sha,
                invocation, group, expected_sha, native_files=native_files, exact=exact)
            seal, part = result
            if exact and group not in CONTEXTS:
                require(not any(name == DIRECTORY or name.startswith(DIRECTORY + "/")
                    or name == batch.FOLDER or name.startswith(batch.FOLDER + "/")
                    for name in seal["files"]), "another original group supplied a continuation profile")
            record = {"seal": identity.pin(identity.held_read(Path(seal_path))),
                      "report": identity.pin(identity.held_read(Path(report_path)))}
            if group in CONTEXTS:
                for name in (CONTEXTS[group], RECEIPTS[group]):
                    require(name in seal["files"], "original shard omitted its explicit profile receipt")
                context = verify_context(identity.held_read(Path(data) / CONTEXTS[group]), group=group,
                    source=self.source, output=self.output, authority=self.authority, origin=self.origin,
                    implementations=self.implementations, report=identity.held_read(Path(report_path)))
                same(identity.pin(identity.held_read(Path(data) / RECEIPTS[group])),
                     context["profile_receipt"], "shard profile receipt differs")
                record["context"] = context
            if exact:
                require(group not in self.admitted, "same original shard admitted twice")
                self.admitted[group] = record
            else:
                same(record, self.admitted[group], "collected original shard changed after admission")
            return result

        self.wrappers = {"admit_native": admit_native, "admit_shard": admit_shard,
                         "export": export, "check_input_pins": check_input_pins}
        for name, function in self.wrappers.items():
            setattr(self.entry.r if name == "check_input_pins" else self.entry, name, function)
        try:
            self.verify_implementation()
        except BaseException:
            for name, original in self.original.items():
                setattr(self.entry, name, original)
            self.entry.r.check_input_pins = self.original_check
            self.contexts.__exit__(*sys.exc_info())
            raise
        return self

    def require_output(self):
        require(self.native_admitted and self.active, "actual original entry never selected its profiles")
        self.verify_implementation()
        if self.action == "shard":
            require(self.exported, "actual original entry never completed its original export")
            for name, expected in self.receipt_pins.items():
                identity.held_read(self.output / name, expected)
        else:
            report = identity.unique(identity.held_read(self.output / "result.json"))
            same(report.get("status"), "PASS", "actual original aggregate did not complete")
            self.verify_retained(report)
            readback = {"schema": "hepta.runtime.original-continuation-aggregate.v1",
                "current_job": self.current, "current_jobs_api": self.current_api.decode("utf-8"),
                "original_shards": self.admitted, "batch_profile": identity.pin(
                    identity.held_read(self.output / BATCH_RECEIPT)),
                "public_profile": identity.pin(identity.held_read(self.output / public_view.RECEIPT)),
                "current_public_readback": identity.unique(self.public_binding.receipt_bytes()),
                "implementation": self.implementations, "native_invocation": self.authority["native_invocation"],
                "original_report": identity.pin(identity.held_read(self.output / "result.json")),
                "native_gate_reexecuted": False, "installed_qualification_claimed": False}
            write_receipt(self.output, AGGREGATE_RECEIPT, identity.encoded(readback))
        self.complete = True

    def __exit__(self, kind, error, trace):
        failures = []
        try:
            self.verify_implementation()
            if error is None:
                require(self.complete, "explicit continuation lacked completed output verification")
        except BaseException as caught:
            failures.append(caught)
        try:
            self.contexts.__exit__(kind, error, trace)
        except BaseException as caught:
            failures.append(caught)
        finally:
            for name, original in self.original.items():
                setattr(self.entry, name, original)
            self.entry.r.check_input_pins = self.original_check
        if failures:
            if error is None:
                raise failures[0]
            for failure in failures:
                BaseException.add_note(error, "continuation ownership also refused: "
                                       + type(failure).__name__ + ": " + str(failure))
        return False
