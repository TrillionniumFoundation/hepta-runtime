# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Carry the explicit public consumer through unchanged original shard sealing.

The original export inventories the separate receipt before sealing it. Every
original admission first runs its unchanged complete reader, then compares this
receipt with the current selected native consumer. Original report fields,
recipes, process owners, deadlines and artifact inventories are not rewritten.
"""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path
import sys
import threading
import types

import hia_native_view_public_pipeline_profile as public

PROFILE = "hepta.runtime.view-public-original-shards.v1"
TRANSPORT = "current-view-public-pipeline-v1"
MODULE = "hia_native_rust_pipeline"
SOURCE = "scripts/" + MODULE + ".py"
SOURCE_PIN = {
    "bytes": 51789,
    "sha256": "fd8077ee6406caaea16ee5be5b8275c54390500239db388d0b41b3bdb5635dbd",
}
ALIASES = ("export", "admit_shard")


def require(value, message):
    if not value:
        raise ValueError("view public original profile: " + message)


def same(left, right, message):
    require(public.view.encoded(left) == public.view.encoded(right), message)


def functions(raw, filename):
    code = compile(raw, filename, "exec", dont_inherit=True, optimize=sys.flags.optimize)
    result = {}
    for child in code.co_consts:
        if type(child) is types.CodeType:
            require(child.co_name not in result, "duplicate original top-level function")
            result[child.co_name] = child
    require(set(ALIASES) <= set(result), "complete original shard functions are absent")
    return result


class Binding:
    """Own the original export/admission aliases for one explicit entry."""

    def __init__(self, pipeline, consumer, arguments):
        require(type(consumer) is public.Binding, "the held public consumer is required")
        require(type(pipeline) is types.ModuleType and pipeline.__name__ == MODULE,
                "the complete original pipeline module is required")
        require(type(arguments) is list and bool(arguments)
                and all(type(item) is str for item in arguments)
                and arguments[0] in ("prepare", "shard", "collect"),
                "one original entry phase is required")
        self.pipeline, self.consumer = pipeline, consumer
        self.selection = consumer.selection
        self.source, self.output = consumer.source, consumer.output
        self.phase = arguments[0]
        self.group = None
        if self.phase == "shard":
            require(arguments.count("--group") == 1, "one original shard group is required")
            position = arguments.index("--group")
            require(position + 1 < len(arguments), "original shard group is missing")
            self.group = arguments[position + 1]
        self.implementation_root = Path(__file__).absolute().parent
        self.implementation_name = Path(__file__).name
        self.implementation = public.view.pin(public.view.read_file(
            self.implementation_root, self.implementation_name)[0])
        self.originals = {name: getattr(pipeline, name) for name in ALIASES}
        self.namespace = dict(pipeline.__dict__)
        self.wrappers = {}
        self.codes = None
        self.active = False
        self.used = False
        self.published = {}
        self.admitted = {}
        self.lock = threading.RLock()

    def _source(self, *, complete=False):
        self.consumer._verify_owner(complete=complete)
        require(self.consumer._active, "public consumer is no longer held")
        same(public.view.pin(public.view.read_file(self.implementation_root,
             self.implementation_name)[0]), self.implementation,
             "selected original observer implementation changed")
        require(SOURCE in self.selection.expected,
                "complete source inventory omits the original shard pipeline")
        raw, mode = public.view.read_file(self.source, SOURCE)
        same(public.view.pin(raw), SOURCE_PIN, "complete original shard source differs")
        same(public.view.filesystem.inventory_pin(raw, mode), self.selection.expected[SOURCE],
             "original shard source differs from its complete inventory")
        return raw

    def _owner(self, *, complete=False):
        raw = self._source(complete=complete)
        module = self.pipeline
        require(sys.modules.get(MODULE) is module
                and module.__name__ == MODULE
                and Path(module.__file__).absolute() == self.source / SOURCE,
                "original shard module ownership changed")
        expected = dict(self.namespace)
        if self.active:
            expected.update(self.wrappers)
        require(set(module.__dict__) == set(expected)
                and all(module.__dict__[name] is value for name, value in expected.items()),
                "original shard namespace ownership changed")
        codes = self.codes if self.codes is not None else functions(raw, module.__file__)
        for name, code in codes.items():
            value = self.originals[name] if name in self.originals else getattr(module, name, None)
            require(type(value) is types.FunctionType and value.__globals__ is module.__dict__
                    and value.__closure__ is None and value.__defaults__ is None
                    and value.__name__ == name and value.__module__ == MODULE
                    and public.same_code(value.__code__, code),
                    "original shard function changed: " + name)
            same(value.__kwdefaults__, {"create": False} if name == "view_original_retirement" else None,
                 "original shard function defaults changed: " + name)
        if self.active:
            require(all(self.wrappers[name].__code__ is self.wrapper_codes[name]
                        for name in ALIASES), "selected original wrapper code changed")

    def _name(self, group):
        require(type(group) is str and group in self.pipeline.groups(),
                "unknown original shard group")
        return TRANSPORT + "/" + group + ".json"

    def _consumer_header(self):
        selection = self.selection
        return {
            "schema": public.PROFILE,
            "source_root": str(self.source),
            "output_root": str(self.output),
            "observer_implementation": {"name": self.consumer.implementation_name,
                                        **self.consumer.implementation},
            "original_pipeline": {"path": public.PIPELINE, **selection.expected[public.PIPELINE]},
            "view_fixture_profile": public.view.PROFILE,
            "view_fixture_receipt": public.view.pin(public.view.encoded(selection.description)),
            "original_inventory_files": len(selection.expected),
            "original_inventory_sha256": hashlib.sha256(public.view.encoded(selection.expected)).hexdigest(),
            "original_pipeline_function_bodies_unchanged": True,
            "original_native_binding_regex_keyword_used": True,
            "old_qualification_consumer_claimed_pass": False,
            "native_report_rewritten": False,
            "native_seal_rewritten": False,
            "view_fixture_receipt_rewritten": False,
            "original_source_rewritten": False,
            "new_native_calls": 0,
            "new_rust_processes": 0,
            "whole_pipeline_qualified": False,
        }

    def _container(self, report, consumer):
        return {
            "schema": PROFILE,
            "original_shard": copy.deepcopy(report["original_shard"]),
            "original_report": public.view.pin(public.view.encoded(report)),
            "original_pipeline": {"path": SOURCE, **self.selection.expected[SOURCE]},
            "observer_implementation": {"name": self.implementation_name, **self.implementation},
            "consumer": consumer,
        }

    def _validate_consumer(self, value, baseline):
        require(type(value) is dict and "calls" in value, "complete public consumer receipt is absent")
        same({key: item for key, item in value.items() if key != "calls"},
             self._consumer_header(), "public consumer source, implementation or scope differs")
        calls = value["calls"]
        require(type(calls) is list and bool(calls), "no actual original public call is retained")
        qualified = self.selection.qualified(public.CASE, self.output, baseline,
                                            self.pipeline.r.completed_test_summary)
        flags = ("precomputed_regex_compared", "native_argument_supplied",
                 "literal_argument_supplied", "completed_callback_supplied")
        for sequence, row in enumerate(calls):
            require(type(row) is dict and all(type(row.get(name)) is bool for name in flags),
                    "public call argument observations are malformed")
            same(row, {
                "sequence": sequence,
                "case": public.CASE,
                "actual_command": self.selection.command(public.CASE),
                "complete_qualified_value": public.view.pin(public.view.encoded(qualified)),
                "fixture_execution_profile": copy.deepcopy(qualified["fixture_execution_profile"]),
                "original_native_binding_completed": True,
                "native_report_rewritten": False,
                **{name: row[name] for name in flags},
            }, "public call differs from the complete selected native consumer")

    def _validate(self, data, seal, report, baseline):
        group = report.get("original_shard", {}).get("group")
        name = self._name(group)
        require(type(seal.get("files")) is dict
                and {key for key in seal["files"] if key == TRANSPORT or key.startswith(TRANSPORT + "/")}
                    == {name}, "original shard omitted or mixed public observer receipts")
        raw, mode = public.view.read_file(Path(data).absolute(), name)
        require(mode == 0o400, "public original receipt mode differs")
        same(dict(public.view.pin(raw), mode=mode), seal["files"][name],
             "complete public receipt differs from its original shard seal")
        value = public.view.filesystem.unique_json(raw)
        require(type(value) is dict and "consumer" in value, "public original receipt is malformed")
        same(value, self._container(report, value["consumer"]),
             "public original receipt belongs to another original report or source")
        self._validate_consumer(value["consumer"], baseline)
        return raw

    def _check_after_error(self, primary):
        try:
            self._owner(complete=True)
        except BaseException as secondary:
            BaseException.add_note(primary, "Public original ownership also refused: "
                                   + type(secondary).__name__ + ": " + str(secondary))

    def __enter__(self):
        with self.lock:
            require(not self.used, "an original binding context is single-use")
            self.used = True
            self._owner(complete=True)
            self.codes = functions(self._source(), self.pipeline.__file__)
            if self.group is not None:
                self._name(self.group)

            def export(output, destination, native_seal, report):
                with self.lock:
                    require(self.active and self.phase == "shard"
                            and Path(output).absolute() == self.output
                            and report.get("original_shard", {}).get("group") == self.group
                            and not self.published, "unexpected or repeated original shard export")
                    self._owner()
                    before = public.view.encoded(report)
                    consumer = public.view.filesystem.unique_json(self.consumer.receipt_bytes())
                    raw = public.view.encoded(self._container(report, consumer))
                    relative = self._name(self.group)
                    root = self.output / TRANSPORT
                    public.view.filesystem._make_private(root, {self.group + ".json": 0o400})
                    with public.view.filesystem._new_file(root, self.group + ".json", 0o400) as descriptor:
                        public.view.filesystem._write(descriptor, raw)
                    try:
                        result = self.originals["export"](output, destination, native_seal, report)
                    except BaseException as primary:
                        self._check_after_error(primary)
                        raise
                    require(public.view.encoded(report) == before,
                            "original export changed its complete report")
                    destination = Path(destination).absolute()
                    seal_path = destination / self.pipeline.SHARD_SEAL
                    require(result == self.pipeline.p.digest(seal_path),
                            "original export returned another shard digest")
                    seal = self.pipeline.p.read_json(seal_path)
                    same(seal["files"].get(relative), dict(public.view.pin(raw), mode=0o400),
                         "unchanged original export did not seal the complete public receipt")
                    require(public.view.read_file(destination / "data", relative) == (raw, 0o400)
                            and public.view.read_file(self.output, relative) == (raw, 0o400),
                            "public receipt changed during original export")
                    self.published[self.group] = raw
                    self._owner()
                    return result

            def admit(data, seal_path, report_path, baseline, native_sha, invocation,
                      group, expected_sha, *, native_files, exact):
                with self.lock:
                    require(self.active and self.phase == "collect", "unexpected original shard admission")
                    self._owner()
                    try:
                        result = self.originals["admit_shard"](data, seal_path, report_path, baseline,
                            native_sha, invocation, group, expected_sha, native_files=native_files, exact=exact)
                    except BaseException as primary:
                        self._check_after_error(primary)
                        raise
                    require(type(result) is tuple and len(result) == 2,
                            "unchanged original admission returned another value")
                    seal, report = result
                    require(report.get("original_shard", {}).get("group") == group,
                            "original admitted group differs")
                    raw = self._validate(data, seal, report, baseline)
                    if group in self.admitted:
                        require(self.admitted[group][0] == raw,
                                "public receipt changed between original collection reads")
                    self.admitted[group] = (raw, copy.deepcopy(seal), copy.deepcopy(report))
                    self._owner()
                    return result

            self.wrappers = {"export": export, "admit_shard": admit}
            self.wrapper_codes = {name: value.__code__ for name, value in self.wrappers.items()}
            for name, value in self.wrappers.items():
                setattr(self.pipeline, name, value)
            self.active = True
            try:
                self._owner()
            except BaseException:
                for name, value in self.wrappers.items():
                    if getattr(self.pipeline, name) is value:
                        setattr(self.pipeline, name, self.originals[name])
                self.active = False
                raise
            return self

    def require_output(self):
        with self.lock:
            require(self.active, "original observer was used outside its held context")
            self._owner()
            if self.phase == "shard":
                require(set(self.published) == {self.group}, "original shard never exported its public receipt")
                raw = self.published[self.group]
                require(public.view.read_file(self.output, self._name(self.group)) == (raw, 0o400),
                        "exported public receipt changed")
                same(public.view.filesystem.unique_json(raw)["consumer"],
                     public.view.filesystem.unique_json(self.consumer.receipt_bytes()),
                     "public calls changed after original shard sealing")
            elif self.phase == "collect":
                require(set(self.admitted) == set(self.pipeline.groups()),
                        "original collection omitted a public observer receipt")
                report = self.pipeline.p.read_json(self.output / "result.json")
                require(report.get("status") == "PASS", "original collection did not complete")
                for raw, seal, part in self.admitted.values():
                    require(self._validate(self.output, seal, part, report) == raw,
                            "collected public receipt changed after original verification")
            self._owner(complete=True)

    def __exit__(self, kind, error, trace):
        with self.lock:
            failure = None
            try:
                self._owner(complete=True)
            except BaseException as secondary:
                failure = secondary
            finally:
                for name, value in self.wrappers.items():
                    if getattr(self.pipeline, name, None) is value:
                        setattr(self.pipeline, name, self.originals[name])
                self.active = False
            if failure is None:
                try:
                    self._owner()
                except BaseException as secondary:
                    failure = secondary
            if failure is not None:
                if error is not None:
                    BaseException.add_note(error, "Public original restoration also refused: "
                                           + type(failure).__name__ + ": " + str(failure))
                    return False
                raise failure
        return False
