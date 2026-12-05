"""Explicit diagnostic dispatcher successor around the frozen R8 reader.

No original file or original function object is changed. The successor main
has one additional context entry, proven by a complete AST inverse. This is a
diagnostic implementation binding, not a native qualification or production
profile. Report writing, seal inventory, and every outer guard stay original.
"""
from __future__ import annotations
import ast
import copy
import gzip
import hashlib
import os
from pathlib import Path
import signal
import sys
import time
import types

import parallel_reader as readers

PIPELINE_GIT = "2e719ae0470debd3d147e9dc86d70f8db5b4b046"
PIPELINE_BYTES = 51789
PROFILE = "hepta.runtime.frozen-checker-explicit-reader-processes.v1"


def exact_file(path, blob, size):
    raw = readers.read_regular(path, limit=size)
    readers.require(readers.pin(raw)["git_blob"] == blob and len(raw) == size,
                    "complete explicit reader dependency differs")
    return raw


class Binding:
    def __init__(self, entry, arguments, source, preparation, plan_raw, evidence, deadline, mode, *, owner_pin, parent_overlap=False):
        self.entry, self.source = entry, Path(source).absolute()
        self.preparation, self.evidence = preparation, Path(evidence).absolute()
        self.deadline, self.mode, self.calls = deadline, mode, 0
        readers.require(type(parent_overlap) is bool and (not parent_overlap or mode == "parallel"),
                        "parent overlap requires the explicit two-reader mode")
        self.parent_overlap = parent_overlap
        readers.require(arguments and arguments[0] == "prepare",
                        "reader profile is restricted to the original seal prepare action")
        readers.require(Path(entry.__file__).absolute() == self.source / "scripts/hia_native_rust_pipeline.py",
                        "selected original entry path differs")
        self.pipeline_raw = exact_file(entry.__file__, PIPELINE_GIT, PIPELINE_BYTES)
        self.r = entry.r
        readers.require(Path(self.r.__file__).absolute() == self.source / "scripts/compare_hia_runtime_rust.py",
                        "selected original checker path differs")
        self.original = self.r.check_input_pins
        readers.require(self.original.__code__.co_filename == str(self.r.__file__),
                        "actual checker code filename differs from its declared module")
        self.checker_raw = exact_file(self.r.__file__, readers.ORIGINAL_GIT, readers.ORIGINAL_BYTES)
        self.program = readers.Program(self.original, self.checker_raw, plan_raw)
        self.owner_pin = dict(owner_pin)
        self.owner_raw = exact_file(preparation.__file__, self.owner_pin["git_blob"], self.owner_pin["bytes"])
        readers.original_owner(preparation.Owner, self.owner_raw, expected_owner=self.owner_pin)
        self.receipt = None

    def __enter__(self):
        def selected(output, report):
            readers.require(self.calls == 0, "the original check_input_pins entry was called more than once")
            self.calls += 1
            readers.remaining(self.deadline)
            # Adopt the diagnostic caller's already-running timer. The observed
            # remaining timer can only shorten the supplied absolute deadline.
            sampled = time.monotonic()
            previous, interval = signal.getitimer(signal.ITIMER_REAL)
            readers.require(previous > 0 and interval == 0,
                            "an active one-shot inherited diagnostic deadline is required")
            inherited = min(self.deadline, sampled + previous)
            original_handler = signal.getsignal(signal.SIGALRM)
            signal.setitimer(signal.ITIMER_REAL, 0)
            try:
                self.receipt = readers.run(
                    self.program, output, report, self.evidence, inherited,
                    self.preparation.Owner, self.owner_raw, mode=self.mode, expected_owner=self.owner_pin,
                    **({"parent_overlap": True} if self.parent_overlap else {}))
            finally:
                # Original cleanup is already complete before returning the
                # clock to the outer observer; no independent cleanup window.
                signal.signal(signal.SIGALRM, original_handler)
                left = inherited - time.monotonic()
                if left > 0:
                    signal.setitimer(signal.ITIMER_REAL, left)
            readers.remaining(inherited)
            # The original check_input_pins contract returns None.
            return None
        self.selected = selected
        self.r.check_input_pins = selected
        return self

    def __exit__(self, kind, error, trace):
        actual = self.r.check_input_pins
        self.r.check_input_pins = self.original
        try:
            readers.require(actual is self.selected, "selected original checker binding was replaced")
            readers.require(exact_file(self.entry.__file__, PIPELINE_GIT, PIPELINE_BYTES) == self.pipeline_raw
                            and exact_file(self.r.__file__, readers.ORIGINAL_GIT, readers.ORIGINAL_BYTES) == self.checker_raw
                            and exact_file(self.preparation.__file__, self.owner_pin["git_blob"], self.owner_pin["bytes"]) == self.owner_raw,
                            "original source changed during explicit reader execution")
            self.program.verify_loaded()
            if kind is None:
                readers.require(self.calls == 1 and self.receipt is not None,
                                "original checker was omitted from the selected stage")
        except BaseException as boundary_error:
            if error is not None:
                BaseException.add_note(error, "reader binding restoration: " + repr(boundary_error))
                return False
            raise
        return False


def transformed_main(original_source, dispatcher_pin):
    readers.require(readers.pin(original_source) == dispatcher_pin,
                    "complete Git-admitted dispatcher source differs")
    tree = ast.parse(original_source)
    original = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
    successor = copy.deepcopy(original)
    matches = []
    for node in ast.walk(successor):
        if isinstance(node, ast.With):
            for position, child in enumerate(node.body):
                if (isinstance(child, ast.Assign) and len(child.targets) == 1
                        and isinstance(child.targets[0], ast.Name) and child.targets[0].id == "result"
                        and ast.unparse(child.value) == "entry.main() if aggregate_binding is None else aggregate_binding.capture_main()"):
                    matches.append((node.body, position))
    readers.require(len(matches) == 1, "one original entry invocation boundary required")
    body, position = matches[0]
    insertion = ast.parse(
        "contexts.enter_context(_explicit_reader_binding(entry, arguments, source, preparation))").body[0]
    body.insert(position, insertion)
    inverse = copy.deepcopy(successor)
    removed = 0
    for node in ast.walk(inverse):
        if isinstance(node, ast.With):
            for index in range(len(node.body) - 1, -1, -1):
                if readers.full_ast(node.body[index]) == readers.full_ast(insertion):
                    node.body.pop(index)
                    removed += 1
    readers.require(removed == 1 and readers.full_ast(inverse) == readers.full_ast(original),
                    "whole dispatcher main inverse differs")
    module = ast.Module(body=[ast.ImportFrom(module="__future__",
                     names=[ast.alias(name="annotations")], level=0), successor], type_ignores=[])
    ast.fix_missing_locations(module)
    raw = (ast.unparse(module) + "\n").encode()
    return raw, {"profile": PROFILE, "original_dispatcher": readers.pin(original_source),
                 "original_main_ast_sha256": hashlib.sha256(readers.full_ast(original).encode()).hexdigest(),
                 "selected_main": readers.pin(raw), "one_context_insertion": ast.unparse(insertion),
                 "whole_inverse_equal": True, "original_function_objects_changed": False,
                 "native_qualification": False}


def selected_main(module, original_source, plan_raw, directory, evidence, deadline, mode, *, dispatcher_pin, owner_pin, parent_overlap=False):
    readers.require(type(parent_overlap) is bool and (not parent_overlap or mode == "parallel"),
                    "parent overlap requires the explicit two-reader mode")
    raw, transformation = transformed_main(original_source, dispatcher_pin)
    transformation["parent_materialization_overlap"] = parent_overlap
    original = module.main
    full_code = compile(original_source, original.__code__.co_filename, "exec",
                        dont_inherit=True, optimize=0)
    original_code = next(row for row in full_code.co_consts
                         if type(row) is types.CodeType and row.co_name == "main")
    readers.require(readers.code_identity(original.__code__) == readers.code_identity(original_code),
                    "actual original dispatcher main code differs")
    directory.save("selected-dispatcher-main.py", raw)
    directory.save("dispatcher-transformation.json", readers.encoded(transformation))
    actual_raw = directory.read("selected-dispatcher-main.py", limit=len(raw))
    readers.require(actual_raw == raw, "actual generated dispatcher source differs")
    captured = []
    def bind(entry, arguments, source, preparation):
        binding = Binding(entry, arguments, source, preparation, plan_raw, evidence, deadline, mode,
                          owner_pin=owner_pin, parent_overlap=parent_overlap)
        captured.append(binding)
        return binding
    namespace = dict(original.__globals__)
    readers.require("_explicit_reader_binding" not in namespace, "unexpected dispatcher hook collision")
    namespace["_explicit_reader_binding"] = bind
    # __file__ continues to identify the actual original module containing all
    # unmodified helpers. The new main code has its own real, recorded filename.
    exec(compile(actual_raw, str(directory.path / "selected-dispatcher-main.py"), "exec",
                 dont_inherit=True, optimize=0), namespace)
    generated = namespace["main"]
    def execute():
        readers.require(module.main is original, "original dispatcher function was replaced")
        try:
            result = generated()
            readers.require(len(captured) == 1 and captured[0].calls == 1,
                            "one complete selected original checker invocation required")
            return result
        finally:
            first_error = sys.exc_info()[1]
            try:
                readers.require(module.main is original
                                and readers.code_identity(original.__code__) == readers.code_identity(original_code),
                                "original dispatcher code changed during explicit reader execution")
            except BaseException as boundary_error:
                if first_error is None:
                    raise
                BaseException.add_note(first_error, "dispatcher ownership: " + repr(boundary_error))
    return execute, transformation, captured
