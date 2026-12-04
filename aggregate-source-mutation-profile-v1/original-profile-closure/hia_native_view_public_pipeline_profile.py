# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind the original public pipeline to the explicit copied-view consumer.

The original pipeline imports its public regex qualification inside
native_binding. That import does not use the aliases selected by the existing
view fixture profile. This separate, scoped binding supplies the independently
qualified value through native_binding's existing regex keyword. No historical
reader, fixture receipt, native report, source inventory, or timeout is changed.

The caller retains receipt_bytes() as a separate original-shard artifact before
the unchanged export. This module only reads evidence and owns one module alias;
it neither runs a workload nor writes into the admitted native output.
"""
from __future__ import annotations

import copy
import hashlib
import importlib
from pathlib import Path
import sys
import threading
import types

import hia_native_view_fixture_profile as view

PROFILE = "hepta.runtime.view-public-pipeline-fixture.v1"
MODULE = "hia_native_runtime_mcp_pipeline"
PIPELINE = "scripts/" + MODULE + ".py"
PIPELINE_PIN = {
    "bytes": 13968,
    "sha256": "3df0c61ca6e3688652fed5c814447d8d148c97f13d23a686650fc75431a8c64b",
}
CASE = "test_view_regex_search_public_evidence.py"
RECEIPT = "original-continuation/view-public-pipeline.json"
FUNCTION_KEYWORDS = {
    "native_binding": {"native": None, "literal": None, "regex": None},
    "native_fixture_evidence": {"create": False, "native": None, "literal": None, "regex": None},
    "wrapper": None,
    "shared_workdir_evidence": None,
    "bind_replay_reconstruction": None,
    "finish": None,
    "retained_original": None,
    "execute_original": None,
}


def require(value, message):
    if not value:
        raise ValueError("view public pipeline profile: " + message)


def same(left, right, message):
    require(view.encoded(left) == view.encoded(right), message)


def same_code(left, right):
    """Code equality plus actual source/line identity, recursively."""
    if type(left) is not types.CodeType or type(right) is not types.CodeType or left != right:
        return False
    fields = ("co_filename", "co_firstlineno", "co_linetable", "co_exceptiontable",
              "co_name", "co_qualname")
    if any(getattr(left, name) != getattr(right, name) for name in fields):
        return False
    def constant(a, b):
        if type(a) is not type(b):
            return False
        if type(a) is types.CodeType:
            return same_code(a, b)
        if type(a) is tuple:
            return len(a) == len(b) and all(constant(x, y) for x, y in zip(a, b))
        return a == b
    return (len(left.co_consts) == len(right.co_consts)
            and all(constant(a, b) for a, b in zip(left.co_consts, right.co_consts)))


def compiled_functions(raw, filename):
    """Compile complete pinned source without executing a second module."""
    code = compile(raw, filename, "exec", dont_inherit=True,
                   optimize=sys.flags.optimize)
    result = {}
    for child in code.co_consts:
        if isinstance(child, types.CodeType):
            require(child.co_name not in result, "duplicate top-level function")
            result[child.co_name] = child
    require("native_binding" in result, "original native binding is absent")
    return result


class Binding:
    """Own exactly one alias for one physical source/output/view selection."""

    def __init__(self, selection, output):
        require(type(selection) is view.Selection,
                "the existing complete view fixture selection is required")
        self.selection = selection
        self.source = selection.source
        self.output = Path(output).absolute()
        require(self.output.resolve(strict=True) == self.output,
                "output must be canonical and already admitted")
        self.implementation_root = Path(__file__).absolute().parent
        self.implementation_name = Path(__file__).name
        self.implementation = view.pin(view.read_file(
            self.implementation_root, self.implementation_name)[0])
        self.original = None
        self.module = None
        self.wrapper = None
        self._namespace = None
        self._functions = None
        self._used = False
        self._active = False
        self._closed = False
        self._calls = []
        self._lock = threading.RLock()

    def _verify_files(self, *, complete=False):
        same(view.pin(view.read_file(self.implementation_root,
                                     self.implementation_name)[0]),
             self.implementation, "selected observer implementation changed")
        if complete:
            self.selection.verify()
        else:
            self.selection.verify_selected()
        require(PIPELINE in self.selection.expected,
                "complete original inventory omits the public pipeline")
        raw, mode = view.read_file(self.source, PIPELINE)
        same(view.pin(raw), PIPELINE_PIN, "complete original pipeline differs")
        same(view.filesystem.inventory_pin(raw, mode),
             self.selection.expected[PIPELINE], "original pipeline inventory differs")
        return raw

    def _verify_original_function(self):
        function = self.original
        require(type(function) is types.FunctionType
                and function.__name__ == "native_binding"
                and function.__module__ == MODULE
                and function.__globals__ is self.module.__dict__
                and function.__closure__ is None
                and function.__defaults__ is None
                and function.__kwdefaults__ == {"native": None, "literal": None, "regex": None}
                and same_code(function.__code__, self._functions["native_binding"]),
                "loaded native_binding is not the complete original function")

    def _verify_owner(self, *, complete=False):
        self._verify_files(complete=complete)
        require(sys.modules.get(MODULE) is self.module,
                "loaded public pipeline module was replaced")
        require(Path(self.module.__file__).absolute() == self.source / PIPELINE
                and self.module.__name__ == MODULE,
                "public pipeline was imported from another source")
        self._verify_original_function()
        expected = dict(self._namespace)
        expected["native_binding"] = self.wrapper if self._active else self.original
        require(set(self.module.__dict__) == set(expected)
                and all(self.module.__dict__[name] is value for name, value in expected.items()),
                "public pipeline namespace ownership changed")
        for name, code in self._functions.items():
            function = self.original if name == "native_binding" else getattr(self.module, name, None)
            require(type(function) is types.FunctionType
                    and function.__globals__ is self.module.__dict__
                    and function.__name__ == name and function.__module__ == MODULE
                    and function.__closure__ is None and function.__defaults__ is None
                    and same_code(function.__code__, code),
                    "another original pipeline function changed: " + name)
            same(function.__kwdefaults__, FUNCTION_KEYWORDS[name],
                 "original pipeline function defaults changed: " + name)
        if self._active:
            require(self.wrapper.__code__ is self._wrapper_code,
                    "selected public binding code changed")

    def __enter__(self):
        with self._lock:
            require(not self._used, "a public binding context is single-use")
            self._used = True
            raw = self._verify_files(complete=True)
            module = importlib.import_module(MODULE)
            require(Path(module.__file__).absolute() == self.source / PIPELINE
                    and module.__name__ == MODULE,
                    "public pipeline was imported from another source")
            self.module = module
            self._functions = compiled_functions(raw, module.__file__)
            require(set(self._functions) == set(FUNCTION_KEYWORDS),
                    "original function signature domain differs")
            self.original = module.native_binding
            self._namespace = dict(module.__dict__)
            self._verify_owner()

            def selected_binding(root, output, report, completed, *, native=None,
                                 literal=None, regex=None):
                with self._lock:
                    require(self._active, "selected consumer used outside its owned context")
                    self._verify_owner()
                    require(Path(root).absolute() == self.source
                            and Path(output).absolute() == self.output,
                            "selected consumer belongs to another source or output")
                    self.selection.original_report(report)
                    qualified = self.selection.qualified(CASE, output, report, completed)
                    supplied = regex is not None
                    if supplied:
                        same(regex, qualified,
                             "precomputed public evidence differs from the complete selected consumer")
                    else:
                        regex = qualified
                    result = self.original(root, output, report, completed,
                                           native=native, literal=literal, regex=regex)
                    require(type(result) is tuple and len(result) == 2
                            and type(result[0]) is dict
                            and result[0].get("view_regex_search_public") is regex,
                            "original public binding did not retain the selected value")
                    self._verify_owner()
                    self._calls.append({
                        "sequence": len(self._calls),
                        "case": CASE,
                        "actual_command": self.selection.command(CASE),
                        "complete_qualified_value": view.pin(view.encoded(qualified)),
                        "fixture_execution_profile": copy.deepcopy(qualified["fixture_execution_profile"]),
                        "precomputed_regex_compared": supplied,
                        "original_native_binding_completed": True,
                        "native_argument_supplied": native is not None,
                        "literal_argument_supplied": literal is not None,
                        "completed_callback_supplied": completed is not None,
                        "native_report_rewritten": False,
                    })
                    return result

            self.wrapper = selected_binding
            self._wrapper_code = selected_binding.__code__
            module.native_binding = selected_binding
            self._active = True
            try:
                self._verify_owner()
            except BaseException:
                if module.native_binding is selected_binding:
                    module.native_binding = self.original
                self._active = False
                raise
            return self

    def receipt_bytes(self):
        """Return a separate artifact; never append fields to the native value."""
        with self._lock:
            require(self._active or self._closed, "binding has not completed its entry checks")
            self._verify_owner(complete=True)
            require(bool(self._calls), "no actual original public binding completed")
            result = {
                "schema": PROFILE,
                "source_root": str(self.source),
                "output_root": str(self.output),
                "observer_implementation": {"name": self.implementation_name, **self.implementation},
                "original_pipeline": {"path": PIPELINE, **self.selection.expected[PIPELINE]},
                "view_fixture_profile": view.PROFILE,
                "view_fixture_receipt": view.pin(view.encoded(self.selection.description)),
                "original_inventory_files": len(self.selection.expected),
                "original_inventory_sha256": hashlib.sha256(view.encoded(self.selection.expected)).hexdigest(),
                "calls": copy.deepcopy(self._calls),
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
            return view.encoded(result)

    def __exit__(self, exc_type, exc_value, traceback):
        with self._lock:
            owner_error = None
            try:
                self._verify_owner(complete=True)
            except BaseException as error:
                owner_error = error
            finally:
                if self.module is not None and self.module.native_binding is self.wrapper:
                    self.module.native_binding = self.original
                self._active = False
            if owner_error is None:
                try:
                    self._verify_owner(complete=True)
                except BaseException as error:
                    owner_error = error
            if owner_error is not None:
                self._closed = False
                if exc_value is not None:
                    BaseException.add_note(exc_value, "view public binding ownership also refused: "
                                           + type(owner_error).__name__ + ": " + str(owner_error))
                    return False
                raise owner_error
            self._closed = exc_value is None
        return False
