# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit shell observer successor; the original source tree is read-only.

This module creates only a private two-file execution closure. It does not
qualify a whole pipeline, replace a native image, or change the six original
cases, their budgets, or their read-only evidence predicates. Callers must
select this profile for execution and for later command/evidence admission.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import types

import hia_native_prepare as preparation

PROFILE = "hepta.runtime.shell-proc-identity-observer.v2"
OBSERVER = "tests/hia_native/shell_process_transport.py"
CASES = "tests/hia_native/shell_process_cases.py"
ORIGINAL = (61909, "944124cd5f78103184ef62482f225f55a4c3d986b1d00cd8eeb2d759e0302f39")
SUCCESSOR = (61931, "09ad4ebda72667bb0aa143d1a9f7ba95e6afb6e2d09ad91347daa437d7a4a865")
CASE_PIN = (13503, "629a9aeb54520af0f4272ee19cc578185e3903776e077c02c6af617d907db1fc")
BEFORE = b"    except FileNotFoundError:\n        return None\n"
AFTER = b"    except (FileNotFoundError, ProcessLookupError):\n        return None\n"
RECEIPT = "profile.json"


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode()


def pin(raw):
    return (len(raw), hashlib.sha256(raw).hexdigest())


def unique_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate profile key")
            result[key] = value
        return result
    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))


def ordinary(root, relative):
    value = preparation.fusion_regular(root, relative)
    require(value is not None, "missing profile member: " + relative)
    return value[0]


def successor(original):
    require(pin(original) == ORIGINAL and original.count(BEFORE) == 1,
            "complete original observer or unique edit differs")
    result = original.replace(BEFORE, AFTER)
    require(pin(result) == SUCCESSOR and result.count(AFTER) == 1
            and result.replace(AFTER, BEFORE) == original,
            "successor does not reverse to the full original observer")
    return result


def identity(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            "profile member identity is not regular and unique")
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def directory_identity(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and path.resolve(strict=True) == path,
            "profile directory alias refused")
    return (info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns, info.st_ctime_ns)


def write_new(path, raw):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o400)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    require(ordinary(path.parent, path.name) == raw, "private source write readback differs")


class Selection:
    """A fully read original inventory and one explicit private observer."""

    def __init__(self, source, private, expected_inventory, *, create):
        self.source = Path(source).absolute()
        self.private = Path(private).absolute()
        require(self.source.resolve(strict=True) == self.source,
                "ordinary original source root required")
        require(self.private != self.source and self.source not in self.private.parents,
                "execution closure must be outside the original source")
        require(type(expected_inventory) is dict and expected_inventory,
                "caller must supply the complete admitted original inventory")
        self.expected = json.loads(encoded(expected_inventory))
        require(encoded(preparation.snapshot(self.source)) == encoded(self.expected),
                "complete original source inventory differs")
        old = ordinary(self.source, OBSERVER)
        cases = ordinary(self.source, CASES)
        require(pin(cases) == CASE_PIN, "complete original cases differ")
        new = successor(old)
        self.implementation = ordinary(Path(__file__).absolute().parent, Path(__file__).name)
        self.description = {
            "schema": PROFILE,
            "original_source_root": str(self.source),
            "private_source_root": str(self.private),
            "original_inventory_sha256": hashlib.sha256(encoded(self.expected)).hexdigest(),
            "original_inventory_files": len(self.expected),
            "original": {"observer": list(ORIGINAL), "cases": list(CASE_PIN)},
            "execution": {"observer": list(SUCCESSOR), "cases": list(CASE_PIN)},
            "implementation": list(pin(self.implementation)),
            "only_process_identity_missing_or_esrch_changes": True,
            "per_process_timeout_seconds": 180,
            "original_case_count": 6,
            "whole_pipeline_qualified": False,
            "historical_pass_relabelled": False,
            "production_activated": False,
        }
        if create:
            require(self.private.parent.resolve(strict=True) == self.private.parent,
                    "ordinary existing private parent required")
            self.private.mkdir(mode=0o700)
            (self.private / "tests").mkdir(mode=0o700)
            (self.private / "tests/hia_native").mkdir(mode=0o700)
            write_new(self.private / OBSERVER, new)
            write_new(self.private / CASES, cases)
            write_new(self.private / RECEIPT, encoded(self.description))
            for folder in (self.private / "tests/hia_native", self.private / "tests", self.private):
                descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
        self.check_private(new, cases)
        self.files = {name: identity(self.private / name) for name in (OBSERVER, CASES, RECEIPT)}
        self.directories = {name: directory_identity(self.private / name)
                            for name in ("", "tests", "tests/hia_native")}
        require(encoded(preparation.snapshot(self.source)) == encoded(self.expected),
                "original source changed during profile admission")

    def check_private(self, new=None, cases=None):
        require(self.private.resolve(strict=True) == self.private,
                "private source root alias refused")
        require({path.name for path in self.private.iterdir()} == {"tests", RECEIPT}
                and {path.name for path in (self.private / "tests").iterdir()} == {"hia_native"}
                and {path.name for path in (self.private / "tests/hia_native").iterdir()}
                    == {"shell_process_transport.py", "shell_process_cases.py"},
                "private execution closure has omitted or additional members")
        require(all(stat.S_IMODE((self.private / name).lstat().st_mode) == 0o400
                    for name in (OBSERVER, CASES, RECEIPT)), "private source modes differ")
        require(all(stat.S_IMODE((self.private / name).lstat().st_mode) == 0o700
                    for name in ("", "tests", "tests/hia_native")), "private directory modes differ")
        actual = ordinary(self.private, OBSERVER)
        original = ordinary(self.source, OBSERVER)
        require(actual == (new if new is not None else successor(original)),
                "private observer differs from the sole exact successor")
        require(ordinary(self.private, CASES) == (cases if cases is not None else ordinary(self.source, CASES)),
                "private original cases changed")
        require(ordinary(self.private, RECEIPT) == encoded(self.description)
                and unique_json(ordinary(self.private, RECEIPT)) == self.description,
                "explicit profile receipt differs")
        require(pin(original) == ORIGINAL and pin(actual) == SUCCESSOR
                and pin(ordinary(self.private, CASES)) == CASE_PIN,
                "complete execution closure byte identity differs")

    def verify(self):
        require(ordinary(Path(__file__).absolute().parent, Path(__file__).name) == self.implementation,
                "current profile implementation changed")
        require(encoded(preparation.snapshot(self.source)) == encoded(self.expected),
                "complete original source changed during selected execution")
        self.check_private()
        require(all(identity(self.private / name) == value for name, value in self.files.items()),
                "private observer member replaced or modified")
        require(all(directory_identity(self.private / name) == value for name, value in self.directories.items()),
                "private observer directory replaced or modified")
        return self.description.copy()

    def command(self, original_argv, *, timeout_seconds):
        require(type(timeout_seconds) is int and timeout_seconds == 180,
                "original process budget must remain 180 seconds")
        require(type(original_argv) is list and len(original_argv) >= 4
                and all(type(value) is str for value in original_argv)
                and original_argv[1:3] == ["-I", "-B"]
                and original_argv[3] == str(self.source / OBSERVER),
                "only the original isolated observer invocation can be selected")
        self.check_private()
        result = original_argv.copy()
        result[3] = str(self.private / OBSERVER)
        require(result[:3] + result[4:] == original_argv[:3] + original_argv[4:],
                "selected observer changed original arguments")
        return result

    def module(self):
        self.check_private()
        path = self.private / OBSERVER
        raw = ordinary(self.private, OBSERVER)
        module = types.ModuleType("_explicit_shell_observer_v2")
        module.__file__ = str(path)
        exec(compile(raw, str(path), "exec"), module.__dict__)
        require(module.ROOT == self.private and module.SOURCE == path
                and module.CASES == self.private / CASES and len(module.NAMES) == 6,
                "loaded observer closure or six-case inventory differs")
        return module

    @contextmanager
    def bind(self, qualification):
        """Select the same source for original command and evidence calculation.

        The enclosing explicit pipeline caller must admit the unchanged prepared
        root before creating this private closure, transport all three private
        files, and reopen it against the same complete original inventory during
        collection. This binding does not alter an original report or its keys.
        """
        require(qualification.ROOT == self.source, "qualification source root differs")
        commands = qualification.shell_process_test_commands
        modules = qualification._shell_test_module
        selected_name = Path(OBSERVER).name

        def selected_commands(output, report):
            result = commands(output, report)
            require(selected_name in result, "original command set omitted the observer")
            result = dict(result)
            result[selected_name] = self.command(result[selected_name], timeout_seconds=180)
            return result

        def selected_module(name):
            return self.module() if name == selected_name else modules(name)

        qualification.shell_process_test_commands = selected_commands
        qualification._shell_test_module = selected_module
        try:
            yield self
        finally:
            qualification.shell_process_test_commands = commands
            qualification._shell_test_module = modules
            self.verify()
