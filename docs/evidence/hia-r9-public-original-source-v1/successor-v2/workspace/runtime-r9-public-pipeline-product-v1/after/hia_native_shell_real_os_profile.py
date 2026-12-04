# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit ESRCH successor for the original 38-case real-OS observer.

The qualification script changes only its process_identity exception tuple.
The original cases and physical-control script are copied byte for byte. The
reader has two explicit source-location assignments; every reader function and
predicate remains original. The private reader records its actual source and
the actual successor runner, without projecting either pin back to old bytes.
The complete original tree remains independently bound and unchanged.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import stat
import sys
import types

import hia_native_prepare as preparation
import hia_shell_process_observer_profile as common

PROFILE = "hepta.runtime.shell-real-os-esrch.v1"
TRANSPORT = "current-shell-real-os-esrch-v1"
RUNNER = "scripts/hia_native_shell_process_qualification.py"
READER = "scripts/hia_native_shell_process_evidence.py"
CASES = "tests/hia_native/shell_process_cases.py"
CONTROLS = "tests/hia_native/shell_process_evidence_controls.py"
RECEIPT = "shell-real-os-profile.json"
MEMBERS = tuple(sorted((RUNNER, READER, CASES, CONTROLS, RECEIPT)))
DIRECTORIES = ("", "scripts", "tests", "tests/hia_native")
ORIGINAL = {
    RUNNER: (44197, "8dcaa81261736e9f651e49d0b8677d30fd06f49bfb3de88b034577bbd2d3e39a"),
    READER: (84048, "87f5156ce29968944db90c891f8b5cdfcad25cf9cb69ef2714a41e0f995de3e5"),
    CASES: (13503, "629a9aeb54520af0f4272ee19cc578185e3903776e077c02c6af617d907db1fc"),
    CONTROLS: (38604, "4e60756987a8d76a266ee52db5e0efd425283254ca7577a4227adfe8ca16cb76"),
}
SUCCESSOR = (44219, "a54a407d0b2251afd3bc568db9d3da68503b88d47ea444d967bd91656086368d")
BEFORE = b"    except FileNotFoundError:\n        return None\n"
AFTER = b"    except (FileNotFoundError, ProcessLookupError):\n        return None\n"
READER_ROOT = b"ROOT = Path(__file__).resolve().parents[1]\n"
READER_RUNNER = b'RUNNER = ROOT / "scripts/hia_native_shell_process_qualification.py"\n'
SELECTED_RUNNER = b'RUNNER = Path(__file__).resolve().with_name("hia_native_shell_process_qualification.py")\n'
READER_MODULE = "hia_native_shell_process_evidence"


def require(value, message):
    common.require(value, message)


def pin(raw):
    return common.pin(raw)


def encoded(value):
    return common.encoded(value)


def ordinary(root, relative):
    return common.ordinary(root, relative)


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _identity(path, directory=False):
    info = path.lstat()
    require(info.st_uid == os.getuid()
            and (stat.S_ISDIR(info.st_mode) if directory
                 else stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
            "selected source identity is not an owned ordinary member")
    require(path.resolve(strict=True) == path, "selected source path alias refused")
    return _stamp(info)


def derive(originals, source):
    require(set(originals) == set(ORIGINAL)
            and all(pin(originals[name]) == expected for name, expected in ORIGINAL.items()),
            "complete original real-OS source pins differ")
    runner = originals[RUNNER]
    require(runner.count(BEFORE) == 1, "real-OS exception edit is not unique")
    selected = runner.replace(BEFORE, AFTER)
    require(pin(selected) == SUCCESSOR and selected.replace(AFTER, BEFORE) == runner,
            "real-OS successor does not exactly reverse to the original")
    reader = originals[READER]
    root = ("ROOT = Path(" + repr(str(source)) + ")\n").encode()
    require(reader.count(READER_ROOT) == reader.count(READER_RUNNER) == 1,
            "original reader source-location assignments differ")
    selected_reader = reader.replace(READER_ROOT, root).replace(READER_RUNNER, SELECTED_RUNNER)
    require(selected_reader.count(root) == selected_reader.count(SELECTED_RUNNER) == 1
            and selected_reader.replace(SELECTED_RUNNER, READER_RUNNER).replace(root, READER_ROOT) == reader,
            "selected reader does not exactly reverse to its original source")
    return {RUNNER: selected, READER: selected_reader,
            CASES: originals[CASES], CONTROLS: originals[CONTROLS]}


def closure(root, *, exact_modes=True):
    root = Path(root).absolute()
    wanted = {"": {"scripts", "tests", RECEIPT},
              "scripts": {Path(RUNNER).name, Path(READER).name},
              "tests": {"hia_native"},
              "tests/hia_native": {Path(CASES).name, Path(CONTROLS).name}}
    before = {}
    for name in DIRECTORIES:
        path = root / name
        before[name] = _identity(path, True)
        require(not exact_modes or stat.S_IMODE(path.lstat().st_mode) == 0o700,
                "selected directory mode differs")
        require({p.name for p in path.iterdir()} == wanted[name],
                "selected real-OS closure has missing or additional members")
    result = {}
    for name in MEMBERS:
        pair = preparation.fusion_regular(root, name)
        require(pair is not None and (not exact_modes or pair[1] == 0o400),
                "selected real-OS member or mode differs")
        result[name] = pair[0]
    require(all(_identity(root / name, True) == value for name, value in before.items()),
            "selected real-OS directory changed while reading")
    return result


def write_closure(root, values):
    """Create through retained no-follow directory FDs and fence every parent."""
    root = Path(root).absolute()
    require(set(values) == set(MEMBERS), "complete real-OS transport member set required")
    require(root.parent.resolve(strict=True) == root.parent,
            "ordinary existing private source parent required")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    retained = []
    owned = []
    try:
        descriptor = os.open(root.anchor, flags)
        retained.append((descriptor, None, root.anchor, os.fstat(descriptor)))
        for component in root.parent.parts[1:]:
            parent = descriptor
            descriptor = os.open(component, flags, dir_fd=parent)
            retained.append((descriptor, parent, component, os.fstat(descriptor)))
        parent = descriptor
        os.mkdir(root.name, 0o700, dir_fd=parent)
        descriptor = os.open(root.name, flags, dir_fd=parent)
        owned.append((descriptor, parent, root.name))
        directories = {"": descriptor}
        for name in DIRECTORIES[1:]:
            relative = Path(name)
            parent_name = "" if str(relative.parent) == "." else str(relative.parent)
            parent_fd = directories[parent_name]
            os.mkdir(relative.name, 0o700, dir_fd=parent_fd)
            child_fd = os.open(relative.name, flags, dir_fd=parent_fd)
            owned.append((child_fd, parent_fd, relative.name))
            directories[name] = child_fd
        for name in MEMBERS:
            relative = Path(name)
            parent_name = "" if str(relative.parent) == "." else str(relative.parent)
            leaf = os.open(relative.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                           | os.O_NOFOLLOW | os.O_CLOEXEC,
                           0o400, dir_fd=directories[parent_name])
            with os.fdopen(leaf, "wb") as stream:
                stream.write(values[name])
                stream.flush()
                os.fsync(stream.fileno())
        for descriptor, parent, name in reversed(owned):
            os.fsync(descriptor)
            current = os.fstat(descriptor)
            require(_stamp(current) == _stamp(os.stat(name, dir_fd=parent, follow_symlinks=False))
                    and stat.S_IMODE(current.st_mode) == 0o700 and current.st_uid == os.getuid(),
                    "selected source directory was replaced during creation")
        os.fsync(retained[-1][0])
        for index, (descriptor, parent, name, before) in enumerate(retained):
            current = os.fstat(descriptor)
            named = os.stat(name, follow_symlinks=False) if parent is None else os.stat(
                name, dir_fd=parent, follow_symlinks=False)
            require(_stamp(current) == _stamp(named)
                    and (current.st_dev, current.st_ino, current.st_mode, current.st_uid)
                    == (before.st_dev, before.st_ino, before.st_mode, before.st_uid),
                    "private source parent was replaced during creation")
        require(closure(root) == values, "complete selected source write readback differs")
    finally:
        for descriptor, _parent, _name in reversed(owned):
            os.close(descriptor)
        for descriptor, _parent, _name, _before in reversed(retained):
            os.close(descriptor)


class Selection:
    def __init__(self, source, private, expected_inventory, *, create):
        self.source, self.private = Path(source).absolute(), Path(private).absolute()
        require(self.source.resolve(strict=True) == self.source
                and self.private != self.source and self.source not in self.private.parents,
                "private real-OS source must be outside the ordinary original tree")
        require(type(expected_inventory) is dict and expected_inventory,
                "complete admitted original source inventory required")
        self.expected = common.unique_json(encoded(expected_inventory))
        require(encoded(preparation.snapshot(self.source)) == encoded(self.expected),
                "complete original real-OS source inventory differs")
        originals = {name: ordinary(self.source, name) for name in ORIGINAL}
        self.values = derive(originals, self.source)
        paths = {"profile": Path(__file__).absolute(),
                 "shared_primitives": Path(common.__file__).absolute(),
                 "preparation": Path(preparation.__file__).absolute()}
        self.implementations = {name: (path, ordinary(path.parent, path.name))
                                for name, path in paths.items()}
        self.description = {
            "schema": PROFILE,
            "original_source_root": str(self.source),
            "private_source_root": str(self.private),
            "original_inventory_files": len(self.expected),
            "original_inventory_sha256": hashlib.sha256(encoded(self.expected)).hexdigest(),
            "original_sources": {name: list(value) for name, value in ORIGINAL.items()},
            "execution_sources": {name: list(pin(raw)) for name, raw in self.values.items()},
            "implementations": {name: list(pin(raw)) for name, (_path, raw)
                                in self.implementations.items()},
            "runner_only_process_identity_enoent_or_esrch": True,
            "reader_original_root_and_actual_selected_runner": True,
            "cases_and_control_script_unchanged": True,
            "case_count": 38, "process_timeout_seconds": 180,
            "physical_reader_timeout_seconds": 120,
            "whole_pipeline_qualified": False,
            "historical_pass_relabelled": False, "production_activated": False,
        }
        self.values[RECEIPT] = encoded(self.description)
        if create:
            write_closure(self.private, self.values)
        self.check_private()
        self.file_identities = {name: _identity(self.private / name) for name in MEMBERS}
        self.directory_identities = {name: _identity(self.private / name, True) for name in DIRECTORIES}
        self.verify()

    def check_private(self):
        require(closure(self.private) == self.values,
                "complete selected real-OS source or explicit receipt differs")

    def verify(self):
        require(all(ordinary(path.parent, path.name) == raw
                    for path, raw in self.implementations.values()),
                "real-OS profile implementation changed")
        require(encoded(preparation.snapshot(self.source)) == encoded(self.expected),
                "complete original source changed during real-OS selection")
        self.check_private()
        require(all(_identity(self.private / name) == value
                    for name, value in self.file_identities.items())
                and all(_identity(self.private / name, True) == value
                        for name, value in self.directory_identities.items()),
                "selected real-OS member or named directory identity changed")
        return self.description.copy()

    def transport(self):
        self.verify()
        return closure(self.private)

    def command(self, arguments, relative, *, timeout_seconds):
        require(relative in (RUNNER, CONTROLS)
                and type(timeout_seconds) is int and timeout_seconds == 180,
                "only the two original real-OS commands with original 180-second budgets may select")
        require(type(arguments) is list and len(arguments) >= 4
                and all(type(value) is str for value in arguments)
                and arguments[1:3] == ["-I", "-B"]
                and arguments[3] == str(self.source / relative),
                "exact original isolated real-OS command required")
        if relative == RUNNER:
            require(arguments.count("--cases-source") == 1
                    and arguments[arguments.index("--cases-source") + 1] == str(self.source / CASES)
                    and arguments.count("--jobs") == 1
                    and arguments[arguments.index("--jobs") + 1] == "2"
                    and "--names" not in arguments,
                    "complete original cases, jobs, or selected-case scope differs")
        self.check_private()
        result = arguments.copy()
        result[3] = str(self.private / relative)
        require(result[:3] + result[4:] == arguments[:3] + arguments[4:],
                "real-OS selection changed original arguments")
        return result

    def module(self, relative):
        require(relative in (READER, CONTROLS), "unregistered selected consumer")
        self.check_private()
        raw = ordinary(self.private, relative)
        module = types.ModuleType("_selected_real_os_" + Path(relative).stem)
        module.__file__, module.__package__ = str(self.private / relative), ""
        exec(compile(raw, module.__file__, "exec"), module.__dict__)
        if relative == READER:
            require(module.ROOT == self.source and module.RUNNER == self.private / RUNNER
                    and module.CASES == self.source / CASES
                    and module.BUILDER == self.source / "scripts/hia_native_shell_process_build.py"
                    and module.REFERENCE == self.source / "scripts/hia_native_shell_process_reference.py",
                    "selected reader source-location bindings differ")
        else:
            require(module.ROOT == self.private and module.SOURCE == self.private / CONTROLS
                    and module.READER == self.private / READER,
                    "selected physical-control closure differs")
        return module

    @contextmanager
    def bind(self, qualification):
        require(qualification.ROOT == self.source, "real-OS qualification root differs")
        self.verify()
        commands, modules = qualification.shell_process_test_commands, qualification._shell_test_module
        previous = sys.modules.get(READER_MODULE)
        if previous is not None:
            require(Path(previous.__file__).absolute() == self.source / READER,
                    "unknown existing shell real-OS reader owner")
        selected_reader = self.module(READER)

        def selected_commands(output, report):
            result = dict(commands(output, report))
            for relative in (RUNNER, CONTROLS):
                name = Path(relative).name
                require(name in result, "original real-OS command inventory omitted a required member")
                result[name] = self.command(result[name], relative, timeout_seconds=180)
            return result

        def selected_module(name):
            return self.module(CONTROLS) if name == Path(CONTROLS).name else modules(name)

        qualification.shell_process_test_commands = selected_commands
        qualification._shell_test_module = selected_module
        sys.modules[READER_MODULE] = selected_reader
        try:
            yield self
        finally:
            qualification.shell_process_test_commands, qualification._shell_test_module = commands, modules
            if previous is None:
                sys.modules.pop(READER_MODULE, None)
            else:
                sys.modules[READER_MODULE] = previous
            self.verify()

    @contextmanager
    def bind_original(self, original):
        require(original.ROOT == self.source, "original Rust comparison source differs")
        commands = original.shell_process_original_commands

        def selected_commands(output, report, rustc):
            result = dict(commands(output, report, rustc))
            require("shell-process-rust-compare" in result,
                    "original 38-case Rust comparison command is missing")
            result["shell-process-rust-compare"] = self.command(
                result["shell-process-rust-compare"], RUNNER, timeout_seconds=180)
            return result

        original.shell_process_original_commands = selected_commands
        try:
            yield self
        finally:
            original.shell_process_original_commands = commands
            self.verify()
