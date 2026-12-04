# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit equivalent hexadecimal reader profile for original filesystem gates.

The prepared source and its report remain unchanged. A private, complete copy
of the admitted selected source inventory carries one lexical predicate edit
and its five exact source bindings. The original cases, processes and budgets
are selected through their original functions. This module grants no gate PASS.
"""
from __future__ import annotations

from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import threading
import types

import hia_native_prepare as preparation

PROFILE = "hepta.runtime.filesystem-even-lowercase-hex.v1"
RECEIPT = "filesystem-profile.json"
ORACLE = "tests/hia_native/filesystem_sdk_oracle/"
PUBLIC = "tests/hia_native/filesystem_public/"
READER = ORACLE + "strict_reference.py"
PIPELINE = "scripts/hia_native_filesystem_public_pipeline.py"
BUILD_PIPELINE = "scripts/hia_native_filesystem_public_build.py"
MODULE = "hia_native_filesystem_public_pipeline"
DRIVERS = ("native_capture.py", "replay_original.py", "strict_original.py")
ORIGINAL = {
    READER: (63637, "cbf0848f546425a0b825ac7dbe9741e891e7c78b7c932a5b6e7ce602443e3c4d"),
    ORACLE + "source_manifest.json": (5540, "2b5d248205c92672ea596555106772387dccc5d5659714be4d32390273b182e9"),
    PUBLIC + "native_capture.py": (23013, "42f95c2483ea221fee5773ec9070162133f5b29d5d7325ce6a712a2244d10793"),
    PUBLIC + "replay_original.py": (16282, "920624709fd3c0f7ed56bf8635868192277e7bf9bccbc7d3fde3bee2945c8946"),
    PUBLIC + "strict_original.py": (28638, "f82764284e8f5be04e1ee84696198ffb957741ef540717d33dd75139b09f4f9c"),
    PUBLIC + "source_manifest.json": (1596, "c6dfd5ddb7dafb6a4434d3d5fafe1ce36f3437fc1eecfc098582f642809bd27e"),
}
EXECUTION = {
    READER: (63654, "68c698e99e0b0bd7f5b5a472933f45a17d81681fe27738f2ce6bf494026269eb"),
    ORACLE + "source_manifest.json": (5540, "ff8991776831abae9912d758fceeb6fd5d2bff5fd5d0ff7fa28aa6adc402f2e1"),
    PUBLIC + "native_capture.py": (23013, "5c06e8cbf83d1293f5977c197328b0e783d7d934b1fcf691024db74e5260edce"),
    PUBLIC + "replay_original.py": (16282, "5c1f45680674b06795e240633c75014691d5554da380ddeabb581076500b83e8"),
    PUBLIC + "strict_original.py": (28638, "45f6623eb67d42e3958856ae351e739e773b3b07d52b3dcc361b7e20b0cae595"),
    PUBLIC + "source_manifest.json": (1596, "a333acfb394170ae1ab0855d9fcc56e2ebb2894c5ac5a75bdc44fc489ac6f425"),
}
MEMBERS = tuple(sorted(ORIGINAL)) + (RECEIPT,)
BEFORE = b"type(value) is str and re.fullmatch(r'(?:[0-9a-f]{2})*', value) is not None"
AFTER = b"type(value) is str and len(value) % 2 == 0 and re.fullmatch(r'[0-9a-f]*', value) is not None"
CHECKS = {
    "test_filesystem_public.py": "tests/hia_native/test_filesystem_public.py",
    "filesystem-public-original": "tests/hia_native/test_filesystem_public_original.py",
    "test_filesystem_public_original_evidence.py": "tests/hia_native/test_filesystem_public_original_evidence.py",
}


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode()


def unique_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate filesystem profile key")
            result[key] = value
        return result
    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def inventory_pin(raw, mode):
    return dict(pin(raw), git_blob=hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
                mode=mode)


def ordinary(root, name):
    value = preparation.fusion_regular(Path(root), name)
    require(value is not None, "missing filesystem profile member: " + name)
    return value[0]


def _pretty(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2) + "\n").encode()


def successors(original):
    """Derive all six whole files and reverse every changed source binding."""
    require(set(original) == set(ORIGINAL), "exact six original source members required")
    for name, raw in original.items():
        require(type(raw) is bytes and (len(raw), hashlib.sha256(raw).hexdigest()) == ORIGINAL[name],
                "complete original source differs: " + name)
    old = original[READER]
    require(old.count(BEFORE) == 1, "one original hexadecimal predicate required")
    result = {READER: old.replace(BEFORE, AFTER)}
    require(result[READER].count(AFTER) == 1 and result[READER].replace(AFTER, BEFORE) == old,
            "hexadecimal predicate full inverse differs")
    for name in DRIVERS:
        path = PUBLIC + name
        before = ("FROZEN_READER = " + repr(pin(old))).encode()
        after = ("FROZEN_READER = " + repr(pin(result[READER]))).encode()
        require(original[path].count(before) == 1, "one original frozen reader declaration required")
        result[path] = original[path].replace(before, after)
        require(result[path].count(after) == 1 and result[path].replace(after, before) == original[path],
                "driver source binding full inverse differs")
    for path in (ORACLE + "source_manifest.json", PUBLIC + "source_manifest.json"):
        before = unique_json(original[path])
        require(_pretty(before) == original[path], "complete original manifest encoding differs")
        after = copy.deepcopy(before)
        if path.startswith(ORACLE):
            require(after["reference_reader"] == dict(pin(old), source=READER),
                    "original reference reader manifest differs")
            after["reference_reader"].update(pin(result[READER]))
            inverse = copy.deepcopy(after)
            inverse["reference_reader"] = before["reference_reader"]
        else:
            for name in DRIVERS:
                require(before[name] == pin(original[PUBLIC + name]), "original driver manifest differs")
                after[name] = pin(result[PUBLIC + name])
            inverse = copy.deepcopy(after)
            for name in DRIVERS:
                inverse[name] = before[name]
        require(_pretty(inverse) == original[path], "complete manifest inverse differs")
        result[path] = _pretty(after)
    require(set(result) == set(EXECUTION), "execution source member domain differs")
    for name, raw in result.items():
        require((len(raw), hashlib.sha256(raw).hexdigest()) == EXECUTION[name],
                "complete execution source differs: " + name)
    return result


def _relative(name):
    path = Path(name)
    require(type(name) is str and path.parts and not path.is_absolute()
            and all(part not in (".", "..") for part in path.parts)
            and path.as_posix() == name, "ordinary canonical relative member required")
    return path.parts


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _binding(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid)


@contextmanager
def _parent(root, name, *, changing=False):
    parts = _relative(name)
    root = Path(root).absolute()
    require(root.resolve(strict=True) == root, "source root alias refused")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY
    descriptor = os.open(root, flags)
    held = [(descriptor, None, None, os.fstat(descriptor))]
    try:
        for part in parts[:-1]:
            child = os.open(part, flags, dir_fd=descriptor)
            held.append((child, descriptor, part, os.fstat(child)))
            descriptor = child
        yield descriptor, parts[-1]
    finally:
        try:
            stamp = _binding if changing else _stamp
            for descriptor, parent, leaf, before in reversed(held):
                named = os.stat(root, follow_symlinks=False) if parent is None else os.stat(
                    leaf, dir_fd=parent, follow_symlinks=False)
                require(stamp(os.fstat(descriptor)) == stamp(before) == stamp(named),
                        "source ancestor changed or redirected: " + name)
        finally:
            for descriptor, _parent_fd, _leaf, _before in reversed(held):
                os.close(descriptor)


@contextmanager
def _held_file(root, name):
    with _parent(root, name) as (parent, leaf):
        descriptor = os.open(leaf, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            before = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                    "unique ordinary source member required: " + name)
            yield descriptor, before
            require(_stamp(os.fstat(descriptor)) == _stamp(before)
                    == _stamp(os.stat(leaf, dir_fd=parent, follow_symlinks=False)),
                    "source member changed or replaced: " + name)
        finally:
            os.close(descriptor)


@contextmanager
def _new_file(root, name, mode):
    with _parent(root, name, changing=True) as (parent, leaf):
        descriptor = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                             0o600, dir_fd=parent)
        try:
            yield descriptor
            os.fchmod(descriptor, mode)
            os.fsync(descriptor)
            actual = os.fstat(descriptor)
            require(stat.S_ISREG(actual.st_mode) and actual.st_nlink == 1
                    and stat.S_IMODE(actual.st_mode) == mode
                    and _stamp(actual) == _stamp(os.stat(leaf, dir_fd=parent, follow_symlinks=False)),
                    "private source member write redirected: " + name)
            os.fsync(parent)
        finally:
            os.close(descriptor)


def _write(descriptor, raw):
    view = memoryview(raw)
    while view:
        count = os.write(descriptor, view)
        require(count > 0, "private source short write")
        view = view[count:]


def _make_private(root, names):
    require(root.parent.resolve(strict=True) == root.parent, "ordinary existing private parent required")
    with _parent(root.parent, root.name, changing=True) as (parent, leaf):
        os.mkdir(leaf, 0o700, dir_fd=parent)
        descriptor = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            os.fchmod(descriptor, 0o700)
            require(_binding(os.fstat(descriptor)) == _binding(os.stat(leaf, dir_fd=parent, follow_symlinks=False)),
                    "new private directory redirected")
            os.fsync(descriptor)
            os.fsync(parent)
        finally:
            os.close(descriptor)
    directories = {str(parent) for name in names for parent in Path(name).parents if str(parent) != "."}
    for name in sorted(directories, key=lambda value: (value.count("/"), value)):
        with _parent(root, name, changing=True) as (parent, leaf):
            os.mkdir(leaf, 0o700, dir_fd=parent)
            descriptor = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                os.fchmod(descriptor, 0o700)
                require(_binding(os.fstat(descriptor)) == _binding(os.stat(leaf, dir_fd=parent, follow_symlinks=False)),
                        "new private ancestor redirected")
                os.fsync(descriptor)
                os.fsync(parent)
            finally:
                os.close(descriptor)


def _copy(source, private, name, expected, replacement):
    with _held_file(source, name) as (reader, before):
        require(before.st_size == expected["bytes"] and stat.S_IMODE(before.st_mode) == expected["mode"],
                "original copy member metadata differs: " + name)
        sha256 = hashlib.sha256()
        blob = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
        size = 0
        with _new_file(private, name, expected["mode"]) as writer:
            while chunk := os.read(reader, 1 << 20):
                size += len(chunk)
                sha256.update(chunk)
                blob.update(chunk)
                if replacement is None:
                    _write(writer, chunk)
            require(dict(bytes=size, sha256=sha256.hexdigest(), git_blob=blob.hexdigest(), mode=expected["mode"])
                    == expected, "complete original copy source differs: " + name)
            if replacement is not None:
                _write(writer, replacement)


def _identities(root, names):
    """Fresh leaf identities with retained, named-verified directory ancestors.

    Only directory traversal is shared within this call. Every selected leaf
    is independently opened and checked against both its held and named
    identity. Callers still perform each original complete-byte snapshot.
    """
    ordered = sorted(names)
    if not ordered:
        return {}
    tree = {}
    for name in ordered:
        parts = _relative(name)
        node = tree
        for part in parts[:-1]:
            child = node.setdefault(part, {})
            require(type(child) is dict, "source file/directory member conflict")
            node = child
        leaves = node.setdefault(parts[-1], [])
        require(type(leaves) is list, "source file/directory member conflict")
        leaves.append(name)

    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    result = {}

    def leaf_identity(parent, leaf, name):
        descriptor = os.open(leaf, flags | os.O_NONBLOCK, dir_fd=parent)
        try:
            before = os.fstat(descriptor)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                    "unique ordinary source member required: " + name)
            result[name] = _stamp(before)
            require(_stamp(os.fstat(descriptor)) == _stamp(before)
                    == _stamp(os.stat(leaf, dir_fd=parent, follow_symlinks=False)),
                    "source member changed or replaced: " + name)
        finally:
            os.close(descriptor)

    def walk(parent, entries, prefix):
        for leaf, child in sorted(entries.items()):
            name = prefix + "/" + leaf if prefix else leaf
            if type(child) is list:
                for selected in child:
                    leaf_identity(parent, leaf, selected)
                continue
            descriptor = os.open(leaf, flags | os.O_DIRECTORY, dir_fd=parent)
            try:
                before = os.fstat(descriptor)
                try:
                    walk(descriptor, child, name)
                finally:
                    require(_stamp(os.fstat(descriptor)) == _stamp(before)
                            == _stamp(os.stat(leaf, dir_fd=parent, follow_symlinks=False)),
                            "source ancestor changed or redirected: " + name)
            finally:
                os.close(descriptor)

    root = Path(root).absolute()
    require(root.resolve(strict=True) == root, "source root alias refused")
    descriptor = os.open(root, flags | os.O_DIRECTORY)
    try:
        before = os.fstat(descriptor)
        try:
            walk(descriptor, tree, "")
        finally:
            require(_stamp(os.fstat(descriptor)) == _stamp(before)
                    == _stamp(os.stat(root, follow_symlinks=False)),
                    "source ancestor changed or redirected: " + str(root))
    finally:
        os.close(descriptor)
    return dict(sorted(result.items()))


def _namespace(root):
    """Enumerate every private entry, including normally ignored cache names."""
    require(root.resolve(strict=True) == root, "private source root alias refused")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    files, directories = {}, {}

    def walk(descriptor, prefix):
        before = os.fstat(descriptor)
        require(stat.S_IMODE(before.st_mode) == 0o700, "private directory mode differs")
        directories[prefix] = _stamp(before)
        with os.scandir(descriptor) as entries:
            names = sorted(entry.name for entry in entries)
        for name in names:
            relative = prefix + "/" + name if prefix else name
            info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, flags, dir_fd=descriptor)
                try:
                    require(_stamp(os.fstat(child)) == _stamp(info), "private ancestor replaced before scan")
                    walk(child, relative)
                    require(_stamp(os.fstat(child)) == _stamp(os.stat(name, dir_fd=descriptor, follow_symlinks=False)),
                            "private ancestor replaced during scan")
                finally:
                    os.close(child)
            else:
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "private alias or special member refused")
                files[relative] = _stamp(info)
        require(_stamp(os.fstat(descriptor)) == _stamp(before), "private directory changed during scan")

    descriptor = os.open(root, flags)
    try:
        walk(descriptor, "")
        require(_stamp(os.fstat(descriptor)) == _stamp(os.stat(root, follow_symlinks=False)),
                "private root replaced during scan")
    finally:
        os.close(descriptor)
    return files, directories


class Selection:
    """One explicit profile over the complete admitted selected source inventory."""

    def __init__(self, source, private, expected_inventory, *, create):
        self.source, self.private = Path(source).absolute(), Path(private).absolute()
        require(self.source.resolve(strict=True) == self.source, "ordinary original source required")
        require(self.private != self.source and self.source not in self.private.parents,
                "private execution closure must be outside the original source")
        require(type(expected_inventory) is dict and expected_inventory, "complete original inventory required")
        self.expected = unique_json(encoded(expected_inventory))
        for name, row in self.expected.items():
            _relative(name)
            require(set(row) == {"bytes", "sha256", "git_blob", "mode"}
                    and type(row["bytes"]) is int and row["bytes"] >= 0
                    and type(row["mode"]) is int and 0 <= row["mode"] <= 0o777,
                    "complete original inventory row differs")
        require(set(ORIGINAL) <= set(self.expected), "original inventory omits selected sources")
        require(preparation.snapshot(self.source) == self.expected, "complete original source inventory differs")
        original = {name: ordinary(self.source, name) for name in ORIGINAL}
        self.successors = successors(original)
        self.selected_inventory = copy.deepcopy(self.expected)
        for name, raw in original.items():
            require(inventory_pin(raw, self.expected[name]["mode"]) == self.expected[name],
                    "original source inventory binding differs")
            self.selected_inventory[name] = inventory_pin(self.successors[name], self.expected[name]["mode"])
        self.implementation = ordinary(Path(__file__).absolute().parent, Path(__file__).name)
        self.description = {
            "schema": PROFILE,
            "original_source_root": str(self.source),
            "private_source_root": str(self.private),
            "original_inventory_sha256": hashlib.sha256(encoded(self.expected)).hexdigest(),
            "original_inventory_files": len(self.expected),
            "execution_inventory_sha256": hashlib.sha256(encoded(self.selected_inventory)).hexdigest(),
            "execution_inventory_files": len(self.selected_inventory),
            "original": {name: self.expected[name] for name in sorted(ORIGINAL)},
            "execution": {name: self.selected_inventory[name] for name in sorted(EXECUTION)},
            "implementation": pin(self.implementation),
            "only_even_lowercase_hex_predicate_and_five_source_bindings_change": True,
            "original_source_inventory_domain": "hia_native_prepare.snapshot",
            "per_process_timeout_seconds": 180,
            "original_negative_controls": 42,
            "original_relocations": 2,
            "whole_pipeline_qualified": False,
            "historical_pass_relabelled": False,
            "production_activated": False,
        }
        if create:
            _make_private(self.private, self.expected)
            for name, row in sorted(self.expected.items()):
                _copy(self.source, self.private, name, row, self.successors.get(name))
            with _new_file(self.private, RECEIPT, 0o400) as descriptor:
                _write(descriptor, encoded(self.description))
        self.check_private()
        self.files, self.directories = _namespace(self.private)
        self.source_files = _identities(self.source, self.expected)
        require(preparation.snapshot(self.source) == self.expected, "original source changed during profile admission")

    def check_private(self):
        files, directories = _namespace(self.private)
        expected_directories = {""} | {str(parent) for name in self.expected for parent in Path(name).parents
                                        if str(parent) != "."}
        require(set(files) == set(self.expected) | {RECEIPT} and set(directories) == expected_directories,
                "private source closure has omitted or additional entries")
        require(preparation.snapshot(self.private) == self.selected_inventory,
                "complete private source inventory differs")
        require(ordinary(self.private, RECEIPT) == encoded(self.description)
                and stat.S_IMODE((self.private / RECEIPT).lstat().st_mode) == 0o400,
                "complete explicit filesystem profile receipt differs")
        for name, expected in self.successors.items():
            require(ordinary(self.private, name) == expected, "selected source differs from exact successor")

    def verify(self):
        require(ordinary(Path(__file__).absolute().parent, Path(__file__).name) == self.implementation,
                "filesystem profile implementation changed")
        require(preparation.snapshot(self.source) == self.expected, "complete original source changed")
        require(_identities(self.source, self.expected) == self.source_files, "original source member identity changed")
        self.check_private()
        require(_namespace(self.private) == (self.files, self.directories), "private source identity changed")
        return copy.deepcopy(self.description)

    def transport(self):
        """Seven exact members; unmodified source bytes come from the admitted root."""
        self.verify()
        return {name: ordinary(self.private, name) for name in MEMBERS}

    def project_report(self, report):
        require(type(report) is dict and type(report.get("source_sha256")) is dict,
                "original source-bound report required")
        source = report["source_sha256"]
        require(all(source.get(name) == row[1] for name, row in ORIGINAL.items()),
                "report does not name the six original sources")
        result = dict(report)
        result["source_sha256"] = dict(source)
        for name, row in EXECUTION.items():
            result["source_sha256"][name] = row[1]
        return result

    @contextmanager
    def bind(self, qualification):
        """Route only the original filesystem entry points and process CWD.

        The outer dispatcher must first admit the original prepared source. It
        must transport this receipt and reopen the same closure for collection.
        Original record_check code is cloned with only its ROOT global changed;
        it still writes the unprojected report and retains its original budgets.
        """
        require(qualification.ROOT == self.source, "qualification original source differs")
        require(PIPELINE in self.expected and BUILD_PIPELINE in self.expected,
                "complete original inventory omits filesystem readers")
        self.verify()
        previous_module = sys.modules.get(MODULE)
        original_record = qualification.record_check
        require(isinstance(original_record, types.FunctionType), "original record_check function required")
        globals_view = dict(original_record.__globals__)
        require(globals_view.get("ROOT") == self.source, "record_check original source global differs")
        globals_view["ROOT"] = self.private
        private_record = types.FunctionType(original_record.__code__, globals_view, original_record.__name__,
                                            original_record.__defaults__, original_record.__closure__)
        private_record.__kwdefaults__ = copy.copy(original_record.__kwdefaults__)
        private_record.__annotations__ = dict(original_record.__annotations__)
        native_commands, native_claimed = set(), set()
        native_lock = threading.Lock()

        def record(output, report, **options):
            name, command = options.get("name"), options.get("command")
            script = command[3] if type(command) is list and len(command) >= 4 else None
            selected_scripts = {str(self.private / path) for path in CHECKS.values()}
            if name in CHECKS or script in selected_scripts:
                require(name in CHECKS and type(command) is list and len(command) >= 4
                        and all(type(value) is str for value in command)
                        and command[1:3] == ["-I", "-B"] and script == str(self.private / CHECKS[name])
                        and type(options.get("timeout")) in (int, float) and options["timeout"] == 180,
                        "original filesystem process identity or 180-second budget differs")
                if "source_sha256" in report:
                    self.project_report(report)
                else:
                    # The unchanged partition scheduler owns one two-key report
                    # per early process. Its whole parent report was admitted
                    # while registering the exact command below. Keep this
                    # private report byte domain for original Checks.collect.
                    key = (str(Path(output).absolute()), tuple(command))
                    require(name == "test_filesystem_public.py" and type(report) is dict
                            and report == {"phase": "native_components", "checks": []}
                            and set(options) == {"name", "command", "timeout", "env", "report_path", "record_identity"}
                            and type(options["timeout"]) is int and type(options["env"]) is dict
                            and options["record_identity"] is False
                            and options["report_path"] == Path(output) / "current-native-schedule-view" / (name + ".execution.json"),
                            "original early filesystem execution receipt differs")
                    with native_lock:
                        require(key in native_commands and key not in native_claimed,
                                "early filesystem command was not selected from an admitted parent report")
                        native_claimed.add(key)
                return private_record(output, report, **options)
            return original_record(output, report, **options)

        raw = ordinary(self.private, PIPELINE)
        require(raw == ordinary(self.source, PIPELINE), "filesystem pipeline source must remain unchanged")
        selected = types.ModuleType("_explicit_filesystem_even_hex_v1")
        selected.__file__ = str(self.private / PIPELINE)
        exec(compile(raw, selected.__file__, "exec"), selected.__dict__)
        # The unchanged build reader records its own __file__ as an artifact.
        # Keep that actual identity inside the selected source, without changing
        # the shared build module used concurrently by unrelated owners.
        build_raw = ordinary(self.private, BUILD_PIPELINE)
        require(build_raw == ordinary(self.source, BUILD_PIPELINE),
                "filesystem build reader source must remain unchanged")
        build = types.ModuleType("_explicit_filesystem_even_hex_build_v1")
        build.__file__ = str(self.private / BUILD_PIPELINE)
        exec(compile(build_raw, build.__file__, "exec"), build.__dict__)
        def scoped_build_for(function):
            def call(*args, **kwargs):
                # Each unchanged build reader adds a private scripts path. End
                # that effect at this call, before its caller imports anything.
                scripts = str(self.private / "scripts")
                previous_count = sys.path.count(scripts)
                try:
                    return function(*args, **kwargs)
                finally:
                    for _ in range(max(0, sys.path.count(scripts) - previous_count)):
                        sys.path.remove(scripts)
            call.__wrapped__ = function
            return call

        selected.dual_build_evidence = scoped_build_for(build.dual_build_evidence)
        original_load = selected.load

        def selected_load(root, name, namespace):
            loaded = original_load(root, name, namespace)
            if name != "tests/hia_native/filesystem_public/strict_native.py":
                return loaded
            require(Path(root).absolute() == self.private
                    and namespace in ("_hia_filesystem_public_native", "_hia_filesystem_public_complete")
                    and Path(loaded.__file__) == self.private / name,
                    "selected filesystem SDK loader identity differs")
            original_sdk_load = loaded.load

            def selected_sdk_load(path, name, expected=None):
                graph = original_sdk_load(path, name, expected)
                if Path(path).absolute() == self.private / BUILD_PIPELINE:
                    require(name == "_fs_final_dual_build"
                            and expected == self.expected[BUILD_PIPELINE]["sha256"]
                            and Path(graph.__file__) == self.private / BUILD_PIPELINE,
                            "selected nested build reader identity differs")
                    graph.dual_build_evidence = scoped_build_for(graph.dual_build_evidence)
                return graph

            selected_sdk_load.__wrapped__ = original_sdk_load
            loaded.load = selected_sdk_load
            return loaded

        selected_load.__wrapped__ = original_load
        selected.load = selected_load
        adapter = types.ModuleType(MODULE)
        adapter.__dict__.update(selected.__dict__)
        adapter.__name__ = MODULE

        def root(value):
            require(Path(value).absolute() in (self.source, self.private), "unselected filesystem source root")
            return self.private

        def simple(name):
            original = getattr(selected, name)
            def call(source, *args, **kwargs):
                return original(root(source), *args, **kwargs)
            return call

        def with_report(name):
            original = getattr(selected, name)
            def call(source, output, report, *args, **kwargs):
                result = original(root(source), output, self.project_report(report), *args, **kwargs)
                if name == "test_commands":
                    require(type(result) is dict and "test_filesystem_public.py" in result,
                            "original filesystem command inventory differs")
                    command = result["test_filesystem_public.py"]
                    require(type(command) is list and len(command) >= 4
                            and all(type(value) is str for value in command)
                            and command[1:3] == ["-I", "-B"]
                            and command[3] == str(self.private / CHECKS["test_filesystem_public.py"]),
                            "selected original filesystem command differs")
                    with native_lock:
                        native_commands.add((str(Path(output).absolute()), tuple(command)))
                return result
            return call

        for name in ("producer_sources", "prepare_native", "original_command", "full_original"):
            setattr(adapter, name, simple(name))
        for name in ("test_commands", "native_evidence", "native_fixture_evidence", "retained_original"):
            setattr(adapter, name, with_report(name))

        def execute(source, output, report, rustc, callback, completed):
            require(callback in (original_record, record), "unselected filesystem record_check alias")
            projected = self.project_report(report)
            def check(actual_output, actual_report, **options):
                require(actual_report is projected and actual_output == output, "filesystem report projection escaped")
                return record(actual_output, report, **options)
            return selected.execute_original(root(source), output, projected, rustc, check, completed)

        adapter.execute_original = execute
        rust = sys.modules.get("compare_hia_runtime_rust")
        if rust is not None:
            require(rust.record_check is original_record, "unknown cached Rust record_check alias")
        sys.modules[MODULE] = adapter
        qualification.record_check = record
        if rust is not None:
            rust.record_check = record
        try:
            yield self
        finally:
            qualification.record_check = original_record
            imported_rust = sys.modules.get("compare_hia_runtime_rust")
            if imported_rust is not None and imported_rust.record_check is record:
                imported_rust.record_check = original_record
            if previous_module is None:
                sys.modules.pop(MODULE, None)
            else:
                sys.modules[MODULE] = previous_module
            self.verify()
