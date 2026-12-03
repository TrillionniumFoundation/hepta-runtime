# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit copied-source fixtures and their independent view evidence consumer.

The historical prepared source is never rewritten. Three selected test files
replace only their source hard-link loop with the original admitted copy helper,
and take their original source root as an explicit argument. Their actual argv,
file SHA and stdout remain real. This profile reuses the unchanged native
evidence readers and independently admits the selected control executions; it
does not pretend that the old qualification consumer admitted a new test file.
"""
from __future__ import annotations

from contextlib import contextmanager
import copy
import hashlib
import math
import os
from pathlib import Path
import re
import stat
import sys
import threading
import types

import hia_native_prepare as preparation
import hia_native_filesystem_hex_profile as filesystem

PROFILE = "hepta.runtime.view-fixture-copy.v1"
RECEIPT = "view-fixture-profile.json"
TRANSPORT = "current-view-fixture-copy-v1"
HELPER = "tests/hia_native/evidence_snapshot.py"
HELPER_PIN = {"bytes":4864,"sha256":"8324fb0e75d17bb9fafc721b4365e0395eb9585e1ed6fc9f1f5b1fdd0bca6ed6"}
ORIGINAL = {
    "tests/hia_native/test_view_search_native_evidence.py": {
        "bytes": 6660,
        "sha256": "022cf7b1525c7eb3e50c04961a52d223f4b69a681e1e53860660744741bd2118"
    },
    "tests/hia_native/test_view_regex_search_native_evidence.py": {
        "bytes": 6708,
        "sha256": "cfd476a540c2f124b7295cc8968165b835edff2dd0d1fdddd949f659b83a6cf0"
    },
    "tests/hia_native/test_view_regex_search_public_evidence.py": {
        "bytes": 6445,
        "sha256": "e177cd249271425a49f01012f7cf66a01607f3b790d78c37b5f6962a080cfc88"
    }
}
EXECUTION = {
    "tests/hia_native/test_view_search_native_evidence.py": {
        "bytes": 6802,
        "sha256": "992649f4c1ff47e96601da47a8a116be05f2286f74974902c07656b6c28d7b48"
    },
    "tests/hia_native/test_view_regex_search_native_evidence.py": {
        "bytes": 6850,
        "sha256": "897238ec733e21a7b972454544193bd5594503410aeb6fa3bdf7346ad93808db"
    },
    "tests/hia_native/test_view_regex_search_public_evidence.py": {
        "bytes": 6588,
        "sha256": "6d49cd9aa746fff8908db665d6d47ef8bbae1e535a3d6fb455d65f7c5f7768e4"
    }
}
READERS = {
    "scripts/hia_native_view_search_qualification.py": {
        "bytes": 27543,
        "sha256": "2babf310e0f126e374ee992aa42bb4aaa754d0987ba32587aebbe2cc023003bd"
    },
    "scripts/hia_native_view_regex_search_qualification.py": {
        "bytes": 27622,
        "sha256": "0f129fd29348ef665fe053780889c0237aa7c0540a690026adf22a069a1ef21a"
    },
    "scripts/hia_native_view_regex_search_public_qualification.py": {
        "bytes": 30046,
        "sha256": "b2c782109e6daba7f789d552116dc1042f7e2a05f7e7681d7449e1af690be3ff"
    }
}
MEMBERS = tuple(sorted(ORIGINAL)) + (RECEIPT,)
CHECKS = {
    "test_view_search_native_evidence.py": ("hia_native_view_search_qualification", "view_search_evidence"),
    "test_view_regex_search_native_evidence.py": ("hia_native_view_regex_search_qualification", "view_regex_search_evidence"),
    "test_view_regex_search_public_evidence.py": ("hia_native_view_regex_search_public_qualification", "view_regex_search_public_evidence"),
}
BEFORE_ROOT = b"ROOT=Path(__file__).resolve().parents[2]\nsys.path.insert(0,str(ROOT/'scripts'))\n"
AFTER_ROOT = b"""if len(sys.argv)!=2:
 raise ValueError('one explicit original source root argument required')
ROOT=Path(sys.argv[1]).absolute()
if str(ROOT)!=sys.argv[1] or ROOT.resolve(strict=True)!=ROOT:
 raise ValueError('original source root must be canonical and absolute')
sys.path.insert(0,str(ROOT/'scripts'))
sys.path.insert(0,str(ROOT/'tests/hia_native'))
from evidence_snapshot import copy_evidence_files
"""
BEFORE_DIRECTORY = b"cls.source=Path(cls.temporary.name)/'runtime';cls.source.mkdir()"
AFTER_DIRECTORY = b"cls.source=Path(cls.temporary.name)/'runtime'"


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return filesystem.encoded(value)


def pin(raw):
    return filesystem.pin(raw)


def exact(left, right, message):
    require(encoded(left) == encoded(right), message)


def relative(name):
    require(type(name) is str and name and not Path(name).is_absolute()
            and str(Path(name)) == name and "\\" not in name
            and all(part not in ("", ".", "..") for part in Path(name).parts),
            "ordinary relative fixture member required")
    return name


def read_file(root, name):
    """One held file descriptor, complete bytes and original namespace checks."""
    relative(name)
    with filesystem._held_file(Path(root).absolute(), name) as (descriptor, before):
        chunks = []
        while block := os.read(descriptor, 1 << 20):
            chunks.append(block)
        raw = b"".join(chunks)
        require(len(raw) == before.st_size, "complete fixture read extent differs")
        return raw, stat.S_IMODE(before.st_mode)


def successors(original):
    require(set(original) == set(ORIGINAL), "exact three original fixtures required")
    result = {}
    for name, raw in original.items():
        exact(pin(raw), ORIGINAL[name], "complete original fixture differs: " + name)
        digest = (b"q.identity(original)['sha256']" if "public" in name
                  else b"q.digest(original.read_bytes())")
        before_copy = (
            b"  for name,digest in cls.baseline['source_sha256'].items():\n"
            b"   original=ROOT/name;assert " + digest + b"==digest\n"
            b"   target=cls.source/name;target.parent.mkdir(parents=True,exist_ok=True);os.link(original,target)\n"
        )
        after_copy = b"  copy_evidence_files(ROOT,cls.source,cls.baseline['source_sha256'])\n"
        edits = ((BEFORE_ROOT, AFTER_ROOT), (BEFORE_DIRECTORY, AFTER_DIRECTORY),
                 (before_copy, after_copy))
        current = raw
        for before, after in edits:
            require(current.count(before) == 1, "one complete fixture edit required")
            current = current.replace(before, after)
        inverse = current
        for before, after in reversed(edits):
            require(inverse.count(after) == 1, "one complete fixture inverse required")
            inverse = inverse.replace(after, before)
        require(inverse == raw, "complete original fixture inverse differs")
        exact(pin(current), EXECUTION[name], "complete execution fixture differs")
        result[name] = current
    return result


def closure(root, *, exact_modes=True):
    """Read the four complete members without following links or special files."""
    root = Path(root).absolute()
    expected_directories = {"", "tests", "tests/hia_native"}
    if exact_modes:
        files, directories = filesystem._namespace(root)
        require(set(files) == set(MEMBERS) and set(directories) == expected_directories,
                "fixture transport contains an omitted or additional member")
    else:
        # ZIP loses modes. Do not mutate anything until the original shard
        # receipt and every complete member byte have independently bound.
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        descriptor = os.open(root, flags)
        held = [(descriptor, root, os.fstat(descriptor))]
        try:
            require(set(os.listdir(descriptor)) == {"tests", RECEIPT}, "fixture transport root differs")
            child = os.open("tests", flags, dir_fd=descriptor)
            held.append((child, root / "tests", os.fstat(child)))
            require(set(os.listdir(child)) == {"hia_native"}, "fixture transport tests directory differs")
            leaf = os.open("hia_native", flags, dir_fd=child)
            held.append((leaf, root / "tests/hia_native", os.fstat(leaf)))
            require(set(os.listdir(leaf)) == {Path(name).name for name in ORIGINAL},
                    "fixture transport test file domain differs")
            for fd, path, before in held:
                require(filesystem._stamp(os.fstat(fd)) == filesystem._stamp(before)
                        == filesystem._stamp(path.lstat()), "fixture transport directory replaced")
        finally:
            for fd, _path, _before in reversed(held):
                os.close(fd)
    transport_directories = {name: filesystem._stamp((root / name).lstat())
                             for name in sorted(expected_directories)}
    values = {}
    for name in MEMBERS:
        raw, mode = read_file(root, name)
        require(not exact_modes or mode == 0o400, "fixture transport mode differs")
        if name != RECEIPT:
            exact(pin(raw), EXECUTION[name], "fixture transport execution source differs")
        values[name] = raw
    receipt = filesystem.unique_json(values[RECEIPT])
    require(type(receipt) is dict and receipt.get("schema") == PROFILE,
            "fixture transport profile differs")
    require(all(filesystem._stamp((root / name).lstat()) == before
                for name, before in transport_directories.items()),
            "fixture transport directory changed during complete read")
    if exact_modes:
        require(filesystem._namespace(root) == (files, directories),
                "fixture transport namespace changed during complete read")
    return values


def write_closure(root, values):
    require(set(values) == set(MEMBERS), "four complete fixture transport members required")
    root = Path(root).absolute()
    filesystem._make_private(root, MEMBERS)
    for name in MEMBERS:
        with filesystem._new_file(root, name, 0o400) as descriptor:
            filesystem._write(descriptor, values[name])
    require(closure(root) == values, "fixture transport complete write/readback differs")


class Selection:
    """Bind one full original inventory and three immutable execution fixtures."""

    def __init__(self, source, private, expected_inventory, *, create):
        self.source, self.private = Path(source).absolute(), Path(private).absolute()
        require(self.source.resolve(strict=True) == self.source
                and self.private != self.source and self.source not in self.private.parents,
                "fixture selection needs distinct canonical source and private roots")
        require(type(expected_inventory) is dict and expected_inventory,
                "complete original source inventory required")
        self.expected = filesystem.unique_json(encoded(expected_inventory))
        required = set(ORIGINAL) | set(READERS) | {HELPER}
        require(required <= set(self.expected), "original inventory omits fixture dependencies")
        for name, row in self.expected.items():
            relative(name)
            require(type(row) is dict and set(row) == {"bytes", "sha256", "git_blob", "mode"}
                    and type(row["bytes"]) is int and row["bytes"] >= 0
                    and type(row["mode"]) is int and 0 <= row["mode"] <= 0o777,
                    "complete original source row differs")
        require(preparation.snapshot(self.source) == self.expected,
                "complete original source differs before fixture selection")
        self.source_files = filesystem._identities(self.source, self.expected)
        original = {}
        for name in required:
            raw, mode = read_file(self.source, name)
            exact(filesystem.inventory_pin(raw, mode), self.expected[name],
                  "original fixture dependency differs")
            wanted = ORIGINAL.get(name, READERS.get(name, HELPER_PIN))
            exact(pin(raw), wanted, "fixed original fixture dependency differs")
            if name in ORIGINAL:
                original[name] = raw
        self.successors = successors(original)
        self.implementations = self.implementation_identity()
        self.description = {
            "schema": PROFILE,
            "original_source_root": str(self.source),
            "private_fixture_root": str(self.private),
            "original_inventory_files": len(self.expected),
            "original_inventory_sha256": hashlib.sha256(encoded(self.expected)).hexdigest(),
            "original_fixtures": {name: self.expected[name] for name in sorted(ORIGINAL)},
            "executed_fixtures": {name: filesystem.inventory_pin(self.successors[name], 0o400)
                                  for name in sorted(EXECUTION)},
            "copy_helper": {"path": HELPER, **self.expected[HELPER]},
            "original_readers": {name: self.expected[name] for name in sorted(READERS)},
            "implementations": self.implementations,
            "per_suite_timeout_seconds": 180,
            "groups_per_suite": 2,
            "refusal_controls_per_suite": 12,
            "original_working_directory": str(self.source),
            "required_original_root_argument": True,
            "original_native_evidence_reader_unchanged": True,
            "old_qualification_consumer_claimed_pass": False,
            "original_process_receipts_rewritten": False,
            "original_source_rewritten": False,
            "whole_pipeline_qualified": False,
            "historical_pass_relabelled": False,
            "production_activated": False,
        }
        values = {**self.successors, RECEIPT: encoded(self.description)}
        if create:
            write_closure(self.private, values)
        require(closure(self.private) == values, "reopened complete fixture selection differs")
        self.files, self.directories = filesystem._namespace(self.private)
        self.verify()
        self.readers = {}

    @staticmethod
    def implementation_identity():
        root = Path(__file__).absolute().parent
        return {name: pin(read_file(root, name)[0]) for name in
                (Path(__file__).name, "hia_native_filesystem_hex_profile.py")}

    def verify_selected(self):
        require(self.implementation_identity() == self.implementations,
                "fixture profile implementation changed")
        require(closure(self.private) == {**self.successors, RECEIPT: encoded(self.description)},
                "selected fixture complete bytes changed")
        require(filesystem._namespace(self.private) == (self.files, self.directories),
                "selected fixture identity changed")
        return copy.deepcopy(self.description)

    def verify(self):
        self.verify_selected()
        require(preparation.snapshot(self.source) == self.expected,
                "complete original source changed during fixture profile")
        require(filesystem._identities(self.source, self.expected) == self.source_files,
                "original source identity changed during fixture profile")
        return copy.deepcopy(self.description)

    def transport(self):
        self.verify()
        return closure(self.private)

    def original_report(self, report):
        require(type(report) is dict and type(report.get("source_sha256")) is dict,
                "original source-bound parent report required")
        require(all(report["source_sha256"].get(name) == row["sha256"]
                    for name, row in ORIGINAL.items()),
                "parent report does not retain the three original fixture pins")

    def command(self, name):
        require(name in CHECKS, "unknown selected view fixture")
        return [sys.executable, "-I", "-B", str(self.private / "tests/hia_native" / name),
                str(self.source)]

    def _load_reader(self, name):
        if name in self.readers:
            return self.readers[name]
        module_name = CHECKS[name][0]
        relative_path = "scripts/" + module_name + ".py"
        raw = read_file(self.source, relative_path)[0]
        exact(pin(raw), READERS[relative_path], "complete original native reader differs")
        reader = types.ModuleType("_explicit_copied_fixture_" + module_name)
        reader.__file__ = str(self.source / relative_path)
        exec(compile(raw, reader.__file__, "exec"), reader.__dict__)
        dependency = reader.mcp if "public" in name else reader.base
        expected_dependency = ("hia_native_runtime_mcp_evidence.py" if "public" in name
                               else "hia_native_view_call_qualification.py")
        require(Path(dependency.__file__).absolute() == self.source / "scripts" / expected_dependency,
                "native reader dependency came from another source root")
        dependency_path = "scripts/" + expected_dependency
        require(dependency_path in self.expected, "native reader dependency omitted from original inventory")
        raw, mode = read_file(self.source, dependency_path)
        exact(filesystem.inventory_pin(raw, mode), self.expected[dependency_path],
              "native reader dependency full bytes differ")
        self.readers[name] = reader
        return reader

    def _completed(self, name, output, report, native, reader, completed):
        """Independent selected-fixture consumer; original receipt bytes stay real."""
        output = Path(output).absolute()
        rows = [row for row in report.get("checks", []) if row.get("name") == name]
        require(len(rows) == 1, "one actual selected fixture execution required")
        row = rows[0]
        exact(row.get("command"), self.command(name), "actual selected fixture argv differs")
        require(type(row.get("exit_code")) is int and row["exit_code"] == 0
                and row.get("timed_out") is False and row.get("start_error") is None
                and type(row.get("timeout_seconds")) is int and row["timeout_seconds"] == 180
                and type(row.get("elapsed_seconds")) in (int, float)
                and math.isfinite(row["elapsed_seconds"]) and 0 <= row["elapsed_seconds"] <= 180,
                "selected fixture original deadline or completion differs")
        folder = report.get("check_artifact_directories", {}).get(name, ".")
        require(type(folder) is str, "selected fixture artifact directory differs")
        if folder == ".":
            prefix = ""
        else:
            prefix = relative(folder) + "/"
        streams = {}
        for suffix in ("stdout", "stderr"):
            path = prefix + name + "." + suffix
            raw, _mode = read_file(output, path)
            require(type(row.get(suffix + "_bytes")) is int,
                    "selected fixture stream extent must be an integer")
            exact(pin(raw), {"bytes": row[suffix + "_bytes"], "sha256": row.get(suffix + "_sha256")},
                  "complete selected fixture stream differs")
            streams[suffix] = (path, raw)
        summary = filesystem.unique_json(streams["stdout"][1])
        public = "public" in name
        controls = reader.PUBLIC_CONTROLS if public else reader.CONTROLS
        native_digest = (reader.sha(reader.compact(native)) if public
                         else reader.digest(reader.canonical(native)))
        schema = ("hepta.runtime.view-regex-search-public-evidence-tests.v1" if public else
                  "hepta.runtime.view-regex-search-evidence-tests.v1" if "regex" in name else
                  "hepta.runtime.view-search-evidence-tests.v1")
        fixture_path = "tests/hia_native/" + name
        reader_path = "scripts/" + CHECKS[name][0] + ".py"
        expected = {
            "schema": schema, "status": "PASS", "groups": 2, "test_groups": 2,
            "refusal_controls": 12, "failures": 0, "errors": 0, "skipped": 0,
            "controls": list(controls), "native_evidence_sha256": native_digest,
            "reader_sha256": READERS[reader_path]["sha256"],
            "test_sha256": EXECUTION[fixture_path]["sha256"],
            "new_native_calls": 0, "new_rust_processes": 0, "native_cases_added_by_replay": 0,
            "relocated_source_and_output_replay": True, "live_fixture_directories_required": False,
            "process_receipts_rewritten": False, "whole_view_replaced": False,
            "whole_runtime_replaced": False,
        }
        exact(summary, expected, "actual selected fixture stdout differs from complete native evidence")
        exact(row.get("summary"), summary, "selected fixture parsed stdout differs from raw stdout")
        stderr = streams["stderr"][1].decode("utf-8", "strict")
        require(len(re.findall(r"\.\.\. ok\n", stderr)) == 2
                and re.search(r"\nRan 2 tests in [0-9.]+s\n\nOK\n\Z", stderr),
                "both original selected fixture test groups must complete")
        if completed is not None:
            exact(list(completed(output, report, name)), [row, summary],
                  "original completed callback selected different raw evidence")
        for path, raw in streams.values():
            require(read_file(output, path)[0] == raw,
                    "selected fixture complete stream changed during admission")
        self.verify_selected()
        return row, streams

    def qualified(self, name, output, report, completed=None):
        self.verify_selected()
        reader = self._load_reader(name)
        native = (reader.public_native_evidence(self.source, output, report, completed)
                  if "public" in name else reader.native_evidence(self.source, output, report))
        row, streams = self._completed(name, output, report, native, reader, completed)
        result = copy.deepcopy(native)
        # Native receipts and native source identities retain their historical
        # meanings. Executed successor tests get a separate explicit binding.
        evidence = reader.mcp.Evidence(Path(output)) if "public" in name else reader.Evidence(self.source, output)
        for path, raw in streams.values():
            actual = evidence.read(path) if "public" in name else evidence.raw(evidence.path(path))
            require(actual == raw, "original complete artifact reader differs")
        if "public" in name:
            result["artifact_sha256"].update(evidence.artifact_sha256)
            artifacts = {item["path"]: item for item in result["artifacts"]}
            artifacts.update(evidence.artifacts)
            result["artifacts"] = [artifacts[key] for key in sorted(artifacts)]
        else:
            result["artifact_sha256"].update(evidence.artifacts)
        result["artifact_sha256"] = dict(sorted(result["artifact_sha256"].items()))
        source_path = "tests/hia_native/" + name
        result["source_sha256"][source_path] = ORIGINAL[source_path]["sha256"]
        result["source_sha256"][HELPER] = HELPER_PIN["sha256"]
        result["source_sha256"] = dict(sorted(result["source_sha256"].items()))
        controls = reader.PUBLIC_CONTROLS if "public" in name else reader.CONTROLS
        result["evidence_controls"] = {
            "groups": 2, "refusals": 12, "controls": list(controls),
            "stdout_sha256": row["stdout_sha256"], "stderr_sha256": row["stderr_sha256"],
        }
        result["fixture_execution_profile"] = {
            "schema": PROFILE,
            "receipt": pin(encoded(self.description)),
            "original_fixture": ORIGINAL[source_path],
            "executed_fixture": EXECUTION[source_path],
            "actual_command": list(row["command"]),
            "unchanged_native_evidence_reader": READERS["scripts/" + CHECKS[name][0] + ".py"],
            "old_qualification_consumer_claimed_pass": False,
        }
        self.verify_selected()
        return result

    @contextmanager
    def bind(self, qualification):
        """Select three commands/consumers without changing ROOT, CWD or reports."""
        require(qualification.ROOT == self.source, "original qualification root differs")
        self.verify()
        original_record = qualification.record_check
        original_commands = qualification.native_commands
        originals = {CHECKS[name][1]: getattr(qualification, CHECKS[name][1]) for name in CHECKS}
        wrappers = {}
        registered, claimed = set(), set()
        lock = threading.Lock()

        def commands(output, report, tests):
            actual = original_commands(output, report, tests)
            require(type(actual) is dict, "original native command map differs")
            result = dict(actual)
            selected = set(tests) & set(CHECKS)
            if selected:
                self.original_report(report)
                self.verify_selected()
            for name in selected:
                old = [sys.executable, "-I", "-B", str(self.source / "tests/hia_native" / name)]
                exact(actual.get(name, old), old, "original view fixture invocation differs")
                result[name] = self.command(name)
                with lock:
                    registered.add((str(Path(output).absolute()), name, tuple(result[name])))
            return result

        def record(output, report, **options):
            name, command = options.get("name"), options.get("command")
            selected_paths = {str(self.private / "tests/hia_native" / item) for item in CHECKS}
            script = command[3] if type(command) is list and len(command) >= 4 else None
            private_script = type(script) is str and Path(script).is_relative_to(self.private)
            if name in CHECKS or script in selected_paths or private_script:
                require(name in CHECKS, "selected view fixture was bound to another case")
                exact(command, self.command(name), "selected fixture process arguments differ")
                require(type(options.get("timeout")) is int and options["timeout"] == 180,
                        "selected fixture process must keep the original 180 seconds")
                key = (str(Path(output).absolute()), name, tuple(command))
                with lock:
                    require(key in registered, "fixture command lacks original admitted parent selection")
                if "source_sha256" in report:
                    self.original_report(report)
                else:
                    exact(report, {"phase": "native_components", "checks": []},
                          "original private fixture execution report differs")
                    require(set(options) == {"name", "command", "timeout", "env", "report_path", "record_identity"}
                            and type(options["env"]) is dict and options["record_identity"] is False
                            and options["report_path"] == Path(output) / "current-native-schedule-view" / (name + ".execution.json"),
                            "original private fixture execution owner differs")
                    with lock:
                        require(key not in claimed, "private fixture execution was already claimed")
                        claimed.add(key)
                self.verify_selected()
                try:
                    return original_record(output, report, **options)
                finally:
                    self.verify_selected()
            return original_record(output, report, **options)

        def consumer(name):
            def call(output, report):
                return self.qualified(name, output, report, qualification.completed_test_summary)
            return call

        wrappers.update({CHECKS[name][1]: consumer(name) for name in CHECKS})
        wrappers["record_check"], wrappers["native_commands"] = record, commands
        originals["record_check"], originals["native_commands"] = original_record, original_commands
        rust = sys.modules.get("compare_hia_runtime_rust")
        rust_names = set(originals) - {"native_commands"}
        if rust is not None:
            require(all(getattr(rust, name, None) is originals[name] for name in rust_names),
                    "unknown cached original Rust view consumer alias")
        for name, value in wrappers.items():
            setattr(qualification, name, value)
        if rust is not None:
            for name in rust_names:
                setattr(rust, name, wrappers[name])
        try:
            yield self
        finally:
            changed = qualification.ROOT != self.source
            for name, original in originals.items():
                changed = changed or getattr(qualification, name, None) is not wrappers[name]
                if getattr(qualification, name, None) is wrappers[name]:
                    setattr(qualification, name, original)
            imported = sys.modules.get("compare_hia_runtime_rust")
            if imported is not None:
                for name in rust_names:
                    value = getattr(imported, name, None)
                    if value is wrappers[name]:
                        setattr(imported, name, originals[name])
                    elif value is not originals[name]:
                        changed = True
            self.verify()
            require(not changed, "view fixture profile ownership changed during selection")
