# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit physical-source epochs for the three unchanged aggregate controls.

Each frozen control really writes and restores one declared source file. This
profile admits that operation's new mtime/ctime only after the original control,
its unchanged evidence reader, and full physical-source readback all succeed.
The original Selection.verify methods, commands, assertions and 180-second
process budgets remain unchanged. No path alias, source copy, timestamp cache,
or result substitution is used. A retained epoch is not a new native execution.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import io
import json
import math
import os
from pathlib import Path
import stat
import sys
import threading
import time
import types

import hia_native_prepare as preparation
import hia_native_filesystem_hex_profile as filesystem
import hia_native_view_fixture_profile as view
import hia_native_view_public_pipeline_profile as public
import hia_native_batch_fixture_copy_profile as batch

PROFILE = "hepta.runtime.aggregate-source-mutation-epochs.v1"
TRANSPORT = "current-aggregate-source-mutation-v1"
INDEX = "index.json"
STDOUT = "original-entry.stdout"
STDOUT_META = "original-entry.stdout.json"
MAX_RECEIPT_BYTES = 67108864
FIELDS = ("device", "inode", "mode", "uid", "gid", "links", "bytes",
          "mtime_ns", "ctime_ns")
IMPLEMENTATIONS = (
    "hia_native_aggregate_mutation_profile.py",
    "hia_native_observer_pipeline.py",
    "hia_native_prepare.py",
    "hia_native_filesystem_hex_profile.py",
    "hia_native_view_fixture_profile.py",
    "hia_native_view_public_pipeline_profile.py",
    "hia_native_view_public_original_profile.py",
    "hia_native_batch_fixture_copy_profile.py",
)
FIXED_SOURCES = {
    "scripts/compare_hia_runtime_rust.py": (199224, "c4fea83804820a9627d525e623dcd78216ddd1df329ff3fbe86037283b609386"),
    "scripts/hia_native_rust_pipeline.py": (51789, "fd8077ee6406caaea16ee5be5b8275c54390500239db388d0b41b3bdb5635dbd"),
    "tests/hia_native/check_result_value_evidence.py": (5690, "2f63a33190a0ac71e69fd2a897a7a6aacc799acd6eb8e369d90f905530528180"),
    "tests/hia_native/check_public_registry_evidence.py": (7512, "fe4949a8cb9b433a2f4d0ed0882b078278d18570f023200841dd632e7b95a934"),
    "scripts/check_result_storage_evidence.py": (17602, "34c935517aa1012e5b2953ded98fdf1eb92ccfe3e7abea78e6a638aaa6779525"),
    "scripts/hia_native_result_storage_pipeline.py": (20764, "9628fb42ea88466cbc758a318d3aef59d7a2b980ebe7da0b645408bfab394b27"),
    "scripts/result_value_registry.py": (5088, "cd919cd9f9e6ef1fde8de7ed5c13daaff47c7dcd2e76b453c8509144d369735a"),
}
STAGES = (
    {
        "key": "result-values", "function": "run_result_values_controls",
        "check": "result-values-evidence-controls",
        "field": "result_values_evidence_controls",
        "checker": "tests/hia_native/check_result_value_evidence.py",
        "source": "tests/hia_native/result_reference/request_result.rs",
        "input": "result-values-controls-input.json",
        "result": "result-values-evidence-controls.json",
        "rejections": 13,
    },
    {
        "key": "public-registry", "function": "run_public_registry_controls",
        "check": "public-registry-evidence-controls",
        "field": "public_registry_evidence_controls",
        "checker": "tests/hia_native/check_public_registry_evidence.py",
        "source": "native/public_tool_dispatch.hepta",
        "input": "public-registry-controls-input.json",
        "result": "public-registry-evidence-controls.json",
        "rejections": 20,
    },
    {
        "key": "result-storage", "function": "run_result_storage_controls",
        "check": "result-storage-evidence-controls",
        "field": "result_storage_evidence_controls",
        "checker": "scripts/check_result_storage_evidence.py",
        "source": "native/request_storage_json.hepta",
        "input": "result-storage-controls-input.json",
        "result": "result-storage-evidence-controls/result.json",
        "rejections": 39,
    },
)


def require(value, message):
    if not value:
        raise ValueError("aggregate source mutation profile: " + message)


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode()


def same(left, right, message):
    require(encoded(left) == encoded(right), message)


def pin(raw):
    return {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
    }


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def legacy(row):
    require(type(row) in (tuple, list) and len(row) == 9
            and all(type(value) is int for value in row), "complete nine-field identity required")
    return tuple(row[:4]) + tuple(row[5:])


def read_file(root, name, *, bound=None):
    with filesystem._held_file(root, name) as (descriptor, before):
        chunks, size = [], 0
        identity = stamp(before)
        while block := os.read(descriptor, 1 << 20):
            size += len(block)
            require(bound is None or size <= bound, "complete member exceeds its declared bound")
            chunks.append(block)
        require(size == before.st_size and stamp(os.fstat(descriptor)) == identity,
                "complete source or receipt changed while held")
        return b"".join(chunks), stat.S_IMODE(before.st_mode), identity


def capture_source(root, inventory):
    """Hash every source byte and independently reopen every physical identity."""
    root = Path(root).absolute()
    require(type(inventory) is dict and inventory, "complete source inventory required")
    names = sorted(inventory)
    require(preparation.file_names(root) == names, "complete source namespace differs")
    identities = {}
    for name in names:
        raw, mode, identity = read_file(root, name)
        same(dict(pin(raw), mode=mode), inventory[name], "complete source bytes or mode differ: " + name)
        identities[name] = identity
    require(preparation.file_names(root) == names, "source namespace changed during complete read")
    for name in names:
        with filesystem._held_file(root, name) as (descriptor, before):
            require(stamp(before) == identities[name]
                    == stamp(os.fstat(descriptor)),
                    "source identity changed after complete byte read: " + name)
    require(preparation.file_names(root) == names, "source namespace changed at final identity read")
    return identities


def validate_transition(before, after, source):
    """Only the declared original source may receive two new time fields."""
    require(type(before) is dict and type(after) is dict and set(before) == set(after)
            and source in before and bool(before), "complete epoch namespace differs")
    for name in before:
        old, new = before[name], after[name]
        legacy(old)
        legacy(new)
        if name == source:
            require(tuple(old[:7]) == tuple(new[:7]),
                    "declared mutation changed a non-time identity field: " + name)
        else:
            require(tuple(old) == tuple(new),
                    "mutation changed an undeclared source identity: " + name)
    return [name for name in before if tuple(before[name]) != tuple(after[name])]


def implementation_identity(root):
    return {name: pin(read_file(root, name)[0]) for name in IMPLEMENTATIONS}


def compiled_functions(raw, filename):
    code = compile(raw, filename, "exec", dont_inherit=True, optimize=sys.flags.optimize)
    return {item.co_name: item for item in code.co_consts
            if type(item) is types.CodeType and item.co_name.isidentifier()}


RUST_FUNCTIONS = tuple(stage["function"] for stage in STAGES) + (
    "result_values_control_command", "result_values_control_evidence",
    "public_registry_control_command", "public_registry_control_evidence",
)
STORAGE_FUNCTIONS = ("run_controls", "control_command", "execute_controls", "control_evidence")


def exact_function(function, code, module, name):
    require(type(function) is types.FunctionType and function.__globals__ is module.__dict__
            and function.__closure__ is None and function.__name__ == name
            and function.__module__ == module.__name__
            and public.same_code(function.__code__, code),
            "frozen function source or actual code identity differs: " + name)


def implementation_configuration(raw):
    wanted = {"PROFILE", "TRANSPORT", "INDEX", "STDOUT", "STDOUT_META", "MAX_RECEIPT_BYTES", "FIELDS",
              "IMPLEMENTATIONS", "FIXED_SOURCES", "STAGES"}
    result = {}
    for node in ast.parse(raw).body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id in wanted):
            require(node.targets[0].id not in result, "implementation configuration is ambiguous")
            result[node.targets[0].id] = ast.literal_eval(node.value)
    require(set(result) == wanted, "complete implementation configuration required")
    return result


def selected_command(rust, stage, source, output):
    if stage["key"] == "result-values":
        return rust.result_values_control_command(output)
    if stage["key"] == "public-registry":
        return rust.public_registry_control_command(output)
    return rust.storage_pipeline.control_command(source, output)


def selected_evidence(rust, stage, source, output, report):
    if stage["key"] == "result-values":
        return rust.result_values_control_evidence(output, report)
    if stage["key"] == "public-registry":
        return rust.public_registry_control_evidence(output, report)
    return rust.storage_pipeline.control_evidence(source, output, report, rust.completed_test_summary)


def observed_control(rust, stage, source, output, report):
    matches = [row for row in report["checks"] if row.get("name") == stage["check"]]
    require(len(matches) == 1, "original control completion is missing or duplicated")
    row = matches[0]
    elapsed = row.get("elapsed_seconds")
    require(row.get("command") == selected_command(rust, stage, source, output)
            and row.get("phase") == "original_rust_comparison"
            and type(row.get("timeout_seconds")) in (int, float)
            and row["timeout_seconds"] == 180
            and type(row.get("exit_code")) is int and row["exit_code"] == 0
            and row.get("timed_out") is False and not row.get("start_error")
            and type(elapsed) in (int, float) and math.isfinite(elapsed)
            and 0 <= elapsed <= 180, "original successful 180-second completion required")
    raw_out, _, _ = read_file(output, stage["check"] + ".stdout")
    raw_err, _, _ = read_file(output, stage["check"] + ".stderr")
    require(not raw_err and row.get("stdout_bytes") == len(raw_out)
            and row.get("stderr_bytes") == len(raw_err)
            and row.get("stdout_sha256") == pin(raw_out)["sha256"]
            and row.get("stderr_sha256") == pin(raw_err)["sha256"],
            "complete original control streams differ")
    value = selected_evidence(rust, stage, source, output, report)
    same(value, report.get(stage["field"]), "unchanged original evidence reader result differs")
    result_raw, _, _ = read_file(output, stage["result"])
    result = filesystem.unique_json(result_raw)
    count = result.get("rejected") if stage["key"] == "result-storage" else result.get("rejections")
    require(result.get("status") == "PASS" and count == stage["rejections"],
            "complete original rejection domain is absent")
    names = (stage["input"], stage["result"],
             stage["check"] + ".stdout", stage["check"] + ".stderr")
    return {
        "complete_original_check": copy.deepcopy(row),
        "complete_original_evidence": copy.deepcopy(value),
        "complete_original_control_result": result,
        "full_artifacts": {name: pin(read_file(output, name)[0]) for name in names},
        "original_180_second_process_budget": True,
        "new_native_calls": 0,
        "new_rust_processes": 0,
    }


def namespace(root, wanted):
    require(root.resolve(strict=True) == root and root.is_dir() and not root.is_symlink(),
            "ordinary receipt directory required")
    require({entry.name for entry in root.iterdir()} == set(wanted),
            "receipt namespace is missing, additional or from a failed attempt")


def write_new(root, name, value):
    raw = encoded(value)
    require(len(raw) <= MAX_RECEIPT_BYTES, "complete receipt exceeds the fixed member bound")
    with filesystem._new_file(root, name, 0o400) as descriptor:
        filesystem._write(descriptor, raw)
    actual, mode, _ = read_file(root, name, bound=MAX_RECEIPT_BYTES)
    require(actual == raw and mode == 0o400, "complete durable receipt readback differs")
    return raw


def receipt_name(index):
    return f"{index:02d}-{STAGES[index]['key']}.json"


def read_receipt(root, name):
    raw, mode, _ = read_file(root, name, bound=MAX_RECEIPT_BYTES)
    require(mode == 0o400, "immutable receipt mode differs")
    value = filesystem.unique_json(raw)
    require(encoded(value) == raw, "complete canonical receipt required")
    return raw, value


def control_stdout(report):
    """The sole print at the unchanged original collect main's return."""
    value = {"status": "PASS", "recipes": len(report["original_rust_comparisons"]),
             "checks": len(report["checks"]), "whole_runtime_replaced": False}
    return (json.dumps(value, sort_keys=True) + "\n").encode("utf-8")


def retain_capture(root, name, raw):
    require(len(raw) <= MAX_RECEIPT_BYTES, "retained original stdout exceeds its explicit bound")
    with filesystem._new_file(root, name, 0o400) as descriptor:
        filesystem._write(descriptor, raw)
    actual, mode, _ = read_file(root, name, bound=MAX_RECEIPT_BYTES)
    require(actual == raw and mode == 0o400, "complete retained original stdout differs")


def capture_original_main(main, output):
    """Retain the real Python stdout in an owned regular file before publication.

    The frozen collect main emits one final JSON line. Its three control
    subprocesses retain their separate original stdout/stderr files. The 64 MiB
    member limit is far above that fixed line; a changed writer never receives
    success for a truncated stream. The original stderr is never redirected.
    """
    output = Path(output).absolute()
    private = output.with_name(output.name + ".aggregate-stdout-private")
    filesystem._make_private(private, {})
    previous = sys.stdout
    primary, result, rejected_bytes, raw = None, None, 0, b""
    captured_count = 0
    try:
        with filesystem._new_file(private, STDOUT, 0o400) as descriptor:
            with os.fdopen(os.dup(descriptor), "w", encoding="utf-8",
                           errors="strict", newline="") as stream:
                class Output:
                    encoding, errors = "utf-8", "strict"
                    def write(self, text):
                        nonlocal captured_count, rejected_bytes
                        require(type(text) is str, "original Python stdout wrote non-text")
                        size = len(text.encode("utf-8"))
                        if captured_count + size > MAX_RECEIPT_BYTES:
                            rejected_bytes += size
                            raise OverflowError("original stdout exceeds 64 MiB; retained prefix is not complete")
                        count = stream.write(text)
                        require(count == len(text), "original stdout write was truncated")
                        captured_count += size
                        return count
                    def flush(self):
                        return stream.flush()
                    def fileno(self):
                        return stream.fileno()
                    def isatty(self):
                        return False
                    def writable(self):
                        return True
                selected = Output()
                sys.stdout = selected
                try:
                    result = main()
                except BaseException as error:
                    primary = error
                finally:
                    if sys.stdout is selected:
                        sys.stdout = previous
                    else:
                        error = ValueError("aggregate stdout ownership changed")
                        if primary is None:
                            primary = error
                        else:
                            BaseException.add_note(primary, "Original stdout restoration: " + repr(error))
                    stream.flush()
                    os.fsync(stream.fileno())
    except BaseException as secondary:
        if primary is None:
            primary = secondary
        elif secondary is not primary:
            BaseException.add_note(primary, "Original stdout retention: " + repr(secondary))
    # This exact private file is preserved even when a callback or admission
    # failed. Never call a prefix a complete original stream.
    try:
        raw, _, _ = read_file(private, STDOUT, bound=MAX_RECEIPT_BYTES)
        require(len(raw) == captured_count, "original stdout bypassed the bound or was truncated")
        root = output / TRANSPORT
        if not root.exists():
            filesystem._make_private(root, {})
        retain_capture(root, STDOUT, raw)
        meta = {"schema": PROFILE + ".stdout-capture",
            "status": "CAPTURED" if primary is None else "HOLD",
            "original_python_stdout": pin(raw), "rejected_write_bytes": rejected_bytes,
            "complete_stdout": rejected_bytes == 0 and len(raw) == captured_count,
            "original_returncode": result if type(result) is int else None,
            "original_stderr_redirected": False, "success_published": False,
            "capture_private_root": str(private),
            "error": None if primary is None else {"type": type(primary).__name__, "message": str(primary)}}
        write_new(root, STDOUT_META, meta)
        if primary is None:
            require(type(result) is int and result == 0, "original aggregate main did not succeed")
    except BaseException as secondary:
        if primary is None:
            primary = secondary
        elif secondary is not primary:
            BaseException.add_note(primary, "Complete original stdout custody: " + repr(secondary))
    if primary is not None:
        raise BaseException.with_traceback(primary, primary.__traceback__)
    return result, previous


def read_captured(output, report):
    root = Path(output) / TRANSPORT
    raw, mode, _ = read_file(root, STDOUT, bound=MAX_RECEIPT_BYTES)
    meta_raw, meta = read_receipt(root, STDOUT_META)
    require(mode == 0o400 and raw == control_stdout(report),
            "complete unchanged original collect stdout differs")
    require(set(meta) == {"schema", "status", "original_python_stdout", "rejected_write_bytes",
            "complete_stdout", "original_returncode", "original_stderr_redirected",
            "success_published", "capture_private_root", "error"}
            and meta.get("schema") == PROFILE + ".stdout-capture"
            and meta.get("status") == "CAPTURED" and meta.get("complete_stdout") is True
            and type(meta.get("original_returncode")) is int and meta["original_returncode"] == 0
            and type(meta.get("rejected_write_bytes")) is int and meta["rejected_write_bytes"] == 0
            and meta.get("error") is None and meta.get("original_stderr_redirected") is False
            and meta.get("success_published") is False
            and meta.get("capture_private_root") == str(Path(output).with_name(
                Path(output).name + ".aggregate-stdout-private")),
            "complete original stdout capture did not succeed")
    same(meta["original_python_stdout"], pin(raw), "original captured stdout pin differs")
    return raw, meta_raw


def preserve_failure(primary, current, verify):
    """Preserve the first business error through every outer strict finalizer."""
    secondary = None
    try:
        verify()
    except BaseException as error:
        secondary = error
    first = primary if primary is not None else current
    if first is not None:
        if secondary is not None and secondary is not first:
            BaseException.add_note(first, "Aggregate final source custody: " + repr(secondary))
        if first is not current:
            raise BaseException.with_traceback(first, first.__traceback__)
        return
    if secondary is not None:
        raise secondary


def admit(output, source, inventory, rust, implementations, arguments, report):
    """Read every exported epoch; the original report and all old readers stay strict."""
    output, source = Path(output).absolute(), Path(source).absolute()
    root = output / TRANSPORT
    names = [receipt_name(i) for i in range(len(STAGES))]
    namespace(root, [INDEX, STDOUT, STDOUT_META, *names])
    captured_raw, captured_meta = read_captured(output, report)
    index_raw, index = read_receipt(root, INDEX)
    result_raw, _, _ = read_file(output, "result.json")
    require(filesystem.unique_json(result_raw) == report and report.get("status") == "PASS",
            "original aggregate did not actually complete")
    same(index.get("source_inventory"), inventory, "epoch source authority differs")
    same(index.get("implementations"), implementations, "epoch implementation identity differs")
    same(index.get("arguments"), arguments, "original collect command boundary differs")
    same(index.get("original_result"), pin(result_raw), "original complete aggregate report changed")
    same(index.get("original_stdout"), pin(captured_raw), "original stdout index binding differs")
    same(index.get("original_stdout_capture"), pin(captured_meta), "original capture index binding differs")
    require(index.get("schema") == PROFILE and index.get("source_root") == str(source)
            and index.get("output_root") == str(output)
            and index.get("original_command_and_assertions_unchanged") is True
            and index.get("historical_pass_relabelled") is False
            and index.get("stages") == names, "epoch index scope differs")
    require(set(index) == {"schema", "source_root", "output_root", "source_inventory",
            "implementations", "arguments", "original_result", "original_stdout", "original_stdout_capture", "stages", "stage_files",
            "original_command_and_assertions_unchanged", "historical_pass_relabelled",
            "source_time_fields_accepted_only_after_exact_successful_controls",
            "original_selection_verify_functions_unchanged",
            "all_non_time_source_identity_fields_preserved", "new_native_calls", "new_rust_processes"}
            and set(index.get("stage_files", {})) == set(names)
            and index["source_time_fields_accepted_only_after_exact_successful_controls"] is True
            and index["original_selection_verify_functions_unchanged"] is True
            and index["all_non_time_source_identity_fields_preserved"] is True
            and type(index["new_native_calls"]) is int and index["new_native_calls"] == 0
            and type(index["new_rust_processes"]) is int and index["new_rust_processes"] == 0,
            "complete epoch index schema or scope differs")
    previous, retained = None, {}
    for ordinal, stage in enumerate(STAGES):
        name = names[ordinal]
        raw, value = read_receipt(root, name)
        same(index["stage_files"].get(name), pin(raw), "complete epoch receipt changed")
        retained[name] = raw
        require(set(value) == {"schema", "status", "ordinal", "stage", "before", "after",
                "changed_source_identities", "all_source_bytes_and_modes_restored", "control",
                "bounded_scope_elapsed_ns", "elapsed_scope_includes_original_reader_and_full_source_readback"}
                and type(value.get("bounded_scope_elapsed_ns")) is int
                and value["bounded_scope_elapsed_ns"] >= 0
                and value["elapsed_scope_includes_original_reader_and_full_source_readback"] is True,
                "complete bounded epoch record required")
        require(value.get("schema") == PROFILE and type(value.get("ordinal")) is int
                and value["ordinal"] == ordinal
                and value.get("stage") == stage and value.get("status") == "OBSERVED_RESTORED_SOURCE",
                "epoch stage, order or fixed write scope differs")
        require(set(value.get("before", {})) == set(inventory)
                == set(value.get("after", {})), "epoch omits a source member")
        if previous is not None:
            same(value["before"], previous, "epoch chain does not join at every source identity")
        changed = validate_transition(value["before"], value["after"], stage["source"])
        same(value.get("changed_source_identities"), changed, "epoch changed-member inventory differs")
        same(value.get("control"), observed_control(rust, stage, source, output, report),
             "epoch is not bound to the complete original control and all its streams")
        require(value.get("all_source_bytes_and_modes_restored") is True,
                "epoch did not perform complete source readback")
        previous = value["after"]
    # Admission does not pretend transported historical inode numbers are current.
    # Current complete bytes/modes and a stable fresh physical read are mandatory.
    capture_source(source, inventory)
    require(read_receipt(root, INDEX)[0] == index_raw
            and read_file(output, "result.json")[0] == result_raw,
            "epoch index or original result changed during full admission")
    for name in names:
        require(read_receipt(root, name)[0] == retained[name],
                "complete epoch member changed during admission")
    require(read_captured(output, report) == (captured_raw, captured_meta),
            "original captured stdout changed during full admission")
    namespace(root, [INDEX, STDOUT, STDOUT_META, *names])
    return copy.deepcopy(index)


class Binding:
    """One explicit aggregate entry; only three named original call sites may advance."""

    def __init__(self, pipeline, source, output, inventory, arguments, selections):
        require(type(pipeline) is types.ModuleType and pipeline.__name__ == "hia_native_rust_pipeline",
                "actual original aggregate module required")
        require(type(arguments) is list and arguments and arguments[0] == "collect"
                and all(type(value) is str for value in arguments),
                "explicit original collect arguments required")
        require(type(selections) is tuple and len(selections) == 3
                and type(selections[0]) is filesystem.Selection
                and type(selections[1]) is view.Selection
                and type(selections[2]) is batch.Selection,
                "the held filesystem, view and batch source owners are required")
        self.pipeline, self.rust = pipeline, pipeline.r
        self.source, self.output = Path(source).absolute(), Path(output).absolute()
        self.inventory = filesystem.unique_json(encoded(inventory))
        self.arguments = arguments[:]
        self.selections = selections
        self.implementation_root = Path(__file__).absolute().parent
        self.implementations = implementation_identity(self.implementation_root)
        own_raw = read_file(self.implementation_root, Path(__file__).name)[0]
        self.configuration = implementation_configuration(own_raw)
        self.own_codes = compiled_functions(own_raw, __file__)
        self.method_codes = {item.co_name: item for item in self.own_codes["Binding"].co_consts
                             if type(item) is types.CodeType and item.co_name.isidentifier()}
        self.root = self.output / TRANSPORT
        require(not self.root.exists() and not self.root.is_symlink(),
                "aggregate source epoch destination must be new")
        require(self.source.resolve(strict=True) == self.source
                and self.output.resolve(strict=True) == self.output
                and self.source != self.output and self.source not in self.output.parents,
                "distinct canonical source and output required")
        self.originals = {stage["function"]: getattr(self.rust, stage["function"]) for stage in STAGES}
        self.original_namespace = dict(self.rust.__dict__)
        self.wrappers = {}
        self.wrapper_codes = {}
        self.wrapper_closures = {}
        self.active = False
        self.used = False
        self.finished = False
        self.next_stage = 0
        self.first_error = None
        self.report = None
        self.records = {}
        self.current = None
        self.original_stdout = None
        self.published = False
        self.entry_called = False
        self.lock = threading.RLock()
        self._source_codes()

    def _source_codes(self):
        self.codes = {}
        for name, expected in FIXED_SOURCES.items():
            raw, mode, _ = read_file(self.source, name)
            require((len(raw), pin(raw)["sha256"]) == expected,
                    "frozen checker or caller source changed: " + name)
            same(dict(pin(raw), mode=mode), self.inventory.get(name),
                 "frozen source inventory does not bind the exact checker: " + name)
            self.codes[name] = compiled_functions(raw, str(self.source / name))
        require(type(self.rust) is types.ModuleType and self.rust.__name__ == "compare_hia_runtime_rust"
                and Path(self.rust.__file__).absolute() == self.source / "scripts/compare_hia_runtime_rust.py",
                "actual complete comparison module differs")
        exact_function(self.pipeline.collect, self.codes["scripts/hia_native_rust_pipeline.py"]["collect"],
                       self.pipeline, "collect")
        for stage in STAGES:
            exact_function(self.originals[stage["function"]],
                           self.codes["scripts/compare_hia_runtime_rust.py"][stage["function"]],
                           self.rust, stage["function"])
            require(self.originals[stage["function"]].__defaults__ is None
                    and self.originals[stage["function"]].__kwdefaults__ is None,
                    "original control defaults differ")
        self.collect_code = self.pipeline.collect.__code__
        exact_function(self.pipeline.main, self.codes["scripts/hia_native_rust_pipeline.py"]["main"],
                       self.pipeline, "main")
        self.original_main = self.pipeline.main
        self.support_functions = {}
        for name in RUST_FUNCTIONS:
            value = self.originals.get(name, getattr(self.rust, name))
            exact_function(value, self.codes["scripts/compare_hia_runtime_rust.py"][name],
                           self.rust, name)
            self.support_functions[("rust", name)] = (value, value.__code__,
                copy.deepcopy(value.__defaults__), copy.deepcopy(value.__kwdefaults__))
        storage = self.rust.storage_pipeline
        require(type(storage) is types.ModuleType
                and storage.__name__ == "hia_native_result_storage_pipeline"
                and Path(storage.__file__).absolute() == self.source / "scripts/hia_native_result_storage_pipeline.py"
                and sys.modules.get(storage.__name__) is storage,
                "actual original storage control owner differs")
        self.storage = storage
        self.storage_namespace = dict(storage.__dict__)
        for name in STORAGE_FUNCTIONS:
            value = getattr(storage, name)
            exact_function(value, self.codes["scripts/hia_native_result_storage_pipeline.py"][name],
                           storage, name)
            self.support_functions[("storage", name)] = (value, value.__code__,
                copy.deepcopy(value.__defaults__), copy.deepcopy(value.__kwdefaults__))

    def _owner(self):
        require(implementation_identity(self.implementation_root) == self.implementations,
                "selected epoch implementation changed")
        same({name: globals()[name] for name in self.configuration}, self.configuration,
             "fixed mutation configuration changed in memory")
        require(RUST_FUNCTIONS == tuple(stage["function"] for stage in STAGES)
                + ("result_values_control_command", "result_values_control_evidence",
                   "public_registry_control_command", "public_registry_control_evidence")
                and STORAGE_FUNCTIONS == ("run_controls", "control_command", "execute_controls", "control_evidence"),
                "fixed reader function set changed")
        for name, code in self.own_codes.items():
            if name == "Binding":
                continue
            value = globals().get(name)
            require(type(value) is types.FunctionType and value.__globals__ is globals()
                    and public.same_code(value.__code__, code),
                    "aggregate profile function code changed: " + name)
        for name, code in self.method_codes.items():
            value = getattr(type(self), name, None)
            require(type(value) is types.FunctionType and value.__globals__ is globals()
                    and public.same_code(value.__code__, code),
                    "aggregate profile method code changed: " + name)
        require(sys.modules.get(self.pipeline.__name__) is self.pipeline
                and sys.modules.get(self.rust.__name__) is self.rust
                and self.pipeline.r is self.rust
                and self.pipeline.collect.__code__ is self.collect_code
                and self.pipeline.main is self.original_main
                and public.same_code(self.original_main.__code__,
                    self.codes["scripts/hia_native_rust_pipeline.py"]["main"]),
                "original aggregate owner changed")
        expected = dict(self.original_namespace)
        if self.active:
            expected.update(self.wrappers)
        require(set(self.rust.__dict__) == set(expected)
                and all(self.rust.__dict__[name] is value for name, value in expected.items()),
                "comparison namespace ownership changed")
        for name, original in self.originals.items():
            exact_function(original, self.codes["scripts/compare_hia_runtime_rust.py"][name], self.rust, name)
            require(original.__defaults__ is None and original.__kwdefaults__ is None,
                    "original control defaults changed")
        require(self.rust.storage_pipeline is self.storage
                and sys.modules.get(self.storage.__name__) is self.storage
                and set(self.storage.__dict__) == set(self.storage_namespace)
                and all(self.storage.__dict__[name] is value
                        for name, value in self.storage_namespace.items()),
                "original storage module namespace changed")
        for (kind, name), (value, code, defaults, kwdefaults) in self.support_functions.items():
            module = self.rust if kind == "rust" else self.storage
            selected = self.originals[name] if name in self.originals else getattr(module, name)
            require(selected is value and value.__code__ is code
                    and value.__defaults__ == defaults and value.__kwdefaults__ == kwdefaults,
                    "original evidence reader or command builder changed")
        for name, wrapper in self.wrappers.items():
            require(wrapper.__code__ is self.wrapper_codes[name]
                    and wrapper.__defaults__ is None and wrapper.__kwdefaults__ is None
                    and wrapper.__closure__ is not None
                    and len(wrapper.__closure__) == len(self.wrapper_closures[name])
                    and all(cell.cell_contents is held for cell, held in
                            zip(wrapper.__closure__, self.wrapper_closures[name])),
                    "selected epoch wrapper code or closure changed")
        for selection in self.selections:
            require(selection.source == self.source, "held source selection changed root")
            same(selection.expected, self.inventory, "held source selection changed its complete inventory")
            if self.current is not None:
                require(selection.source_files == {name: legacy(row) for name, row in self.current.items()},
                        "held source epoch was changed outside the admitted original control")

    def _verify_selections(self):
        for selection in self.selections:
            selection.verify()

    def _call(self, ordinal, output, report, caller):
        with self.lock:
            require(self.active and self.first_error is None and not self.finished
                    and ordinal == self.next_stage, "unexpected, repeated or out-of-order original control")
            require(caller.f_code is self.collect_code and caller.f_globals is self.pipeline.__dict__
                    and caller.f_locals.get("report") is report
                    and Path(output).absolute() == self.output,
                    "control did not come from the unchanged original aggregate call site")
            if self.report is None:
                self.report = report
            require(report is self.report and report.get("status") == "RUNNING"
                    and report.get("phase") == "original_rust_comparison",
                    "original aggregate report ownership or phase differs")
            self._owner()
            self._verify_selections()
            before = capture_source(self.source, self.inventory)
            same(before, self.current, "source changed before the bounded mutation scope")
            stage = STAGES[ordinal]
            prefix = encoded(report["checks"])
            count = len(report["checks"])
            started = time.monotonic_ns()
            try:
                result = self.originals[stage["function"]](output, report)
                require(result is None and len(report["checks"]) == count + 1
                        and encoded(report["checks"][:count]) == prefix,
                        "original control changed prior completions or returned another value")
                control = observed_control(self.rust, stage, self.source, self.output, report)
                after = capture_source(self.source, self.inventory)
                changed = validate_transition(before, after, stage["source"])
                value = {
                    "schema": PROFILE, "status": "OBSERVED_RESTORED_SOURCE",
                    "ordinal": ordinal, "stage": stage,
                    "before": before, "after": after,
                    "changed_source_identities": changed,
                    "all_source_bytes_and_modes_restored": True,
                    "control": control,
                    "bounded_scope_elapsed_ns": time.monotonic_ns() - started,
                    "elapsed_scope_includes_original_reader_and_full_source_readback": True,
                }
                if ordinal == 0:
                    filesystem._make_private(self.root, {})
                namespace(self.root, self.records)
                raw = write_new(self.root, receipt_name(ordinal), value)
                # A late change during durable receipt publication cannot become
                # a new baseline. Read every byte and identity once more.
                same(capture_source(self.source, self.inventory), after,
                     "source changed while publishing the physical epoch")
                self._owner()
                updated = {name: legacy(row) for name, row in after.items()}
                for selection in self.selections:
                    selection.source_files = dict(updated)
                self.current = after
                self._verify_selections()
                self._owner()
                self.records[receipt_name(ordinal)] = raw
                self.next_stage += 1
                return result
            except BaseException as primary:
                self.first_error = primary
                raise

    def _wrapper(self, ordinal):
        def wrapped(output, report):
            try:
                return self._call(ordinal, output, report, sys._getframe(1))
            except BaseException as primary:
                if self.first_error is None:
                    self.first_error = primary
                raise
        return wrapped

    def __enter__(self):
        with self.lock:
            require(not self.used, "aggregate source epoch binding is single-use")
            self.used = True
            self._verify_selections()
            self.current = capture_source(self.source, self.inventory)
            self._owner()
            for ordinal, stage in enumerate(STAGES):
                name = stage["function"]
                wrapper = self._wrapper(ordinal)
                self.wrappers[name] = wrapper
                self.wrapper_codes[name] = wrapper.__code__
                self.wrapper_closures[name] = tuple(cell.cell_contents for cell in wrapper.__closure__)
            for name, wrapper in self.wrappers.items():
                setattr(self.rust, name, wrapper)
            self.active = True
            try:
                self._owner()
            except BaseException:
                for name, wrapper in self.wrappers.items():
                    if getattr(self.rust, name) is wrapper:
                        setattr(self.rust, name, self.originals[name])
                self.active = False
                raise
            return self

    def require_output(self):
        with self.lock:
            require(self.active and self.first_error is None and not self.finished
                    and self.next_stage == len(STAGES), "all three original controls must actually complete")
            self._owner()
            self._verify_selections()
            same(capture_source(self.source, self.inventory), self.current,
                 "source changed after the final admitted original mutation")
            namespace(self.root, [STDOUT, STDOUT_META, *self.records])
            result_raw, _, _ = read_file(self.output, "result.json")
            report = filesystem.unique_json(result_raw)
            require(report == self.report and report.get("status") == "PASS",
                    "original aggregate never completed")
            captured_raw, captured_meta = read_captured(self.output, report)
            index = {
                "schema": PROFILE, "source_root": str(self.source), "output_root": str(self.output),
                "source_inventory": self.inventory, "implementations": self.implementations,
                "arguments": self.arguments, "original_result": pin(result_raw),
                "original_stdout": pin(captured_raw), "original_stdout_capture": pin(captured_meta),
                "stages": [receipt_name(i) for i in range(len(STAGES))],
                "stage_files": {name: pin(raw) for name, raw in self.records.items()},
                "original_command_and_assertions_unchanged": True,
                "historical_pass_relabelled": False,
                "source_time_fields_accepted_only_after_exact_successful_controls": True,
                "original_selection_verify_functions_unchanged": True,
                "all_non_time_source_identity_fields_preserved": True,
                "new_native_calls": 0, "new_rust_processes": 0,
            }
            write_new(self.root, INDEX, index)
            admit(self.output, self.source, self.inventory, self.rust,
                  self.implementations, self.arguments, report)
            self.finished = True
            self._owner()


    def capture_main(self):
        require(self.active and not self.entry_called and not self.finished,
                "one held original main call is required")
        self.entry_called = True
        self._owner()
        try:
            result, destination = capture_original_main(self.original_main, self.output)
            self.original_stdout = destination
            return result
        except BaseException as primary:
            if self.first_error is None:
                self.first_error = primary
            raise

    def final_source_guard(self, current_error, original_guard):
        def verify():
            original_guard()
            same(capture_source(self.source, self.inventory), self.current,
                 "complete source identity changed after all profile contexts closed")
            require(implementation_identity(self.implementation_root) == self.implementations,
                    "aggregate implementation changed after all profile contexts closed")
        preserve_failure(self.first_error, current_error, verify)

    def publish_stdout(self):
        require(not self.active and self.finished and not self.published
                and self.first_error is None and self.original_stdout is not None,
                "complete successful closed aggregate required before stdout publication")
        root = self.root
        names = [receipt_name(i) for i in range(len(STAGES))]
        namespace(root, [INDEX, STDOUT, STDOUT_META, *names])
        index_raw, index = read_receipt(root, INDEX)
        result_raw, _, _ = read_file(self.output, "result.json")
        report = filesystem.unique_json(result_raw)
        same(index["original_result"], pin(result_raw), "aggregate result changed before publication")
        raw, meta = read_captured(self.output, report)
        same(index["original_stdout"], pin(raw), "original stdout changed before publication")
        same(index["original_stdout_capture"], pin(meta), "capture changed before publication")
        for name in names:
            actual = read_receipt(root, name)[0]
            require(actual == self.records[name], "stage receipt changed before stdout publication")
        require(read_receipt(root, INDEX)[0] == index_raw, "index changed before stdout publication")
        require(sys.stdout is self.original_stdout, "original stdout destination changed")
        text = raw.decode("utf-8", "strict")
        written = self.original_stdout.write(text)
        require(type(written) is int and written == len(text), "original stdout publication was truncated")
        self.original_stdout.flush()
        self.published = True

    def __exit__(self, kind, error, trace):
        with self.lock:
            primary = self.first_error if self.first_error is not None else error
            secondary = None
            try:
                self._owner()
                self._verify_selections()
                same(capture_source(self.source, self.inventory), self.current,
                     "source changed while leaving the original aggregate scope")
                if primary is None:
                    require(self.finished, "aggregate epoch receipts were not completely admitted")
            except BaseException as failure:
                secondary = failure
            finally:
                for name, wrapper in self.wrappers.items():
                    if getattr(self.rust, name, None) is wrapper:
                        setattr(self.rust, name, self.originals[name])
                self.active = False
            if primary is not None:
                if secondary is not None and secondary is not primary:
                    BaseException.add_note(primary, "Aggregate source epoch cleanup: " + repr(secondary))
                if primary is not error:
                    raise BaseException.with_traceback(primary, primary.__traceback__)
                return False
            if secondary is not None:
                raise secondary
            return False
