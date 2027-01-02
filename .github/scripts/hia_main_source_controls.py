#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Additional bounded source controls after the original three generation owners.

The 0445 twenty-case suite is a historical replay. The current generated Runtime
is still admitted by its original eighteen cases, complete inverse, and the
original three owners. The current witness production bytes and all dependencies
are read again here. No child commit or ref is created by either driver.
"""
from __future__ import annotations
import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import stat
import subprocess
import sys
import tarfile
import time
import traceback
import unittest

SCHEMA = "hepta.runtime.additional-main-source-controls.v1"
CONFIG_SCHEMA = "hepta.runtime.additional-main-source-control-inputs.v1"
EXTRA = "0445f8a66ccfb0612674092d86076587739156a1"
EXTRA_TREE = "de363cab580d6115b9029d2b867228d62da032f5"
MAIN = "0625f5ce50d15d9442e49bd4a8ef78227c1c9793"
MAIN_TREE = "aca92add3f56338b8a534320d739b32fe50e0720"
BASE = "b5ef09d2ce8d73d14fdb6d1fb3fc1bcd8424293b"
OWNER_SECONDS = 180
CLEANUP_SECONDS = 3
SOURCE_FIELDS = ("bytes", "sha256", "git_blob", "mode")
CONFIG_FIELDS = {
    "schema", "source_pins", "main_registry_pins", "historical_registry_pins",
    "inverse_paths", "suite_ids", "suite_counts", "owner_seconds", "cleanup_seconds",
    "metadata_ids", "metadata_count",
}
SOURCE_SUITES = (
    "historical-main20", "physical-differential", "physical-initial",
    "physical-receipts", "physical-concurrent", "product-witness",
    "source-witness", "source-inverse", "producer-journal",
)
SOURCE_COUNTS = (20, 30, 2, 4, 9, 19, 29, 6, 14)
METADATA_COUNT = 36
RUNTIME_DYNAMIC_INPUTS = (
    ".github/scripts/hia_cloud_source_pair.py",
    "config/hia-source-pair.json",
    "scripts/hia_release_formal.py", "scripts/hia_release_formal_owner.py",
    "scripts/hia_release_bundle.py", "scripts/source_byte_boundary.py",
    "tests/hia_arm64_github_qualification.py", "tests/hia_arm64_subject_export.py",
    "tests/test_hia_arm64_github_qualification.py",
)
CORE_DYNAMIC_INPUTS = ("experiments/hia_compiler_modules_v5_workspace/owner_selection.py",)

def require(value, message):
    if not value:
        raise ValueError(message)

def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(type(key) is str and key not in result, "duplicate JSON key")
        result[key] = value
    return result

def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object,
                      parse_constant=lambda value: (_ for _ in ()).throw(
                          ValueError("nonfinite JSON value")))

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode()
                                    + b"\0" + raw).hexdigest()}

def native(info):
    return [getattr(info, name) for name in (
        "st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
        "st_size", "st_mtime_ns", "st_ctime_ns")]

def regular(path, maximum=16 << 20):
    path = Path(path)
    before = native(path.lstat())
    require(stat.S_ISREG(before[2]) and before[3] == 1
            and 0 <= before[6] <= maximum, "ordinary bounded file required: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        require(native(os.fstat(fd)) == before, "opened file differs: " + str(path))
        parts, total = [], 0
        while True:
            block = os.read(fd, 1 << 20)
            if not block:
                break
            total += len(block)
            require(total <= maximum, "file grew beyond bound: " + str(path))
            parts.append(block)
        raw = b"".join(parts)
        require(total == before[6] and native(os.fstat(fd)) == before
                and native(path.lstat()) == before, "file changed while reading: " + str(path))
        return raw, before
    finally:
        os.close(fd)

def write_new(path, raw, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
        require(os.fstat(fd).st_nlink == 1 and stat.S_IMODE(os.fstat(fd).st_mode) == mode,
                "new evidence link count or mode differs")
    finally:
        os.close(fd)
    require(regular(path, max(len(raw), 1))[0] == raw, "new evidence readback differs")

def load(name, path):
    raw, _ = regular(path)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module

def remaining(deadline, cap):
    left = deadline - time.monotonic()
    require(left > 0, "additional source-control deadline exhausted")
    return min(left, cap)

def ordinary_path(name):
    require(type(name) is str and name and "\\" not in name
            and not name.startswith("/") and "\0" not in name
            and all(part not in ("", ".", "..") for part in name.split("/")),
            "ordinary relative source path required")
    return name

def checked_source(root, name, expected):
    ordinary_path(name)
    raw, before = regular(root / name)
    actual = {**pin(raw), "mode": stat.S_IMODE(before[2])}
    require(set(expected) == set(SOURCE_FIELDS) and actual == expected,
            "complete source input differs: " + name)
    return raw

def git_environment():
    return {"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1",
            "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0"}

def git_read(root, args, output, label, deadline, cap=30):
    directory = output / "git" / label
    directory.mkdir(parents=True, exist_ok=False)
    argv = ["git", "--no-replace-objects", "-C", str(root), *args]
    started = time.monotonic()
    command = {"argv": argv, "cwd": str(root), "cap_seconds": cap,
               "deadline_ns": int(deadline * 1e9), "returncode": None,
               "timed_out": False, "error": None}
    write_new(directory / "REQUEST.json", encode(command))
    stdout = stderr = b""
    try:
        result = subprocess.run(argv, cwd=root, env=git_environment(),
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=remaining(deadline, cap))
        stdout, stderr = result.stdout, result.stderr
        command["returncode"] = result.returncode
    except subprocess.TimeoutExpired as error:
        stdout, stderr = error.stdout or b"", error.stderr or b""
        command.update(timed_out=True, error="TimeoutExpired")
        raise
    except BaseException as error:
        command["error"] = type(error).__name__ + ": " + str(error)
        raise
    finally:
        command["elapsed_seconds"] = time.monotonic() - started
        write_new(directory / "stdout", stdout)
        write_new(directory / "stderr", stderr)
        write_new(directory / "RESULT.json", encode(command))
    require(command["returncode"] == 0 and not command["timed_out"],
            "read-only Git command failed: " + label)
    return stdout

def tree_entries(raw, prefix):
    rows = {}
    for line in raw.split(b"\0"):
        if not line:
            continue
        metadata, name = line.split(b"\t", 1)
        mode, kind, oid = metadata.decode("ascii").split()
        name = name.decode("utf-8")
        ordinary_path(name)
        require(mode in ("100644", "100755") and kind == "blob"
                and re.fullmatch("[0-9a-f]{40}", oid)
                and name.startswith(prefix + "/") and name not in rows,
                "historical ordinary tree entry differs")
        rows[name] = {"mode": mode, "git_blob": oid}
    require(rows and len(rows) <= 20000, "empty or oversized historical source domain")
    return rows

def unpack_exact_tar(archive, destination, entries, deadline):
    """Extract only the exact ordinary hia subtree already named by its Git tree."""
    require(not destination.exists(), "fresh historical source directory required")
    destination.mkdir(mode=0o700)
    before = native(archive.lstat())
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    rows, directories, total = {}, set(), 0
    expected_directories = {parent.as_posix() for name in entries
                            for parent in Path(name).parents if parent != Path(".")}
    try:
        require(native(os.fstat(fd)) == before and stat.S_ISREG(before[2])
                and before[3] == 1, "ordinary historical archive required")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            with tarfile.open(fileobj=stream, mode="r:") as reader:
                for item in reader:
                    remaining(deadline, 30)
                    name = item.name.rstrip("/")
                    ordinary_path(name)
                    if item.isdir():
                        require(name in expected_directories,
                                "historical archive directory is outside the actual Git domain")
                        require(name not in directories and name not in rows,
                                "historical archive duplicate directory")
                        directories.add(name)
                        (destination / name).mkdir(mode=0o700, parents=True, exist_ok=True)
                        continue
                    require(item.isfile() and name in entries and name not in rows
                            and 0 <= item.size <= 1 << 30,
                            "unreviewed historical archive member")
                    expected = entries[name]
                    mode = 0o755 if expected["mode"] == "100755" else 0o644
                    require(item.mode & 0o7777 == mode,
                            "historical archive source mode differs")
                    total += item.size
                    require(total <= 1 << 30, "historical source exceeds closed byte bound")
                    source = reader.extractfile(item)
                    require(source is not None, "missing historical archive body")
                    raw = source.read(item.size + 1)
                    require(len(raw) == item.size and pin(raw)["git_blob"] == expected["git_blob"],
                            "historical source bytes differ from the actual Git object")
                    write_new(destination / name, raw, mode)
                    rows[name] = {**expected, **pin(raw),
                                  "native9": native((destination / name).lstat())}
        require(native(os.fstat(fd)) == before and native(archive.lstat()) == before,
                "historical archive changed while reading")
    finally:
        os.close(fd)
    require(set(rows) == set(entries) and directories == expected_directories,
            "historical file or directory domain incomplete")
    return rows

def tree_inventory(directory, deadline):
    """Full fresh bytes and native9; never a timestamp-only source shortcut."""
    require(stat.S_ISDIR(Path(directory).lstat().st_mode) and not Path(directory).is_symlink(),
            "existing ordinary inventory root required")
    files, directories = {}, {}
    for base, dirs, names in os.walk(directory, followlinks=False):
        remaining(deadline, 30)
        base = Path(base)
        entry = base.lstat()
        require(stat.S_ISDIR(entry.st_mode) and not base.is_symlink(),
                "ordinary source directory required")
        relative = base.relative_to(directory).as_posix()
        directories[relative] = native(entry)
        dirs.sort()
        for name in dirs:
            child = base / name
            require(stat.S_ISDIR(child.lstat().st_mode) and not child.is_symlink(),
                    "source directory alias refused")
        for name in sorted(names):
            path = base / name
            before = native(path.lstat())
            require(stat.S_ISREG(before[2]) and before[3] == 1,
                    "ordinary single-link inventory file required")
            sha = hashlib.sha256()
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            count = 0
            try:
                require(native(os.fstat(fd)) == before, "inventory descriptor differs")
                while True:
                    remaining(deadline, 30)
                    raw = os.read(fd, 1 << 20)
                    if not raw:
                        break
                    count += len(raw)
                    sha.update(raw)
                require(count == before[6] and native(os.fstat(fd)) == before
                        and native(path.lstat()) == before, "inventory bytes or identity changed")
            finally:
                os.close(fd)
            files[path.relative_to(directory).as_posix()] = {
                "bytes": count, "sha256": sha.hexdigest(), "native9": before}
    for relative, before in directories.items():
        require(native((directory / relative).lstat()) == before,
                "directory changed during complete inventory")
    return {"files": files, "directories": directories}

def checked_config(path):
    raw, _ = regular(path)
    config = decode(raw)
    require(type(config) is dict and set(config) == CONFIG_FIELDS
            and config["schema"] == CONFIG_SCHEMA
            and type(config["owner_seconds"]) is int
            and config["owner_seconds"] == OWNER_SECONDS
            and type(config["cleanup_seconds"]) is int
            and config["cleanup_seconds"] == CLEANUP_SECONDS,
            "exact additional source-control profile required")
    require(type(config["suite_counts"]) is dict and type(config["suite_ids"]) is dict
            and all(type(value) is int for value in config["suite_counts"].values())
            and list(config["suite_counts"]) == sorted(SOURCE_SUITES)
            and config["suite_counts"] == dict(zip(SOURCE_SUITES, SOURCE_COUNTS))
            and set(config["suite_ids"]) == set(SOURCE_SUITES),
            "original additional suite domain differs")
    require(type(config["metadata_count"]) is int and config["metadata_count"] == METADATA_COUNT
            and type(config["metadata_ids"]) is list
            and config["metadata_ids"] == sorted(set(config["metadata_ids"]))
            and len(config["metadata_ids"]) == METADATA_COUNT
            and all(type(value) is str and value.startswith("__main__.AdditionalSourceControls.test_")
                    for value in config["metadata_ids"]), "complete finite gate metadata domain required")
    for name in SOURCE_SUITES:
        ids = config["suite_ids"][name]
        expected = config["suite_counts"][name] + (16 if name == "historical-main20" else 0)
        require(type(ids) is list and len(ids) == len(set(ids)) == expected
                and all(type(item) is str and item for item in ids),
                "complete natural method identity domain required: " + name)
    for key in ("source_pins", "main_registry_pins", "historical_registry_pins"):
        require(type(config[key]) is dict and config[key], "fixed source pin domain required")
        for name, value in config[key].items():
            ordinary_path(name)
            require(type(value) is dict and set(value) == set(SOURCE_FIELDS)
                    and type(value["bytes"]) is int and value["bytes"] > 0
                    and type(value["mode"]) is int and value["mode"] in (0o644, 0o755)
                    and re.fullmatch("[0-9a-f]{64}", value["sha256"])
                    and re.fullmatch("[0-9a-f]{40}", value["git_blob"]),
                    "full source pin required")
    require(type(config["inverse_paths"]) is list
            and config["inverse_paths"] == sorted(set(config["inverse_paths"]))
            and set(config["inverse_paths"]) <= set(config["source_pins"]),
            "closed source-inverse view differs")
    return config, raw

def observe_suite(script, argv, events_path):
    """Observe the original unittest lifecycle without replacing its assertions."""
    events, original = [], unittest.TextTestRunner.resultclass
    class ObservedResult(original):
        def startTest(self, test):
            events.append({"event": "start", "id": test.id(), "at_ns": time.monotonic_ns()})
            super().startTest(test)
        def addSuccess(self, test):
            events.append({"event": "success", "id": test.id(), "at_ns": time.monotonic_ns()})
            super().addSuccess(test)
        def addError(self, test, error):
            events.append({"event": "error", "id": test.id(), "at_ns": time.monotonic_ns()})
            super().addError(test, error)
        def addFailure(self, test, error):
            events.append({"event": "failure", "id": test.id(), "at_ns": time.monotonic_ns()})
            super().addFailure(test, error)
        def addSkip(self, test, reason):
            events.append({"event": "skip", "id": test.id(), "at_ns": time.monotonic_ns()})
            super().addSkip(test, reason)
        def addExpectedFailure(self, test, error):
            events.append({"event": "expected-failure", "id": test.id(), "at_ns": time.monotonic_ns()})
            super().addExpectedFailure(test, error)
        def addUnexpectedSuccess(self, test):
            events.append({"event": "unexpected-success", "id": test.id(), "at_ns": time.monotonic_ns()})
            super().addUnexpectedSuccess(test)
        def addSubTest(self, test, subtest, error):
            if error is not None:
                events.append({"event": "subtest-error", "id": test.id(),
                               "at_ns": time.monotonic_ns()})
            super().addSubTest(test, subtest, error)
        def stopTest(self, test):
            super().stopTest(test)
            events.append({"event": "stop", "id": test.id(), "at_ns": time.monotonic_ns()})
    code, error = 1, None
    started = time.monotonic()
    previous_argv = sys.argv
    try:
        unittest.TextTestRunner.resultclass = ObservedResult
        sys.argv = [str(script), *argv]
        runpy.run_path(str(script), run_name="__main__")
        code = 0
    except SystemExit as stopped:
        require(stopped.code is None or type(stopped.code) is int,
                "original suite exit must be an integer")
        code = 0 if stopped.code is None else stopped.code
    except BaseException as failure:
        error = type(failure).__name__ + ": " + str(failure)
        traceback.print_exc()
    finally:
        unittest.TextTestRunner.resultclass = original
        sys.argv = previous_argv
        write_new(events_path, encode({"schema": SCHEMA + ".events",
            "pid": os.getpid(), "script": str(script), "argv": argv,
            "elapsed_seconds": time.monotonic() - started,
            "exit_code": code, "error": error, "events": events}))
    return code

def admit_events(raw, expected_ids, count, nested=False):
    value = decode(raw)
    require(value["schema"] == SCHEMA + ".events"
            and type(value["exit_code"]) is int and value["exit_code"] == 0
            and value["error"] is None, "original observed suite failed")
    events = value["events"]
    require(type(events) is list and len(events) == 3 * len(expected_ids),
            "complete start/success/stop events required")
    state, previous_ns = {}, 0
    for event in events:
        require(type(event) is dict and set(event) == {"event", "id", "at_ns"}
                and event["id"] in expected_ids and type(event["at_ns"]) is int
                and event["at_ns"] >= previous_ns and event["at_ns"] > 0,
                "unknown natural test event")
        previous_ns = event["at_ns"]
        stage = state.setdefault(event["id"], [])
        stage.append(event["event"])
        require(stage == ["start", "success", "stop"][:len(stage)],
                "test event order, duplicate or failure differs")
    require(set(state) == set(expected_ids)
            and all(value == ["start", "success", "stop"] for value in state.values())
            and len(state) == count + (16 if nested else 0),
            "complete natural method domain differs")
    return value

def suite_plan(root, core, work, history):
    physical = root / "hia/authoring/current_physical_byte_witnesses_v1/source_controls.py"
    return [
        ("historical-main20", work / "main0445/hia/authoring/current_registry_source_v2/source_controls.py",
         ["--historical-fixture", str(history)], 180),
        ("physical-differential", physical, ["--suite", "differential"], 60),
        ("physical-initial", physical, ["--suite", "initial-issuance"], 60),
        ("physical-receipts", physical, ["--suite", "original-receipts"], 60),
        ("physical-concurrent", physical, ["--suite", "concurrent-issuance"], 60),
        ("product-witness", root / "hia/authoring/current_product_byte_witnesses_v1/source_controls.py",
         ["--hepta-source", str(core)], 180),
        ("source-witness", root / "hia/authoring/current_source_digest_v1/source_controls.py", [], 180),
        ("source-inverse", work / "inverse0625/hia/authoring/current_source_digest_v1/source_inverse_controls.py", [], 180),
        ("producer-journal", root / "tests/test_hia_arm64_producer_journal.py", ["-v"], 180),
    ]

def run_suite(factory, root, output, spec, deadline, config):
    name, script, argv, cap = spec
    folder = output / "commands" / name
    events = output / "events" / (name + ".json")
    factory.run_command([sys.executable, "-I", "-B", str(Path(__file__).resolve()),
        "--observe", str(script), "--events", str(events), "--", *argv],
        root, output, name, deadline, cap)
    raw, _ = regular(events)
    value = admit_events(raw, config["suite_ids"][name],
                         config["suite_counts"][name], name == "historical-main20")
    stderr, _ = regular(folder / "stderr", 8 << 20)
    counts = [int(number) for number in re.findall(
        rb"(?m)^Ran ([0-9]+) tests? in ", stderr)]
    expected_counts = [16, 20] if name == "historical-main20" else [config["suite_counts"][name]]
    require(counts == expected_counts and re.search(rb"(?m)^OK\s*$", stderr)
            and b"skipped=" not in stderr, "original unittest completion counts differ: " + name)
    return {"label": name, "count": config["suite_counts"][name],
            "historical_nested_count": 16 if name == "historical-main20" else 0,
            "events": pin(raw), "observed_cases": len(value["events"]) // 3,
            "original_argv": [str(script), *argv], "cap_seconds": cap,
            "per_method_lifecycle_and_full_domain_verified": True,
            "global_source_order_verified": False}


def run_all_suites(factory, root, output, plan, deadline, config):
    results, failures = [], []
    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = [(spec[0], executor.submit(
            run_suite, factory, root, output, spec, deadline, config)) for spec in plan]
        for name, future in futures:
            try:
                results.append(future.result())
            except BaseException as error:
                failures.append({"label": name, "error": type(error).__name__ + ": " + str(error)})
    return results, failures

def prepare_views(root, work, output, deadline, config):
    tree = git_read(root, ["rev-parse", EXTRA + "^{tree}"], output,
                    "historical-0445-tree", deadline).decode().strip()
    require(tree == EXTRA_TREE, "actual historical 0445 tree differs")
    tree = git_read(root, ["rev-parse", MAIN + "^{tree}"], output,
                    "historical-0625-tree", deadline).decode().strip()
    require(tree == MAIN_TREE, "actual historical 0625 tree differs")
    entries = tree_entries(git_read(root, ["ls-tree", "-r", "-z", EXTRA, "--", "hia"],
                                   output, "historical-hia-entries", deadline), "hia")
    archive = work / "main0445.tar"
    git_read(root, ["-c", "tar.umask=0022", "archive", "--format=tar", "--output=" + str(archive), EXTRA, "hia"],
             output, "historical-hia-archive", deadline, 60)
    rows = unpack_exact_tar(archive, work / "main0445", entries, deadline)
    write_new(output / "HISTORICAL_0445_ROWS.json", encode(rows))
    for name, expected in config["historical_registry_pins"].items():
        checked_source(work / "main0445", name, expected)
    inverse = work / "inverse0625"
    inverse.mkdir(mode=0o700)
    for name in config["inverse_paths"]:
        raw = checked_source(root, name, config["source_pins"][name])
        write_new(inverse / name, raw, config["source_pins"][name]["mode"])
    for index, (name, expected) in enumerate(sorted(config["main_registry_pins"].items())):
        raw = git_read(root, ["show", MAIN + ":" + name], output,
                       "historical-0625-file-" + str(index), deadline)
        require({**pin(raw), "mode": expected["mode"]} == expected,
                "complete 0625 registry preimage differs")
        write_new(inverse / name, raw, expected["mode"])
    return {"main0445": tree_inventory(work / "main0445", deadline),
            "inverse0625": tree_inventory(inverse, deadline)}

def child(args):
    root, core, output, work, generation = (
        Path(value).resolve(strict=True) for value in
        (args.runtime, args.core, args.output, args.work, args.generation))
    deadline = args.deadline_ns / 1e9
    config, _ = checked_config(Path(__file__).with_suffix(".json"))
    factory = load("_additional_original_factory", root / ".github/scripts/hia_cloud_source_pair.py")
    history = generation.parent / "historical-source-fixture/MANIFEST.json"
    require(history.is_file(), "original completed historical fixture required")
    for name, expected in config["source_pins"].items():
        checked_source(root, name, expected)
    metadata = run_suite(factory, root, output,
        ("gate-metadata", root / ".github/scripts/test_hia_main_source_controls.py", ["-v"], 30),
        deadline, {"suite_ids": {"gate-metadata": config["metadata_ids"]},
                   "suite_counts": {"gate-metadata": config["metadata_count"]}})
    views = prepare_views(root, work, output, deadline, config)
    write_new(output / "VIEW_BEFORE.json", encode(views))
    results, failures = [], []
    try:
        plan = suite_plan(root, core, work, history)
        require(tuple(row[0] for row in plan) == SOURCE_SUITES,
                "closed additional suite invocation domain differs")
        results, failures = run_all_suites(factory, root, output, plan, deadline, config)
    finally:
        for name, before in views.items():
            try:
                after = tree_inventory(work / name, deadline)
                require(after == before, "historical replay source or physical identity changed: " + name)
            except BaseException as error:
                failures.append({"label": name + "-closure",
                                 "error": type(error).__name__ + ": " + str(error)})
        write_new(output / "SUITE_RESULTS.json", encode({
            "status": "PASS" if not failures else "FAIL", "results": results, "failures": failures,
            "metadata_result": metadata,
            "current_original_eighteen_replaced": False,
            "historical_main20_is_current_qualification": False,
            "current_witness_count": 93, "historical_inverse_count": 6,
            "historical_registry_count": 20, "historical_nested_count": 16,
            "current_journal_count": 14, "source_qualification_only": True}))
    require(not failures, "additional source suites failed: " + ", ".join(row["label"] for row in failures))
    remaining(deadline, 1)
    return 0

def admit_original_owners(formal, factory, root, core, generation, report, source_rows, same_core=False):
    """Reuse the unchanged release admission, then bind each original action."""
    source = {"sources": {"runtime": {"files": [
        {"path": name, **row} for name, row in sorted(source_rows.items())]}}}
    originals = []
    require(type(report["owners"]) is list and len(report["owners"]) == 3,
            "original three-owner domain differs")
    for index, (action, row) in enumerate(zip(
            ("generate", "controls", "source-controls"), report["owners"]), 1):
        number = format(index, "03d")
        require(type(row) is dict and type(row["index"]) is int and row["index"] == index
                and row["name"] == "Prospective cloud " + action and row["env"] == {}
                and row["script"] == "steps/" + number + ".sh"
                and row["stdout"] == "logs/" + number + ".stdout"
                and row["stderr"] == "logs/" + number + ".stderr"
                and type(row["returncode"]) is int and row["returncode"] == 0
                and row["error"] is None and row["interrupted"] is False
                and row["leader_reaped"] is True and row["observed_echild"] is True
                and row["group_remaining"] is False,
                "original generation action or successful owner differs")
        names = formal.admit_owner(row, generation, source, generation, OWNER_SECONDS)
        request_raw, _ = regular(generation / row["owner"]["request"])
        request = decode(request_raw)
        require(request["cwd"] == str(root)
                and request["implementation"]["path"] == str(root / "scripts/hia_release_formal_owner.py"),
                "original owner consumed another source directory")
        command = [sys.executable, "-I", "-B", str(Path(factory.__file__).resolve()),
                   "--child", action, "--runtime", str(root), "--core", str(core),
                   "--output-parent", str(generation), "--deadline-ns", str(request["deadline_ns"])]
        if same_core:
            command.append("--refresh-same-core")
        script = ("set -euo pipefail\n" + shlex.join(command) + "\n").encode()
        require(regular(generation / row["script"])[0] == script
                and {key: pin(script)[key] for key in ("bytes", "sha256")} == row["run"],
                "original action script is not the exact factory command")
        records = {}
        for name in sorted(names | {row["script"], row["stdout"], row["stderr"]}):
            raw, identity = regular(generation / name, 32 << 20)
            records[name] = {**pin(raw), "native9": identity}
        for name in ("stdout", "stderr"):
            before = request["streams"][name]
            actual = records[row[name]]["native9"]
            require([actual[0], actual[1], actual[2], actual[3]]
                    == [before["dev"], before["ino"], before["mode"], before["nlink"]],
                    "original output stream descriptor was replaced")
        originals.append({"action": action, "index": index, "files": records})
    return originals


def admit_refresh_parent(factory, root, report):
    require(report.get("generation_mode") == factory.SAME_CORE_MODE
            and report.get("same_core_source") == factory.SAME_CORE_SOURCE,
            "actual same-Core generation profile required")
    expected = {
        factory.BASE: ([factory.SAME_CORE_SOURCE], factory.SAME_CORE_PARENT_TREE),
        factory.SAME_CORE_SOURCE: ([factory.SAME_CORE_RETAINED_SEED], factory.SAME_CORE_SOURCE_TREE),
        factory.SAME_CORE_RETAINED_SEED: ([factory.SAME_CORE_RETAINED_MERGE], "4ebd43687cf5077b10d5c2f9dd1fc34252015464"),
        factory.SAME_CORE_RETAINED_MERGE: ([BASE, EXTRA], "8dec93f37166356f36c3022cf040ff3830930f15"),
    }
    require(len(expected) == 4, "distinct actual same-Core predecessor chain required")
    for oid, (parents, tree) in expected.items():
        raw = factory.git(root, "cat-file", "commit", oid)
        require(hashlib.sha1(b"commit " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == oid,
                "actual raw refresh commit identity differs")
        header, boundary, _ = raw.partition(b"\n\n")
        lines = header.split(b"\n")
        require(boundary and [line[5:].decode("ascii") for line in lines if line.startswith(b"tree ")] == [tree]
                and [line[7:].decode("ascii") for line in lines if line.startswith(b"parent ")] == parents,
                "actual raw same-Core tree or ordered parents differ")
        require(factory.git(root, "cat-file", "commit", oid) == raw,
                "actual same-Core predecessor raw changed")
    return {"profile": factory.SAME_CORE_MODE, "source_parent": factory.BASE,
            "published_source": factory.SAME_CORE_SOURCE, "retained_merge": factory.SAME_CORE_RETAINED_MERGE,
            "retained_merge_parents": [BASE, EXTRA], "current_source_parent_is_merge": False}

def admitted_generation(formal, factory, root, core, generation, expected, same_core=False):
    report_raw, _ = regular(generation / "REPORT.json", 16 << 20)
    publication_raw, _ = regular(generation / "PUBLICATION.json", 4 << 20)
    report, publication = decode(report_raw), decode(publication_raw)
    require(report["status"] == "PASS_PROSPECTIVE_PUBLIC_SOURCE_GENERATION"
            and report["input_runtime"] == expected
            and report["base_runtime"] == factory.BASE == factory.SEED_PARENT
            and report["core_commit"] == factory.CORE
            and report["core_tree"] == factory.CORE_TREE
            and report["owner_seconds"] == 180 and report["cleanup_seconds"] == 3
            and report["whole_seconds"] == 570 and not report["closure"]
            and report["error"] is None and type(report["elapsed_seconds"]) in (int, float)
            and 0 <= report["elapsed_seconds"] <= 570,
            "complete original three-owner generation required")
    require(publication["generation_parent"] == expected
            and publication["runtime_base"] == factory.BASE
            and publication["core_commit"] == factory.CORE
            and publication["core_tree"] == factory.CORE_TREE
            and publication["source_generation_only"] is True
            and publication["final_tuple"] is None,
            "original publication tuple differs")
    require(factory.git(root, "rev-parse", "HEAD").decode().strip() == expected
            and factory.git(root, "show", "-s", "--format=%P", "HEAD").decode().strip() == factory.SEED_PARENT,
            "actual generation seed or sole parent differs")
    if same_core:
        admit_refresh_parent(factory, root, report)
    else:
        require("generation_mode" not in report, "refresh generation cannot use the historical merge profile")
        parents = factory.git(root, "show", "-s", "--format=%P", factory.BASE).decode().strip().split()
        require(parents == [BASE, EXTRA], "actual reviewed merge parent order differs")
    require(factory.git(core, "rev-parse", "HEAD").decode().strip() == factory.CORE
            and factory.git(core, "rev-parse", "HEAD^{tree}").decode().strip() == factory.CORE_TREE,
            "actual selected Core differs")
    after_raw, _ = regular(generation / "RUNTIME_AFTER.json", 32 << 20)
    frozen_raw, _ = regular(generation / "RUNTIME_GENERATED.json", 32 << 20)
    core_raw, _ = regular(generation / "CORE_AFTER.json", 32 << 20)
    require(after_raw == frozen_raw
            and {key: pin(frozen_raw)[key] for key in ("bytes", "sha256")} == publication["after_rows"],
            "complete original generated source rows differ")
    source_rows = decode(after_raw)
    owners = admit_original_owners(formal, factory, root, core, generation, report, source_rows, same_core=same_core)
    return report, publication, source_rows, decode(core_raw), {
        "original_report": pin(report_raw), "original_publication": pin(publication_raw),
        "original_runtime_rows": pin(after_raw), "original_core_rows": pin(core_raw),
        "original_owner_records": owners}

def dynamic_dependencies(root, core, runtime_rows, core_rows):
    """Record actual generated dependencies without pinning a future Core."""
    result = {}
    for label, directory, rows, names in (
            ("runtime", root, runtime_rows, RUNTIME_DYNAMIC_INPUTS),
            ("core", core, core_rows, CORE_DYNAMIC_INPUTS)):
        result[label] = {}
        for name in names:
            require(name in rows, "actual dependency absent from complete source: " + name)
            row = rows[name]
            expected = {"bytes": row["bytes"], "sha256": row["sha256"],
                        "git_blob": row["actual_git_blob"],
                        "mode": 0o755 if row["mode"] == "100755" else 0o644}
            checked_source(directory, name, expected)
            result[label][name] = expected
    return result


def publish_report(output, report, deadline, started):
    """A successful report is provisional until its stream and evidence tail close."""
    write_new(output / "REPORT.json", encode(report))
    try:
        sealed = tree_inventory(output, deadline)
        print(json.dumps({key: report[key] for key in (
            "schema", "status", "runtime", "elapsed_seconds", "error", "closure")}, sort_keys=True),
              flush=True)
        require(tree_inventory(output, deadline) == sealed,
                "additional original evidence changed during final output")
        remaining(deadline, 1)
    except BaseException as error:
        write_new(output / "PUBLICATION_ERROR.json", encode({
            "status": "FAIL", "error": type(error).__name__ + ": " + str(error),
            "elapsed_seconds": time.monotonic() - started,
            "original_report": pin(regular(output / "REPORT.json")[0])}))
        return 1
    return 0 if report["status"] == "PASS_ADDITIONAL_MAIN_SOURCE_CONTROLS" else 1


def outer(args):
    started = time.monotonic()
    deadline = started + OWNER_SECONDS
    root, core, generation = (Path(value).resolve(strict=True)
                              for value in (args.runtime, args.core, args.generation))
    output = Path(args.output).absolute()
    work = generation.parent.parent / "hia-cloud-main-source-work"
    require(output == generation.parent / "main-source-controls"
            and not output.exists() and not work.exists()
            and root not in output.parents and core not in output.parents
            and root not in work.parents and core not in work.parents,
            "fresh separate evidence and source-view domains required")
    output.mkdir(mode=0o700)
    work.mkdir(mode=0o700)
    for name in ("steps", "logs", "events"):
        (output / name).mkdir(mode=0o700)
    report = {"schema": SCHEMA, "status": "FAIL", "runtime": args.expected_runtime,
              "owner_seconds": OWNER_SECONDS, "cleanup_seconds": CLEANUP_SECONDS,
              "original_three_owner_whole_seconds": 570, "provider_seconds": 900,
              "additional_stage_is_inside_original_provider_limit": True,
              "historical_main20_is_current_qualification": False,
              "current_original_eighteen_replaced": False,
              "original_520_and_nested16_replaced": False,
              "source_qualification_only": True, "native_or_mcp_qualified": False,
              "host_or_service_qualified": False, "child_or_ref_published": False,
              "final_tuple": None, "error": None, "closure": [], "owner": None}
    factory = boundary = None
    before = core_before = git_before = core_git_before = None
    generation_before = None
    try:
        require(sys.version_info[:2] == (3, 14) and sys.platform == "linux"
                and os.uname().machine == "x86_64", "original qualification interpreter and platform required")
        require(re.fullmatch("[0-9a-f]{40}", args.expected_runtime or ""),
                "exact current generation event required")
        factory = load("_additional_actual_factory", root / ".github/scripts/hia_cloud_source_pair.py")
        require(os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/hepta-runtime"
                and os.environ.get("GITHUB_REF") == "refs/heads/" + factory.BRANCH,
                "actual qualification workflow branch differs")
        config, config_raw = checked_config(Path(__file__).with_suffix(".json"))
        for path in (Path(__file__).resolve(), Path(__file__).with_suffix(".json").resolve()):
            name = path.relative_to(root).as_posix()
            raw, _ = regular(path)
            require(raw == factory.git(root, "show", "HEAD:" + name),
                    "additional gate code or input differs from actual seed")
        sys.path.insert(0, str(root / "scripts"))
        import source_byte_boundary as boundary
        formal = load("_additional_original_lifecycle", root / "scripts/hia_release_formal.py")
        _, _, expected_rows, expected_core, original_pins = admitted_generation(
            formal, factory, root, core, generation, args.expected_runtime, same_core=args.refresh_same_core)
        report.update(original_pins)
        report["core"] = factory.CORE
        report["core_tree"] = factory.CORE_TREE
        before = factory.snapshot(root, boundary, deadline)
        core_before = factory.snapshot(core, boundary, deadline)
        require(before == expected_rows and core_before == expected_core,
                "actual whole sources differ from the completed original owners")
        report["current_complete_dependency_pins"] = dynamic_dependencies(
            root, core, before, core_before)
        write_new(output / "RUNTIME_BEFORE.json", encode(before))
        write_new(output / "CORE_BEFORE.json", encode(core_before))
        git_before = tree_inventory(root / ".git", deadline)
        core_git_before = tree_inventory(core / ".git", deadline)
        write_new(output / "RUNTIME_GIT_BEFORE.json", encode(git_before))
        write_new(output / "CORE_GIT_BEFORE.json", encode(core_git_before))
        generation_before = tree_inventory(generation, deadline)
        command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                   "--child", "--runtime", str(root), "--core", str(core),
                   "--generation", str(generation), "--output", str(output),
                   "--work", str(work), "--deadline-ns", str(int(deadline * 1e9))]
        step = {"index": 1, "name": "Independent main and witness source controls",
                "run": "set -euo pipefail\n" + shlex.join(command) + "\n", "env": {}}
        row = formal.execute_step(step, root, output, os.environ.copy(), factory.CORE,
                                  output, os.environ.get("GITHUB_RUN_ATTEMPT", "1"), deadline)
        report["owner"] = row
        require(type(row["returncode"]) is int and row["returncode"] == 0
                and row["error"] is None and row["interrupted"] is False
                and row["leader_reaped"] is True and row["observed_echild"] is True
                and row["group_remaining"] is False, "additional original bounded owner failed")
        formal.admit_owner(row, output, {"sources": {"runtime": {"files": [
            {"path": name, **value} for name, value in sorted(before.items())]}}}, output, OWNER_SECONDS)
        suite_raw, _ = regular(output / "SUITE_RESULTS.json")
        suites = decode(suite_raw)
        require(suites["status"] == "PASS" and not suites["failures"]
                and [row["label"] for row in suites["results"]] == list(SOURCE_SUITES),
                "complete additional source suite results required")
        report["suite_results"] = pin(suite_raw)
        report["status"] = "PASS_ADDITIONAL_MAIN_SOURCE_CONTROLS"
    except BaseException as error:
        report["error"] = type(error).__name__ + ": " + str(error)
        write_new(output / "ERROR.txt", traceback.format_exc().encode())
    finally:
        checks = [
            ("runtime", before, lambda: factory.snapshot(root, boundary, deadline)),
            ("core", core_before, lambda: factory.snapshot(core, boundary, deadline)),
            ("runtime_git", git_before, lambda: tree_inventory(root / ".git", deadline)),
            ("core_git", core_git_before, lambda: tree_inventory(core / ".git", deadline)),
            ("original_generation", generation_before, lambda: tree_inventory(generation, deadline)),
        ]
        for name, original, capture in checks:
            if original is None:
                continue
            try:
                after = capture()
                write_new(output / (name.upper() + "_AFTER.json"), encode(after))
                require(after == original, "complete source/evidence bookend differs: " + name)
            except BaseException as error:
                report["closure"].append(name + ": " + type(error).__name__ + ": " + str(error))
        report["elapsed_seconds"] = time.monotonic() - started
        if report["elapsed_seconds"] > OWNER_SECONDS:
            report["closure"].append("independent180 exhausted before publication")
        if report["closure"]:
            report["status"] = "FAIL"
    return publish_report(output, report, deadline, started)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime")
    parser.add_argument("--core")
    parser.add_argument("--generation")
    parser.add_argument("--output")
    parser.add_argument("--expected-runtime")
    parser.add_argument("--work")
    parser.add_argument("--deadline-ns", type=int)
    parser.add_argument("--child", action="store_true")
    parser.add_argument("--refresh-same-core", action="store_true")
    parser.add_argument("--observe", type=Path)
    parser.add_argument("--events", type=Path)
    args, trailing = parser.parse_known_args()
    if args.observe is not None:
        require(args.events is not None and not args.child
                and trailing[:1] in ([], ["--"]), "explicit original observer arguments required")
        return observe_suite(args.observe.resolve(strict=True),
                             trailing[1:] if trailing else [], args.events)
    require(not trailing and all(getattr(args, key) for key in
                                ("runtime", "core", "generation", "output")),
            "complete source-control caller fields required")
    if args.child:
        require(args.work and args.deadline_ns is not None, "original child deadline required")
        return child(args)
    require(args.expected_runtime and args.deadline_ns is None and args.work is None,
            "outer source-control event required")
    return outer(args)

if __name__ == "__main__":
    raise SystemExit(main())
