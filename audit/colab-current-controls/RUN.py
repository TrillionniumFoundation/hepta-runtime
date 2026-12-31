"""Observe current Colab 167 tests and the independent public-SDK 17 controls.

This version selects the complete current 94 ordinary plus 73 scoped methods.
The historical 91-method observer and original SDK12/private34 source profiles
remain unchanged; none of their results transfers to this component.

This external component uses one exact Runtime Colab directory. It does not
authorize accounts, allocate runtimes, execute science, qualify the complete
Runtime/Core pair, or publish a release. Dependency preparation is separate
from both test commands; all three use the unchanged 180/+3 owner.
"""
from __future__ import annotations

import argparse
import ast
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback

SCHEMA = "hepta.audit.colab-current-offline167-public-sdk17.v3"
TEST_PROFILE = "hepta.audit.colab-current-ordinary94-scoped73.v1"
WHOLE_SECONDS = 570
FILE_LIMIT = 512 << 20
TOTAL_LIMIT = 16 << 30
COUNT_LIMIT = 65536
OWNER_SHA = "415fc329ce3feae64dc6d3dc10aa1863a992d7b6ac1e83bc0df6a4fbaf72ceea"
SCOPE = {
    "live_provider_qualified": False, "credentials_loaded": False,
    "runtime_allocation_requested": False, "science_executions": 0,
    "native_hia_executions": 0, "final_runtime_tuple": None,
    "whole_runtime_qualified": False, "source_qualification_transferred": False,
}


def require(value, message):
    if not value:
        raise RuntimeError(message)


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def now(deadline):
    require(time.monotonic_ns() < deadline, "component absolute deadline exhausted")


def native(st):
    return {key: int(getattr(st, "st_" + key)) for key in
            ("dev", "ino", "mode", "nlink", "uid", "gid", "size", "mtime_ns", "ctime_ns")}


def read_file(path, deadline, retain=False):
    now(deadline)
    path = Path(path)
    a = path.lstat()
    require(stat.S_ISREG(a.st_mode), "captured input must be a regular file: " + str(path))
    require(0 <= a.st_size <= FILE_LIMIT, "captured file exceeds explicit component bound")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    digest, parts, size = hashlib.sha256(), [], 0
    try:
        require(native(os.fstat(fd)) == native(a), "open file identity changed")
        while True:
            now(deadline)
            block = os.read(fd, 1 << 20)
            if not block:
                break
            size += len(block)
            require(size <= FILE_LIMIT, "captured file grew beyond bound")
            digest.update(block)
            if retain:
                parts.append(block)
        require(size == a.st_size and native(os.fstat(fd)) == native(a)
                and native(path.lstat()) == native(a), "captured file changed during complete read")
    finally:
        os.close(fd)
    return {"path": str(path), "bytes": size, "sha256": digest.hexdigest(),
            "native9": native(a)}, b"".join(parts) if retain else None


def save(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        require(stream.write(raw) == len(raw), "evidence write incomplete")
        stream.flush()
        os.fsync(stream.fileno())
    return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def make_dir(path):
    require(path.is_absolute() and path.parent.resolve() == path.parent and not path.exists(),
            "new canonical private directory required")
    path.mkdir(mode=0o700)
    require(path.resolve() == path and stat.S_IMODE(path.stat().st_mode) == 0o700,
            "private directory differs")


def tree_snapshot(root, deadline):
    root = Path(root)
    require(root.resolve() == root and root.is_dir(), "canonical snapshot root required")
    rows, total = {}, 0
    for current, dirs, files in os.walk(root, followlinks=False):
        now(deadline)
        dirs.sort()
        files.sort()
        for name in list(dirs) + files:
            path = Path(current) / name
            relative = path.relative_to(root).as_posix()
            st = path.lstat()
            require(len(rows) < COUNT_LIMIT, "snapshot count exceeds bound")
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(path)
                resolved = path.resolve(strict=True)
                row = {"kind": "symlink", "native9": native(st), "target": target,
                       "resolved": str(resolved)}
                if resolved.is_file():
                    row["target_file"], _ = read_file(resolved, deadline)
                    total += row["target_file"]["bytes"]
                else:
                    require(resolved.is_dir(), "snapshot link target is neither file nor directory")
                    row["target_directory_native9"] = native(resolved.stat())
                require(native(path.lstat()) == native(st) and os.readlink(path) == target
                        and path.resolve(strict=True) == resolved, "snapshot alias changed")
                rows[relative] = row
                if name in dirs:
                    dirs.remove(name)
            elif stat.S_ISDIR(st.st_mode):
                rows[relative] = {"kind": "directory", "native9": native(st)}
            elif stat.S_ISREG(st.st_mode):
                row, _ = read_file(path, deadline)
                rows[relative] = {"kind": "file", **row}
                total += row["bytes"]
            else:
                raise RuntimeError("unsupported snapshot entry: " + str(path))
            require(total <= TOTAL_LIMIT, "snapshot complete-byte bound exceeded")
    now(deadline)
    return {"root": str(root), "entries": rows, "count": len(rows), "file_bytes": total}


def git(root, args, deadline):
    now(deadline)
    completed = subprocess.run(["/usr/bin/git", "-C", str(root), *args],
        stdin=subprocess.DEVNULL, capture_output=True, check=False,
        env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
             "GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0"},
        timeout=min(20, max(0.001, (deadline - time.monotonic_ns()) / 1e9)))
    require(completed.returncode == 0 and not completed.stderr, "exact Git observation failed")
    return completed.stdout


def capture_source(root, plan, deadline):
    selected = plan["source"]
    head = git(root, ["rev-parse", "HEAD"], deadline).decode().strip()
    tree = git(root, ["rev-parse", "HEAD^{tree}"], deadline).decode().strip()
    parents = git(root, ["show", "-s", "--format=%P", "HEAD"], deadline).decode().strip().split()
    require(head == selected["head"] and tree == selected["tree"]
            and parents == selected["parents"], "selected source commit/tree/ordered parents differ")
    raw_commit = git(root, ["cat-file", "commit", head], deadline)
    require(hashlib.sha1(b"commit " + str(len(raw_commit)).encode() + b"\0" + raw_commit).hexdigest() == head,
            "actual raw Git commit differs")
    prefix = "tools/cloud-compute/colab"
    package = root / prefix
    require(package.resolve() == package and package.is_dir(), "ordinary Colab source directory required")
    require(sorted(p.name for p in package.iterdir()) == sorted(plan["files"]), "complete Colab directory differs")
    tracked = {}
    for item in git(root, ["ls-tree", "-r", "-z", "HEAD", "--", prefix], deadline).split(b"\0"):
        if not item:
            continue
        meta, path = item.split(b"\t", 1)
        mode, kind, oid = meta.decode().split()
        relative = path.decode("utf-8")
        require(relative.startswith(prefix + "/") and kind == "blob", "source tree entry differs")
        name = relative[len(prefix) + 1:]
        require("/" not in name and name not in tracked, "source directory is not the frozen complete closure")
        tracked[name] = (mode, oid)
    require(set(tracked) == set(plan["files"]), "Git source closure differs")
    rows, bodies = {}, {}
    for name, expected in sorted(plan["files"].items()):
        row, raw = read_file(package / name, deadline, True)
        require(row["bytes"] == expected["bytes"] and row["sha256"] == expected["sha256"]
                and tracked[name] == (expected["mode"], expected["git_blob"]),
                "source full-byte/declared Git pin differs: " + name)
        require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == expected["git_blob"],
                "actual source Git blob differs: " + name)
        rows[name], bodies[name] = row, raw
    return {"head": head, "tree": tree, "parents": parents, "files": rows,
            "raw_commit": base64.b64encode(raw_commit).decode()}, bodies


def load_owner(path, deadline):
    row, raw = read_file(path, deadline, True)
    require(row["sha256"] == OWNER_SHA and len(raw) == 21476, "unchanged original owner source required")
    spec = importlib.util.spec_from_file_location("colab_original_process_owner", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    require(Path(module.__file__).resolve() == path and module.QUALIFICATION_SECONDS == 180
            and module.CLEANUP_SECONDS == 3, "original owner identity/budgets differ")
    return module, row


def observed_command(argv, cwd, env, output, deadline):
    make_dir(output)
    request = {"argv": argv, "cwd": str(cwd), "environment": dict(env),
               "parent_pid": os.getpid(), "deadline_ns": deadline}
    save(output / "REQUEST.json", wire(request))
    result = {"argv": argv, "returncode": None, "timed_out": False}
    started = time.monotonic_ns()
    process = None
    try:
        with (output / "stdout.log").open("xb") as stdout, (output / "stderr.log").open("xb") as stderr:
            process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, close_fds=True)
            result["pid"] = process.pid
            process.wait(timeout=max(0.001, (deadline - time.monotonic_ns()) / 1e9))
        result["returncode"] = process.returncode
        require(process.returncode == 0, "dependency preparation command failed")
    except subprocess.TimeoutExpired:
        result["timed_out"] = True
        raise
    finally:
        result["elapsed_ns"] = time.monotonic_ns() - started
        if process is not None:
            result["returncode"] = process.poll()
        save(output / "RESULT.json", wire(result))
    return result


def prepare_sdk(input_path, expected_sha):
    raw = input_path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected_sha, "SDK preparation input differs")
    data = json.loads(raw)
    owner_request = json.loads(Path(data["owner_request"]).read_bytes())
    require(owner_request["qualification_seconds"] == 180 and owner_request["cleanup_seconds"] == 3
            and owner_request["implementation_sha256"] == OWNER_SHA
            and owner_request["command"] == [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                                             "--prepare-sdk", str(input_path), "--input-sha256", expected_sha],
            "actual SDK child/owner request relation differs")
    deadline = owner_request["deadline_ns"] - 1_000_000_000
    work, output = Path(data["work"]), Path(data["output"])
    package, env = Path(data["package"]), data["environment"]
    python = work / "venv" / "bin" / "python"
    commands = [
        [sys.executable, "-I", "-B", "-m", "venv", "--copies", str(work / "venv")],
        [str(python), "-I", "-B", "-m", "pip", "install", "--disable-pip-version-check",
         "--no-input", "--no-cache-dir", "--constraint", str(package / "requirements.constraints.txt"),
         "--requirement", str(package / "requirements.resolved.txt"), "--report", str(output / "PIP_INSTALL.json")],
        [str(python), "-I", "-B", "-m", "pip", "check"],
        [str(python), "-I", "-B", "-m", "pip", "freeze", "--all"],
    ]
    results = []
    try:
        for index, argv in enumerate(commands):
            results.append(observed_command(argv, work, env, output / ("command-%02d" % index), deadline))
    finally:
        save(output / "PREPARATION.json", wire({"schema": SCHEMA + ".sdk-preparation",
            "commands": results, "venv": str(work / "venv"), "complete": len(results) == 4}))
    return 0


def owner_gate(module, label, argv, cwd, env, output, deadline):
    require(deadline - time.monotonic_ns() >= 185_000_000_000,
            "full unchanged owner envelope no longer fits the component deadline")
    directory = output / label
    make_dir(directory)
    receipt = directory / "OWNER.json"
    returned = module.run_owned(argv, cwd=cwd, env=env,
        stdout_path=directory / "stdout.log", stderr_path=directory / "stderr.log",
        receipt_path=receipt, qualification_seconds=180, cleanup_seconds=3)
    save(directory / "RETURNED.json", wire(returned))
    records = {}
    for name in ("OWNER.json", "OWNER.json.request.json", "OWNER.json.stdout.log",
                 "OWNER.json.stderr.log", "stdout.log", "stderr.log", "RETURNED.json"):
        records[name], _ = read_file(directory / name, deadline)
    persisted = json.loads(receipt.read_bytes())
    request = json.loads((directory / "OWNER.json.request.json").read_bytes())
    require(returned == {**persisted, "supervisor_returncode": 0,
                         "receipt_sha256": records["OWNER.json"]["sha256"]},
            "actual persisted/returned owner relation differs")
    require(request["command"] == argv and request["cwd"] == str(cwd)
            and request["env"] == env and request["parent_pid"] == os.getpid()
            and request["qualification_seconds"] == 180 and request["cleanup_seconds"] == 3
            and request["deadline_ns"] - request["started_ns"] == 180_000_000_000
            and request["implementation_sha256"] == OWNER_SHA
            and persisted["request_sha256"] == records["OWNER.json.request.json"]["sha256"],
            "actual complete owner request differs")
    cleanup = persisted["cleanup"]
    require(persisted["schema"] == module.SCHEMA and persisted["status"] == "OWNED_PROCESS_COMPLETED"
            and persisted["returncode"] == 0 and persisted["exit_observed_before_deadline"] is True
            and persisted["timed_out"] is False and persisted["subreaper_enabled"] is True
            and not persisted["interrupted_signals"] and not persisted["event_overflow"]
            and cleanup["complete"] is True and cleanup["observed_echild"] is True
            and cleanup["leader_reaped"] is True and cleanup["deadline_exceeded"] is False
            and cleanup["remaining_direct_children"] == [] and cleanup["errors"] == []
            and cleanup["elapsed_ns"] <= 3_000_000_000, "original owner did not close successfully")
    exits = [event for event in persisted["events"] if event["kind"] == "qualification_exit_observed"]
    require(len(exits) == 1 and exits[0]["monotonic_ns"] < request["deadline_ns"],
            "actual child exit was not observed before the original deadline")
    require(records["OWNER.json.stdout.log"]["bytes"] == records["OWNER.json.stderr.log"]["bytes"] == 0,
            "owner control streams differ")
    return {"label": label, "files": records, "qualification_pid": persisted["qualification_pid"],
            "supervisor_pid": persisted["supervisor_pid"], "request": request,
            "status": persisted["status"]}


def emit_record(path):
    raw = path.read_bytes()
    header = {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    require(len(raw) <= 8 << 20, "console original bound exceeded")
    print("COLAB_ORIGINAL_BEGIN " + json.dumps(header, sort_keys=True), flush=True)
    encoded = base64.b64encode(raw).decode()
    for offset in range(0, len(encoded), 4096):
        print("COLAB_ORIGINAL_CHUNK %d %s" % (offset, encoded[offset:offset + 4096]), flush=True)
    print("COLAB_ORIGINAL_END", flush=True)


def observe_original_unittest(raw, expected_ids):
    """Pair every original verbose start with its exact success terminal.

    Resource warnings remain complete diagnostics attached to the method that
    was active when they were emitted. That association is not an allocation
    traceback. This observer never changes the command result or test source.
    """
    require(type(raw) is str and raw.endswith("\n") and "\r" not in raw
            and "\x00" not in raw, "complete original unittest stderr required")
    require(type(expected_ids) is list and len(expected_ids) == 91
            and all(type(value) is str for value in expected_ids)
            and len(set(expected_ids)) == 91, "original 91 IDs required")
    expected = set(expected_ids)
    start_pattern = re.compile(
        r"^(test_[A-Za-z0-9_]+) \(([A-Za-z_][A-Za-z0-9_.]*)\) \.\.\. (.*)$")
    warning_pattern = re.compile(
        r"^(/[^\r\n]+):([1-9][0-9]*): ResourceWarning: ([^\r\n]+)$")
    hint = "ResourceWarning: Enable tracemalloc to get the object allocation traceback"
    lines = raw.splitlines(keepends=True)
    started, completed, diagnostics = [], [], []
    pending = None
    inline, split = 0, 0
    index = 0
    while index < len(lines):
        line = lines[index][:-1]
        match = start_pattern.fullmatch(line)
        if match is not None:
            require(pending is None, "new test started before the prior terminal")
            method, identity, terminal = match.groups()
            require(identity in expected and identity not in started
                    and identity.rsplit(".", 1)[-1] == method,
                    "unknown, duplicate or mismatched original test ID")
            started.append(identity)
            pending = identity
            if terminal == "ok":
                completed.append(pending)
                pending = None
                inline += 1
                index += 1
                continue
            line = terminal
        elif line == "ok":
            require(pending is not None, "success terminal has no pending test")
            completed.append(pending)
            pending = None
            split += 1
            index += 1
            continue
        elif pending is None and line == "":
            break
        require(pending is not None, "unexpected text outside an original test")
        warning = warning_pattern.fullmatch(line)
        require(warning is not None, "test terminal is not success or a complete resource warning")
        require(index + 2 < len(lines)
                and lines[index + 1].startswith("  ")
                and lines[index + 1][:-1].strip()
                and lines[index + 2] == hint + "\n",
                "resource warning diagnostic is truncated or malformed")
        diagnostics.append({"active_test_id": pending, "stderr_line": index + 1,
            "source_path": warning.group(1), "source_line": int(warning.group(2)),
            "resource_message": warning.group(3), "raw": line + "\n"
                + lines[index + 1] + lines[index + 2],
            "allocation_traceback_available": False})
        index += 3
    require(pending is None, "original test has no terminal")
    require(len(started) == len(completed) == 91 and set(started) == expected
            and completed == started, "original 91 starts and terminals differ")
    footer = "".join(lines[index:])
    require(re.fullmatch(r"\n-{70}\nRan 91 tests in [0-9]+(?:\.[0-9]+)?s\n\nOK\n", footer) is not None,
            "original Ran 91 / OK footer is absent, changed or not final")
    return {"schema": "hepta.audit.unittest-start-terminal-observation.v1",
        "started": started, "completed": completed, "errors": 0, "failures": 0,
        "skips": 0, "inline_completions": inline, "split_completions": split,
        "resource_warnings": diagnostics, "footer": footer}


def observe_current_unittest(raw, expected_ids):
    """Pair every original verbose start with its exact success terminal.

    Resource warnings remain complete diagnostics attached to the method that
    was active when they were emitted. That association is not an allocation
    traceback. This observer never changes the command result or test source.
    """
    require(type(raw) is str and raw.endswith("\n") and "\r" not in raw
            and "\x00" not in raw, "complete original unittest stderr required")
    require(type(expected_ids) is list and len(expected_ids) == 167
            and all(type(value) is str for value in expected_ids)
            and len(set(expected_ids)) == 167, "original 167 IDs required")
    expected = set(expected_ids)
    start_pattern = re.compile(
        r"^(test_[A-Za-z0-9_]+) \(([A-Za-z_][A-Za-z0-9_.]*)\) \.\.\. (.*)$")
    warning_pattern = re.compile(
        r"^(/[^\r\n]+):([1-9][0-9]*): ResourceWarning: ([^\r\n]+)$")
    hint = "ResourceWarning: Enable tracemalloc to get the object allocation traceback"
    lines = raw.splitlines(keepends=True)
    started, completed, diagnostics = [], [], []
    pending = None
    inline, split = 0, 0
    index = 0
    while index < len(lines):
        line = lines[index][:-1]
        match = start_pattern.fullmatch(line)
        if match is not None:
            require(pending is None, "new test started before the prior terminal")
            method, identity, terminal = match.groups()
            require(identity in expected and identity not in started
                    and identity.rsplit(".", 1)[-1] == method,
                    "unknown, duplicate or mismatched original test ID")
            started.append(identity)
            pending = identity
            if terminal == "ok":
                completed.append(pending)
                pending = None
                inline += 1
                index += 1
                continue
            line = terminal
        elif line == "ok":
            require(pending is not None, "success terminal has no pending test")
            completed.append(pending)
            pending = None
            split += 1
            index += 1
            continue
        elif pending is None and line == "":
            break
        require(pending is not None, "unexpected text outside an original test")
        warning = warning_pattern.fullmatch(line)
        require(warning is not None, "test terminal is not success or a complete resource warning")
        require(index + 2 < len(lines)
                and lines[index + 1].startswith("  ")
                and lines[index + 1][:-1].strip()
                and lines[index + 2] == hint + "\n",
                "resource warning diagnostic is truncated or malformed")
        diagnostics.append({"active_test_id": pending, "stderr_line": index + 1,
            "source_path": warning.group(1), "source_line": int(warning.group(2)),
            "resource_message": warning.group(3), "raw": line + "\n"
                + lines[index + 1] + lines[index + 2],
            "allocation_traceback_available": False})
        index += 3
    require(pending is None, "original test has no terminal")
    require(len(started) == len(completed) == 167 and set(started) == expected
            and completed == started, "original 167 starts and terminals differ")
    footer = "".join(lines[index:])
    require(re.fullmatch(r"\n-{70}\nRan 167 tests in [0-9]+(?:\.[0-9]+)?s\n\nOK\n", footer) is not None,
            "original Ran 167 / OK footer is absent, changed or not final")
    return {"schema": "hepta.audit.unittest-start-terminal-observation.v2",
        "started": started, "completed": completed, "errors": 0, "failures": 0,
        "skips": 0, "inline_completions": inline, "split_completions": split,
        "resource_warnings": diagnostics, "footer": footer}


def admit_public_sdk_result(raw, stdout, plan, manifest, manifest_raw, private_root, deadline):
    sdk = json.loads(raw)
    require(type(sdk) is dict and set(sdk) == {
        "schema", "status", "cases", "counts", "reviewed_sources", "candidate_sha256",
        "baseline_sha256", "provider_candidate_sha256", "dependency_manifest_sha256",
        "declared_git_source", "complete_public_files", "git_commit_verified_by_enclosing_gate",
        "historical_private_extension_result_inherited", "actual_manager_property_preserved",
        "actual_channels_preserved", "network_boundaries_replaced", "no_science_request_replay",
        "live_provider_compatibility_proved", "production_files_modified",
        "wall_seconds", "cpu_self_seconds", "peak_rss_bytes"},
        "complete public SDK17 report shape differs")
    require(raw == (json.dumps(sdk, sort_keys=True, indent=2, allow_nan=False) + "\n").encode(),
            "complete public SDK17 report encoding differs")
    expected = {
        "schema": "hepta-public-colab30-wire-session-sdk17-qualification-v1",
        "status": "PUBLIC_COLAB30_ACTUAL_SDK_WIRE_SESSION_17_PASSED",
        "counts": {"real_network_attempts": 0, "execute_requests": 0,
                   "normal_execute_fixture_calls": 1},
        "candidate_sha256": plan["files"]["fixed_kernel_connection.py"]["sha256"],
        "baseline_sha256": plan["sdk_baseline"]["sha256"],
        "provider_candidate_sha256": plan["files"]["hepta_colab.py"]["sha256"],
        "dependency_manifest_sha256": hashlib.sha256(manifest_raw).hexdigest(),
        "declared_git_source": manifest["source"], "complete_public_files": 30,
        "git_commit_verified_by_enclosing_gate": False,
        "historical_private_extension_result_inherited": False,
        "actual_manager_property_preserved": True, "actual_channels_preserved": True,
        "network_boundaries_replaced": ["manager.fetch", "websocket.WebSocketApp"],
        "no_science_request_replay": True, "live_provider_compatibility_proved": False,
        "production_files_modified": False,
    }
    require(wire({key: sdk[key] for key in expected}) == wire(expected),
            "public SDK17 source, typed observations or complete offline scope differs")
    require(type(sdk["cases"]) is list and len(sdk["cases"]) == 17
            and all(type(item) is dict and item.get("passed") is True for item in sdk["cases"])
            and [item.get("name") for item in sdk["cases"]] == plan["sdk_cases"],
            "complete ordered public SDK17 cases did not pass")
    require(type(sdk["reviewed_sources"]) is list and len(sdk["reviewed_sources"]) == 5,
            "all five actual SDK source files are required")
    reviewed = {}
    for item in sdk["reviewed_sources"]:
        require(type(item) is dict and set(item) == {"path", "bytes", "sha256"}
                and type(item["path"]) is str, "actual SDK source row differs")
        path = Path(item["path"])
        require(path.is_absolute() and path.resolve().is_relative_to(private_root.resolve())
                and path.name in plan["sdk_sources"] and path.name not in reviewed,
                "SDK source is outside this prepared private environment or duplicated")
        row, _ = read_file(path, deadline)
        require(wire({"path": str(path), "bytes": row["bytes"], "sha256": row["sha256"]}) == wire(item)
                and row["sha256"] == plan["sdk_sources"][path.name],
                "actual SDK complete bytes differ from the fixed source pin")
        reviewed[path.name] = row
    require(set(reviewed) == set(plan["sdk_sources"]), "actual five-file SDK closure differs")
    require(all(type(sdk[key]) in (int, float) and sdk[key] >= 0
                for key in ("wall_seconds", "cpu_self_seconds"))
            and type(sdk["peak_rss_bytes"]) is int and sdk["peak_rss_bytes"] >= 0,
            "actual SDK measurements differ")
    summary = {"status": sdk["status"], "cases": 17, "result_bytes": len(raw),
        "result_sha256": hashlib.sha256(raw).hexdigest(),
        "candidate_sha256": sdk["candidate_sha256"], "wall_seconds": sdk["wall_seconds"],
        "cpu_self_seconds": sdk["cpu_self_seconds"], "counts": sdk["counts"],
        "live_provider_compatibility_proved": False}
    require(stdout == (json.dumps(summary, sort_keys=True, allow_nan=False) + "\n").encode(),
            "complete public SDK17 report/stdout summary relation differs")
    return {"schema": SCHEMA + ".public-sdk-binding", "source": manifest["source"],
        "ordered_parents": plan["source"]["parents"], "complete_public_files": 30,
        "component_git_verified_by_enclosing_gate": True, "sdk_source_rows": reviewed,
        "result_sha256": hashlib.sha256(raw).hexdigest(),
        "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
        "historical_sdk12_executed": False, "historical_private34_result_inherited": False}


def main(args):
    started = time.monotonic_ns()
    deadline = started + WHOLE_SECONDS * 1_000_000_000
    output, work, source = args.output.absolute(), args.work.absolute(), args.source_root.resolve()
    make_dir(output)
    make_dir(work)
    home, tmp = work / "home", work / "tmp"
    make_dir(home)
    make_dir(tmp)
    report = {"schema": SCHEMA, "status": "FAIL", "started_ns": started,
              "whole_seconds": WHOLE_SECONDS, "closure": [], "stages": [], **SCOPE}
    before = tools_before = base_before = owner_row = None
    controls = {}
    plan = None
    try:
        plan_row, plan_raw = read_file(args.plan.resolve(), deadline, True)
        plan = json.loads(plan_raw)
        require(plan["schema"] == SCHEMA + ".plan" and plan["ready"] is True
                and plan["test_profile"] == TEST_PROFILE,
                "explicit ready current 167-method component plan required")
        require(plan["interpreter"] == {"implementation": "cpython", "version": [3, 14, 10]}
                and sys.implementation.name == "cpython"
                and list(sys.version_info[:3]) == plan["interpreter"]["version"],
                "actual current component interpreter differs")
        report["test_profile"] = TEST_PROFILE
        report["python_version"] = sys.version
        report["plan"] = plan_row
        for path in (args.plan.resolve(), args.baseline.resolve(), Path(__file__).resolve(), Path(sys.executable).resolve(),
                     Path("/usr/bin/git").resolve(), Path("/usr/bin/python3").resolve()):
            controls[str(path)], _ = read_file(path, deadline)
        before, bodies = capture_source(source, plan, deadline)
        save(output / "SOURCE_BEFORE.json", wire(before))
        copies = output / "source"
        make_dir(copies)
        for name, raw in bodies.items():
            save(copies / name, raw)
        test_ids = []
        for name, raw in bodies.items():
            if name.startswith("test_") and name.endswith(".py"):
                for node in ast.parse(raw, filename=name).body:
                    if isinstance(node, ast.ClassDef):
                        test_ids.extend(name[:-3] + "." + node.name + "." + method.name
                            for method in node.body if isinstance(method, ast.FunctionDef)
                            and method.name.startswith("test_"))
        require(sorted(test_ids) == plan["test_ids"] and len(test_ids) == 167
                and len(set(test_ids)) == 167, "current 167-method closure differs")
        scoped = sorted(value for value in test_ids if value.startswith("test_scoped_deployment."))
        ordinary = sorted(set(test_ids) - set(scoped))
        sqlite = sorted(value for value in ordinary if value.startswith("test_ledger_connection."))
        without_sqlite = sorted(set(ordinary) - set(sqlite))
        groups = {"ordinary94": ordinary, "scoped73": scoped,
                  "sqlite_lifetime2": sqlite, "ordinary_without_sqlite92": without_sqlite}
        require((len(ordinary), len(scoped), len(sqlite), len(without_sqlite)) == (94, 73, 2, 92)
                and groups == plan["test_groups"], "current complete test groups differ")
        report["test_groups"] = groups
        save(output / "TEST_DISCOVERY.json", wire({"profile": TEST_PROFILE,
             "ids": sorted(test_ids), "groups": groups, "project_tests_started": False}))
        package = source / "tools" / "cloud-compute" / "colab"
        baseline_path = args.baseline.resolve()
        baseline_row, baseline_raw = read_file(baseline_path, deadline, True)
        require(not baseline_path.is_relative_to(package)
                and set(plan["sdk_baseline"]) == {"bytes", "sha256", "git_blob", "mode"}
                and plan["sdk_baseline"]["mode"] == "100644"
                and wire({"bytes": len(baseline_raw), "sha256": hashlib.sha256(baseline_raw).hexdigest(),
                          "git_blob": hashlib.sha1(b"blob " + str(len(baseline_raw)).encode()
                                                   + b"\0" + baseline_raw).hexdigest(), "mode": "100644"})
                    == wire(plan["sdk_baseline"]),
                "complete external historical helper baseline differs")
        require(baseline_row == controls[str(baseline_path)], "baseline changed during source admission")
        save(output / "BASELINE_FIXED_KERNEL_CONNECTION.py", baseline_raw)
        dependency_manifest = {"schema": "hepta-colab-public-source-manifest-v1",
            "source": {"commit": before["head"], "tree": before["tree"]}, "files": plan["files"]}
        dependency_raw = wire(dependency_manifest)
        dependency_path = output / "PUBLIC_SOURCE_MANIFEST.json"
        save(dependency_path, dependency_raw)
        controls[str(dependency_path)], _ = read_file(dependency_path, deadline)
        save(output / "CONTROLS_BEFORE.json", wire(controls))
        report["sdk_baseline"] = baseline_row
        report["public_source_manifest"] = controls[str(dependency_path)]
        owner, owner_row = load_owner(args.owner.resolve(), deadline)
        report["owner_implementation"] = owner_row
        env = {"PATH": str(Path(sys.executable).parent) + ":/usr/bin:/bin",
            "HOME": str(home), "TMPDIR": str(tmp), "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
            "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1",
            "PIP_CONFIG_FILE": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
        prep_output = output / "sdk-preparation"
        make_dir(prep_output)
        prep_input = {"work": str(work), "output": str(prep_output), "package": str(package),
                      "environment": env, "owner_request": str(output / "01-sdk-preparation" / "OWNER.json.request.json")}
        prep_raw = wire(prep_input)
        save(output / "SDK_INPUT.json", prep_raw)
        report["stages"].append(owner_gate(owner, "01-sdk-preparation",
            [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--prepare-sdk",
             str(output / "SDK_INPUT.json"), "--input-sha256", hashlib.sha256(prep_raw).hexdigest()],
            work, env, output, deadline))
        freeze_row, freeze_raw = read_file(prep_output / "command-03" / "stdout.log", deadline, True)
        session_versions = []
        for line in freeze_raw.decode("utf-8", "strict").splitlines():
            match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\s]+)", line)
            if match and re.sub(r"[-_.]+", "-", match.group(1)).lower() == "jupyter-client":
                session_versions.append(match.group(2))
        require(plan["official_sdk"]["jupyter_client"] == "8.10.0"
                and session_versions == ["8.10.0"],
                "actual fixed jupyter_client 8.10.0 distribution differs")
        report["fixed_session_distribution"] = {"name": "jupyter_client", "version": "8.10.0",
            "original_freeze": freeze_row, "source_pin": plan["sdk_sources"]["session.py"]}
        private_python = work / "venv" / "bin" / "python"
        tools_before = tree_snapshot(work / "venv", deadline)
        base_before = tree_snapshot(Path(sys.base_prefix).resolve(), deadline)
        save(output / "SDK_ENVIRONMENT_BEFORE.json", wire(tools_before))
        save(output / "PYTHON_PREFIX_BEFORE.json", wire(base_before))
        report["python_executable"], _ = read_file(private_python.resolve(), deadline)
        report["system_fixture_python"], _ = read_file(Path("/usr/bin/python3").resolve(), deadline)
        tests_env = {**env, "PATH": str(private_python.parent) + ":/usr/bin:/bin"}
        report["stages"].append(owner_gate(owner, "02-current-offline167",
            [str(private_python), "-B", "-m", "unittest", "discover", "-s", ".", "-p", "test_*.py", "-v"],
            package, tests_env, output, deadline))
        test_raw = (output / "02-current-offline167" / "stderr.log").read_text()
        observed = observe_current_unittest(test_raw, plan["test_ids"])
        report["offline_tests"] = {"discovered": sorted(test_ids), **observed}
        sdk_report = output / "SDK_CONTROLS.json"
        report["stages"].append(owner_gate(owner, "03-public-pinned-sdk17",
            [str(private_python), "-I", "-B", str(package / "qualify_public_sdk_session.py"),
             "--candidate", str(package / "fixed_kernel_connection.py"),
             "--candidate-sha256", plan["files"]["fixed_kernel_connection.py"]["sha256"],
             "--baseline", str(baseline_path), "--baseline-sha256", plan["sdk_baseline"]["sha256"],
             "--provider-candidate", str(package / "hepta_colab.py"),
             "--provider-sha256", plan["files"]["hepta_colab.py"]["sha256"],
             "--dependency-root", str(package), "--dependency-manifest", str(dependency_path),
             "--dependency-manifest-sha256", hashlib.sha256(dependency_raw).hexdigest(),
             "--result", str(sdk_report)], package, tests_env, output, deadline))
        sdk_row, sdk_raw = read_file(sdk_report, deadline, True)
        sdk_stdout_row, sdk_stdout = read_file(output / "03-public-pinned-sdk17" / "stdout.log",
                                              deadline, True)
        report["sdk_relation"] = admit_public_sdk_result(sdk_raw, sdk_stdout, plan,
            dependency_manifest, dependency_raw, work / "venv", deadline)
        report["sdk_controls"] = sdk_row
        report["sdk_stdout"] = sdk_stdout_row
        report["status"] = "PASS_CURRENT_COLAB167_AND_PUBLIC_SDK17"
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        save(output / "FAILURE_TRACEBACK.txt", traceback.format_exc().encode())
    finally:
        if before is not None:
            try:
                after, _ = capture_source(source, plan, deadline)
                save(output / "SOURCE_AFTER.json", wire(after))
                require(after == before, "complete source/Git closure changed")
            except BaseException as error:
                report["closure"].append("source: " + repr(error))
        for label, root, snapshot in (
                ("SDK_ENVIRONMENT", work / "venv", tools_before),
                ("PYTHON_PREFIX", Path(sys.base_prefix).resolve(), base_before)):
            if snapshot is not None:
                try:
                    after = tree_snapshot(root, deadline)
                    save(output / (label + "_AFTER.json"), wire(after))
                    require(after == snapshot, label + " complete tool domain changed")
                except BaseException as error:
                    report["closure"].append(label + ": " + repr(error))
        if owner_row is not None:
            try:
                after, _ = read_file(args.owner.resolve(), deadline)
                require(after == owner_row, "original owner implementation changed")
            except BaseException as error:
                report["closure"].append("owner: " + repr(error))
        if controls:
            try:
                controls_after = {name: read_file(Path(name), deadline)[0] for name in controls}
                save(output / "CONTROLS_AFTER.json", wire(controls_after))
                require(controls_after == controls, "complete control file custody changed")
            except BaseException as error:
                report["closure"].append("controls: " + repr(error))
        for path in sorted(output.rglob("*")):
            if path.is_file() and ("OWNER.json" in path.name or path.name in
                    ("REPORT.json", "RETURNED.json", "REQUEST.json", "RESULT.json", "PREPARATION.json",
                     "SDK_CONTROLS.json", "TEST_DISCOVERY.json", "PUBLIC_SOURCE_MANIFEST.json",
                      "FAILURE_TRACEBACK.txt", "stdout.log", "stderr.log")):
                emit_record(path)
        report["elapsed_ns"] = time.monotonic_ns() - started
        if report["closure"] or report["elapsed_ns"] >= WHOLE_SECONDS * 1_000_000_000:
            report["status"] = "FAIL"
        report_ref = save(output / "REPORT.json", wire(report))
        emit_record(output / "REPORT.json")
        completed_before_deadline = time.monotonic_ns() < deadline
        terminal_status = report["status"] if completed_before_deadline else "FAIL"
        print("COLAB_TERMINAL " + json.dumps({"status": terminal_status, "report": report_ref,
              "elapsed_ns": time.monotonic_ns() - started,
              "completed_before_deadline": completed_before_deadline, **SCOPE}, sort_keys=True), flush=True)
    return 0 if terminal_status == "PASS_CURRENT_COLAB167_AND_PUBLIC_SDK17" and time.monotonic_ns() < deadline else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--owner", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--prepare-sdk", type=Path)
    parser.add_argument("--input-sha256")
    arguments = parser.parse_args()
    if arguments.prepare_sdk is not None:
        raise SystemExit(prepare_sdk(arguments.prepare_sdk, arguments.input_sha256))
    require(all(value is not None for value in (arguments.plan, arguments.owner, arguments.baseline,
            arguments.source_root, arguments.output, arguments.work)), "explicit complete component paths required")
    raise SystemExit(main(arguments))
