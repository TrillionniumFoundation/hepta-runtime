#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe a built Runtime catalog in an unused, all-denied local configuration.

This is an opt-in CI observer, not a gateway, installer or tool executor. It
sends exactly initialize, notifications/initialized and tools/list. The
original response remains a separate artifact; no legacy endpoint is invented.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
import types


SCHEMA = "hepta.runtime.private-release-catalog-observation.v1"
OBSERVE_SECONDS = 60.0
CLEANUP_SECONDS = 3.0
MAX_METADATA = 16 << 20
MAX_BINARY = 512 << 20
MAX_STDOUT = 4 << 20
MAX_STDERR = 1 << 20
MAX_LINE = 2 << 20
PROTOCOL = "2025-03-26"
INIT_ID = "private-release-catalog-initialize-1"
LIST_ID = "private-release-catalog-list-1"
SUPPORT = ("mcp_tool_contract", "package_private_release",
           "process_request_observation_pair")
CONTRACTS = {
    "legacy_contract": "deploy/contracts/hepta-runtime-full-operator-v11.json",
    "retained_contract": "deploy/contracts/hepta-runtime-full-operator-v12.json",
    "observation_contract": "deploy/contracts/hepta-process-request-observation-v1.json",
}
HISTORICAL_PROFILE = "private-full-operator-observe-original-v1"
CURRENT_PROFILE = "private-full-operator-observe-original-current-v1"
CURRENT_CONTRACTS = {
    "legacy_contract": "deploy/contracts/hepta-runtime-current-native-v1.json",
    "retained_contract": "deploy/contracts/hepta-runtime-current-full-operator-v1.json",
    "observation_contract": "deploy/contracts/hepta-process-request-observation-v1.json",
    "route_contract": "deploy/contracts/hepta-runtime-current-route-v1.json",
}
SCOPE = {
    "catalog_only": True,
    "tools_call_authorized": False,
    "remote_host_operation_authorized": False,
    "network_activity_measured": False,
    "kernel_network_isolation_claimed": False,
    "operator_pair_prepared": False,
    "live_legacy_owner_selected": False,
    "installed_service_qualified": False,
    "production_activated": False,
}


def require(value, message):
    if not value:
        raise ValueError(message)


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def document(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result

    def invalid(value):
        raise ValueError("non-finite JSON number: " + value)

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def identity(info):
    return tuple(getattr(info, key) for key in ("st_dev", "st_ino", "st_mode",
        "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))


def directory_identity(info):
    return tuple(getattr(info, key) for key in ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid"))


def error_record(error, depth=0):
    result = {"type": type(error).__name__, "message": str(error)}
    context = error.__context__
    if context is not None and context is not error and depth < 4:
        result["original_context"] = error_record(context, depth + 1)
    return result


def read_file(path, maximum=MAX_METADATA):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "input traverses a symbolic link")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_uid in (0, os.getuid())
            and not before.st_mode & 0o7022 and 0 <= before.st_size <= maximum,
            "input must be a bounded protected ordinary file")
        parts, count = [], 0
        while count <= before.st_size:
            part = os.read(fd, min(1 << 20, before.st_size + 1 - count))
            if not part:
                break
            count += len(part)
            parts.append(part)
        raw = b"".join(parts)
        require(identity(before) == identity(os.fstat(fd))
            == identity(path.stat(follow_symlinks=False)) and count == before.st_size,
            "input changed during capture")
        return raw, {"sha256": digest(raw), "bytes": count,
                     "mode": format(stat.S_IMODE(before.st_mode), "04o")}
    finally:
        os.close(fd)


class Deadline:
    def __init__(self, seconds=OBSERVE_SECONDS):
        self.started = time.monotonic()
        self.end = self.started + seconds

    def remaining(self):
        remaining = self.end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("fixed private catalog observation budget exhausted")
        return remaining

    def elapsed(self):
        return time.monotonic() - self.started

    def __enter__(self):
        require(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0),
                "catalog observer must own its alarm")
        self.previous = signal.getsignal(signal.SIGALRM)
        self.previous_term = signal.getsignal(signal.SIGTERM)

        def expired(*_):
            raise TimeoutError("fixed private catalog observation budget exhausted")

        def interrupted(*_):
            raise InterruptedError("original catalog observer received SIGTERM")

        signal.signal(signal.SIGALRM, expired)
        signal.signal(signal.SIGTERM, interrupted)
        try:
            signal.setitimer(signal.ITIMER_REAL, self.remaining())
        except BaseException:
            signal.signal(signal.SIGALRM, self.previous)
            signal.signal(signal.SIGTERM, self.previous_term)
            raise
        return self

    def __exit__(self, *_):
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, self.previous)
        signal.signal(signal.SIGTERM, self.previous_term)


class Output:
    """Own one new directory; all published originals are create-only and read back."""
    def __init__(self, path):
        self.path = Path(path).absolute()
        parent = self.path.parent
        require(parent.resolve(strict=True) == parent, "output parent is not canonical")
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            original = os.fstat(parent_fd)
            require(original.st_uid == os.getuid() and not original.st_mode & 0o7022,
                    "output parent must be task-owned and protected")
            os.mkdir(self.path.name, 0o700, dir_fd=parent_fd)
            self.fd = os.open(self.path.name, os.O_RDONLY | os.O_DIRECTORY
                              | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
            require(directory_identity(original) == directory_identity(os.fstat(parent_fd))
                == directory_identity(parent.stat(follow_symlinks=False)), "output parent changed")
        finally:
            os.close(parent_fd)
        self.bound = directory_identity(os.fstat(self.fd))
        self.originals = {}
        self.subdirectories = {}

    def check(self):
        require(self.bound == directory_identity(os.fstat(self.fd))
            == directory_identity(self.path.stat(follow_symlinks=False)), "output directory changed")

    def create(self, name):
        require(re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,95}", name), "closed output basename required")
        self.check()
        return os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                       | os.O_CLOEXEC, 0o600, dir_fd=self.fd)

    def retain(self, name, raw):
        fd = self.create(name)
        try:
            at = 0
            while at < len(raw):
                written = os.write(fd, raw[at:])
                require(written > 0, "original artifact write made no progress")
                at += written
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(self.fd)
        return self.admit_retained(name, raw)

    def admit_retained(self, name, raw):
        self.check()
        actual, row = read_file(self.path / name, maximum=max(MAX_METADATA, len(raw)))
        require(actual == raw and row["mode"] == "0600", "retained original differs")
        self.originals[name] = row
        return row

    def directory(self, name):
        require(re.fullmatch(r"[a-z][a-z0-9-]{0,31}", name), "closed directory basename required")
        self.check()
        os.mkdir(name, 0o700, dir_fd=self.fd)
        path = self.path / name
        info = path.stat(follow_symlinks=False)
        require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700,
                "new private directory mode differs")
        self.subdirectories[name] = directory_identity(info)
        require(not list(path.iterdir()), "new private directory is not empty")
        return path

    def check_directories(self):
        self.check()
        for name, before in self.subdirectories.items():
            require(directory_identity((self.path / name).stat(follow_symlinks=False)) == before,
                    "private directory identity changed")

    def close(self):
        os.close(self.fd)


def denied_configuration(output):
    state, work, home, temporary = (output.directory(name)
                                  for name in ("state", "work", "home", "temporary"))
    config = {"state_dir": str(state), "controller_workspace_roots": [],
        "weight_workers": {}, "rea_static_profiles": {}, "hosts": {
            "catalog-loopback-only": {"ssh_target": "127.0.0.1", "platform": "linux",
                "execution_mode": "isolated", "remote_state_dir": str(state / "unused-remote"),
                "allow_execute": False, "allow_pty": False, "allow_write": False,
                "allow_job_network": False, "allow_detached_fallback": False,
                "allowed_cwd_prefixes": [], "allowed_read_path_prefixes": [],
                "allowed_write_path_prefixes": [], "privileged_actions": {}}}}
    raw = wire(config) + b"\n"
    row = output.retain("runtime-config.json", raw)
    output.retain("original-runtime-config.json", raw)
    env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
        "HOME": str(home), "TMPDIR": str(temporary), "XDG_CONFIG_HOME": str(home),
        "XDG_STATE_HOME": str(state), "XDG_CACHE_HOME": str(temporary)}
    return config, row, work, env


def source_bytes(root, snapshot, relative):
    row = snapshot["files"].get(relative)
    require(type(row) is dict and row.get("mode") in ("100644", "100755"),
            "required observer input is absent from the original source snapshot")
    raw, captured = read_file(root / relative)
    require(captured["sha256"] == row.get("sha256") and captured["bytes"] == row.get("bytes")
        and hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == row.get("blob")
        and bool(int(captured["mode"], 8) & 0o111) == (row["mode"] == "100755"),
        "observer input differs from the original Git source")
    return raw, captured


def load_support(root, snapshot):
    require(Path(__file__).absolute() == root / "deploy/observe_private_release_catalog.py",
            "observer must run from its exact selected source")
    source_bytes(root, snapshot, "deploy/observe_private_release_catalog.py")
    modules, captured = {}, {}
    old = sys.modules.get("mcp_tool_contract")
    present = "mcp_tool_contract" in sys.modules
    try:
        for name in SUPPORT:
            relative = "deploy/" + name + ".py"
            raw, captured[relative] = source_bytes(root, snapshot, relative)
            module = types.ModuleType(name)
            module.__file__ = str(root / relative)
            module.__package__ = ""
            exec(compile(raw, module.__file__, "exec", dont_inherit=True), module.__dict__)
            modules[name] = module
            if name == "mcp_tool_contract":
                sys.modules[name] = module
    finally:
        if present:
            sys.modules["mcp_tool_contract"] = old
        else:
            sys.modules.pop("mcp_tool_contract", None)
    return modules, captured


class Executable:
    """Keep the admitted ELF inode open through exec and before/after hashing."""
    def __init__(self, path, expected):
        self.path = Path(path).absolute()
        self.expected = expected
        require(self.path.resolve(strict=True) == self.path, "binary path is not canonical")
        self.fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            self.original = identity(os.fstat(self.fd))
            self.check()
        except BaseException:
            os.close(self.fd)
            raise

    def check(self):
        before = os.fstat(self.fd)
        require(identity(before) == self.original == identity(self.path.stat(follow_symlinks=False))
            and stat.S_ISREG(before.st_mode) and before.st_uid in (0, os.getuid())
            and before.st_mode & 0o111 and not before.st_mode & 0o7022
            and 0 < before.st_size <= MAX_BINARY, "bound release executable identity changed")
        os.lseek(self.fd, 0, os.SEEK_SET)
        hashed, total, prefix = hashlib.sha256(), 0, b""
        while total <= before.st_size:
            block = os.read(self.fd, min(1 << 20, before.st_size + 1 - total))
            if not block:
                break
            if not prefix:
                prefix = block[:4]
            hashed.update(block)
            total += len(block)
        row = {"sha256": hashed.hexdigest(), "bytes": total,
               "mode": format(stat.S_IMODE(before.st_mode), "04o")}
        require(prefix == b"\x7fELF" and wire(row) == wire(self.expected)
            and identity(os.fstat(self.fd)) == self.original
            == identity(self.path.stat(follow_symlinks=False)), "release executable bytes differ")
        return row

    def observe_process(self, child):
        require(child.poll() is None, "catalog process exited before executable observation")
        proc = Path("/proc") / str(child.pid)
        stat_raw = (proc / "stat").read_bytes()
        fields = stat_raw.rsplit(b") ", 1)
        require(len(fields) == 2 and fields[0].split(b" ", 1)[0] == str(child.pid).encode(),
                "original process identity is unavailable")
        suffix = fields[1].split()
        require(len(suffix) >= 20, "original process stat is incomplete")
        start_ticks = int(suffix[19])
        target = os.readlink(proc / "exe")
        require(target == str(self.path), "loaded executable path differs from the admitted inode")
        fd = os.open(proc / "exe", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            loaded = os.fstat(fd)
            require(identity(loaded) == self.original, "loaded executable inode differs")
            hashed, total = hashlib.sha256(), 0
            while total <= loaded.st_size:
                block = os.read(fd, min(1 << 20, loaded.st_size + 1 - total))
                if not block:
                    break
                total += len(block)
                hashed.update(block)
            require(identity(loaded) == identity(os.fstat(fd)) and total == self.expected["bytes"]
                and hashed.hexdigest() == self.expected["sha256"], "loaded executable bytes differ")
            after = (proc / "stat").read_bytes().rsplit(b") ", 1)[1].split()
            require(int(after[19]) == start_ticks and child.poll() is None,
                    "original process changed during executable observation")
            return {"pid": child.pid, "start_ticks": start_ticks, "exe_path": target,
                "device": loaded.st_dev, "inode": loaded.st_ino,
                "sha256": hashed.hexdigest(), "bytes": total}
        finally:
            os.close(fd)

    def close(self):
        os.close(self.fd)


class Stream:
    def __init__(self, output, name, maximum):
        self.output, self.name, self.maximum = output, name, maximum
        self.fd = output.create(name)
        self.raw = bytearray()
        self.seen = 0
        self.truncated = False

    def append(self, raw):
        self.seen += len(raw)
        allowed = raw[:max(0, self.maximum - len(self.raw))]
        at = 0
        while at < len(allowed):
            written = os.write(self.fd, allowed[at:])
            require(written > 0, "wire capture made no progress")
            at += written
        self.raw.extend(allowed)
        if len(allowed) != len(raw):
            self.truncated = True
            raise ValueError("catalog stream exceeded its fixed bound")

    def close(self):
        if self.fd is not None:
            os.fsync(self.fd)
            os.close(self.fd)
            self.fd = None
            row = self.output.admit_retained(self.name, bytes(self.raw))
            return {**row, "bytes_seen": self.seen, "truncated": self.truncated}
        return self.output.originals[self.name]


def response(raw, expected_id):
    value = document(raw)
    require(type(value) is dict and set(value) == {"jsonrpc", "id", "result"}
        and value["jsonrpc"] == "2.0" and type(value["id"]) is str
        and value["id"] == expected_id and type(value["result"]) is dict,
        "one exact successful response to the original request is required")
    return value


def exchange_catalog(child, output, deadline, report):
    streams = {name: Stream(output, "protocol." + name, maximum)
               for name, maximum in (("stdin", 4096), ("stdout", MAX_STDOUT), ("stderr", MAX_STDERR))}
    selector = selectors.DefaultSelector()
    pending = bytearray()
    events = []
    report["protocol"] = {"requested_methods": [], "tools_call_count": 0, "events": events}
    for name in ("stdout", "stderr"):
        pipe = getattr(child, name)
        os.set_blocking(pipe.fileno(), False)
        selector.register(pipe, selectors.EVENT_READ, name)

    def send(value, filename):
        raw = wire(value) + b"\n"
        require(len(raw) <= 1024 and len(streams["stdin"].raw) + len(raw) <= 4096,
                "fixed request wire exceeded its bound")
        output.retain(filename, raw)
        deadline.remaining()
        at = 0
        while at < len(raw):
            count = os.write(child.stdin.fileno(), raw[at:])
            require(count > 0, "protocol stdin made no progress")
            streams["stdin"].append(raw[at:at + count])
            at += count
            deadline.remaining()
        report["protocol"]["requested_methods"].append(value["method"])
        events.append({"kind": "sent", "file": filename, "elapsed_seconds": deadline.elapsed()})

    def pump():
        selected = selector.select(min(deadline.remaining(), 0.1))
        for key, _ in selected:
            try:
                raw = os.read(key.fileobj.fileno(), 65536)
            except BlockingIOError:
                continue
            if not raw:
                selector.unregister(key.fileobj)
                continue
            streams[key.data].append(raw)
            if key.data == "stdout":
                pending.extend(raw)
                require(len(pending.split(b"\n", 1)[0]) <= MAX_LINE,
                        "catalog response line exceeded its bound")
        deadline.remaining()

    def receive(expected_id, filename):
        while b"\n" not in pending:
            require(any(key.data == "stdout" for key in selector.get_map().values()),
                    "catalog response ended without a complete original line")
            pump()
        boundary = pending.index(b"\n") + 1
        raw = bytes(pending[:boundary])
        del pending[:boundary]
        output.retain(filename, raw)
        events.append({"kind": "received", "file": filename, "elapsed_seconds": deadline.elapsed()})
        return response(raw, expected_id), raw

    try:
        send({"jsonrpc": "2.0", "id": INIT_ID, "method": "initialize", "params": {
            "protocolVersion": PROTOCOL, "capabilities": {},
            "clientInfo": {"name": "hepta-private-release-catalog-observer", "version": "1"}}},
             "initialize.request.json")
        init, _ = receive(INIT_ID, "initialize.response.json")
        require(init["result"].get("protocolVersion") == PROTOCOL
            and type(init["result"].get("capabilities")) is dict
            and type(init["result"].get("serverInfo")) is dict
            and type(init["result"]["capabilities"].get("tools")) is dict,
            "initialization did not negotiate the selected tools protocol")
        require(not pending, "unsolicited response preceded the catalog request")
        send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
             "initialized.notification.json")
        send({"jsonrpc": "2.0", "id": LIST_ID, "method": "tools/list", "params": {}},
             "catalog.request.json")
        result, raw = receive(LIST_ID, "catalog.response.json")
        require(set(result["result"]) in ({"tools"}, {"tools", "nextCursor"})
            and result["result"].get("nextCursor") is None,
            "one complete unpaginated original catalog is required")
        require(not pending, "unexpected trailing protocol response")
        child.stdin.close()
        while selector.get_map():
            pump()
            require(not pending, "unexpected protocol bytes after the original catalog")
        code = child.wait(timeout=deadline.remaining())
        require(type(code) is int and code == 0, "catalog process did not exit successfully")
        report["protocol"]["normal_eof_and_exit"] = True
        return result, raw
    finally:
        selector.close()
        closed = {}
        errors = []
        for name, stream in streams.items():
            try:
                closed[name] = stream.close()
            except BaseException as error:
                errors.append({"stream": name, "type": type(error).__name__, "message": str(error)})
        report["streams"] = closed
        report["stream_retention_errors"] = errors
        require(not errors, "original protocol stream retention failed")


def cleanup(child, seconds=CLEANUP_SECONDS):
    started = time.monotonic()
    row = {"budget_seconds": seconds, "signals": [], "reaped": child is None,
           "returncode": None, "process_group_present": None, "errors": []}
    if child is None:
        row["elapsed_seconds"] = time.monotonic() - started
        return row
    try:
        if child.stdin and not child.stdin.closed:
            child.stdin.close()
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGTERM)
            row["signals"].append("SIGTERM")
            try:
                child.wait(timeout=min(1.0, max(0.001, seconds - (time.monotonic() - started))))
            except subprocess.TimeoutExpired:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    row["signals"].append("SIGKILL")
                    child.wait(timeout=max(0.001, seconds - (time.monotonic() - started)))
        row["returncode"] = child.poll()
        row["reaped"] = type(row["returncode"]) is int
        try:
            os.killpg(child.pid, 0)
            row["process_group_present"] = True
        except ProcessLookupError:
            row["process_group_present"] = False
    except BaseException as error:
        row["errors"].append({"type": type(error).__name__, "message": str(error)})
    finally:
        for name in ("stdin", "stdout", "stderr"):
            pipe = getattr(child, name, None)
            if pipe is not None and not pipe.closed:
                pipe.close()
    row["elapsed_seconds"] = time.monotonic() - started
    return row


def admit_support_tree(root, snapshot, expected_commit, expected_tree, deadline, env,
        contract_files=None):
    files = CONTRACTS if contract_files is None else contract_files
    required = {"deploy/observe_private_release_catalog.py",
                *("deploy/" + name + ".py" for name in SUPPORT), *files.values()}
    argv = ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", "-C", str(root)]
    git_env = {**env, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
               "GIT_NO_LAZY_FETCH": "1"}
    actual_tree = subprocess.check_output(argv + ["rev-parse", expected_commit + "^{tree}"],
        env=git_env, timeout=deadline.remaining()).decode("ascii").strip()
    require(actual_tree == expected_tree, "selected actual Git tree differs")
    rows = subprocess.check_output(argv + ["ls-tree", "-r", "-z", expected_commit,
        "--", *sorted(required)], env=git_env, timeout=deadline.remaining())
    seen = set()
    for entry in rows.split(b"\0"):
        if not entry:
            continue
        meta, name_raw = entry.split(b"\t", 1)
        name = name_raw.decode("utf-8")
        mode, kind, blob = meta.decode("ascii").split()
        require(name in required and name not in seen and kind == "blob"
            and mode in ("100644", "100755"), "unexpected observer Git input")
        row = snapshot["files"].get(name)
        require(type(row) is dict and row.get("blob") == blob and row.get("mode") == mode,
                "build snapshot does not name the actual selected Git blob")
        source_bytes(root, snapshot, name)
        seen.add(name)
    require(seen == required, "required observer source is missing from the actual Git tree")


def observe(root, build_output, output_path, expected_commit, expected_tree, *,
        contract_profile=HISTORICAL_PROFILE):
    require(contract_profile in (HISTORICAL_PROFILE, CURRENT_PROFILE),
            "unsupported observation contract profile")
    contract_files = CURRENT_CONTRACTS if contract_profile == CURRENT_PROFILE else CONTRACTS
    require(sys.platform == "linux" and hasattr(os, "O_NOFOLLOW"),
            "private release catalog observation currently requires Linux")
    for value in (expected_commit, expected_tree):
        require(type(value) is str and re.fullmatch(r"[0-9a-f]{40}", value),
                "complete expected commit and tree are required")
    root, build_output = Path(root).absolute(), Path(build_output).absolute()
    require(root.resolve(strict=True) == root and build_output.resolve(strict=True) == build_output,
            "source and build paths must be canonical")
    output = Output(output_path)
    child, binary = None, None
    started = time.monotonic()
    report = {"schema": SCHEMA, "status": "HOLD", "default_selected": False,
        "contract_profile": contract_profile,
        "source_commit": expected_commit, "source_tree": expected_tree, "scope": dict(SCOPE),
        "observation_budget_seconds": OBSERVE_SECONDS, "cleanup_budget_seconds": CLEANUP_SECONDS,
        "phase": "prepare", "error": None, "catalog_observed": False,
        "legacy_views_compatible": False, "source_before_after_equal": False}
    failed = None
    try:
        with Deadline() as deadline:
            config, config_row, work, env = denied_configuration(output)
            report["configuration"] = config_row
            report["environment"] = env
            report["initial_state_empty"] = True
            originals = {}
            for name in ("source-before.json", "source-after.json", "build-receipt.json"):
                raw, row = read_file(build_output / name)
                output.retain("original-" + name, raw)
                originals[name] = {"raw": raw, "row": row}
            before = document(originals["source-before.json"]["raw"])
            require(type(before) is dict and before.get("schema") == "hepta.runtime.release-source.v1"
                and before.get("commit") == expected_commit and before.get("tree") == expected_tree
                and type(before.get("files")) is dict and before["files"],
                "original build source snapshot is incomplete or foreign")
            report["phase"] = "admit_source_and_build"
            admit_support_tree(root, before, expected_commit, expected_tree, deadline, env,
                contract_files=contract_files)
            modules, report["loaded_support"] = load_support(root, before)
            release = modules["package_private_release"]
            pair = modules["process_request_observation_pair"]
            contracts = modules["mcp_tool_contract"]
            admitted, receipt = release.admit_build(root, build_output, expected_commit)
            require(release.canonical(admitted) == release.canonical(before)
                and receipt.get("source_tree") == expected_tree,
                "current complete source does not join the original release")
            require(release.canonical(receipt) == release.canonical(document(
                originals["build-receipt.json"]["raw"])), "build receipt changed before launch")
            binary = Executable(root / "target/release/hepta-runtime", receipt["binaries"]["hepta-runtime"])
            report["binary_before"] = binary.check()
            argv = [str(binary.path), "mcp", "--path", str(work),
                    "--runtime-config", str(output.path / "runtime-config.json")]
            report["argv"] = argv
            output.retain("invocation.json", wire({"argv": argv, "executable_fd_path":
                "/proc/self/fd/" + str(binary.fd), "cwd": str(work), "environment": env,
                "source_commit": expected_commit, "source_tree": expected_tree}) + b"\n")
            report["phase"] = "initialize_and_catalog"
            deadline.remaining()
            child = subprocess.Popen(argv, executable="/proc/self/fd/" + str(binary.fd),
                pass_fds=(binary.fd,), cwd=work, env=env, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
                close_fds=True, bufsize=0)
            report["original_process"] = binary.observe_process(child)
            result, raw = exchange_catalog(child, output, deadline, report)
            observed = contracts.ToolContract(contracts.make_contract(result["result"]["tools"]))
            report["catalog_observed"] = True
            report["catalog"] = {"response_sha256": digest(raw), "response_bytes": len(raw),
                "catalog_sha256": observed.catalog_sha256, "tool_count": len(observed.tools)}
            output.retain("upstream-contract.json", wire(contracts.make_contract(observed.tools)) + b"\n")
            report["phase"] = "retained_contract_admission"
            selected = {}
            for name, relative in contract_files.items():
                original, captured = source_bytes(root, before, relative)
                selected[name] = contracts.ToolContract(document(original))
                output.retain(name.replace("_", "-") + ".json", original)
            _, legacy_pins, _, upstream_pin = pair.profile_pins(contract_profile)
            require(upstream_pin is None or observed.catalog_sha256 == upstream_pin,
                    "current complete upstream catalog differs from the reviewed version")
            require(selected["legacy_contract"].catalog_sha256 in legacy_pins,
                    "unknown retained legacy catalog")
            pair.prepared_contract(selected["retained_contract"], selected["observation_contract"],
                profile=contract_profile)
            if contract_profile == CURRENT_PROFILE:
                require(selected["route_contract"].catalog_sha256 == pair.CURRENT_ROUTE,
                        "unknown current original-owner routing contract")
                pair.selected_subset(selected["route_contract"], selected["legacy_contract"])
            pair.selected_subset(selected["legacy_contract"], observed)
            pair.selected_subset(selected["observation_contract"], observed)
            pair.selected_subset(selected["legacy_contract"], selected["retained_contract"])
            report["legacy_views_compatible"] = True
            report["phase"] = "final_identity_join"
            report["binary_after"] = binary.check()
            config_after, config_after_row = read_file(output.path / "runtime-config.json")
            require(config_after == wire(config) + b"\n" and wire(config_after_row) == wire(config_row),
                    "observation configuration changed")
            for name, original in originals.items():
                current, current_row = read_file(build_output / name)
                require(current == original["raw"] and wire(current_row) == wire(original["row"]),
                        "original build evidence changed")
            after = release.source_snapshot(root, expected_commit)
            output.retain("source-after-observation.json", release.canonical(after) + b"\n")
            require(release.canonical(after) == release.canonical(before),
                    "complete source changed during observation")
            report["source_before_after_equal"] = True
            output.check_directories()
            deadline.remaining()
            report["phase"] = "complete"
            report["status"] = "OBSERVED"
    except BaseException as error:
        failed = error
        report["status"] = "HOLD"
        report["error"] = error_record(error)
    finally:
        report["cleanup"] = cleanup(child)
        if child is not None and (not report["cleanup"]["reaped"]
                or report["cleanup"]["process_group_present"] is not False
                or type(report["cleanup"]["returncode"]) is not int
                or report["cleanup"]["returncode"] != 0
                or report["cleanup"]["elapsed_seconds"] > CLEANUP_SECONDS
                or report["cleanup"]["errors"] or report["cleanup"]["signals"]):
            report["status"] = "HOLD"
            if failed is None:
                failed = RuntimeError("catalog process did not finish with confirmed clean normal exit")
                report["error"] = {"type": type(failed).__name__, "message": str(failed)}
        if binary is not None:
            binary.close()
        report["elapsed_seconds"] = time.monotonic() - started
        report["originals"] = dict(output.originals)
        try:
            output.check_directories()
            output.retain("observation-report.json", wire(report) + b"\n")
        finally:
            output.close()
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--build-output", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-source", required=True)
    parser.add_argument("--expected-tree", required=True)
    parser.add_argument("--contract-profile", choices=(HISTORICAL_PROFILE, CURRENT_PROFILE),
                        default=HISTORICAL_PROFILE)
    args = parser.parse_args(argv)
    report = observe(args.source, args.build_output, args.output,
                     args.expected_source, args.expected_tree, contract_profile=args.contract_profile)
    print(json.dumps({key: report[key] for key in (
        "schema", "status", "source_commit", "source_tree", "elapsed_seconds", "scope")}, sort_keys=True))
    return 0 if report["status"] == "OBSERVED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
