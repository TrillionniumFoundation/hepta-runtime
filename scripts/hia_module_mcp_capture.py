#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Direct-exec CI observer ownership and quiescent, byte-preserving evidence.

This is a CI process/retention boundary, not a new HIA producer or timeout.
The observer keeps its entire original argv and owns its ordinary cleanup.
A snapshot never grants qualification; the existing outcome consumers do that.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import select
import stat
import sys
import time

SCHEMA = "hepta.runtime.module-mcp-controller-exec.v1"
CAPTURE_SCHEMA = "hepta.runtime.module-mcp-stable-capture.v1"
OBSERVER = "experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py"
PROFILES = {
    "module": "module-built-classic-v9-object-development-v1",
    "core": "module-built-classic-v9-native-core-object-development-v1",
    "generation": "module-built-classic-v9-generational-object-development-v1",
    "generation_core": "module-built-classic-v9-generational-native-core-object-development-v1",
}
OPTIONS = frozenset({"runtime", "runtime-source", "expected-runtime-source", "hepta",
    "expected-hepta-source", "manifest", "expected-manifest-sha256",
    "expected-word-object-sha256", "expected-word-object-bytes",
    "expected-complete-object-sha256", "expected-complete-object-bytes", "worker-profile",
    "environment-profile", "output"})
MAX_FILES = 32768
MAX_FILE_BYTES = 1 << 30
MAX_TOTAL_BYTES = 8 << 30
# The exact owner labels emitted by the selected public observer's two
# emit_subject/replay_subjects calls and its original refusal controls.
COMPLETE_OWNER_LABELS = frozenset(
    subject + "-" + phase for subject in ("word", "complete") for phase in (
        "source-capture", "import", "core-admission", "emission-original", "encoding",
        "emission-controller-restart", "emission-fresh-worker")) | frozenset({
    "shared-refusal", "unissued-backend-refusal", "stale-backend-refusal",
    "object-execution-refusal", "hia_slot_status-object-only-refusal",
    "hia_rollback-object-only-refusal", "hia_adopt-object-only-refusal",
    "complete-borrowed-export-source-capture", "complete-borrowed-export-refusal"})


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def pairs(items):
    value = {}
    for key, item in items:
        require(key not in value, "repeated JSON member")
        value[key] = item
    return value


def document(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def identity(info):
    return {"dev": info.st_dev, "ino": info.st_ino, "uid": info.st_uid, "gid": info.st_gid,
            "mode": info.st_mode, "bytes": info.st_size,
            "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}


def canonical_directory(path):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "canonical existing directory required")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    info = os.fstat(fd)
    if not (info.st_uid == os.geteuid() and not info.st_mode & 0o022):
        os.close(fd)
        raise ValueError("task-owned directory must not be group/other writable")
    return path, fd


def read(path, maximum=64 << 20, *, parent_fd=None, expected_identity=None):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    if parent_fd is None:
        require(expected_identity is None, "expected file identity requires a bound parent")
        fd = os.open(path, flags)
    else:
        require(type(parent_fd) is int and parent_fd >= 0 and type(expected_identity) is dict,
                "owned parent descriptor and expected file identity required")
        fd = os.open(Path(path).name, flags, dir_fd=parent_fd)
    try:
        before = os.fstat(fd)
        if expected_identity is not None:
            require(python_identity(before) == expected_identity,
                    "original owner file changed between name lookup and open")
        require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= maximum,
                "bounded regular evidence file required")
        data = bytearray()
        while True:
            chunk = os.read(fd, min(1 << 20, maximum + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            require(len(data) <= maximum, "evidence file grew beyond its bound")
        require(len(data) == before.st_size and identity(os.fstat(fd)) == identity(before),
                "evidence file changed during read")
        return bytes(data)
    finally:
        os.close(fd)


def create_at(fd, name, raw):
    require(Path(name).name == name and name not in {".", ".."}, "one basename required")
    out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                  0o400, dir_fd=fd)
    try:
        with os.fdopen(out, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(out)


def proc_identity(pid):
    require(type(pid) is int and 1 < pid < 1 << 31, "bounded original PID required")
    raw = Path(f"/proc/{pid}/stat").read_text()
    tail = raw[raw.rindex(")") + 2:].split()
    return {"pid": pid, "start_ticks": int(tail[19]),
            "uid": Path(f"/proc/{pid}").stat().st_uid}


def boot_id():
    value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(re.fullmatch(r"[0-9a-f-]{36}", value) is not None, "kernel boot identity required")
    return value


def original_command(observer, arguments, *, require_new_output=True):
    values = {}
    pos = 0
    allowed = False
    while pos < len(arguments):
        item = arguments[pos]
        if item == "--allow-disposable-sshd":
            require(not allowed, "repeated disposable SSH admission")
            allowed = True
            pos += 1
            continue
        require(item.startswith("--") and item[2:] in OPTIONS and item[2:] not in values
                and pos + 1 < len(arguments), "closed original observer argument required")
        values[item[2:]] = arguments[pos + 1]
        pos += 2
    require(set(values) == OPTIONS and allowed
            and values["environment-profile"] == "github-disposable-ssh-v1",
            "entire original GitHub observer invocation required")
    kinds = [kind for kind, profile in PROFILES.items() if values["worker-profile"] == profile]
    require(len(kinds) == 1, "one original module profile required")
    kind = kinds[0]
    hepta = Path(values["hepta"]).resolve(strict=True)
    observer = Path(observer).resolve(strict=True)
    require(observer == hepta / OBSERVER, "observer must be the selected exact Hepta entry")
    output = Path(values["output"]).absolute()
    require(output.name == kind + "-mcp" and output.parent.resolve(strict=True) == output.parent
            and not output.is_symlink()
            and (not require_new_output or not output.exists()), "new original profile output required")
    for name in ("expected-runtime-source", "expected-hepta-source"):
        require(re.fullmatch(r"[0-9a-f]{40}", values[name]) is not None, "exact source commit required")
    for name in ("expected-manifest-sha256", "expected-word-object-sha256", "expected-complete-object-sha256"):
        require(re.fullmatch(r"[0-9a-f]{64}", values[name]) is not None, "exact original artifact pin required")
    for name in ("expected-word-object-bytes", "expected-complete-object-bytes"):
        require(values[name].isdigit() and 0 < int(values[name]) <= 1 << 20,
                "original bounded object size required")
    return kind, output, values, [sys.executable, "-I", "-B", str(observer), *arguments]


# This profile is explicit. Default direct-exec/capture remains compatible with
# the earlier observer. Only the controller's mappings are actually sampled.
PYTHON_PROFILE = "task-private-python-four-profile-v1"
PYTHON_JOIN_SCHEMA = "hepta.runtime.module-mcp-private-python-join.v1"
PYTHON_FIELDS = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
                 "st_size", "st_mtime_ns", "st_ctime_ns")


def python_identity(info):
    return {key: getattr(info, key) for key in PYTHON_FIELDS}


def prefix_row(prefix, relative, rows):
    """Read one prepared entry through its protected, descriptor-bound parents."""
    require(type(relative) is str and relative and str(Path(relative)) == relative
            and not Path(relative).is_absolute() and ".." not in Path(relative).parts,
            "prepared prefix relative path required")
    prefix, root_fd = canonical_directory(prefix)
    held = [root_fd]
    links = []
    try:
        current = root_fd
        for index, component in enumerate(("", *Path(relative).parts[:-1])):
            name = "/".join(Path(relative).parts[:index])
            if component:
                child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                dir_fd=current)
                links.append((current, component, child))
                held.append(child)
                current = child
            observed = os.fstat(current)
            expected = rows[name]
            require(expected.get("kind") == "directory"
                    and wire(expected.get("identity")) == wire(python_identity(observed))
                    and observed.st_uid == os.geteuid()
                    and stat.S_IMODE(observed.st_mode) == 0o500,
                    "prepared prefix parent identity or protection changed")
        leaf = Path(relative).name
        observed = os.stat(leaf, dir_fd=current, follow_symlinks=False)
        expected = rows[relative]
        require(wire(expected.get("identity")) == wire(python_identity(observed))
                and observed.st_uid == os.geteuid(), "prepared prefix entry identity changed")
        if stat.S_ISLNK(observed.st_mode):
            actual = {"kind": "link", "identity": python_identity(observed),
                      "target": os.readlink(leaf, dir_fd=current)}
        else:
            require(stat.S_ISREG(observed.st_mode) and observed.st_nlink == 1
                    and stat.S_IMODE(observed.st_mode) in {0o444, 0o555}
                    and 0 <= observed.st_size <= 512 << 20,
                    "prepared prefix file is not protected and bounded")
            descriptor = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                                 dir_fd=current)
            try:
                require(python_identity(os.fstat(descriptor)) == python_identity(observed),
                        "prepared prefix file changed before opening")
                digest, total = hashlib.sha256(), 0
                while total <= observed.st_size:
                    part = os.read(descriptor, min(1 << 20, observed.st_size + 1 - total))
                    if not part:
                        break
                    total += len(part)
                    digest.update(part)
                require(total == observed.st_size
                        and python_identity(os.fstat(descriptor)) == python_identity(observed),
                        "prepared prefix file changed while hashing")
                actual = {"kind": "file", "identity": python_identity(observed),
                          "bytes": total, "sha256": digest.hexdigest()}
            finally:
                os.close(descriptor)
        require(wire(actual) == wire(expected)
                and python_identity(os.stat(leaf, dir_fd=current, follow_symlinks=False))
                    == python_identity(observed), "prepared prefix bytes or name changed")
        for parent, component, child in reversed(links):
            require(python_identity(os.fstat(child)) == python_identity(
                        os.stat(component, dir_fd=parent, follow_symlinks=False)),
                    "prepared prefix parent was replaced")
        require(python_identity(os.fstat(root_fd)) == python_identity(prefix.lstat()),
                "prepared prefix root was replaced")
        return actual
    finally:
        for descriptor in reversed(held):
            os.close(descriptor)


def prefix_alias(prefix, invoked, selected, rows):
    """Preserve the invoked name while binding each prepared symlink and target."""
    path = Path(invoked)
    require(path.is_absolute() and str(path) == invoked and path.parent == prefix / "bin",
            "invoked Python must be the prepared bin entry")
    aliases = []
    seen = set()
    for _ in range(16):
        relative = str(path.relative_to(prefix))
        require(relative not in seen, "prepared interpreter alias cycle")
        seen.add(relative)
        row = prefix_row(prefix, relative, rows)
        aliases.append({"relative": relative, "entry": row})
        if row["kind"] == "file":
            require(path == selected and stat.S_IMODE(row["identity"]["st_mode"]) == 0o555,
                    "invoked alias selects another prepared executable")
            return aliases
        target = row["target"]
        require(type(target) is str and target, "prepared alias target is absent")
        path = Path(os.path.normpath(str(path.parent / target)))
        require(path.is_relative_to(prefix), "prepared interpreter alias escapes its prefix")
    raise ValueError("prepared interpreter alias chain exceeds its bound")


def preparation_inputs(path):
    path = Path(path).absolute()
    require(path.name == "preparation.json" and path.resolve(strict=True) == path,
            "canonical original private Python preparation required")
    parent, descriptor = canonical_directory(path.parent)
    try:
        raw = read(path, 16 << 20)
        value = document(raw)
        require(type(value) is dict and value.get("schema") == "hepta.runtime.private-python-preparation.v1"
                and value.get("status") == "PREPARED"
                and type(value.get("budget_seconds")) is int and value["budget_seconds"] == 120
                and value.get("source_prefix_unchanged") is True
                and value.get("private_prefix_unchanged") is True
                and value.get("installed_MCP_verified") is False
                and value.get("production_activated") is False and value.get("output") == str(parent),
                "original successful 120-second private preparation required")
        inventory_raw = read(parent / "private-inventory.json", 32 << 20)
        pin = value["private_inventory"]
        rows = document(inventory_raw)
        require(type(rows) is dict and 1 <= len(rows) <= 100_000
                and type(pin.get("bytes")) is int and pin["bytes"] == len(inventory_raw)
                and type(pin.get("entries")) is int and pin["entries"] == len(rows)
                and pin["sha256"] == sha(inventory_raw),
                "prepared private inventory does not match its original report")
        prefix = parent / "prefix"
        selected = Path(value["selected_executable"])
        require(selected.parent == prefix / "bin" and selected.resolve(strict=True) == selected,
                "prepared canonical executable must remain inside its prefix bin")
        row = prefix_row(prefix, str(selected.relative_to(prefix)), rows)
        require(wire(row) == wire(value["selected_identity"]), "prepared selected executable changed")
        probe = value["private_probe"]
        require(type(probe) is dict and probe.get("schema") == "hepta.runtime.private-python-probe.v1"
                and probe.get("executable") == probe.get("proc_self_exe") == str(selected)
                and all(probe.get(key) == str(prefix)
                        for key in ("prefix", "base_prefix", "exec_prefix", "base_exec_prefix"))
                and type(probe.get("shared_libpython")) is int and probe["shared_libpython"] in {0, 1}
                and type(probe.get("version")) is str and bool(probe["version"]),
                "original private probe no longer binds the selected executable")
        mapped = probe["mapped_identities"]
        require(type(mapped) is dict, "original mapped identities required")
        expected = {str(selected.relative_to(prefix)): row}
        for key, item in mapped.items():
            if key.startswith("prefix/") and Path(key).name.startswith("libpython"):
                relative = key[len("prefix/"):]
                require(wire(prefix_row(prefix, relative, rows)) == wire(item),
                        "prepared libpython bytes changed")
                expected[relative] = item
        require(len(expected) == 1 + probe["shared_libpython"],
                "one exact prepared shared libpython is required when configured")
        require(wire(mapped["prefix/" + str(selected.relative_to(prefix))]) == wire(row),
                "prepared executable differs from its original mapped identity")
        require(read(path, 16 << 20) == raw
                and read(parent / "private-inventory.json", 32 << 20) == inventory_raw
                and identity(os.fstat(descriptor)) == identity(parent.lstat()),
                "private preparation inputs changed while selecting")
        return {"preparation": {"path": str(path), "bytes": len(raw), "sha256": sha(raw)},
                "inventory": {"path": str(parent / "private-inventory.json"),
                              "bytes": len(inventory_raw), "sha256": sha(inventory_raw)},
                "prefix": str(prefix), "selected_executable": str(selected),
                "version": probe["version"], "shared_libpython": probe["shared_libpython"],
                "bound_files": expected}, rows, raw, inventory_raw
    finally:
        os.close(descriptor)


def read_process_maps():
    # /proc virtual files report size zero; do not use regular-file size checks.
    descriptor = os.open("/proc/self/maps", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        raw = bytearray()
        while True:
            part = os.read(descriptor, min(65536, (1 << 20) + 1 - len(raw)))
            if not part:
                break
            raw.extend(part)
            require(len(raw) <= 1 << 20, "controller map observation exceeds its fixed bound")
        return bytes(raw)
    finally:
        os.close(descriptor)


def selected_mappings(raw, prefix, expected):
    result = {}
    for line in raw.decode("utf-8", "strict").splitlines():
        fields = line.split(None, 5)
        if len(fields) != 6 or not fields[5].startswith("/"):
            continue
        path = fields[5]
        relevant = path in {str(prefix / name) for name in expected} or Path(path).name.startswith("libpython")
        if not relevant and path.endswith(" (deleted)"):
            relevant = path[:-10] in {str(prefix / name) for name in expected}
        if not relevant:
            continue
        require(not path.endswith(" (deleted)") and re.fullmatch(r"[0-9a-f]+:[0-9a-f]+", fields[3])
                and fields[4].isdigit(), "controller selected mapping is deleted or malformed")
        selected = Path(path)
        require(selected.is_relative_to(prefix) and selected.resolve(strict=True) == selected,
                "controller loaded libpython or executable outside the selected prefix")
        relative = str(selected.relative_to(prefix))
        require(relative in expected, "controller loaded an unselected libpython")
        major, minor = (int(part, 16) for part in fields[3].split(":"))
        item = {"path": path, "device_major": major, "device_minor": minor, "inode": int(fields[4])}
        info = expected[relative]["identity"]
        require((major, minor, item["inode"]) ==
                (os.major(info["st_dev"]), os.minor(info["st_dev"]), info["st_ino"]),
                "controller mapping does not bind the prepared file object")
        require(relative not in result or result[relative] == item, "controller mapping identity is ambiguous")
        result[relative] = item
    require(set(result) == set(expected), "controller lacks a required prepared mapping")
    return result


def private_python_selection(path):
    started = time.monotonic_ns()
    inputs, rows, _, _ = preparation_inputs(path)
    prefix, selected = Path(inputs["prefix"]), Path(inputs["selected_executable"])
    require(all(not value for name, value in os.environ.items() if name.startswith("LD_")),
            "private controller forbids dynamic loader environment overrides")
    invoked = str(Path(sys.executable).absolute())
    aliases = prefix_alias(prefix, invoked, selected, rows)
    require(Path("/proc/self/exe").resolve(strict=True) == selected
            and all(getattr(sys, key) == str(prefix)
                    for key in ("prefix", "base_prefix", "exec_prefix", "base_exec_prefix"))
            and sys.version == inputs["version"],
            "actual controller executable, version or prefix differs")
    first = selected_mappings(read_process_maps(), prefix, inputs["bound_files"])
    for relative, expected in inputs["bound_files"].items():
        require(wire(prefix_row(prefix, relative, rows)) == wire(expected),
                "controller selected file changed after map observation")
    require(selected_mappings(read_process_maps(), prefix, inputs["bound_files"]) == first,
            "controller selected executable or libpython mapping changed")
    return {"profile": PYTHON_PROFILE, **inputs, "invoked_executable": invoked, "aliases": aliases,
            "controller_actual_mappings": first, "controller_actual_executable_verified": True,
            "worker_proc_exe_independently_observed": False, "continuous_stdlib_custody": False,
            "qualification_granted": False, "selection_elapsed_ns": time.monotonic_ns() - started}


class OriginalOwnerInventory:
    """Hold only this join's protected state/jobs descriptors and selected leaves."""

    def __init__(self, state):
        self.state = Path(state)
        self.state_fd = None
        self.jobs_fd = None
        self.leaves = {}

    def __enter__(self):
        try:
            require(self.state.is_absolute() and self.state.resolve(strict=True) == self.state,
                    "original state directory must remain canonical")
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            self.state_fd = os.open(self.state, flags)
            self.state_identity = self.admit_directory(self.state_fd)
            self.jobs_fd = os.open("jobs", flags, dir_fd=self.state_fd)
            self.jobs_identity = self.admit_directory(self.jobs_fd)
            self.check()
            return self
        except BaseException:
            self.close()
            raise

    @staticmethod
    def admit_directory(fd):
        info = os.fstat(fd)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
                and not info.st_mode & 0o7022,
                "original owner directory must be protected and account-owned")
        return python_identity(info)

    def check(self, *, leaves=False):
        require(self.state.resolve(strict=True) == self.state
                and python_identity(self.state.lstat()) == self.state_identity
                and python_identity(os.fstat(self.state_fd)) == self.state_identity
                and python_identity(os.stat("jobs", dir_fd=self.state_fd, follow_symlinks=False))
                    == self.jobs_identity
                and python_identity(os.fstat(self.jobs_fd)) == self.jobs_identity,
                "original state/jobs directory was replaced or changed")
        if leaves:
            for name, expected in self.leaves.items():
                require(python_identity(os.stat(name, dir_fd=self.jobs_fd, follow_symlinks=False))
                        == expected, "original owner name changed before join publication")

    def record(self, name):
        require(type(name) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,160}\.json", name) is not None,
                "one original owner record basename required")
        self.check()
        try:
            before = os.stat(name, dir_fd=self.jobs_fd, follow_symlinks=False)
        except FileNotFoundError:
            self.check()
            return None
        require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= 1 << 20
                and before.st_uid == os.geteuid() and not before.st_mode & 0o7022,
                "original owner record must be ordinary account-owned evidence")
        expected = python_identity(before)
        require(name not in self.leaves or self.leaves[name] == expected,
                "original owner record identity changed between observations")
        path = self.state / "jobs" / name
        raw = read(path, 1 << 20, parent_fd=self.jobs_fd, expected_identity=expected)
        require(python_identity(os.stat(name, dir_fd=self.jobs_fd, follow_symlinks=False)) == expected,
                "original owner file name changed during read")
        self.check()
        self.leaves[name] = expected
        return raw, {"path": str(path), "identity": identity(before),
                     "bytes": len(raw), "sha256": sha(raw)}

    def close(self):
        jobs, state = self.jobs_fd, self.state_fd
        self.jobs_fd = self.state_fd = None
        try:
            if jobs is not None:
                os.close(jobs)
        finally:
            if state is not None:
                os.close(state)

    def __exit__(self, *unused):
        self.close()


def private_python_owner_join(root, original_output, controller, controller_raw, report_raw, *, budget=None):
    """Join original requested Worker records after the original controller exits.

    This observes no Worker process maps and grants no execution qualification.
    Only the selected report's retained owner labels are in this join.
    """
    selected = controller["python_prefix"]
    require(selected.get("profile") == PYTHON_PROFILE
            and selected.get("controller_actual_executable_verified") is True
            and selected.get("worker_proc_exe_independently_observed") is False
            and selected.get("continuous_stdlib_custody") is False
            and selected.get("qualification_granted") is False,
            "explicit controller private-prefix selection required")
    inputs, rows, preparation_raw, inventory_raw = preparation_inputs(selected["preparation"]["path"])
    require(all(wire(selected.get(key)) == wire(value) for key, value in inputs.items()),
            "original selected preparation or bound files changed")
    aliases = prefix_alias(Path(inputs["prefix"]), selected["invoked_executable"],
                           Path(inputs["selected_executable"]), rows)
    require(wire(aliases) == wire(selected["aliases"])
            and controller["command"][0] == selected["invoked_executable"]
            and controller["python"] == {"path": inputs["selected_executable"],
                "sha256": inputs["bound_files"][str(Path(inputs["selected_executable"]).relative_to(
                    Path(inputs["prefix"])))]["sha256"]},
            "original controller invocation no longer binds the prepared interpreter")
    report = document(report_raw)
    require(set(report["owner_observations"]) == COMPLETE_OWNER_LABELS
            and report.get("status") == "PASS", "private-prefix join requires all original successful owner labels")
    configs = {}
    for name in ("runtime-config.json", "runtime-config-restart.json", "runtime-config-fresh-worker.json"):
        raw = read(root / name)
        config = document(raw)
        require(config["hia_worker"]["python_executable"] == selected["invoked_executable"],
                "original Worker configuration selected another interpreter")
        state = Path(config["state_dir"])
        private = original_output.with_name(original_output.name + ".private")
        expected = private / ("fresh-controller-state" if name == "runtime-config-fresh-worker.json"
                              else "controller-state")
        require(state == expected and state.resolve(strict=True) == state,
                "original configuration selected an unrelated owner inventory")
        configs[name] = {"raw": raw, "value": config, "path": state}
    worker_config = configs["runtime-config.json"]["value"]["hia_worker"]
    require(all(wire(item["value"]["hia_worker"]) == wire(worker_config) for item in configs.values()),
            "original controller restart changed its Worker interpreter profile")
    profile_sha = sha(json.dumps(worker_config, sort_keys=True, separators=(",", ":"),
                                ensure_ascii=False, allow_nan=False).encode())
    with ExitStack() as held:
        inventories = {name: held.enter_context(OriginalOwnerInventory(configs[name]["path"]))
                       for name in ("runtime-config.json", "runtime-config-fresh-worker.json")}
        observed = {}
        records = {}
        record_sources = {}
        for label, row in report["owner_observations"].items():
            owner = row["owner"]
            ident = owner["id"]
            require(re.fullmatch(r"[A-Za-z0-9_-]{1,160}", ident) is not None
                    and owner["executable"] == selected["invoked_executable"]
                    and row["worker"]["profile_sha256"] == profile_sha,
                    "original owner request does not join the selected Worker profile")
            matches = []
            for config_name in ("runtime-config.json", "runtime-config-fresh-worker.json"):
                inventory = inventories[config_name]
                name = ident + ".json"
                first = inventory.record(name)
                if first is None:
                    continue
                raw, pin = first
                require(wire(document(raw)) == wire(owner) and inventory.record(name) == first,
                        "original owner record differs or changed")
                matches.append((config_name, raw, pin))
            require(len(matches) == 1, "original owner must have one exact state-bound record")
            config_name, raw, pin = matches[0]
            key = config_name + "/" + ident
            require(key not in records or records[key][0] == raw, "reused owner record changed")
            records[key] = (raw, pin)
            record_sources[key] = (inventories[config_name], ident + ".json")
            observed[label] = {"job_id": ident, "record": key, "worker_profile_sha256": profile_sha,
                               "original_request_digest": owner.get("request_digest"),
                               "original_worker_request_sha256": row["worker"].get("request_sha256")}
        # All reads/joins finish before adding retained bytes to the stable snapshot.
        directory = root / "python-prefix-originals"
        budget = {"entries": 0, "files": 0, "bytes": 0} if budget is None else budget
        additions = [preparation_raw, inventory_raw, *(raw for raw, _ in records.values())]
        require(budget["entries"] + len(additions) + 1 <= MAX_FILES
                and budget["bytes"] + sum(map(len, additions)) <= MAX_TOTAL_BYTES,
                "private-prefix originals exceed the unchanged capture bounds")
        budget["entries"] += len(additions) + 1
        budget["files"] += len(additions)
        budget["bytes"] += sum(map(len, additions))
        directory.mkdir(mode=0o700)
        _, fd = canonical_directory(directory)
        try:
            create_at(fd, "preparation.json", preparation_raw)
            create_at(fd, "private-inventory.json", inventory_raw)
            retained = {}
            for index, (key, (raw, pin)) in enumerate(sorted(records.items())):
                # One original may be referenced by several labels; retain it once.
                name = "owner-" + str(index) + ".json"
                create_at(fd, name, raw)
                inventory, basename = record_sources[key]
                require(inventory.record(basename) == (raw, pin),
                        "original owner record changed after retention")
                retained[key] = {**pin, "retained_path": "python-prefix-originals/" + name}
        finally:
            os.close(fd)
        for key, (raw, pin) in records.items():
            inventory, basename = record_sources[key]
            require(inventory.record(basename) == (raw, pin),
                    "original owner records changed before join publication")
        after, after_rows, _, _ = preparation_inputs(selected["preparation"]["path"])
        require(wire(after) == wire(inputs)
                and wire(prefix_alias(Path(inputs["prefix"]), selected["invoked_executable"],
                                      Path(inputs["selected_executable"]), after_rows)) == wire(aliases),
                "selected private prefix changed while retaining original owners")
        for inventory in inventories.values():
            inventory.check(leaves=True)
        return {"schema": PYTHON_JOIN_SCHEMA, "status": "BOUND", "profile": PYTHON_PROFILE,
                "source_commits": controller["source_commits"],
                "report_sha256": sha(report_raw), "controller_sha256": sha(controller_raw),
                "preparation": inputs["preparation"], "inventory": inputs["inventory"],
                "invoked_executable": selected["invoked_executable"],
                "selected_executable": inputs["selected_executable"],
                "configs": {name: {"bytes": len(item["raw"]), "sha256": sha(item["raw"])}
                            for name, item in configs.items()},
                "original_owner_observations": observed, "original_records": retained,
                "controller_actual_executable_verified": True,
                "worker_requested_executable_and_original_record_joined": True,
                "worker_proc_exe_independently_observed": False,
                "continuous_stdlib_custody": False, "qualification_granted": False}


def direct_exec(observer, arguments, *, python_preparation=None):
    require(sys.platform == "linux" and sys.flags.isolated == 1 and sys.dont_write_bytecode
            and not sys.flags.optimize and os.geteuid() != 0, "original isolated nonroot Linux Python required")
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "real GitHub runner required")
    kind, output, values, command = original_command(observer, arguments)
    python_selection = (None if python_preparation is None
                        else private_python_selection(python_preparation))
    _, fd = canonical_directory(output.parent)
    try:
        executable = Path(sys.executable).resolve(strict=True)
        record = {"schema": SCHEMA, "profile": kind, "phase": "prepared_for_same_pid_exec",
            "process": proc_identity(os.getpid()), "boot_id": boot_id(),
            "created_monotonic_ns": time.monotonic_ns(), "command": command,
            "command_sha256": sha(wire(command)), "output": str(output),
            "source_commits": {name: values["expected-" + name + "-source"] for name in ("runtime", "hepta")},
            "observer_sha256": sha(read(Path(command[3]))),
            "python": {"path": str(executable), "sha256": sha(read(executable))},
            "scope": "direct exec identity only; no product success or descendant-cleanup claim"}
        if python_selection is not None:
            record["python_prefix"] = python_selection
        create_at(fd, kind + "-mcp-controller.json", wire(record))
        log = os.open(kind + "-mcp.log", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                      0o600, dir_fd=fd)
        try:
            os.dup2(log, 1, inheritable=True)
            os.dup2(log, 2, inheritable=True)
        finally:
            os.close(log)
    finally:
        os.close(fd)
    # Same PID and original interpreter/argv. No tee or background writer sits
    # between the runner's cancellation target and the original observer.
    os.execve(sys.executable, command, dict(os.environ))
    raise AssertionError("execve returned")


def writer_exit(record):
    require(record.get("schema") == SCHEMA and record.get("boot_id") == boot_id(),
            "controller receipt belongs to another boot or schema")
    original = record["process"]
    require(type(original) is dict and set(original) == {"pid", "start_ticks", "uid"}
            and type(original["uid"]) is int and original["uid"] == os.geteuid()
            and type(original["start_ticks"]) is int and original["start_ticks"] > 0,
            "exact task-owned original controller identity required")
    try:
        current = proc_identity(original["pid"])
    except FileNotFoundError:
        return {"confirmed_exited": True, "observation": "original_proc_absent"}
    if current != original:
        return {"confirmed_exited": True, "observation": "pid_reused_after_original_exit", "current": current}
    try:
        fd = os.pidfd_open(original["pid"])
    except ProcessLookupError:
        return {"confirmed_exited": True, "observation": "original_pidfd_esrch"}
    try:
        exited = bool(select.select([fd], [], [], 0)[0])
    finally:
        os.close(fd)
    require(exited, "original controller is still alive; refuse live artifact publication")
    return {"confirmed_exited": True, "observation": "original_pidfd_exited"}


def scan(source_fd, destination_fd=None, prefix="", rows=None, budget=None):
    rows = {} if rows is None else rows
    budget = {"entries": 0, "files": 0, "bytes": 0} if budget is None else budget
    before = identity(os.fstat(source_fd))
    names = sorted(os.listdir(source_fd))
    for name in names:
        budget["entries"] += 1
        require(budget["entries"] <= MAX_FILES, "capture entry count exceeds its fixed bound")
        require(name not in {".", ".."} and "/" not in name, "ordinary archive basename required")
        observed = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
        require(observed.st_uid == os.geteuid(), "captured entry belongs to another user")
        relative = prefix + name
        if stat.S_ISDIR(observed.st_mode):
            require(not observed.st_mode & 0o7022, "protected nonspecial capture directory required")
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=source_fd)
            target = None
            try:
                require(identity(os.fstat(child)) == identity(observed), "capture directory was replaced")
                if destination_fd is not None:
                    os.mkdir(name, 0o700, dir_fd=destination_fd)
                    target = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=destination_fd)
                scan(child, target, relative + "/", rows, budget)
            finally:
                os.close(child)
                if target is not None:
                    os.close(target)
            continue
        require(stat.S_ISREG(observed.st_mode) and not observed.st_mode & 0o7000
                and 0 <= observed.st_size <= MAX_FILE_BYTES, "bounded regular nonspecial capture required")
        budget["files"] += 1
        budget["bytes"] += observed.st_size
        require(budget["files"] <= MAX_FILES and budget["bytes"] <= MAX_TOTAL_BYTES,
                "capture inventory exceeds its fixed bound")
        child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=source_fd)
        target = None
        try:
            require(identity(os.fstat(child)) == identity(observed), "capture file was replaced")
            if destination_fd is not None:
                target = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 0o400, dir_fd=destination_fd)
            digest = hashlib.sha256()
            total = 0
            while True:
                part = os.read(child, 1 << 20)
                if not part:
                    break
                total += len(part)
                require(total <= observed.st_size, "capture file grew")
                digest.update(part)
                if target is not None:
                    view = memoryview(part)
                    while view:
                        count = os.write(target, view)
                        require(count > 0, "capture write did not advance")
                        view = view[count:]
            require(total == observed.st_size and identity(os.fstat(child)) == identity(observed),
                    "capture file changed during copy")
            if target is not None:
                os.fsync(target)
            rows[relative] = {"identity": identity(observed), "bytes": total, "sha256": digest.hexdigest()}
        finally:
            os.close(child)
            if target is not None:
                os.close(target)
    require(identity(os.fstat(source_fd)) == before and sorted(os.listdir(source_fd)) == names,
            "capture directory changed during enumeration")
    return rows


def references(root, report):
    require(type(report) is dict and type(report.get("owner_observations")) is dict,
            "object report and original owner map required")
    if report.get("status") == "PASS":
        require(set(report["owner_observations"]) == COMPLETE_OWNER_LABELS,
                "PASS requires every original subject, replay and refusal owner")
    count = 0
    for label, row in report.get("owner_observations", {}).items():
        require(re.fullmatch(r"[A-Za-z0-9_-]{1,160}", label) is not None, "bounded owner label required")
        capture = row["capture"]
        ident = row["owner"]["id"]
        require(re.fullmatch(r"[A-Za-z0-9_-]{1,160}", ident) is not None
                and capture["job_id"] == ident, "exact original owner required")
        directory = root / ("owner-" + label)
        require(wire(document(read(directory / (ident + ".json")))) == wire(capture),
                "report capture index does not join the frozen original")
        for stream in ("stdout", "stderr"):
            pin = capture["streams"][stream]
            require(pin["path"] == ident + "." + stream, "original stream basename changed")
            require(type(pin["retained_bytes"]) is int and 0 <= pin["retained_bytes"] <= 64 << 20,
                    "bounded integer original stream byte count required")
            raw = read(directory / pin["path"])
            require(len(raw) == pin["retained_bytes"] and sha(raw) == pin["sha256"],
                    "report stream does not join the frozen original")
            if stream == "stdout":
                require(wire(document(raw)) == wire(row["worker"]), "frozen Worker report differs")
        count += 1
    return count


def retained_log(root, kind, target_fd):
    path = root / (kind + "-mcp.log")
    before = path.stat(follow_symlinks=False)
    require(before.st_uid == os.geteuid() and not before.st_mode & 0o7000,
            "task-owned nonspecial controller log required")
    raw = read(path)
    require(read(path) == raw and identity(path.stat(follow_symlinks=False)) == identity(before),
            "original controller log changed during capture")
    create_at(target_fd, path.name, raw)
    return {"path": path.name, "bytes": len(raw), "sha256": sha(raw), "identity": identity(before)}


def capture_profile(root, fd, kind, budget):
    owner_path = root / (kind + "-mcp-controller.json")
    output = root / (kind + "-mcp")
    if not owner_path.exists():
        require(not output.exists(), "original output exists without direct-exec ownership")
        return {"status": "NOT_STARTED"}
    owner_raw = read(owner_path, 1 << 20)
    record = document(owner_raw)
    command = record["command"]
    require(type(command) is list and len(command) > 4
            and command[1:3] == ["-I", "-B"], "original isolated observer command required")
    selected, selected_output, values, _ = original_command(
        command[3], command[4:], require_new_output=False)
    require(record["profile"] == kind == selected and record["output"] == str(output)
            and selected_output == output and record["phase"] == "prepared_for_same_pid_exec"
            and record["source_commits"] == {
                name: values["expected-" + name + "-source"] for name in ("runtime", "hepta")}
            and record["command_sha256"] == sha(wire(command)), "controller receipt binding differs")
    terminal = writer_exit(record)
    entry = {"controller": {"path": str(owner_path), "sha256": sha(owner_raw)},
             "controller_exit": terminal, "status": "CONTROLLER_EXITED_WITHOUT_OUTPUT"}
    if not output.exists():
        return entry
    destination = root / "mcp-capture-work" / output.name
    destination.mkdir(mode=0o700)
    _, source_fd = canonical_directory(output)
    _, target_fd = canonical_directory(destination)
    try:
        source_identity = identity(os.fstat(source_fd))
        rows = scan(source_fd, target_fd, budget=budget)
        require(scan(source_fd) == rows, "original files changed after controller exit/copy")
        require(identity(output.stat(follow_symlinks=False)) == source_identity,
                "original output directory was replaced")
    finally:
        os.close(source_fd)
        os.close(target_fd)
    require(read(owner_path, 1 << 20) == owner_raw, "original controller identity changed")
    report_path = destination / "report.json"
    entry["files"] = rows
    complete = True
    if report_path.exists():
        raw = read(report_path)
        entry["report"] = {"bytes": len(raw), "sha256": sha(raw)}
        try:
            report = document(raw)
            count = references(destination, report)
            entry["report"]["status"] = report.get("status")
            entry["original_owner_observations_joined"] = count
            if "python_prefix" in record:
                joined = private_python_owner_join(destination, output, record, owner_raw, raw, budget=budget)
                joined_raw = wire(joined)
                require(budget["entries"] + 1 <= MAX_FILES
                        and budget["files"] + 1 <= MAX_FILES
                        and budget["bytes"] + len(joined_raw) <= MAX_TOTAL_BYTES,
                        "private-prefix join record exceeds the unchanged capture bounds")
                budget["entries"] += 1
                budget["files"] += 1
                budget["bytes"] += len(joined_raw)
                _, join_fd = canonical_directory(destination)
                try:
                    create_at(join_fd, "python-prefix-owner-join.json", joined_raw)
                finally:
                    os.close(join_fd)
                entry["private_python_owner_join"] = {"status": joined["status"],
                    "sha256": sha(joined_raw), "original_observations": count,
                    "worker_proc_exe_independently_observed": False}
        except (ValueError, TypeError, KeyError, OSError) as exc:
            complete = False
            entry["reference_error"] = {"type": type(exc).__name__, "message": str(exc)}
    elif "python_prefix" in record:
        complete = False
        entry["reference_error"] = {"type": "MissingOriginalReport",
                                    "message": "explicit private-prefix join lacks the original report"}
    # A stable but incomplete failure snapshot is retained under a separate
    # path. Original outcome consumers never receive this incomplete report.
    area = "mcp-capture" if complete else "mcp-incomplete"
    _, published_fd = canonical_directory(destination)
    try:
        entry["controller_log"] = retained_log(root, kind, published_fd)
        create_at(published_fd, owner_path.name, owner_raw)
        os.rename(destination, root / area / output.name)
    finally:
        os.close(published_fd)
    entry.update(status="CAPTURED" if complete else "INCOMPLETE_REFERENCES", area=area)
    return entry


def capture(root):
    root, fd = canonical_directory(root)
    started = time.monotonic()
    result = {"schema": CAPTURE_SCHEMA, "status": "STARTED", "profiles": {},
              "product_qualification_granted": False, "processes_signalled": 0,
              "scope": "original controller exit then stable evidence copies; no descendant-cleanup claim"}
    try:
        os.mkdir("mcp-capture", 0o700, dir_fd=fd)
        os.mkdir("mcp-capture-work", 0o700, dir_fd=fd)
        os.mkdir("mcp-incomplete", 0o700, dir_fd=fd)
        budget = {"entries": 0, "files": 0, "bytes": 0}
        for kind in PROFILES:
            try:
                result["profiles"][kind] = capture_profile(root, fd, kind, budget)
            except Exception as exc:
                result["profiles"][kind] = {"status": "HOLD", "error": {
                    "type": type(exc).__name__, "message": str(exc)}}
        result["status"] = ("CAPTURED" if all(row["status"] in {
            "CAPTURED", "NOT_STARTED", "CONTROLLER_EXITED_WITHOUT_OUTPUT"}
            for row in result["profiles"].values()) else "HOLD")
    except BaseException as exc:
        result["status"] = "HOLD"
        result["error"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        result["elapsed_seconds"] = time.monotonic() - started
        create_at(fd, "mcp-capture-result.json", wire(result))
        os.close(fd)
    return result


def verify_private_python_capture(kind, path, report, report_sha256, runtime_sha, hepta_sha):
    """Validate retained inputs only; this never observes or starts a Worker."""
    root = Path(path).parent
    joined_raw = read(root / "python-prefix-owner-join.json", 4 << 20)
    joined = document(joined_raw)
    require(joined.get("schema") == PYTHON_JOIN_SCHEMA and joined.get("status") == "BOUND"
            and joined.get("profile") == PYTHON_PROFILE
            and joined.get("report_sha256") == report_sha256
            and joined.get("source_commits") == {"runtime": runtime_sha, "hepta": hepta_sha},
            "private-prefix capture does not bind this original report/source pair")
    for name, expected in {
        "controller_actual_executable_verified": True,
        "worker_requested_executable_and_original_record_joined": True,
        "worker_proc_exe_independently_observed": False,
        "continuous_stdlib_custody": False, "qualification_granted": False,
    }.items():
        require(joined.get(name) is expected, "private-prefix capture scope changed")
    controller_raw = read(root / (kind + "-mcp-controller.json"), 1 << 20)
    controller = document(controller_raw)
    require(sha(controller_raw) == joined["controller_sha256"]
            and controller["schema"] == SCHEMA and controller["profile"] == kind
            and controller["source_commits"] == joined["source_commits"],
            "private-prefix capture lost its issuing controller")
    selected = controller["python_prefix"]
    require(selected["profile"] == PYTHON_PROFILE
            and selected["invoked_executable"] == joined["invoked_executable"] == controller["command"][0]
            and selected["selected_executable"] == joined["selected_executable"]
            and controller["command_sha256"] == sha(wire(controller["command"])),
            "private-prefix capture changed the original invocation")
    for name in ("worker_proc_exe_independently_observed", "continuous_stdlib_custody", "qualification_granted"):
        require(selected.get(name) is False, "controller prefix selection claims excess authority")
    require(selected.get("controller_actual_executable_verified") is True,
            "issuing controller executable was not actually checked")

    def pinned_json(relative, pin, maximum=32 << 20):
        raw = read(root / relative, maximum)
        require(type(pin.get("bytes")) is int and pin["bytes"] == len(raw)
                and pin["sha256"] == sha(raw), "private-prefix retained input differs")
        return document(raw)

    preparation = pinned_json("python-prefix-originals/preparation.json", joined["preparation"])
    inventory = pinned_json("python-prefix-originals/private-inventory.json", joined["inventory"])
    require(wire(selected["preparation"]) == wire(joined["preparation"])
            and wire(selected["inventory"]) == wire(joined["inventory"])
            and preparation.get("schema") == "hepta.runtime.private-python-preparation.v1"
            and preparation.get("status") == "PREPARED"
            and type(preparation.get("budget_seconds")) is int and preparation["budget_seconds"] == 120
            and preparation.get("source_prefix_unchanged") is True
            and preparation.get("private_prefix_unchanged") is True
            and preparation.get("installed_MCP_verified") is False
            and preparation.get("production_activated") is False
            and preparation["private_inventory"]["sha256"] == joined["inventory"]["sha256"],
            "capture lacks its original successful bounded preparation")
    prefix = Path(selected["prefix"])
    require(prefix == Path(preparation["output"]) / "prefix"
            and preparation["selected_executable"] == selected["selected_executable"],
            "capture changed its prepared executable/prefix")
    relative = str(Path(selected["selected_executable"]).relative_to(prefix))
    require(wire(inventory[relative]) == wire(preparation["selected_identity"])
            and controller["python"] == {"path": selected["selected_executable"],
                                         "sha256": inventory[relative]["sha256"]},
            "capture changed its original executable identity")
    require(type(selected["aliases"]) is list and 1 <= len(selected["aliases"]) <= 16,
            "capture requires its bounded invoked alias chain")
    for item in selected["aliases"]:
        require(wire(inventory[item["relative"]]) == wire(item["entry"]),
                "capture alias differs from the prepared inventory")
    require(selected["aliases"][0]["relative"] ==
                str(Path(selected["invoked_executable"]).relative_to(prefix))
            and selected["aliases"][-1]["relative"] == relative,
            "capture omitted its invoked alias or canonical executable")
    require(type(selected["shared_libpython"]) is int and selected["shared_libpython"] in {0, 1}
            and len(selected["bound_files"]) == 1 + selected["shared_libpython"]
            and set(selected["bound_files"]) == set(selected["controller_actual_mappings"]),
            "capture lacks exact controller executable/library mappings")
    for name, row in selected["bound_files"].items():
        info = row["identity"]
        mapped = selected["controller_actual_mappings"][name]
        require(wire(inventory[name]) == wire(row)
                and wire(mapped) == wire({"path": str(prefix / name), "device_major": os.major(info["st_dev"]),
                                         "device_minor": os.minor(info["st_dev"]), "inode": info["st_ino"]}),
                "capture controller map differs from its prepared file identity")
    require(set(joined["original_owner_observations"]) == set(report["owner_observations"])
            == COMPLETE_OWNER_LABELS, "private-prefix capture omitted an original owner")
    configs = {}
    require(set(joined["configs"]) == {"runtime-config.json", "runtime-config-restart.json",
                                      "runtime-config-fresh-worker.json"},
            "private-prefix capture omitted an original controller configuration")
    for name, pin in joined["configs"].items():
        config = pinned_json(name, pin)
        require(config["hia_worker"]["python_executable"] == selected["invoked_executable"],
                "retained Worker configuration differs from the selected controller")
        configs[name] = config["hia_worker"]
    require(all(wire(item) == wire(configs["runtime-config.json"]) for item in configs.values()),
            "retained restart changed its original Worker profile")
    profile_sha = sha(json.dumps(configs["runtime-config.json"], sort_keys=True, separators=(",", ":"),
                                ensure_ascii=False, allow_nan=False).encode())
    keys = set()
    for label, observed in joined["original_owner_observations"].items():
        row = report["owner_observations"][label]
        key = observed["record"]
        keys.add(key)
        pin = joined["original_records"][key]
        require(re.fullmatch(r"python-prefix-originals/owner-[0-9]+\.json", pin["retained_path"]) is not None,
                "retained owner path leaves the closed capture area")
        owner = pinned_json(pin["retained_path"], pin, 1 << 20)
        require(wire(owner) == wire(row["owner"]) and owner["id"] == observed["job_id"]
                and owner["executable"] == selected["invoked_executable"]
                and row["worker"]["profile_sha256"] == observed["worker_profile_sha256"] == profile_sha
                and wire(owner.get("request_digest")) == wire(observed["original_request_digest"])
                and wire(row["worker"].get("request_sha256")) == wire(observed["original_worker_request_sha256"]),
                "retained original Worker request/config/controller join differs")
    require(keys == set(joined["original_records"]), "private-prefix capture has unreferenced owner records")
    require(references(root, report) == len(COMPLETE_OWNER_LABELS),
            "private-prefix capture lacks original Worker stream bytes")
    return {"profile": PYTHON_PROFILE, "capture_sha256": sha(joined_raw),
            "controller_actual_executable_verified": True,
            "original_owner_observations_joined": len(COMPLETE_OWNER_LABELS),
            "worker_proc_exe_independently_observed": False,
            "continuous_stdlib_custody": False, "qualification_granted": False}


# Explicit foreground owner. The original run/capture routes above never enter
# this scope, install a signal handler, become a subreaper, or launch a child.
OWNED_SCHEMA = "hepta.runtime.module-owned-overlap"
OWNED_PAIRS = {
    "module_core": ("module_mcp", "core_worker"),
    "core_generation": ("core_mcp", "generation_worker"),
    "generation_generation_core": ("generation_mcp", "generation_core_worker"),
}
OWNED_LAUNCHERS = {key: "owned_" + key for key in OWNED_PAIRS}
OWNED_CORE_PREFIX = ("runtime_checkout", "pair", "hepta_checkout", "python", "identities",
    "dependencies", "python_prefix", "catalog", "contracts", "ci_controls", "source_controls",
    "rust", "build", "cold", "module_build", "module_pin", "bridge", "admission", "module_worker",
    "core_build", "core_pin", "core_controls")
OWNED_REQUIREMENTS = {
    "module_mcp": ("module_objects",),
    "core_worker": OWNED_CORE_PREFIX,
    "core_mcp": OWNED_CORE_PREFIX + ("core_worker", "core_objects"),
    "generation_worker": ("generation_manifest",),
    "generation_mcp": ("generation_objects",),
    "generation_core_worker": ("generation_core_controls",),
}
OWNED_MANIFESTS = {
    "module": ("module", "module-manifest.json", "module_pin", "MODULE_SHA256"),
    "core": ("core", "module-core-manifest.json", "core_pin", "CORE_SHA256"),
    "generation": ("generation", "module-generation-manifest.json", "generation_manifest", "M3_SHA256"),
    "generation_core": ("generation_core", "module-generation-core-manifest.json",
                        "generation_core_manifest", "M3_CORE_SHA256"),
}
OWNED_WORKERS = {
    "core": ("experiments/hia_compiler_modules_v9_worker/run_worker_qualification.py", ("--native-core",)),
    "generation": ("experiments/hia_compiler_modules_v9_generations/run_worker_qualification.py", ()),
    "generation_core": ("experiments/hia_compiler_modules_v9_generations/run_core_worker_qualification.py", ()),
}
OWNED_CONTROL_ENV = "HIA_OWNED_STEPS_JSON"
OWNED_SAFE_ENV = frozenset(("LANG", "LC_ALL", "TZ", "PYTHONDONTWRITEBYTECODE",
    "GITHUB_ACTIONS", "RUNNER_ENVIRONMENT", "RUNTIME_SOURCE_SHA", "HEPTA_SOURCE_SHA",
    "MODULE_SHA256", "CORE_SHA256", "M3_SHA256", "M3_CORE_SHA256", "WORD_SHA256",
    "WORD_BYTES", "COMPLETE_SHA256", "COMPLETE_BYTES"))
OWNED_MAX_CHILDREN = 4096
OWNED_CLEANUP_SECONDS = 3


def _owned_equal(left, right):
    return wire(left) == wire(right)


def _owned_fields(value, names, label):
    require(type(value) is dict and set(value) == set(names), label + " has another shape")


def _owned_hex(value, length):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{" + str(length) + "}", value),
            "exact lowercase source or content pin required")
    return value


def _owned_int(value, low=0, high=(1 << 63) - 1):
    require(type(value) is int and low <= value <= high, "exact bounded integer required")
    return value


def _owned_file(path, maximum=64 << 20, *, retain=True):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "canonical original owned file required")
    parent, fd = canonical_directory(path.parent)
    try:
        before = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        require(before.st_uid == os.geteuid() and before.st_nlink == 1
                and not before.st_mode & 0o7022, "single-link protected owned file required")
        require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= maximum, "bounded regular owned file required")
        child = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=fd)
        digest, count, chunks = hashlib.sha256(), 0, []
        try:
            require(identity(os.fstat(child)) == identity(before), "owned file changed before open")
            while True:
                chunk = os.read(child, 1 << 20)
                if not chunk:
                    break
                count += len(chunk)
                require(count <= before.st_size, "owned file grew during read")
                digest.update(chunk)
                if retain:
                    chunks.append(chunk)
            require(count == before.st_size and identity(os.fstat(child)) == identity(before), "owned file changed during read")
        finally:
            os.close(child)
        raw = b"".join(chunks) if retain else None
        require(identity(os.stat(path.name, dir_fd=fd, follow_symlinks=False)) == identity(before)
                and identity(os.fstat(fd)) == identity(parent.lstat()),
                "owned original or parent was replaced")
        return raw, {"path": str(path), "bytes": count, "sha256": digest.hexdigest(),
                     "identity": identity(before)}
    finally:
        os.close(fd)


def _owned_record(path, maximum=64 << 20):
    raw, pin = _owned_file(path, maximum)
    value = document(raw)
    require(type(value) is dict and raw == wire(value), "canonical owned JSON record required")
    return value, pin


def _owned_check_pin(pin, path=None, *, retain=True):
    _owned_fields(pin, ("path", "bytes", "sha256", "identity"), "original file pin")
    _owned_int(pin["bytes"], 0, MAX_FILE_BYTES)
    _owned_hex(pin["sha256"], 64)
    if path is not None:
        require(pin["path"] == str(Path(path).absolute()), "original file pin was redirected")
    raw, actual = _owned_file(pin["path"], MAX_FILE_BYTES, retain=retain)
    require(_owned_equal(actual, pin), "original owned bytes or inode changed")
    return raw


def _owned_create(path, value):
    path = Path(path)
    raw = wire(value)
    parent, fd = canonical_directory(path.parent)
    try:
        create_at(fd, path.name, raw)
        os.fsync(fd)
        require(identity(os.fstat(fd)) == identity(parent.lstat()), "owned destination was replaced")
    finally:
        os.close(fd)
    actual, pin = _owned_file(path)
    require(actual == raw, "owned record failed complete durable readback")
    return pin


def _owned_mkdir(path):
    path = Path(path)
    parent, fd = canonical_directory(path.parent)
    try:
        os.mkdir(path.name, 0o700, dir_fd=fd)
        os.fsync(fd)
        require(identity(os.fstat(fd)) == identity(parent.lstat()), "owned parent was replaced")
    finally:
        os.close(fd)
    _, fd = canonical_directory(path)
    os.close(fd)


def _owned_environment(base, role, sources, pins):
    # The sole new parent-only input is removed explicitly. No original runner
    # variable (including GITHUB_OUTPUT) is deleted from an inherited role.
    require(type(base) is dict and all(type(k) is str and type(v) is str for k, v in base.items()),
            "actual string environment mapping required")
    base = dict(base)
    base.pop(OWNED_CONTROL_ENV, None)
    kind, family = role.rsplit("_", 1)
    if role in {"generation_worker", "generation_core_worker"}:
        require(type(base.get("PATH")) is str and base["PATH"], "original clean Worker PATH required")
        env = {"PATH": base["PATH"], "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
               "PYTHONDONTWRITEBYTECODE": "1"}
        mode = "original-env-i-five-keys"
    else:
        env = base
        env[OWNED_MANIFESTS[kind][3]] = pins["manifest_sha256"]
        mode = "original-inherited-role-environment"
        if family == "mcp":
            env.update({"RUNTIME_SOURCE_SHA": sources["runtime"], "HEPTA_SOURCE_SHA": sources["hepta"],
                "WORD_SHA256": pins["word_sha256"], "WORD_BYTES": str(pins["word_bytes"]),
                "COMPLETE_SHA256": pins["complete_sha256"], "COMPLETE_BYTES": str(pins["complete_bytes"])})
    # Never persist this map or include it in an exception. This digest is of
    # the exact mapping passed to Popen, not a reconstructed later environment.
    summary = {"mode": mode, "sha256": sha(wire(env)), "names": sorted(env),
               "safe_values": {key: env[key] for key in sorted(OWNED_SAFE_ENV & set(env))},
               "full_values_retained": False}
    return env, summary


def _owned_steps(raw):
    require(type(raw) is str and len(raw.encode()) <= 1 << 20, "bounded original GHA steps input required")
    value = document(raw)
    require(type(value) is dict and len(value) <= 256
            and all(type(k) is str and type(v) is dict for k, v in value.items()),
            "original GHA steps object required")
    return value


def _owned_selected_steps(pair, steps):
    result = {}
    for role in OWNED_PAIRS[pair]:
        kind, family = role.rsplit("_", 1)
        name = OWNED_MANIFESTS[kind][2]
        outputs = steps.get(name, {}).get("outputs", {})
        result[name] = {"outputs": {key: outputs[key] for key in ("manifest_sha256",) if key in outputs}}
        if family == "mcp":
            name = kind + "_objects"
            outputs = steps.get(name, {}).get("outputs", {})
            result[name] = {"outputs": {key: outputs[key] for key in (
                "word_object_sha256", "word_object_bytes", "complete_object_sha256", "complete_object_bytes") if key in outputs}}
    return result


def _owned_eligibility(role, steps):
    rows = {name: steps.get(name, {}).get("outcome", "missing") for name in OWNED_REQUIREMENTS[role]}
    require(all(type(v) is str and v in {"success", "failure", "cancelled", "skipped", "missing"}
                for v in rows.values()), "unknown original step outcome")
    return {"eligible": all(v == "success" for v in rows.values()), "required_stage_outcomes": rows}


def _owned_manifest(root, kind, steps):
    directory, filename, step, _ = OWNED_MANIFESTS[kind]
    path = root / (directory + "-build") / "installation-files" / filename
    raw, pin = _owned_file(path, 1 << 20)
    expected = steps.get(step, {}).get("outputs", {}).get("manifest_sha256")
    require(sha(raw) == _owned_hex(expected, 64), "actual manifest differs from its original GHA selector")
    return path, pin


def _owned_plan(role, root, hepta, runtime, runtime_source, sources, preparation, steps, base_env,
                *, fresh=True, executable=None):
    executable = sys.executable if executable is None else executable
    kind, family = role.rsplit("_", 1)
    manifest, manifest_pin = _owned_manifest(root, kind, steps)
    pins = {"manifest_sha256": manifest_pin["sha256"]}
    inputs = [manifest_pin]
    output = root / (kind + "-" + family)
    require(not output.is_symlink() and (not fresh or not output.exists()), "new original role output required")
    if family == "mcp":
        selection_path = root / (kind + "-object-selection.json")
        selection_raw, selection_pin = _owned_file(selection_path, 1 << 20)
        selection = document(selection_raw)
        require(type(selection) is dict and selection.get("schema") == "hepta.runtime.current-module-core-object-selection.v2"
                and selection.get("kind") == kind and selection.get("selected_profile") == PROFILES[kind]
                and selection.get("manifest", {}).get("sha256") == manifest_pin["sha256"],
                "matching original object selector required")
        outputs = steps.get(kind + "_objects", {}).get("outputs", {})
        for subject in ("word", "complete"):
            obj = selection["objects"][subject]
            digest = _owned_hex(outputs.get(subject + "_object_sha256"), 64)
            size = outputs.get(subject + "_object_bytes")
            require(type(size) is str and size.isdigit(), "original object size output required")
            count = _owned_int(int(size), 1, 1 << 20)
            require(type(obj.get("bytes")) is int and obj["bytes"] == count and obj.get("sha256") == digest,
                    "actual original object selection differs from its GHA output")
            pins[subject + "_sha256"], pins[subject + "_bytes"] = digest, count
        inputs.append(selection_pin)
        arguments = ["--worker-profile", PROFILES[kind], "--runtime", str(runtime),
            "--runtime-source", str(runtime_source), "--expected-runtime-source", sources["runtime"],
            "--hepta", str(hepta), "--expected-hepta-source", sources["hepta"],
            "--manifest", str(manifest), "--expected-manifest-sha256", pins["manifest_sha256"],
            "--expected-word-object-sha256", pins["word_sha256"], "--expected-word-object-bytes", str(pins["word_bytes"]),
            "--expected-complete-object-sha256", pins["complete_sha256"],
            "--expected-complete-object-bytes", str(pins["complete_bytes"]),
            "--environment-profile", "github-disposable-ssh-v1", "--allow-disposable-sshd", "--output", str(output)]
        _, _, _, observer_command = original_command(hepta / OBSERVER, arguments, require_new_output=fresh)
        observer_command[0] = executable
        entry = hepta / OBSERVER
        command = [executable, "-I", "-B", str(Path(__file__).resolve()), "run",
                   "--python-preparation", str(preparation), OBSERVER, *arguments]
        log = root / (kind + "-mcp.log")
    else:
        relative, flags = OWNED_WORKERS[kind]
        entry = hepta / relative
        command = [executable, "-I", "-B", relative, *flags, "--manifest", str(manifest),
                   "--manifest-sha256", pins["manifest_sha256"], "--output", str(output)]
        observer_command = None
        log = root / (kind + "-worker.log")
    entry_raw, entry_pin = _owned_file(entry, 2 << 20)
    inputs.append(entry_pin)
    env, environment = _owned_environment(base_env, role, sources, pins)
    return {"role": role, "kind": kind, "family": family, "command": command,
        "command_sha256": sha(wire(command)), "observer_command": observer_command,
        "cwd": str(hepta), "output": str(output), "original_log": str(log),
        "environment": environment, "manifest": str(manifest), "pins": pins, "inputs": inputs}, env


def _owned_proc(pid):
    value = proc_identity(pid)
    raw = Path(f"/proc/{pid}/stat").read_text()
    fields = raw[raw.rindex(")") + 2:].split()
    require(int(fields[19]) == value["start_ticks"], "process birth changed during observation")
    return {**value, "ppid": int(fields[1]), "process_group": int(fields[2]), "session": int(fields[3])}


def _owned_dead(process, expected_boot):
    require(expected_boot == boot_id(), "owned terminal belongs to another boot")
    _owned_fields(process, ("pid", "start_ticks", "uid", "ppid", "process_group", "session"), "owned process")
    for key in process:
        _owned_int(process[key], 0 if key == "uid" else 1, (1 << 63) - 1)
    require(process["uid"] == os.geteuid(), "owned process belongs to another user")
    try:
        actual = _owned_proc(process["pid"])
    except FileNotFoundError:
        return True
    if actual["start_ticks"] != process["start_ticks"]:
        return True
    require(actual["uid"] == process["uid"], "owned process uid changed")
    try:
        fd = os.pidfd_open(process["pid"])
    except ProcessLookupError:
        return True
    try:
        return bool(select.select([fd], [], [], 0)[0])
    finally:
        os.close(fd)


def _owned_subreaper(enable):
    # Lazy and owner-only: importing this module or using run/capture never
    # changes process ownership. The caller must begin with no children.
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    state = ctypes.c_int()
    require(libc.prctl(37, ctypes.byref(state), 0, 0, 0) == 0, "cannot read subreaper state")
    if enable:
        require(state.value == 0, "foreground owner cannot inherit another subreaper scope")
    require(libc.prctl(36, int(enable), 0, 0, 0) == 0, "cannot set owned subreaper state")
    require(libc.prctl(37, ctypes.byref(state), 0, 0, 0) == 0 and state.value == int(enable),
            "owned subreaper state did not take effect")


def _owned_task_children(task):
    # A bound task directory disappearing is different from a live task whose
    # optional kernel children interface is absent. Never turn the latter into
    # an empty process tree; keep the directory FD until this decision is made.
    directory = os.open(task, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(directory)
        binding = (before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid)
        require(stat.S_ISDIR(before.st_mode), "owned task directory required")
        def same(value):
            return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid) == binding
        try:
            descriptor = os.open("children", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        except FileNotFoundError:
            try:
                now = task.lstat()
            except FileNotFoundError:
                return None  # This already FD-bound task directory is now gone.
            require(same(now) and same(os.fstat(directory)), "owned task directory changed")
            raise ValueError("live owned task children interface unavailable")
        try:
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                raw = stream.read(65537)
        finally:
            os.close(descriptor)
        require(len(raw) <= 65536, "kernel child list exceeds its observation bound")
        try:
            now = task.lstat()
        except FileNotFoundError:
            return None
        require(same(now) and same(os.fstat(directory)), "owned task directory changed")
        return raw.decode("ascii")
    finally:
        os.close(directory)


def _owned_children(parent):
    # Bound the entire observation, including tasks, PID tokens, queued work
    # and opaque records. Reserve one record for an explicit truncation fence.
    # Foreign-UID branches remain visible but are never traversed/signalled.
    found, todo, consumed = {}, [parent], 0
    def spend():
        nonlocal consumed
        if consumed >= OWNED_MAX_CHILDREN - 1:
            return False
        consumed += 1
        return True
    def retain(key, value):
        if not spend():
            return False
        found[key] = value
        return True
    def exhausted():
        found["opaque-limit"] = {"opaque": True, "observed_parent": parent,
                                 "reason": "ObservationLimit"}
        return found
    while todo:
        if not spend():
            return exhausted()
        current = todo.pop()
        try:
            now = _owned_proc(current["pid"])
            require(now["start_ticks"] == current["start_ticks"] and now["uid"] == current["uid"],
                    "owned ancestor identity changed")
            # scandir is incremental; Path.iterdir/listdir could materialize
            # an unbounded task list before the budget has a chance to stop.
            observed_tasks = 0
            with os.scandir(Path(f"/proc/{current['pid']}/task")) as threads:
                for thread in threads:
                    if not spend():
                        return exhausted()
                    try:
                        text = _owned_task_children(Path(thread.path))
                        if text is None:
                            continue  # Only an already bound task directory actually disappeared.
                        observed_tasks += 1
                    except Exception as exc:
                        key = "opaque-task:" + str(current["pid"]) + ":" + thread.name
                        if not retain(key, {"opaque": True, "observed_parent": current,
                                            "reason": type(exc).__name__}):
                            return exhausted()
                        continue
                    for token in text.split():
                        if not spend():
                            return exhausted()
                        require(token.isdigit(), "invalid kernel child PID")
                        pid = _owned_int(int(token), 2, (1 << 31) - 1)
                        if pid in found:
                            continue
                        try:
                            child = _owned_proc(pid)
                        except FileNotFoundError:
                            continue
                        except Exception as exc:
                            if not retain(pid, {"pid": pid, "opaque": True, "observed_parent": current,
                                                "reason": type(exc).__name__}):
                                return exhausted()
                            continue
                        if child["ppid"] != current["pid"]:
                            continue  # A later root pass observes a reparented child.
                        if not retain(pid, child):
                            return exhausted()
                        if child["uid"] == parent["uid"]:
                            if not spend():
                                return exhausted()
                            todo.append(child)
            require(observed_tasks > 0, "live owned process has no observable task children interface")
        except FileNotFoundError as exc:
            # A previously bound descendant may have exited. Recheck it:
            # a live process with a missing task path is still opaque.
            if current is not parent:
                try:
                    _owned_proc(current["pid"])
                except FileNotFoundError:
                    continue
                except Exception:
                    pass
            if not retain("opaque-parent:" + str(current["pid"]), {
                    "opaque": True, "observed_parent": current, "reason": type(exc).__name__}):
                return exhausted()
            continue
        except Exception as exc:
            if not retain("opaque-parent:" + str(current["pid"]), {
                    "opaque": True, "observed_parent": current, "reason": type(exc).__name__}):
                return exhausted()
    return found


def _owned_signal(process, signum, owner):
    import signal
    require(signum in (signal.SIGTERM, signal.SIGKILL), "only owned cleanup signals are allowed")
    require(owner["pid"] == os.getpid() and process["pid"] != owner["pid"], "signal target must be a descendant")
    current_owner = _owned_proc(os.getpid())
    require(all(current_owner[k] == owner[k] for k in ("pid", "start_ticks", "uid")), "cleanup owner birth changed")
    try:
        fd = os.pidfd_open(process["pid"])
    except ProcessLookupError:
        return "already_exited"
    try:
        try:
            now = _owned_proc(process["pid"])
        except FileNotFoundError:
            return "already_exited"
        require(now["start_ticks"] == process["start_ticks"] and now["uid"] == process["uid"],
                "refuse signal to a reused or foreign PID")
        ancestor, seen = now, set()
        while ancestor["ppid"] != owner["pid"]:
            require(ancestor["ppid"] > 1 and ancestor["ppid"] not in seen
                    and len(seen) < OWNED_MAX_CHILDREN, "target is not a proven owned descendant")
            seen.add(ancestor["ppid"])
            try:
                ancestor = _owned_proc(ancestor["ppid"])
            except FileNotFoundError:
                return "rescan"
            require(ancestor["uid"] == owner["uid"], "owned ancestry left this uid")
        require(now["uid"] == owner["uid"], "foreign uid is outside the signal authority")
        require(proc_identity(process["pid"]) == {k: process[k] for k in ("pid", "start_ticks", "uid")},
                "target birth changed before its owned signal")
        signal.pidfd_send_signal(fd, signum, None, 0)
        return "pidfd_sent"
    except ProcessLookupError:
        return "already_exited"
    finally:
        os.close(fd)


def _owned_launch(command, cwd, environment, log_fd):
    import subprocess
    parent = _owned_proc(os.getpid())
    observed = _owned_children(parent)
    require(not any(row.get("opaque") is True for row in observed.values()),
            "live owner children interface must be observable before Popen")
    require(_owned_proc(os.getpid()) == parent, "owner changed before launch")
    return subprocess.Popen(command, cwd=cwd, env=environment, stdin=subprocess.DEVNULL,
                            stdout=log_fd, stderr=log_fd, start_new_session=True, close_fds=True)


def _owned_kernel_returncode(value, pid):
    import signal
    _owned_fields(value, ("si_pid", "si_uid", "si_signo", "si_code", "si_status"), "kernel direct-child terminal")
    _owned_int(value["si_pid"], 2, (1 << 31) - 1)
    _owned_int(value["si_uid"], 0, (1 << 32) - 1)
    _owned_int(value["si_signo"], 1, 64)
    _owned_int(value["si_code"], 1, 64)
    _owned_int(value["si_status"], 0, 255)
    require(value["si_pid"] == pid and value["si_signo"] == int(signal.SIGCHLD),
            "kernel terminal belongs to another direct child or signal")
    if value["si_code"] == int(os.CLD_EXITED):
        return value["si_status"]
    require(value["si_code"] in (int(os.CLD_KILLED), int(os.CLD_DUMPED))
            and 1 <= value["si_status"] <= 64, "kernel observation is not an exited direct child")
    return -value["si_status"]


def _owned_wait_one(state):
    # WNOWAIT observes this exact direct PID without taking its status away
    # from Popen.wait. ECHILD is unknown, never Popen's compatibility zero.
    process = state["popen"]
    if state.get("direct_wait_done") is True:
        return False
    require(process.returncode is None, "direct child already has an unowned cached returncode")
    try:
        observed = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError as exc:
        state["wait_observation_error"] = "ECHILD"
        raise ValueError("kernel ECHILD before direct status observation") from exc
    if observed is None:
        return False
    terminal = {name: getattr(observed, name) for name in ("si_pid", "si_uid", "si_signo", "si_code", "si_status")}
    expected = _owned_kernel_returncode(terminal, process.pid)
    kernel = {"schema": OWNED_SCHEMA + "-kernel-terminal.v1", "pair": state["pair"], "role": state["role"],
        "process": state.get("process"), "request_sha256": state["request_pin"]["sha256"],
        "terminal": terminal, "returncode": expected, "observed_monotonic_ns": time.monotonic_ns(),
        "does_not_reap": True}
    state["kernel_terminal"] = kernel
    custody_error = None
    try:
        # Publication failure must still allow the parent's actual direct
        # wait/cleanup, but can never admit the scene or its next pair.
        state["kernel_terminal_pin"] = _owned_create(state["directory"] / "kernel-terminal.json", kernel)
    except Exception as exc:
        custody_error = exc
    result = process.wait()
    state["direct_wait_done"] = True
    value = {"schema": OWNED_SCHEMA + "-wait.v1", "pair": state["pair"], "role": state["role"],
        "process": state.get("process"), "request_sha256": state["request_pin"]["sha256"],
        "returncode": result, "waited_monotonic_ns": time.monotonic_ns(),
        "direct_status_observed_by_popen": True, "kernel_terminal": state.get("kernel_terminal_pin"),
        "kernel_returncode": expected, "kernel_terminal_matches_popen": type(result) is int and result == expected}
    state["wait"] = value
    state["wait_pin"] = _owned_create(state["directory"] / "wait.json", value)
    if custody_error is not None:
        raise ValueError("kernel terminal retention failed before direct wait") from custody_error
    _owned_int(result, -(1 << 31), (1 << 31) - 1)
    require(value["kernel_terminal_matches_popen"] is True, "Popen wait differs from original kernel terminal")
    return True


def _owned_reap_adopted(parent, running, ledger, *, phase, deadline=None, cancel=None):
    # A live child, including a foreign-UID child, remains subject to the
    # original descendant/cleanup gates. Generic discovery never reaps.
    require(phase in {"running", "cleanup"} and type(ledger) is dict,
            "explicit adopted-child ledger required")
    try:
        require(_owned_equal(_owned_proc(os.getpid()), parent), "adopted owner birth changed")
        for _ in range(OWNED_MAX_CHILDREN - 1):
            if phase == "running" and cancel is not None and cancel["signal"] is not None:
                return  # The original finally block still owns cancellation cleanup.
            if deadline is not None:
                require(time.monotonic_ns() < deadline,
                        "adopted observation reached the original cleanup bound")
            try:
                observed = os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError:
                require(all(state.get("direct_wait_done") is True for state in running),
                        "kernel ECHILD before all original direct waits")
                return
            if observed is None:
                return  # No waitable child is not an empty-descendant claim.
            terminal = {name: getattr(observed, name)
                        for name in ("si_pid", "si_uid", "si_signo", "si_code", "si_status")}
            pid = terminal["si_pid"]
            _owned_kernel_returncode(terminal, pid)
            direct = [state for state in running
                      if state["popen"].pid == pid and state.get("direct_wait_done") is not True]
            require(len(direct) <= 1, "ambiguous direct-child owner")
            if direct:
                require(_owned_wait_one(direct[0]) and direct[0].get("direct_wait_done") is True,
                        "original Popen terminal could not be retained and waited")
                continue
            require(len(ledger["records"]) < OWNED_MAX_CHILDREN - 1,
                    "adopted original inventory exceeds the existing observation bound")
            row = {"sequence": len(ledger["records"]), "phase": phase, "process": None,
                "proc_owner_uid": None, "kernel_real_uid": terminal["si_uid"],
                "discovery_terminal": terminal, "pidfd_terminal": None, "reaped_terminal": None,
                "returncode": None, "pidfd_bound": False, "direct_popen_child": False,
                "observed_monotonic_ns": time.monotonic_ns(), "reaped_monotonic_ns": None,
                "error": None}
            ledger["records"].append(row)
            descriptor = None
            try:
                descriptor = os.pidfd_open(pid)
                process = _owned_proc(pid)
                row["process"] = process
                row["proc_owner_uid"] = process["uid"]
                require(process["ppid"] == parent["pid"],
                        "terminal is not an adopted direct child")
                require(not any(state.get("process") is not None
                    and state["process"]["pid"] == pid
                    and state["process"]["start_ticks"] == process["start_ticks"]
                    for state in running), "adopted reaper cannot consume a Popen child's status")
                bound = os.waitid(os.P_PIDFD, descriptor, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                require(bound is not None, "pidfd lacks its original kernel terminal")
                row["pidfd_terminal"] = {name: getattr(bound, name) for name in terminal}
                require(_owned_equal(row["pidfd_terminal"], terminal),
                        "pidfd terminal PID, real UID or status differs")
                require(_owned_equal(_owned_proc(pid), process)
                        and _owned_equal(_owned_proc(os.getpid()), parent),
                        "adopted child or owner birth changed before wait")
                row["pidfd_bound"] = True
                # si_uid is the kernel real UID, not the owner of /proc/PID.
                # Preserve both; neither observation expands signal authority.
                preview = {**row, "reaped_terminal": terminal,
                    "returncode": _owned_kernel_returncode(terminal, pid),
                    "reaped_monotonic_ns": (1 << 63) - 1}
                require(len(wire(preview)) <= (64 << 20) // OWNED_MAX_CHILDREN // 2,
                        "adopted original exceeds its share of the existing owner-record bound")
                waited = os.waitid(os.P_PIDFD, descriptor, os.WEXITED | os.WNOHANG)
                row["reaped_monotonic_ns"] = time.monotonic_ns()
                require(waited is not None, "pidfd wait lost its original terminal")
                row["reaped_terminal"] = {name: getattr(waited, name) for name in terminal}
                row["returncode"] = _owned_kernel_returncode(row["reaped_terminal"], pid)
                require(_owned_equal(row["reaped_terminal"], terminal),
                        "consuming pidfd wait differs from the retained kernel terminal")
            except Exception as exc:
                row["error"] = type(exc).__name__
                raise
            finally:
                if descriptor is not None:
                    os.close(descriptor)
        raise ValueError("adopted observation exceeds the existing observation bound")
    except Exception as exc:
        if not ledger["errors"]:
            ledger["errors"].append({"phase": phase, "type": type(exc).__name__,
                                     "observed_monotonic_ns": time.monotonic_ns()})
        raise


def _owned_check_adopted(value, request, request_pin, role_terminals, cleanup, finished_ns):
    _owned_fields(value, ("schema", "pair", "pair_request_sha256", "source_commits",
        "parent_process", "boot_id", "records", "errors", "observation_bound",
        "file_byte_bound", "started_monotonic_ns", "finished_monotonic_ns"), "adopted original ledger")
    require(value["schema"] == OWNED_SCHEMA + "-adopted-reaps.v1"
            and value["pair"] == request["pair"]
            and value["pair_request_sha256"] == request_pin["sha256"]
            and _owned_equal(value["source_commits"], request["source_commits"])
            and _owned_equal(value["parent_process"], request["parent_process"])
            and value["boot_id"] == request["boot_id"],
            "adopted ledger belongs to another original owner")
    require(type(value["observation_bound"]) is int and value["observation_bound"] == OWNED_MAX_CHILDREN
            and type(value["file_byte_bound"]) is int and value["file_byte_bound"] == (64 << 20)
            and len(wire(value)) <= (64 << 20), "adopted ledger changed an existing owner-record bound")
    require(type(value["records"]) is list and len(value["records"]) < OWNED_MAX_CHILDREN
            and value["errors"] == [], "adopted ledger is incomplete or exceeds its bound")
    _owned_int(value["started_monotonic_ns"], request["created_monotonic_ns"], request["created_monotonic_ns"])
    _owned_int(value["finished_monotonic_ns"], value["started_monotonic_ns"], finished_ns)
    direct = [row["process"] for row in role_terminals.values() if row.get("process") is not None]
    require(not value["records"] or direct, "adopted records have no original launched role")
    seen, previous = set(), value["started_monotonic_ns"]
    for index, row in enumerate(value["records"]):
        _owned_fields(row, ("sequence", "phase", "process", "proc_owner_uid", "kernel_real_uid", "discovery_terminal", "pidfd_terminal",
            "reaped_terminal", "returncode", "pidfd_bound", "direct_popen_child",
            "observed_monotonic_ns", "reaped_monotonic_ns", "error"), "adopted kernel wait")
        require(type(row["sequence"]) is int and row["sequence"] == index
                and row["phase"] in {"running", "cleanup"} and row["pidfd_bound"] is True
                and row["direct_popen_child"] is False and row["error"] is None,
                "adopted kernel wait is incomplete")
        process = row["process"]
        _owned_fields(process, ("pid", "start_ticks", "uid", "ppid", "process_group", "session"),
                      "adopted process birth")
        for key, number in process.items():
            _owned_int(number, 0 if key == "uid" else 1)
        require(process["pid"] != request["parent_process"]["pid"]
                and process["ppid"] == request["parent_process"]["pid"],
                "adopted process was not an original direct child of this owner")
        birth = (process["pid"], process["start_ticks"])
        require(birth not in seen and not any(
            (item["pid"], item["start_ticks"]) == birth for item in direct),
            "adopted ledger duplicates or steals a direct Popen terminal")
        seen.add(birth)
        expected = _owned_kernel_returncode(row["discovery_terminal"], process["pid"])
        require(type(row["proc_owner_uid"]) is int and row["proc_owner_uid"] == process["uid"]
                and type(row["kernel_real_uid"]) is int
                and row["kernel_real_uid"] == row["discovery_terminal"]["si_uid"],
                "adopted proc owner or kernel real UID changed")
        require(_owned_equal(row["pidfd_terminal"], row["discovery_terminal"])
                and _owned_equal(row["reaped_terminal"], row["discovery_terminal"])
                and type(row["returncode"]) is int and row["returncode"] == expected,
                "adopted original non-consuming and consuming kernel terminals differ")
        _owned_int(row["observed_monotonic_ns"], previous, value["finished_monotonic_ns"])
        _owned_int(row["reaped_monotonic_ns"], row["observed_monotonic_ns"], value["finished_monotonic_ns"])
        if row["phase"] == "running":
            require(row["reaped_monotonic_ns"] <= cleanup["started_monotonic_ns"],
                    "running adopted wait crosses the cleanup boundary")
        else:
            require(cleanup["started_monotonic_ns"] <= row["observed_monotonic_ns"]
                    and row["reaped_monotonic_ns"] <= cleanup["finished_monotonic_ns"],
                    "cleanup adopted wait leaves the original cleanup interval")
        previous = row["reaped_monotonic_ns"]
        require(len(wire(row)) <= (64 << 20) // OWNED_MAX_CHILDREN // 2,
                "adopted original record exceeds its bounded share")


def _owned_read_adopted(directory, request, request_pin, terminal, cleanup):
    # The predecessor fast path has not yet loaded business-role originals.
    # Derive this metadata inventory from the caller's closed directory pair,
    # never from an unchecked role-order or caller-supplied role path.
    pair = directory.name
    require(pair in OWNED_PAIRS and type(request) is dict and type(terminal) is dict,
            "closed adopted-custody pair required")
    expected_roles = OWNED_PAIRS[pair]
    require(request.get("schema") == OWNED_SCHEMA + "-pair-request.v1"
            and request.get("pair") == pair
            and request.get("role_order") == list(expected_roles)
            and terminal.get("schema") == OWNED_SCHEMA + "-pair-terminal.v2"
            and terminal.get("pair") == pair and terminal.get("request_sha256") == request_pin["sha256"]
            and type(terminal.get("roles")) is dict and set(terminal["roles"]) == set(expected_roles),
            "adopted custody request or role inventory differs from its closed pair")
    _owned_int(request["created_monotonic_ns"], 1)
    _owned_int(terminal["finished_monotonic_ns"], request["created_monotonic_ns"])
    require("adopted_error" in terminal and terminal["adopted_error"] is None,
            "original adopted-child retention failed")
    # Admit both declared role pins before any new custody payload read.
    # Actual lengths and canonical JSON use the original 64MiB metadata reader.
    # Generic product/log pin readers retain their original separate limits.
    role_pins = {}
    for role in expected_roles:
        pin = terminal["roles"][role]
        path = directory / role / "terminal.json"
        _owned_fields(pin, ("path", "bytes", "sha256", "identity"), "adopted role terminal pin")
        _owned_int(pin["bytes"], 1, 64 << 20)
        _owned_hex(pin["sha256"], 64)
        require(pin["path"] == str(path.absolute()), "adopted role terminal path was redirected")
        role_pins[role] = (pin, path)
    pin = terminal["adopted"]
    _owned_fields(pin, ("path", "bytes", "sha256", "identity"), "adopted original pin")
    _owned_int(pin["bytes"], 1, 64 << 20)
    _owned_hex(pin["sha256"], 64)
    path = directory / "adopted-reaps.json"
    require(pin["path"] == str(path.absolute()), "adopted original path was redirected")
    raw, actual = _owned_file(path, 64 << 20)
    require(_owned_equal(actual, pin), "adopted original bytes or inode changed")
    value = document(raw)
    require(raw == wire(value), "adopted original ledger is not canonical")
    roles, direct_births = {}, set()
    for role in expected_roles:
        pin, path = role_pins[role]
        result, actual = _owned_record(path)
        require(_owned_equal(actual, pin), "adopted role terminal bytes or inode changed")
        _owned_fields(result, ("schema", "pair", "role", "request", "eligible", "started", "spawn", "process", "wait",
            "returncode", "cancel_signal", "spawn_error", "launch_log", "inputs_unchanged", "readback_error", "cleanup",
            "finished_originals", "originals_errors", "finished_monotonic_ns"), "adopted original role terminal")
        require(result["schema"] == OWNED_SCHEMA + "-role-terminal.v1" and result["pair"] == pair
                and result["role"] == role and type(result["eligible"]) is bool and type(result["started"]) is bool
                and (not result["started"] or result["eligible"])
                and _owned_equal(result["cleanup"], terminal["cleanup"]),
                "adopted original role terminal lineage or state differs")
        _owned_int(result["finished_monotonic_ns"],
                   max(request["created_monotonic_ns"], cleanup["finished_monotonic_ns"]), terminal["finished_monotonic_ns"])
        if result["started"]:
            process = result["process"]
            _owned_fields(process, ("pid", "start_ticks", "uid", "ppid", "process_group", "session"),
                          "original Popen birth in adopted custody")
            for key, number in process.items():
                _owned_int(number, 0 if key == "uid" else 1, (1 << 63) - 1)
            _owned_int(process["pid"], 2, (1 << 31) - 1)
            birth = (process["pid"], process["start_ticks"])
            require(birth not in direct_births and process["pid"] != request["parent_process"]["pid"]
                    and process["start_ticks"] >= request["parent_process"]["start_ticks"]
                    and process["ppid"] == request["parent_process"]["pid"]
                    and process["uid"] == request["parent_process"]["uid"]
                    and process["process_group"] == process["session"] == process["pid"],
                    "adopted custody original Popen birth, parent, owner or session differs")
            direct_births.add(birth)
        else:
            require(result["process"] is None, "unstarted role supplied an original Popen birth")
        roles[role] = result
    _owned_check_adopted(value, request, request_pin, roles, cleanup, terminal["finished_monotonic_ns"])
    return value


def _owned_cleanup(parent, running, *, cancel, adopted=None):
    import signal
    started = time.monotonic_ns()
    deadline = started + OWNED_CLEANUP_SECONDS * 1_000_000_000
    events, reaped, errors, blocked, sent, recorded = [], [], [], {}, set(), set()
    echild = False
    while time.monotonic_ns() < deadline:
        try:
            # Each Popen, not waitpid(-1), owns its direct child's actual status.
            for state in running:
                try:
                    _owned_wait_one(state)
                except Exception as exc:
                    reason = "direct-wait:" + state["role"] + ":" + type(exc).__name__
                    if reason not in errors:
                        errors.append(reason)
            if adopted is not None:
                try:
                    _owned_reap_adopted(parent, running, adopted, phase="cleanup", deadline=deadline)
                except Exception as exc:
                    reason = "adopted-wait:" + type(exc).__name__
                    if reason not in errors:
                        errors.append(reason)
            descendants = _owned_children(parent)
            pending = {state["popen"].pid for state in running if state.get("direct_wait_done") is not True}
            for key, process in descendants.items():
                if process.get("opaque") is True or process.get("uid") != parent["uid"]:
                    blocked[str(key)] = process
                    continue
                signum = signal.SIGTERM if time.monotonic_ns() - started < 1_000_000_000 else signal.SIGKILL
                binding = (process["pid"], process["start_ticks"], int(signum))
                if binding in sent:
                    continue
                try:
                    result = _owned_signal(process, signum, parent)
                    event_key = (*binding, result)
                    if event_key not in recorded:
                        events.append({"process": process, "signal": int(signum), "result": result})
                        recorded.add(event_key)
                    if result != "rescan":
                        sent.add(binding)
                except Exception as exc:
                    # A changed uid/birth or inaccessible branch must not skip
                    # cleanup of the other still-proven same-uid descendants.
                    reason = "signal:" + type(exc).__name__
                    if reason not in errors:
                        errors.append(reason)
                    blocked[str(key)] = {"opaque": True, "observed_process": process, "reason": reason}
            if not pending:
                while True:
                    try:
                        pid, status = os.waitpid(-1, os.WNOHANG)
                    except ChildProcessError:
                        echild = True
                        break
                    if pid == 0:
                        break
                    reaped.append({"pid": pid, "wait_status": status,
                                   "returncode": os.waitstatus_to_exitcode(status)})
            if echild and not _owned_children(parent):
                break
        except Exception as exc:
            reason = "observe:" + type(exc).__name__
            if reason not in errors:
                errors.append(reason)
            break
        time.sleep(0.02)
    pending = [state["popen"].pid for state in running if state.get("direct_wait_done") is not True]
    try:
        remaining = list(_owned_children(parent).values())
    except Exception as exc:
        reason = "final-observe:" + type(exc).__name__
        errors.append(reason)
        remaining = [{"opaque": True, "observed_parent": parent, "reason": reason}]
    finished = time.monotonic_ns()
    return {"schema": OWNED_SCHEMA + "-cleanup.v1",
        "complete": echild and not pending and not remaining and not errors and not blocked and finished <= deadline,
        "echild_observed": echild, "direct_statuses_all_waited": not pending,
        "pending_direct_pids": pending, "remaining": remaining, "events": events,
        "blocked_observations": list(blocked.values()), "adopted_reaps": reaped, "errors": errors,
        "cancel_requested": cancel, "started_monotonic_ns": started, "finished_monotonic_ns": finished,
        "cleanup_bound_seconds": OWNED_CLEANUP_SECONDS, "bound_exceeded": finished > deadline}


def _owned_layout(root, *, create=False):
    root = Path(root).absolute()
    require(root.name == "owned-overlap" and root.parent.name == "hia-current-module-core",
            "fixed task-local overlap root required")
    canonical, fd = canonical_directory(root.parent)
    os.close(fd)
    if create and not root.exists():
        _owned_mkdir(root)
    require(root.resolve(strict=True) == root, "canonical overlap root required")
    _, fd = canonical_directory(root)
    os.close(fd)
    if create and not (root / "pair").exists():
        _owned_mkdir(root / "pair")
    require(set(p.name for p in root.iterdir()) <= {"pair", ".lock"}, "unknown overlap root member")
    _, fd = canonical_directory(root / "pair")
    os.close(fd)
    require(set(p.name for p in (root / "pair").iterdir()) <= set(OWNED_PAIRS), "unknown owned pair")
    return root


def _owned_lock(root, *, exclusive):
    import fcntl
    flags = os.O_CLOEXEC | os.O_NOFOLLOW | (os.O_RDWR | os.O_CREAT if exclusive else os.O_RDONLY)
    fd = os.open(root / ".lock", flags, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                and not info.st_mode & 0o7022, "task-private overlap lock required")
        fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        require(identity(os.fstat(fd)) == identity((root / ".lock").lstat()), "overlap lock was replaced")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _owned_ci_module():
    # Fixed source sibling; never import artifact-supplied code. This module is
    # a data-only selector. In particular select_objects does not write GITHUB_OUTPUT.
    from importlib.util import module_from_spec, spec_from_file_location
    source = Path(__file__).with_name("hia_current_module_core_ci.py")
    raw, pin = _owned_file(source, 1 << 20)
    spec = spec_from_file_location("owned_overlap_original_selector", source)
    module = module_from_spec(spec)
    exec(compile(raw, str(source), "exec"), module.__dict__)
    return module, pin


def _owned_product(request):
    plan = request["plan"]
    kind, family = plan["kind"], plan["family"]
    raw, pin = _owned_file(Path(plan["output"]) / "report.json", 64 << 20)
    report = document(raw)
    if family == "worker":
        require(type(report.get("scope", {}).get("generated_object_invocations")) is int
                and report["scope"]["generated_object_invocations"] == 0,
                "Worker execution count must be the exact original integer zero")
        module, selector = _owned_ci_module()
        result = module.select_objects(kind, plan["manifest"], plan["output"])
        require(result["worker_report"]["sha256"] == pin["sha256"], "Worker selector read another report")
        return {"report": pin, "original_selector": selector, "object_selection": result}
    require(report.get("schema") == "hepta.runtime.current-v9-module-mcp.v1"
            and report.get("status") == "PASS" and type(report.get("checks")) is dict
            and report["checks"] and all(value is True for value in report["checks"].values())
            and report.get("cleanup_errors") == [], "original MCP scene did not pass all controls")
    scope = report.get("scope", {})
    require(scope.get("selected_profile") == PROFILES[kind] and scope.get("object_only") is True
            and type(scope.get("generated_object_invocations")) is int
            and scope["generated_object_invocations"] == 0 and scope.get("production_deployed") is False,
            "original object-only MCP scope changed")
    require(all(report.get("sources", {}).get(name, {}).get("commit") == request["source_commits"][name]
                for name in ("runtime", "hepta")), "original MCP report has another source pair")
    controller, controller_pin = _owned_record(Path(plan["output"]).parent / (kind + "-mcp-controller.json"))
    require(controller.get("schema") == SCHEMA and controller.get("phase") == "prepared_for_same_pid_exec"
            and _owned_equal(controller.get("command"), plan["observer_command"])
            and controller.get("command_sha256") == sha(wire(plan["observer_command"]))
            and _owned_equal(controller.get("source_commits"), request["source_commits"])
            and controller.get("output") == plan["output"], "MCP original same-PID controller differs")
    require(controller.get("observer_sha256") == plan["inputs"][-1]["sha256"],
            "same-PID observer source changed")
    return {"report": pin, "original_controller": controller_pin,
            "controller_process": controller["process"], "controller_boot": controller["boot_id"]}


def _owned_previous(root, pair, sources, steps):
    required = list(OWNED_PAIRS)[:list(OWNED_PAIRS).index(pair)]
    result = {}
    for previous in required:
        require(steps.get(OWNED_LAUNCHERS[previous], {}).get("outcome") == "success"
                and steps.get(OWNED_LAUNCHERS[previous], {}).get("outputs", {}).get("safe_to_start_next_pair") == "true",
                "previous real launcher did not durably publish a safe terminal")
        directory = root / "pair" / previous
        value, pin = _owned_record(directory / "terminal.json")
        request, request_pin = _owned_record(directory / "request.json")
        require(value.get("schema") == OWNED_SCHEMA + "-pair-terminal.v2" and value.get("pair") == previous
                and value.get("request_sha256") == request_pin["sha256"]
                and _owned_equal(request.get("source_commits"), sources)
                and value.get("safe_to_start_next_pair") is True
                and value.get("cancel_signal") is None
                and _owned_dead(request["parent_process"], request["boot_id"]),
                "previous pair is missing, cancelled, unsafe or still running")
        cleanup = document(_owned_check_pin(value["cleanup"], directory / "cleanup.json"))
        _owned_clean(cleanup)
        _owned_read_adopted(directory, request, request_pin, value, cleanup)
        result[previous] = pin
    return result


def _owned_clean(value):
    _owned_fields(value, ("schema", "complete", "echild_observed", "direct_statuses_all_waited",
        "pending_direct_pids", "remaining", "events", "blocked_observations", "adopted_reaps", "errors", "cancel_requested",
        "started_monotonic_ns", "finished_monotonic_ns", "cleanup_bound_seconds", "bound_exceeded"), "owned cleanup")
    require(type(value["events"]) is list and type(value["adopted_reaps"]) is list
            and type(value["blocked_observations"]) is list,
            "actual cleanup events and wait statuses required")
    for event in value["events"]:
        _owned_fields(event, ("process", "signal", "result"), "owned signal event")
        _owned_int(event["signal"], 1, 64)
        _owned_fields(event["process"], ("pid", "start_ticks", "uid", "ppid", "process_group", "session"), "signalled birth")
        for key, number in event["process"].items():
            _owned_int(number, 0 if key == "uid" else 1)
        require(event["result"] in {"pidfd_sent", "already_exited", "rescan"}, "unknown cleanup signal result")
    for blocked in value["blocked_observations"]:
        require(type(blocked) is dict, "blocked descendant observation must be an object")
        if blocked.get("opaque") is True:
            require(type(blocked.get("reason")) is str and blocked["reason"], "opaque observation needs its actual reason")
            require(set(blocked) in ({"opaque", "observed_parent", "reason"},
                    {"pid", "opaque", "observed_parent", "reason"}, {"opaque", "observed_process", "reason"}),
                    "unknown opaque descendant shape")
            if "pid" in blocked:
                _owned_int(blocked["pid"], 2, (1 << 31) - 1)
            observed = blocked.get("observed_parent", blocked.get("observed_process"))
        else:
            observed = blocked
        _owned_fields(observed, ("pid", "start_ticks", "uid", "ppid", "process_group", "session"), "blocked birth observation")
        for key, number in observed.items():
            _owned_int(number, 0 if key == "uid" else 1)
    for event in value["adopted_reaps"]:
        _owned_fields(event, ("pid", "wait_status", "returncode"), "actual adopted wait")
        _owned_int(event["pid"], 2, (1 << 31) - 1)
        _owned_int(event["wait_status"], 0, (1 << 31) - 1)
        _owned_int(event["returncode"], -(1 << 31), (1 << 31) - 1)
        require(os.waitstatus_to_exitcode(event["wait_status"]) == event["returncode"], "adopted wait status differs")
    require(value.get("schema") == OWNED_SCHEMA + "-cleanup.v1" and value.get("complete") is True
            and value.get("echild_observed") is True and value.get("direct_statuses_all_waited") is True
            and value.get("pending_direct_pids") == [] and value.get("remaining") == [] and value.get("errors") == []
            and value.get("blocked_observations") == []
            and value.get("cancel_requested") is False and value.get("bound_exceeded") is False
            and type(value.get("cleanup_bound_seconds")) is int
            and value["cleanup_bound_seconds"] == OWNED_CLEANUP_SECONDS,
            "owned descendants are not completely reaped within the original cleanup bound")
    _owned_int(value["started_monotonic_ns"], 1)
    _owned_int(value["finished_monotonic_ns"], value["started_monotonic_ns"])
    require(value["finished_monotonic_ns"] - value["started_monotonic_ns"] <= 3_000_000_000,
            "owned cleanup exceeded three seconds")


def owned_pair_run(pair, root, hepta, runtime_source, runtime_sha, hepta_sha, python_preparation):
    import signal
    require(pair in OWNED_PAIRS and sys.platform == "linux" and os.geteuid() != 0
            and sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "explicit isolated nonroot Linux pair owner required")
    require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "owned overlap is restricted to the original GitHub-hosted gate")
    require(Path(sys.argv[0]).resolve() == Path(__file__).resolve() and len(sys.argv) > 1
            and sys.argv[1] == "pair-run", "foreground owned scope requires its explicit CLI")
    require(not (signal.pthread_sigmask(signal.SIG_BLOCK, set()) & {signal.SIGTERM, signal.SIGINT, signal.SIGHUP}),
            "foreground owner cannot inherit blocked cancellation signals")
    require(signal.getsignal(signal.SIGCHLD) is signal.SIG_DFL,
            "foreground owner requires default SIGCHLD without an inherited reaper")
    sources = {"runtime": _owned_hex(runtime_sha, 40), "hepta": _owned_hex(hepta_sha, 40)}
    root = _owned_layout(root, create=True)
    runtime_source, hepta = Path(runtime_source).resolve(strict=True), Path(hepta).resolve(strict=True)
    require(Path(__file__).resolve() == runtime_source / "scripts/hia_module_mcp_capture.py"
            and hepta == runtime_source / "hia-source" and Path.cwd().resolve() == hepta
            and os.environ.get("GITHUB_WORKSPACE") == str(runtime_source)
            and os.environ.get("GITHUB_SHA") == runtime_sha, "fixed checked-out original source paths required")
    runtime = runtime_source / "target/debug/hepta-runtime"
    preparation = Path(python_preparation).absolute()
    require(preparation == root.parent.parent / "hia-four-profile-private-python/preparation.json",
            "original explicit private-prefix preparation path required")
    selected = private_python_selection(preparation)
    config_raw, config_pin = _owned_file(runtime_source / "config/hia-source-pair.json", 1 << 20)
    require(document(config_raw).get("hepta_source_sha") == hepta_sha, "active source-pair selection differs")
    steps = _owned_steps(os.environ[OWNED_CONTROL_ENV])
    env_base = dict(os.environ)
    owner_raw, owner_pin = _owned_file(Path(__file__).resolve(), 1 << 20)
    parent, boot = _owned_proc(os.getpid()), boot_id()
    require(not _owned_children(parent), "foreground pair owner must start with no children")
    run_id, attempt = os.environ.get("GITHUB_RUN_ID"), os.environ.get("GITHUB_RUN_ATTEMPT")
    require(type(run_id) is str and run_id.isdigit() and type(attempt) is str and attempt.isdigit(),
            "actual GitHub run identity required")
    lock = _owned_lock(root, exclusive=True)
    directory = root / "pair" / pair
    running, role_rows, saved_handlers, cancel = [], {}, {}, {"signal": None, "observed_monotonic_ns": None}
    closing_mask = None
    subreaper, parent_error, request_pin, adopted = False, None, None, None
    def on_cancel(signum, frame):
        if cancel["signal"] is None:
            cancel["signal"] = int(signum)
            cancel["observed_monotonic_ns"] = time.monotonic_ns()
    try:
        previous = _owned_previous(root, pair, sources, steps)
        _owned_mkdir(directory)
        for role in OWNED_PAIRS[pair]:
            _owned_mkdir(directory / role)
        _owned_subreaper(True)
        subreaper = True
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            saved_handlers[signum] = signal.signal(signum, on_cancel)
        request = {"schema": OWNED_SCHEMA + "-pair-request.v1", "pair": pair,
            "launcher_step": OWNED_LAUNCHERS[pair], "source_commits": sources, "root": str(root),
            "hepta": str(hepta), "runtime_source": str(runtime_source), "runtime": str(runtime),
            "python_preparation": str(preparation), "private_python": selected,
            "owner_source": owner_pin, "source_pair": config_pin,
            "parent_process": parent, "boot_id": boot, "created_monotonic_ns": time.monotonic_ns(),
            "github_run": {"id": run_id, "attempt": attempt}, "previous_pairs": previous,
            "role_order": list(OWNED_PAIRS[pair]),
            "eligibility": {role: _owned_eligibility(role, steps) for role in OWNED_PAIRS[pair]},
            "selected_steps": _owned_selected_steps(pair, steps),
            "scene_deadline_added": False, "job_timeout_minutes": 60,
            "budget_scope": "original per-tool limits unchanged; no 45-second scene deadline",
            "environment_scope": "actual role mapping digest; no full environment values retained"}
        request_pin = _owned_create(directory / "request.json", request)
        adopted = {"schema": OWNED_SCHEMA + "-adopted-reaps.v1", "pair": pair,
            "pair_request_sha256": request_pin["sha256"], "source_commits": sources,
            "parent_process": parent, "boot_id": boot, "records": [], "errors": [],
            "observation_bound": OWNED_MAX_CHILDREN, "file_byte_bound": 64 << 20,
            "started_monotonic_ns": request["created_monotonic_ns"], "finished_monotonic_ns": None}
        # Prepare and durably retain BOTH requests before the first Popen.
        for role in OWNED_PAIRS[pair]:
            row = {"schema": OWNED_SCHEMA + "-role-request.v1", "pair": pair, "role": role,
                "pair_request_sha256": request_pin["sha256"], "source_commits": sources,
                "eligibility": request["eligibility"][role], "plan": None, "preparation_error": None}
            env = None
            if row["eligibility"]["eligible"]:
                try:
                    row["plan"], env = _owned_plan(role, root.parent, hepta, runtime, runtime_source,
                        sources, preparation, steps, env_base)
                except Exception as exc:
                    row["preparation_error"] = type(exc).__name__
            state = {"pair": pair, "role": role, "directory": directory / role,
                     "request": row, "environment": env, "wait": None, "spawn_error": None}
            state["request_pin"] = _owned_create(state["directory"] / "request.json", row)
            role_rows[role] = state
        for role in OWNED_PAIRS[pair]:
            state = role_rows[role]
            if cancel["signal"] is not None:
                break
            plan = state["request"]["plan"]
            if plan is None:
                continue
            # Re-read all prepared inputs before each launch. Neither request
            # can be substituted between admission and actual Popen.
            _owned_check_pin(request_pin)
            _owned_check_pin(state["request_pin"])
            for pin in plan["inputs"]:
                _owned_check_pin(pin)
            if cancel["signal"] is not None:
                break
            require(sha(wire(state["environment"])) == plan["environment"]["sha256"],
                    "actual launch environment changed after request retention")
            log = (state["directory"] / "launch.log" if plan["family"] == "mcp"
                   else Path(plan["original_log"]))
            log_fd, state["log_birth"] = _owned_log(log)
            state["launch_log"] = log
            try:
                if cancel["signal"] is not None:
                    break
                state["spawn_started_ns"] = time.monotonic_ns()
                state["popen"] = _owned_launch(plan["command"], plan["cwd"], state["environment"], log_fd)
                # Register immediately; any subsequent observation failure must
                # still cancel/reap this direct child rather than losing it.
                running.append(state)
                state["pidfd"] = os.pidfd_open(state["popen"].pid)
                state["process"] = _owned_proc(state["popen"].pid)
                require(state["process"]["ppid"] == parent["pid"]
                        and state["process"]["process_group"] == state["process"]["pid"]
                        and state["process"]["session"] == state["process"]["pid"],
                        "child was not born in its own owned session")
                state["spawn_pin"] = _owned_create(state["directory"] / "spawn.json", {
                    "schema": OWNED_SCHEMA + "-spawn.v1", "pair": pair, "role": role,
                    "request_sha256": state["request_pin"]["sha256"], "process": state["process"],
                    "boot_id": boot, "pidfd_bound": True, "spawn_started_monotonic_ns": state["spawn_started_ns"],
                    "spawn_observed_monotonic_ns": time.monotonic_ns()})
            except Exception as exc:
                state["spawn_error"] = type(exc).__name__
                if "popen" in state:
                    parent_error = "spawn_observation_failed"
                    cancel["signal"] = int(signal.SIGTERM)
            finally:
                os.close(log_fd)
                # Do not retain this environment in any durable record.
                state["environment"] = None
        while any(state.get("wait") is None for state in running) and cancel["signal"] is None:
            for state in running:
                _owned_wait_one(state)
            _owned_reap_adopted(parent, running, adopted, phase="running", cancel=cancel)
            time.sleep(0.02)
    except BaseException as exc:
        parent_error = type(exc).__name__
        if running and cancel["signal"] is None:
            cancel["signal"] = int(signal.SIGTERM)
    finally:
        try:
            # Normal completion also requires ECHILD; cancellation cannot skip
            # direct wait statuses or leave adopted descendants unaccounted.
            cleanup = _owned_cleanup(parent, running, cancel=cancel["signal"] is not None, adopted=adopted)
            if request_pin is not None:
                cleanup_pin = _owned_create(directory / "cleanup.json", cleanup)
                terminals, terminal_values = {}, {}
                for role in OWNED_PAIRS[pair]:
                    state = role_rows.get(role)
                    if state is None:
                        continue
                    plan = state["request"]["plan"]
                    inputs_unchanged, error = True, None
                    try:
                        _owned_check_pin(state["request_pin"])
                        for pin in ([] if plan is None else plan["inputs"]):
                            _owned_check_pin(pin)
                    except Exception as exc:
                        inputs_unchanged, error = False, type(exc).__name__
                    log_pin = None
                    if state.get("launch_log") is not None:
                        try:
                            _, log_pin = _owned_file(state["launch_log"], MAX_FILE_BYTES, retain=False)
                            require(all(log_pin["identity"][key] == state["log_birth"][key]
                                        for key in ("dev", "ino", "uid", "gid", "mode")),
                                    "actual output log inode was replaced")
                        except Exception as exc:
                            inputs_unchanged, error = False, type(exc).__name__
                    finished_originals, originals_errors = {}, {}
                    if plan is not None and "popen" in state:
                        for name, path in _owned_original_paths(plan).items():
                            try:
                                _, finished_originals[name] = _owned_file(path, MAX_FILE_BYTES, retain=False)
                            except Exception as exc:
                                originals_errors[name] = type(exc).__name__
                    wait = state.get("wait")
                    value = {"schema": OWNED_SCHEMA + "-role-terminal.v1", "pair": pair, "role": role,
                        "request": state["request_pin"], "eligible": state["request"]["eligibility"]["eligible"],
                        "started": "popen" in state, "spawn": state.get("spawn_pin"),
                        "process": state.get("process"), "wait": state.get("wait_pin"),
                        "returncode": None if wait is None else wait["returncode"],
                        "cancel_signal": cancel["signal"], "spawn_error": state["spawn_error"],
                        "launch_log": log_pin, "inputs_unchanged": inputs_unchanged,
                        "readback_error": error, "cleanup": cleanup_pin, "finished_originals": finished_originals,
                        "originals_errors": originals_errors,
                        "finished_monotonic_ns": time.monotonic_ns()}
                    terminals[role] = _owned_create(state["directory"] / "terminal.json", value)
                    terminal_values[role] = value
                try:
                    _owned_check_pin(request_pin)
                    _owned_check_pin(owner_pin)
                    _owned_check_pin(config_pin)
                except Exception as exc:
                    parent_error = type(exc).__name__
                require(type(adopted) is dict, "original adopted ledger was not initialized")
                adopted["finished_monotonic_ns"] = time.monotonic_ns()
                adopted_error = None
                try:
                    _owned_check_adopted(adopted, request, request_pin, terminal_values,
                                         cleanup, adopted["finished_monotonic_ns"])
                except Exception as exc:
                    adopted_error = type(exc).__name__
                require(len(wire(adopted)) <= 64 << 20, "original adopted ledger exceeds its owner-record bound")
                adopted_pin = _owned_create(directory / "adopted-reaps.json", adopted)
                closing_mask = _owned_begin_closing(cancel)
                valid = (adopted_error is None and parent_error is None and cancel["signal"] is None and cleanup["complete"] is True
                         and cleanup["bound_exceeded"] is False and len(terminals) == 2
                         and all(v["inputs_unchanged"] is True for v in terminal_values.values()))
                selected_rows = [s for s in role_rows.values() if s["request"]["eligibility"]["eligible"]]
                launched_ok = all(s.get("wait") is not None and type(s["wait"]["returncode"]) is int
                                  and s["wait"]["returncode"] == 0 and s["spawn_error"] is None
                                  for s in selected_rows)
                all_eligible = len(selected_rows) == 2
                # A failed prerequisite does not suppress the independent
                # sibling. A clean ordinary nonzero exit is retained as HOLD;
                # cancellation/incomplete cleanup always closes the next-pair gate.
                safe_next = valid
                status = ("PASS" if all_eligible else "PARTIAL") if valid and launched_ok else "HOLD"
                # Launcher exit is ownership completion only. Business exits
                # are admitted by six separate real GHA stages and final joins.
                intended = 0 if valid else 1
                value = {"schema": OWNED_SCHEMA + "-pair-terminal.v2", "pair": pair,
                    "request_sha256": request_pin["sha256"], "roles": terminals, "cleanup": cleanup_pin,
                    "adopted": adopted_pin, "adopted_error": adopted_error,
                    "cancel_signal": cancel["signal"], "parent_error": parent_error, "status": status,
                    "safe_to_start_next_pair": safe_next, "exit_code_intended": intended,
                    "parent_exit_observed_here": False, "finished_monotonic_ns": time.monotonic_ns()}
                terminal_pin = _owned_create(directory / "terminal.json", value)
                pending = _owned_pending_cancel(cancel)
                if cancel["signal"] != value["cancel_signal"]:
                    _owned_create(directory / "late-cancellation.json", {
                        "schema": OWNED_SCHEMA + "-late-cancellation.v1", "pair": pair,
                        "terminal": terminal_pin, "signal": cancel["signal"], "pending_signals": pending,
                        "observed_monotonic_ns": cancel["observed_monotonic_ns"],
                        "qualification_granted": False})
                if cancel["signal"] is not None:
                    intended = 1
                _owned_publish_safe(value["safe_to_start_next_pair"] and cancel["signal"] is None, terminal_pin)
            else:
                intended = 1
        finally:
            if subreaper:
                # Only restore after all children have been reaped; otherwise
                # retain the explicit failed scope until this process exits.
                if 'cleanup' in locals() and cleanup["complete"]:
                    _owned_subreaper(False)
            for state in running:
                if "pidfd" in state:
                    os.close(state["pidfd"])
            os.close(lock)
            if saved_handlers:
                # This is a foreground CLI exit boundary, not a reusable
                # controller that resumes other work. No child is launched
                # while these signals are blocked. Late pending signals use
                # default termination after unblocking, so no final check /
                # handler-restore race can turn cancellation into exit zero.
                if closing_mask is None:
                    closing_mask = _owned_begin_closing(cancel)
                if cancel["signal"] is not None:
                    intended = 1
                _owned_exit_signals(closing_mask)
    return intended


def _owned_validate_environment(value, role, plan, sources):
    _owned_fields(value, ("mode", "sha256", "names", "safe_values", "full_values_retained"), "role environment witness")
    _owned_hex(value["sha256"], 64)
    names = value["names"]
    require(type(names) is list and names == sorted(set(names)) and len(names) <= 4096
            and all(type(name) is str and name and "=" not in name and "\x00" not in name for name in names)
            and OWNED_CONTROL_ENV not in names and value["full_values_retained"] is False,
            "environment witness is not the original bounded non-plaintext mapping")
    safe = value["safe_values"]
    require(type(safe) is dict and set(safe) == OWNED_SAFE_ENV & set(names)
            and all(type(v) is str for v in safe.values()), "environment witness safe projection differs")
    if role in {"generation_worker", "generation_core_worker"}:
        require(value["mode"] == "original-env-i-five-keys"
                and names == sorted(("PATH", "LANG", "LC_ALL", "TZ", "PYTHONDONTWRITEBYTECODE"))
                and _owned_equal(safe, {"LANG": "C", "LC_ALL": "C", "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"}),
                "generational Worker inherited variables forbidden by its original env-i")
    else:
        kind, family = role.rsplit("_", 1)
        require(value["mode"] == "original-inherited-role-environment"
                and safe.get(OWNED_MANIFESTS[kind][3]) == plan["pins"]["manifest_sha256"],
                "inherited original role manifest environment differs")
        if family == "mcp":
            expected = {"RUNTIME_SOURCE_SHA": sources["runtime"], "HEPTA_SOURCE_SHA": sources["hepta"],
                "WORD_SHA256": plan["pins"]["word_sha256"], "WORD_BYTES": str(plan["pins"]["word_bytes"]),
                "COMPLETE_SHA256": plan["pins"]["complete_sha256"], "COMPLETE_BYTES": str(plan["pins"]["complete_bytes"])}
            require(all(safe.get(k) == v for k, v in expected.items()), "MCP original environment pins differ")


def _owned_load_pair(root, pair, runtime_sha, hepta_sha):
    directory = root / "pair" / pair
    require(directory.resolve(strict=True) == directory, "owned pair path was redirected")
    require(set(p.name for p in directory.iterdir()) == {"request.json", "terminal.json", "cleanup.json",
            "adopted-reaps.json", *OWNED_PAIRS[pair]},
            "owned pair directory contains an unbound record")
    request, request_pin = _owned_record(directory / "request.json")
    terminal, terminal_pin = _owned_record(directory / "terminal.json")
    _owned_fields(request, ("schema", "pair", "launcher_step", "source_commits", "root", "hepta",
        "runtime_source", "runtime", "python_preparation", "private_python", "owner_source", "source_pair",
        "parent_process", "boot_id", "created_monotonic_ns", "github_run", "previous_pairs", "role_order",
        "eligibility", "selected_steps", "scene_deadline_added", "job_timeout_minutes", "budget_scope", "environment_scope"),
        "owned pair request")
    _owned_fields(terminal, ("schema", "pair", "request_sha256", "roles", "cleanup", "adopted", "adopted_error", "cancel_signal",
        "parent_error", "status", "safe_to_start_next_pair", "exit_code_intended", "parent_exit_observed_here",
        "finished_monotonic_ns"), "owned pair terminal")
    require(request["schema"] == OWNED_SCHEMA + "-pair-request.v1" and request["pair"] == pair
            and request["launcher_step"] == OWNED_LAUNCHERS[pair] and request["root"] == str(root)
            and _owned_equal(request["source_commits"], {"runtime": runtime_sha, "hepta": hepta_sha})
            and request["role_order"] == list(OWNED_PAIRS[pair]) and set(request["eligibility"]) == set(OWNED_PAIRS[pair])
            and request["scene_deadline_added"] is False and type(request["job_timeout_minutes"]) is int
            and request["job_timeout_minutes"] == 60, "owned request source, role or budget binding differs")
    require(terminal["schema"] == OWNED_SCHEMA + "-pair-terminal.v2" and terminal["pair"] == pair
            and terminal["request_sha256"] == request_pin["sha256"]
            and set(terminal["roles"]) == set(OWNED_PAIRS[pair]) and terminal["cancel_signal"] is None
            and terminal["parent_error"] is None and terminal["safe_to_start_next_pair"] is True
            and terminal["parent_exit_observed_here"] is False
            and type(terminal["exit_code_intended"]) is int,
            "owned pair did not finish its foreground ownership protocol")
    _owned_int(request["created_monotonic_ns"], 1)
    _owned_int(terminal["finished_monotonic_ns"], request["created_monotonic_ns"])
    require(_owned_dead(request["parent_process"], request["boot_id"]), "foreground pair parent is still alive")
    _owned_check_pin(request["owner_source"], Path(__file__).resolve())
    _owned_check_pin(request["source_pair"], Path(request["runtime_source"]) / "config/hia-source-pair.json")
    require(document(_owned_check_pin(request["source_pair"]))["hepta_source_sha"] == hepta_sha,
            "active checked-out pair no longer matches the owner")
    runtime_root = Path(__file__).resolve().parents[1]
    require(request["runtime_source"] == str(runtime_root) and request["runtime"] == str(runtime_root / "target/debug/hepta-runtime")
            and request["hepta"] == str(runtime_root / "hia-source")
            and request["python_preparation"] == str(root.parent.parent / "hia-four-profile-private-python/preparation.json")
            and _owned_equal(request["selected_steps"], _owned_selected_steps(pair, request["selected_steps"])),
            "original source paths or saved selector projection differ")
    private, rows, _, _ = preparation_inputs(request["python_preparation"])
    selected = request["private_python"]
    require(selected.get("profile") == PYTHON_PROFILE and selected.get("controller_actual_executable_verified") is True
            and selected.get("qualification_granted") is False
            and all(_owned_equal(selected.get(k), v) for k, v in private.items()),
            "owned parent private-prefix input binding differs")
    prefix_alias(Path(private["prefix"]), selected["invoked_executable"], Path(private["selected_executable"]), rows)
    cleanup = document(_owned_check_pin(terminal["cleanup"], directory / "cleanup.json"))
    _owned_clean(cleanup)
    _owned_read_adopted(directory, request, request_pin, terminal, cleanup)
    return request, request_pin, terminal, terminal_pin


def _owned_load_role(root, pair, role, request, request_pin, terminal, terminal_pin):
    directory = root / "pair" / pair / role
    allowed = {"request.json", "spawn.json", "kernel-terminal.json", "wait.json", "terminal.json", "admission.json"}
    if role.endswith("_mcp"):
        allowed.add("launch.log")
    require(set(p.name for p in directory.iterdir()) <= allowed, "unknown owned role record")
    value, pin = _owned_record(directory / "request.json")
    result = document(_owned_check_pin(terminal["roles"][role], directory / "terminal.json"))
    _owned_fields(value, ("schema", "pair", "role", "pair_request_sha256", "source_commits", "eligibility", "plan", "preparation_error"),
                  "owned role request")
    _owned_fields(result, ("schema", "pair", "role", "request", "eligible", "started", "spawn", "process", "wait",
        "returncode", "cancel_signal", "spawn_error", "launch_log", "inputs_unchanged", "readback_error", "cleanup",
        "finished_originals", "originals_errors", "finished_monotonic_ns"), "owned role terminal")
    require(value["schema"] == OWNED_SCHEMA + "-role-request.v1" and value["pair"] == pair and value["role"] == role
            and value["pair_request_sha256"] == request_pin["sha256"] and value["preparation_error"] is None
            and _owned_equal(value["source_commits"], request["source_commits"])
            and _owned_equal(value["eligibility"], request["eligibility"][role])
            and value["eligibility"].get("eligible") is True, "role was not actually eligible and prepared")
    require(result["schema"] == OWNED_SCHEMA + "-role-terminal.v1" and result["pair"] == pair and result["role"] == role
            and _owned_equal(result["request"], pin) and result["eligible"] is True and result["started"] is True
            and type(result["returncode"]) is int and result["returncode"] == 0
            and result["cancel_signal"] is None and result["spawn_error"] is None
            and result["inputs_unchanged"] is True and result["readback_error"] is None and result["originals_errors"] == {}
            and _owned_equal(result["cleanup"], terminal["cleanup"]),
            "role lacks a successful actual wait and complete original custody")
    plan = value["plan"]
    _owned_fields(plan, ("role", "kind", "family", "command", "command_sha256", "observer_command", "cwd", "output",
        "original_log", "environment", "manifest", "pins", "inputs"), "role invocation plan")
    # Rebuild the original argv from actual selectors and saved GHA pins. Only
    # the original Python alias is supplied, after exact inventory readmission.
    expected, _ = _owned_plan(role, root.parent, Path(request["hepta"]), Path(request["runtime"]),
        Path(request["runtime_source"]), request["source_commits"], Path(request["python_preparation"]),
        request["selected_steps"], {"PATH": "not-retained-in-plaintext"}, fresh=False,
        executable=request["private_python"]["invoked_executable"])
    require(_owned_equal({k: v for k, v in plan.items() if k != "environment"},
                         {k: v for k, v in expected.items() if k != "environment"}),
            "retained role differs from the exact closed original command")
    _owned_validate_environment(plan["environment"], role, plan, request["source_commits"])
    spawn = document(_owned_check_pin(result["spawn"], directory / "spawn.json"))
    wait = document(_owned_check_pin(result["wait"], directory / "wait.json"))
    _owned_fields(spawn, ("schema", "pair", "role", "request_sha256", "process", "boot_id", "pidfd_bound",
        "spawn_started_monotonic_ns", "spawn_observed_monotonic_ns"), "owned spawn")
    _owned_fields(wait, ("schema", "pair", "role", "process", "request_sha256", "returncode", "waited_monotonic_ns",
        "direct_status_observed_by_popen", "kernel_terminal", "kernel_returncode", "kernel_terminal_matches_popen"),
        "owned direct wait")
    kernel = document(_owned_check_pin(wait["kernel_terminal"], directory / "kernel-terminal.json"))
    _owned_fields(kernel, ("schema", "pair", "role", "process", "request_sha256", "terminal", "returncode",
        "observed_monotonic_ns", "does_not_reap"), "owned kernel terminal")
    expected_rc = _owned_kernel_returncode(kernel["terminal"], result["process"]["pid"])
    require(kernel["schema"] == OWNED_SCHEMA + "-kernel-terminal.v1" and kernel["pair"] == pair
            and kernel["role"] == role and kernel["request_sha256"] == pin["sha256"]
            and _owned_equal(kernel["process"], result["process"]) and kernel["does_not_reap"] is True
            and kernel["terminal"]["si_uid"] == result["process"]["uid"]
            and type(kernel["returncode"]) is int and kernel["returncode"] == expected_rc
            and type(wait["kernel_returncode"]) is int and wait["kernel_returncode"] == expected_rc
            and wait["kernel_terminal_matches_popen"] is True and wait["returncode"] == expected_rc,
            "direct wait lacks its original matching kernel terminal")
    require(spawn.get("schema") == OWNED_SCHEMA + "-spawn.v1" and wait.get("schema") == OWNED_SCHEMA + "-wait.v1"
            and all(row.get("pair") == pair and row.get("role") == role
                    and row.get("request_sha256") == pin["sha256"] and _owned_equal(row.get("process"), result["process"])
                    for row in (spawn, wait))
            and spawn.get("boot_id") == request["boot_id"] and spawn.get("pidfd_bound") is True
            and wait.get("direct_status_observed_by_popen") is True
            and type(wait.get("returncode")) is int and wait["returncode"] == result["returncode"],
            "actual spawn and Popen wait originals do not bind this role")
    process = result["process"]
    require(process["ppid"] == request["parent_process"]["pid"]
            and process["session"] == process["process_group"] == process["pid"]
            and _owned_dead(process, request["boot_id"]), "role process birth or exit is unbound")
    _owned_int(spawn["spawn_started_monotonic_ns"], request["created_monotonic_ns"])
    _owned_int(spawn["spawn_observed_monotonic_ns"], spawn["spawn_started_monotonic_ns"])
    _owned_int(kernel["observed_monotonic_ns"], spawn["spawn_started_monotonic_ns"])
    _owned_int(wait["waited_monotonic_ns"], kernel["observed_monotonic_ns"])
    _owned_int(result["finished_monotonic_ns"], wait["waited_monotonic_ns"])
    log = directory / "launch.log" if plan["family"] == "mcp" else Path(plan["original_log"])
    _owned_check_pin(result["launch_log"], log, retain=False)
    paths = _owned_original_paths(plan)
    require(type(result["finished_originals"]) is dict and set(result["finished_originals"]) == set(paths),
            "finished scene original inventory differs")
    for name, path in paths.items():
        _owned_check_pin(result["finished_originals"][name], path, retain=False)
    product = _owned_product(value)
    if plan["family"] == "mcp":
        require(_owned_equal(product["controller_process"], {k: process[k] for k in ("pid", "start_ticks", "uid")})
                and product["controller_boot"] == request["boot_id"],
                "same-PID MCP controller does not match the child actually waited")
    return {"role": role, "request": pin, "terminal": terminal["roles"][role],
            "pair_terminal": terminal_pin, "actual_returncode": wait["returncode"],
            "kernel_terminal": wait["kernel_terminal"], "direct_wait": result["wait"],
            "process": process, "product": product, "full_environment_values_retained": False}


def _owned_original_paths(plan):
    output = Path(plan["output"])
    if plan["family"] == "mcp":
        return {"report": output / "report.json", "controller": output.parent / (plan["kind"] + "-mcp-controller.json"),
                "original_log": Path(plan["original_log"])}
    return {name: output / filename for name, filename in (
        ("report", "report.json"), ("word_object", "candidate.o"), ("word_build", "build-receipt.json"),
        ("complete_object", "complete-compiler.o"), ("complete_build", "complete-compiler-build.json"))}


def owned_pair_admit(root, pair, role, runtime_sha, hepta_sha):
    require(pair in OWNED_PAIRS and role in OWNED_PAIRS[pair], "fixed original pair role required")
    root = _owned_layout(root)
    lock = _owned_lock(root, exclusive=False)
    record = {"schema": OWNED_SCHEMA + "-role-admission.v1", "pair": pair, "role": role,
        "source_commits": {"runtime": _owned_hex(runtime_sha, 40), "hepta": _owned_hex(hepta_sha, 40)},
        "status": "HOLD", "passed": False, "original_join": None, "error": None}
    try:
        try:
            request, request_pin, terminal, terminal_pin = _owned_load_pair(root, pair, runtime_sha, hepta_sha)
            record["original_join"] = _owned_load_role(root, pair, role, request, request_pin, terminal, terminal_pin)
            record["status"], record["passed"] = "PASS", True
        except Exception as exc:
            record["error"] = type(exc).__name__
        _owned_create(root / "pair" / pair / role / "admission.json", record)
    finally:
        os.close(lock)
    return 0 if record["passed"] is True else 1


def verify_owned_overlap(root, runtime_sha, hepta_sha, steps):
    """Read-only full inventory join; never infer success from a composite step.

    A partial eligible-branch execution is retained but cannot satisfy this
    three-pair/six-role final gate. The ordinary MCP/private-capture and Worker
    selectors remain independently required by their existing consumers.
    """
    runtime_sha, hepta_sha = _owned_hex(runtime_sha, 40), _owned_hex(hepta_sha, 40)
    require(type(steps) is dict, "actual GitHub stage outcomes required")
    root = _owned_layout(root)
    require(set(p.name for p in (root / "pair").iterdir()) == set(OWNED_PAIRS), "full closed three-pair inventory required")
    lock = _owned_lock(root, exclusive=False)
    pairs_result, pins, same_run = {}, [], None
    try:
        for pair, roles in OWNED_PAIRS.items():
            request, request_pin, terminal, terminal_pin = _owned_load_pair(root, pair, runtime_sha, hepta_sha)
            require(terminal["status"] == "PASS" and terminal["exit_code_intended"] == 0
                    and steps.get(OWNED_LAUNCHERS[pair], {}).get("outcome") == "success"
                    and steps.get(OWNED_LAUNCHERS[pair], {}).get("outputs", {}).get("safe_to_start_next_pair") == "true",
                    "actual launcher failed, cancelled, skipped or is not observed")
            previous = list(OWNED_PAIRS)[:list(OWNED_PAIRS).index(pair)]
            require(set(request["previous_pairs"]) == set(previous), "owned predecessor set differs")
            for name in previous:
                _owned_check_pin(request["previous_pairs"][name], root / "pair" / name / "terminal.json")
            run = request["github_run"]
            _owned_fields(run, ("id", "attempt"), "original GitHub run identity")
            require(all(type(run[k]) is str and run[k].isdigit() for k in run), "invalid original GitHub run identity")
            if same_run is None:
                same_run = run
            require(_owned_equal(same_run, run), "owned pairs mix workflow attempts")
            for name in previous:
                previous_value, _ = _owned_record(root / "pair" / name / "terminal.json")
                require(type(previous_value["finished_monotonic_ns"]) is int
                        and previous_value["finished_monotonic_ns"] <= request["created_monotonic_ns"],
                        "owned MCP pair intervals overlap")
            for key, env_name in (("id", "GITHUB_RUN_ID"), ("attempt", "GITHUB_RUN_ATTEMPT")):
                if env_name in os.environ:
                    require(run[key] == os.environ[env_name], "owned originals belong to another workflow attempt")
            for step_name, saved in request["selected_steps"].items():
                for key, value in saved["outputs"].items():
                    require(_owned_equal(steps.get(step_name, {}).get("outputs", {}).get(key), value),
                            "actual GHA selector output differs from the launch request")
            role_results = {}
            for role in roles:
                require(steps.get(role, {}).get("outcome") == "success"
                        and _owned_equal(request["eligibility"][role], _owned_eligibility(role, steps)),
                        "actual original role admission or prerequisite differs")
                original = _owned_load_role(root, pair, role, request, request_pin, terminal, terminal_pin)
                expected_names = {"request.json", "spawn.json", "kernel-terminal.json", "wait.json", "terminal.json", "admission.json"}
                if role.endswith("_mcp"):
                    expected_names.add("launch.log")
                require(set(p.name for p in (root / "pair" / pair / role).iterdir()) == expected_names,
                        "full owned role original inventory differs")
                admission, admission_pin = _owned_record(root / "pair" / pair / role / "admission.json")
                _owned_fields(admission, ("schema", "pair", "role", "source_commits", "status", "passed", "original_join", "error"),
                              "role admission")
                require(admission["schema"] == OWNED_SCHEMA + "-role-admission.v1" and admission["pair"] == pair
                        and admission["role"] == role and admission["status"] == "PASS" and admission["passed"] is True
                        and admission["error"] is None and _owned_equal(admission["source_commits"], request["source_commits"])
                        and _owned_equal(admission["original_join"], original),
                        "role admission does not match fresh original terminal and product reads")
                role_results[role] = {"status": "PASS", "actual_returncode": 0,
                                      "admission": admission_pin, "original_join": original}
                pins.extend((admission_pin, original["request"], original["terminal"]))
            pins.extend((request_pin, terminal_pin))
            pairs_result[pair] = {"launcher_step": OWNED_LAUNCHERS[pair], "status": "PASS", "roles": role_results}
    finally:
        os.close(lock)
    return {"schema": OWNED_SCHEMA + "-join.v1", "status": "PASS", "passed": True,
        "runtime_source": runtime_sha, "hepta_source": hepta_sha, "pairs": pairs_result, "record_pins": pins,
        "scope": {"original_product_checks_still_required": True, "full_environment_values_retained": False,
                  "job_timeout_minutes": 60, "new_scene_timeout": False, "historical_qualification_inherited": False}}


def _owned_log(path):
    path = Path(path)
    parent, directory = canonical_directory(path.parent)
    descriptor = None
    try:
        descriptor = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=directory)
        birth = identity(os.fstat(descriptor))
        require(identity(os.stat(path.name, dir_fd=directory, follow_symlinks=False)) == birth
                and identity(os.fstat(directory)) == identity(parent.lstat()),
                "log destination was replaced at creation")
        return descriptor, birth
    except BaseException:
        if descriptor is not None:
            os.close(descriptor)
        raise
    finally:
        os.close(directory)


def _owned_publish_safe(safe, terminal_pin):
    # Only this foreground parent publishes one fixed non-business boolean.
    # No child output is parsed. A publication failure exits nonzero; downstream
    # also requires the real launcher outcome, so a residual true cannot admit.
    require(type(safe) is bool, "strict next-pair safety boolean required")
    _owned_check_pin(terminal_pin)
    path = Path(os.environ["GITHUB_OUTPUT"])
    require(path.is_absolute() and path.resolve(strict=True) == path, "original GHA output file required")
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1,
                "task-owned GHA output file required")
        raw = b"safe_to_start_next_pair=" + (b"true" if safe else b"false") + b"\n"
        require(os.write(fd, raw) == len(raw), "GHA safety publication was incomplete")
        os.fsync(fd)
        require(identity(os.fstat(fd)) == identity(path.lstat()), "GHA output file was replaced")
    finally:
        os.close(fd)


def _owned_pending_cancel(cancel):
    import signal
    watched = {signal.SIGTERM, signal.SIGINT, signal.SIGHUP}
    pending = sorted(int(value) for value in signal.sigpending() & watched)
    if pending and cancel["signal"] is None:
        cancel["signal"] = pending[0]
        cancel["observed_monotonic_ns"] = time.monotonic_ns()
    return pending


def _owned_begin_closing(cancel):
    import signal
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT, signal.SIGHUP})
    _owned_pending_cancel(cancel)
    return previous


def _owned_exit_signals(previous):
    import signal
    # Never restore a swallowing handler at the final exit boundary. A signal
    # arriving after the last pending check still terminates the real launcher.
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    run = sub.add_parser("run")
    run.add_argument("--python-preparation", type=Path)
    run.add_argument("observer", type=Path)
    run.add_argument("arguments", nargs=argparse.REMAINDER)
    retain = sub.add_parser("capture")
    retain.add_argument("root", type=Path)
    pair_run = sub.add_parser("pair-run")
    pair_run.add_argument("--pair", choices=tuple(OWNED_PAIRS), required=True)
    pair_run.add_argument("--root", type=Path, required=True)
    pair_run.add_argument("--hepta", type=Path, required=True)
    pair_run.add_argument("--runtime-source", type=Path, required=True)
    pair_run.add_argument("--runtime-sha", required=True)
    pair_run.add_argument("--hepta-sha", required=True)
    pair_run.add_argument("--python-preparation", type=Path, required=True)
    admit = sub.add_parser("pair-admit")
    admit.add_argument("--pair", choices=tuple(OWNED_PAIRS), required=True)
    admit.add_argument("--role", choices=tuple(OWNED_REQUIREMENTS), required=True)
    admit.add_argument("--root", type=Path, required=True)
    admit.add_argument("--runtime-sha", required=True)
    admit.add_argument("--hepta-sha", required=True)
    args = parser.parse_args(argv)
    if args.action == "pair-run":
        return owned_pair_run(args.pair, args.root, args.hepta, args.runtime_source,
                              args.runtime_sha, args.hepta_sha, args.python_preparation)
    if args.action == "pair-admit":
        return owned_pair_admit(args.root, args.pair, args.role, args.runtime_sha, args.hepta_sha)
    if args.action == "run":
        if args.python_preparation is None:
            direct_exec(args.observer, args.arguments)
        else:
            direct_exec(args.observer, args.arguments, python_preparation=args.python_preparation)
        return 1
    result = capture(args.root)
    print(json.dumps({key: result[key] for key in ("schema", "status", "product_qualification_granted")}))
    return 0 if result["status"] == "CAPTURED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
