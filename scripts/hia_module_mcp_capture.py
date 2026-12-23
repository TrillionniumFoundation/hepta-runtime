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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    run = sub.add_parser("run")
    run.add_argument("--python-preparation", type=Path)
    run.add_argument("observer", type=Path)
    run.add_argument("arguments", nargs=argparse.REMAINDER)
    retain = sub.add_parser("capture")
    retain.add_argument("root", type=Path)
    args = parser.parse_args(argv)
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
