#!/usr/bin/env python3
"""Bind a separately guarded paid CLI to the original maintenance observer.

Preparation grants no network authority. The unchanged sixteen-cell registration,
original observer, native evaluator, exact CLI and complete derived source must
agree before a cell is claimed. Only the CLI's retained, settled wire can supply
model cost. A missing completion keeps the original attempt at HOLD.
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import fcntl
import hashlib
import importlib.abc
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
COHORT = "181da0936f568f1d4868bedd98b56c71d2b1ec650e53e6253e51e0d981f54077"
UPSTREAM = "44918ea10c0f99151c6710411b4322c2f5c96bea"
UPSTREAM_TREE = "6c4d9c247f20ef879c8572eec76798edf9e96425"
SOURCE_SCHEMA = "hepta.runtime.codex-maintenance-provider-source.v1"
ADMISSION_SCHEMA = "hepta.runtime.codex-maintenance-provider-admission.v1"
STATUS = "PREPARED_CLI_GUARD_REQUIRED"
TOKENS = 125000
WORK_NS = 1800_000_000_000
ORIGINAL_FILES = {
    "hia_maintenance_adapter.py": "6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad",
    "hia_maintenance_isolation.py": "e9bf771316a3eb2a21dd4e468007717d5cef207e37dd41b908267f0b50a9f442",
    "hia_maintenance_materialize.py": "e9c0ef39668a1f9a982e6d01dd800897a0a17efb04a0ee344a356cdf8513076f",
    "hia_maintenance_mcp.py": "2fcd640f9c33b1cab52063b89e3c21235aecee3e3d3a7d4231462ef99169bca1",
    "hia_maintenance_oracle_worker.py": "62495d6f2b5b29ac420b300c579075562c31bffe6d7673c78a017341ee6a2d59",
    "hia_maintenance_oracles.py": "bdcd672b4b426060f795af530789b84a8e3592807e60eb9797b9752f9fcbca06",
    "hia_maintenance_register.py": "bcfbdb220a06203b4e82d1c102f2e6e0ecd86968be6c5b31efef0724276aa612",
}


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(value if type(value) is bytes else encoded(value)).hexdigest()


def exact(value, keys, message):
    require(type(value) is dict and set(value) == set(keys.split()), message)
    return value


def uint(value, limit=(1 << 63) - 1):
    require(type(value) is int and 0 <= value <= limit, "invalid unsigned integer")
    return value


def hexsha(value, size=64):
    require(type(value) is str and re.fullmatch("[0-9a-f]{%d}" % size, value), "invalid digest")
    return value


def strict_json(raw):
    def unique(items):
        value = {}
        for key, item in items:
            require(key not in value, "duplicate JSON member")
            value[key] = item
        return value
    def constant(_value):
        raise ValueError("nonfinite JSON member")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=constant)


def canonical(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "noncanonical absolute path")
    return path


def identity(info):
    return tuple(getattr(info, field) for field in
        ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))


def root_identity(info):
    return tuple(getattr(info, field) for field in ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid"))


class PrivateRoot:
    def __init__(self, path):
        self.path = canonical(path)
        self.before = self.path.lstat()
        require(stat.S_ISDIR(self.before.st_mode) and stat.S_IMODE(self.before.st_mode) == 0o700
                and self.before.st_uid == os.geteuid(), "private owned 0700 directory required")
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            self.verify()
        except BaseException:
            self.close()
            raise

    def verify(self):
        require(canonical(self.path) == self.path and root_identity(self.before)
                == root_identity(os.fstat(self.fd)) == root_identity(self.path.lstat()),
                "private directory identity changed")

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


class Captured:
    """Retain a descriptor and all mutation metadata for an immutable input."""
    def __init__(self, path, *, expected=None, maximum=4 << 20, private=True, mode=0o400, keep=True):
        self.path = canonical(path)
        self.parent = PrivateRoot(self.path.parent) if private else None
        self.fd = None
        try:
            self.before = self.path.lstat()
            require(stat.S_ISREG(self.before.st_mode) and self.before.st_nlink == 1
                    and self.before.st_uid == os.geteuid() and self.before.st_size <= maximum
                    and stat.S_IMODE(self.before.st_mode) == mode, "immutable file type, owner, mode or extent differs")
            self.fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            self.verify()
            hashed, parts, offset = hashlib.sha256(), [], 0
            while offset < self.before.st_size:
                raw = os.pread(self.fd, min(65536, self.before.st_size - offset), offset)
                require(raw, "immutable input ended early")
                hashed.update(raw)
                if keep:
                    parts.append(raw)
                offset += len(raw)
            self.raw = b"".join(parts) if keep else None
            self.pin = {"path": str(self.path), "sha256": hashed.hexdigest(),
                        "bytes": self.before.st_size, "mode": mode}
            if expected is not None:
                exact(expected, "path sha256 bytes mode", "file pin fields differ")
                hexsha(expected["sha256"])
                uint(expected["bytes"])
                uint(expected["mode"], 0o7777)
                require(self.pin == expected, "complete file pin differs")
            self.verify()
        except BaseException:
            self.close()
            raise

    def verify(self):
        if self.parent is not None:
            self.parent.verify()
        require(canonical(self.path) == self.path and identity(self.before)
                == identity(os.fstat(self.fd)) == identity(self.path.lstat()), "immutable file changed")

    def value(self, *, canonical_bytes=False):
        value = strict_json(self.raw)
        if canonical_bytes:
            require(self.raw == encoded(value) + b"\n", "noncanonical journal bytes")
        return value

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        if self.parent is not None:
            self.parent.close()


class Custody:
    def __init__(self):
        self.files = {}

    def capture(self, path, **arguments):
        key = str(path)
        if key in self.files:
            captured = self.files[key]
            captured.verify()
            require(captured.pin["mode"] == arguments.get("mode", 0o400)
                    and captured.pin["bytes"] <= arguments.get("maximum", 4 << 20),
                    "prior capture has a different mode or bound")
            if arguments.get("expected") is not None:
                require(captured.pin == arguments["expected"], "prior immutable pin changed")
            return captured
        captured = Captured(path, **arguments)
        self.files[key] = captured
        return captured

    def pin(self, value, **arguments):
        exact(value, "path sha256 bytes mode", "file pin fields differ")
        return self.capture(value["path"], expected=value, mode=value["mode"], **arguments)

    def verify(self):
        for value in self.files.values():
            value.verify()

    def close(self):
        for value in self.files.values():
            value.close()


def write_new(path, value):
    path = Path(path)
    parent = PrivateRoot(path.parent)
    raw = value if type(value) is bytes else encoded(value) + b"\n"
    descriptor = None
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400)
        os.fchmod(descriptor, 0o400)
        remaining = memoryview(raw)
        while remaining:
            count = os.write(descriptor, remaining)
            require(count > 0, "immutable publication stopped early")
            remaining = remaining[count:]
        os.fsync(descriptor)
        os.fsync(parent.fd)
        parent.verify()
        capture = Captured(path)
        try:
            require(capture.raw == raw and identity(capture.before) == identity(os.fstat(descriptor)),
                    "immutable publication readback differs")
            return capture.pin
        finally:
            capture.close()
    finally:
        if descriptor is not None:
            os.close(descriptor)
        parent.close()


def original_modules():
    """Execute the captured original source buffers, never a cached pyc."""
    captures = {}
    try:
        for name, expected in ORIGINAL_FILES.items():
            path = HERE / name
            capture = Captured(path, private=False, mode=stat.S_IMODE(path.lstat().st_mode))
            captures[path] = capture
            require(capture.pin["sha256"] == expected and capture.pin["mode"] in (0o400, 0o644),
                    "original executable observer source changed")
        class Loader(importlib.abc.Loader):
            def __init__(self, path):
                self.path = path
            def create_module(self, _spec):
                return None
            def exec_module(self, module):
                module.__file__ = str(self.path)
                captures[self.path].verify()
                exec(compile(captures[self.path].raw, str(self.path), "exec", dont_inherit=True), module.__dict__)
                captures[self.path].verify()
        previous = importlib.util.spec_from_file_location
        def captured_spec(name, location, *args, **kwargs):
            path = Path(location).resolve(strict=True)
            require(path in captures and not args and not kwargs, "unregistered observer import")
            return importlib.util.spec_from_loader(name, Loader(path), origin=str(path))
        importlib.util.spec_from_file_location = captured_spec
        try:
            spec = captured_spec("provider_original_mcp", HERE / "hia_maintenance_mcp.py")
            value = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(value)
            return value
        finally:
            importlib.util.spec_from_file_location = previous
    finally:
        for capture in captures.values():
            capture.close()


m = original_modules()
a = m.a


def source_envelope(custody, value, campaign, *, physical=False, deadline_ns=None):
    exact(value, "manifest root", "CLI source binding fields differ")
    source = canonical(value["root"])
    manifest = custody.pin(value["manifest"]).value()
    exact(manifest, "schema upstream_commit upstream_tree runtime_commit derived_cli_sha256 inventory derivation",
          "CLI source envelope differs")
    require(manifest["schema"] == SOURCE_SCHEMA and manifest["upstream_commit"] == UPSTREAM
            and manifest["upstream_tree"] == UPSTREAM_TREE
            and manifest["runtime_commit"] == campaign["runtime_commit"]
            and manifest["derived_cli_sha256"] == campaign["derived_cli_sha256"], "CLI source authority differs")
    inventory = custody.pin(manifest["inventory"], maximum=8 << 20).value()
    derivation = custody.pin(manifest["derivation"], maximum=8 << 20).value()
    require(type(inventory) is list and inventory and type(derivation) is dict
            and derivation.get("upstream_commit") == UPSTREAM, "complete CLI source closure missing")
    names = []
    for row in inventory:
        exact(row, "path bytes sha256 mode", "CLI source row differs")
        names.append(a.safe_name(row["path"]))
        hexsha(row["sha256"])
        uint(row["bytes"], 128 << 20)
        require(row["mode"] in ("100644", "100755", "120000"), "CLI source Git mode differs")
    require(names == sorted(set(names)), "CLI source inventory order or membership differs")
    patched = derivation.get("files")
    require(type(patched) is list and patched, "source derivation has no file authority")
    by_name = {row["path"]: row for row in inventory}
    for row in patched:
        require(type(row) is dict and row.get("path") in by_name
                and row.get("sha256") == by_name[row["path"]]["sha256"]
                and row.get("bytes") == by_name[row["path"]]["bytes"], "derived source inventory differs")
    if not physical:
        return manifest
    require(type(deadline_ns) is int and time.monotonic_ns() < deadline_ns,
            "source readback has no remaining original deadline")
    started = time.monotonic_ns()
    git_names = set()
    for args in (["ls-files", "-z"], ["ls-files", "--others", "--exclude-standard", "-z"]):
        remaining = (deadline_ns - time.monotonic_ns()) / 1e9
        require(remaining > 0, "original cell deadline exhausted during source inventory")
        raw = subprocess.check_output(["git", "--no-replace-objects", "-C", str(source), *args], timeout=remaining)
        git_names.update(os.fsdecode(name) for name in raw.split(b"\0") if name)
    require(git_names == set(names), "complete CLI Git path inventory differs")
    physical_rows = []
    for row in inventory:
        require(time.monotonic_ns() < deadline_ns, "original cell deadline exhausted during source readback")
        path = source / row["path"]
        before = path.lstat()
        if row["mode"] == "120000":
            require(stat.S_ISLNK(before.st_mode) and before.st_uid == os.geteuid()
                    and path.resolve(strict=True).is_relative_to(source), "source symlink escaped")
            raw = os.readlink(path).encode()
            require(len(raw) == row["bytes"] and digest(raw) == row["sha256"]
                    and identity(before) == identity(path.lstat()), "source symlink changed")
        else:
            mode = stat.S_IMODE(before.st_mode)
            require(mode & 0o7022 == 0 and bool(mode & 0o111) == (row["mode"] == "100755"),
                    "source special, writable-peer or executable mode differs")
            capture = Captured(path, private=False, maximum=128 << 20,
                               mode=mode, keep=False)
            try:
                require(capture.pin["sha256"] == row["sha256"] and capture.pin["bytes"] == row["bytes"],
                        "physical CLI source differs")
            finally:
                capture.close()
        physical_rows.append((path, identity(path.lstat())))
    for path, before in physical_rows:
        require(before == identity(path.lstat()), "CLI source changed during complete admission")
    return {"source": str(source), "files": len(inventory), "inventory_sha256": manifest["inventory"]["sha256"],
            "started_monotonic_ns": started, "ended_monotonic_ns": time.monotonic_ns(),
            "build_or_provider_qualification_claimed": False}


def campaign_authority(custody, path, expected):
    captured = custody.capture(path)
    require(captured.pin["sha256"] == hexsha(expected), "campaign digest differs")
    campaign = captured.value()
    exact(campaign, "schema upstream_commit registration registration_sha256 journal_directory derived_cli_sha256 runtime_commit native_evaluator_sha256",
          "original campaign fields differ")
    require(campaign["schema"] == "hepta.runtime.codex-maintenance-cli-campaign.v1"
            and campaign["upstream_commit"] == UPSTREAM and campaign["registration_sha256"] == COHORT
            and campaign["native_evaluator_sha256"] == a.NATIVE_BINARY_SHA256, "frozen campaign differs")
    hexsha(campaign["runtime_commit"], 40)
    hexsha(campaign["derived_cli_sha256"])
    PrivateRoot(campaign["journal_directory"]).close()
    registration_capture = custody.capture(campaign["registration"])
    require(registration_capture.pin["sha256"] == COHORT, "original cohort differs")
    registered = m.reg.load_registration(campaign["registration"], COHORT)
    tasks = registered["tasks"]
    require([task["task_id"] for task in tasks] == ["hepta-pr-%d" % n for n in m.reg.SELECTED],
            "eight original tasks changed or reordered")
    for task in tasks:
        requirement = task["requirement"]
        require(digest(requirement) == task["requirement_sha256"]
                and digest(task["inventory"]) == requirement["parent_source_sha256"], "parent or requirement differs")
        hexsha(requirement["parent_commit"], 40)
        hexsha(requirement["parent_tree"], 40)
    return campaign, registered


def cell_identity(campaign_sha256, campaign, task, index, arm):
    return {"campaign_sha256": campaign_sha256, "cohort_sha256": COHORT, "task_index": index,
        "task_id": task["task_id"], "parent_commit": task["requirement"]["parent_commit"],
        "public_requirement_sha256": task["requirement_sha256"],
        "private_oracle_authority_sha256": task["requirement"]["oracle_sha256"],
        "runtime_commit": campaign["runtime_commit"], "derived_cli_sha256": campaign["derived_cli_sha256"],
        "native_evaluator_sha256": a.NATIVE_BINARY_SHA256, "arm": arm, "model": "gpt-6.1-sol",
        "reasoning_effort": "high", "token_limit": TOKENS, "feedback_rounds": 4,
        "work_seconds": 1800, "cleanup_seconds": 3}


def prepare_provider_cell(campaign_path, campaign_sha256, task_index, arm, *, executable,
                          cli_source, native, independent_labels=None, labels_sha256=None):
    began, began_unix = time.monotonic_ns(), time.time_ns()
    custody = Custody()
    try:
        campaign_path = canonical(campaign_path)
        campaign, registered = campaign_authority(custody, campaign_path, campaign_sha256)
        uint(task_index, 7)
        require(arm in a.ARM_NAMES, "unregistered arm")
        cells = campaign_path.parent / "provider-cells"
        if not cells.exists():
            cells.mkdir(mode=0o700)
        PrivateRoot(cells).close()
        output = cells / ("task-%02d-%s" % (task_index, arm))
        # This claim precedes source copying/admission. A failed preparation is
        # retained; no second output path can replace the same campaign cell.
        output.mkdir(mode=0o700)
        write_new(output / "prepare-intent.json", {"campaign_sha256": campaign_sha256,
            "task_index": task_index, "arm": arm, "started_monotonic_ns": began,
            "started_unix_ns": began_unix, "deadline_unix_ns": began_unix + WORK_NS})
        executable_capture = custody.pin(executable, private=False, maximum=4 << 30, keep=False)
        require(executable_capture.pin["sha256"] == campaign["derived_cli_sha256"]
                and executable["mode"] & 0o100 and executable["mode"] & ~0o755 == 0,
                "actual frozen CLI image differs")
        require(os.pread(executable_capture.fd, 4, 0) == b"\x7fELF", "CLI is not an ELF image")
        source_readback = source_envelope(custody, cli_source, campaign, physical=True, deadline_ns=began + WORK_NS)
        require(type(native) is a.NativeNDU, "exact native evaluator source authority required")
        native.admit()
        observer_root = output / "observer"
        observer_root.mkdir(mode=0o700)
        for name, expected in ORIGINAL_FILES.items():
            raw = a.ordinary(HERE / name)
            require(digest(raw) == expected, "original observer changed during preparation")
            write_new(observer_root / name, raw)
        observer_pin = write_new(observer_root / Path(__file__).name, a.ordinary(Path(__file__)))
        adapter_pin = custody.capture(observer_root / "hia_maintenance_adapter.py").pin
        controller = output / "controller"
        controller.mkdir(mode=0o700)
        task = registered["tasks"][task_index]
        config = {"schema": "hepta.runtime.maintenance-cell-config.v1", "origin": "provider",
            "registration": campaign["registration"], "registration_sha256": COHORT,
            "task_id": task["task_id"], "arm": arm, "root": str(output),
            "context": "maintenance:" + secrets.token_hex(32), "started_unix_ns": began_unix,
            "started_monotonic_ns": began, "deadline_unix_ns": began_unix + WORK_NS,
            "tokens_limit": TOKENS, "rounds_limit": 4, "labels_path": independent_labels,
            "labels_sha256": labels_sha256, "provider_admitted": False,
            "mcp_observer_sha256": ORIGINAL_FILES["hia_maintenance_mcp.py"],
            "original_product_runtime_unchanged": "e2c3b4e47fa51289ccb652b73743a5dfdf7aa88d",
            "provider_admission_status": STATUS, "campaign_sha256": campaign_sha256,
            "controller_directory": str(controller), "provider_observer": observer_pin}
        router = a.VersionRouter(output / "project", task["requirement"],
            original_source=task["source"], original_inventory=task["inventory"])
        router.close()
        config_pin = write_new(output / "cell-config.json", config)
        receipt_pin = write_new(output / "setup-receipt.json", {"config_sha256": config_pin["sha256"],
            "source_sha256": task["requirement"]["parent_source_sha256"], "cli_source": source_readback,
            "provider_admitted": False, "model_requests": 0, "status": STATUS})
        ledger = a.Ledger(output / "ledger")
        ledger.add("setup", "PASS", start=began, end=time.monotonic_ns(), receipt=receipt_pin["sha256"])
        state = {"schema": "hepta.runtime.maintenance-cell-state.v1", "sequence": 0,
            "previous_sha256": None, "rounds": 0, "pending": None, "model_tokens": None,
            "tokens_remaining_for_forecast": TOKENS, "calls": 0, "source_read_bytes": 0,
            "terminal_requested": False, "terminal_completed": False, "halted": False,
            "versions": ["v0"], "authority_sha256": task["requirement_sha256"],
            "provider_consumed_sequence": 0, "provider_completion_sha256": None,
            "provider_unknown_spend": False}
        state_pin = write_new(output / "state-000000.json", state)
        ledger_pin = custody.capture(output / "ledger/event-000000.json").pin
        ledger_root = PrivateRoot(output / "ledger")
        os.fsync(ledger_root.fd)
        ledger_root.close()
        require(time.monotonic_ns() < began + WORK_NS and time.time_ns() < began_unix + WORK_NS,
                "original cell deadline exhausted during preparation")
        custody.verify()
        admission = {"schema": ADMISSION_SCHEMA, "campaign_sha256": campaign_sha256,
            "cell_config_sha256": config_pin["sha256"], "cell_root": str(output), "context": config["context"],
            "initial_state": state_pin, "initial_ledger": ledger_pin, "observer": observer_pin,
            "adapter": adapter_pin, "executable": executable, "controller_directory": str(controller),
            "cli_source": cli_source}
        admission_pin = write_new(output / "provider-admission.json", admission)
        return {"config": config_pin, "admission": admission_pin, "status": STATUS,
                "provider_admitted": False, "model_requests": 0,
                "remaining_original_ns": min(began + WORK_NS - time.monotonic_ns(),
                                             began_unix + WORK_NS - time.time_ns())}
    finally:
        custody.close()


def read_chain(custody, root, kind, *, authority=None, last=None):
    folder, prefix = (root, "state-") if kind == "state" else (root / "ledger", "event-")
    PrivateRoot(folder).close()
    paths = sorted(path for path in folder.iterdir() if path.name.startswith(prefix))
    require(paths and len(paths) <= TOKENS + 80 * 16, "journal is missing or exceeds the original work bound")
    if last is not None:
        uint(last)
        require(last < len(paths), "snapshot refers to missing journal history")
        paths = paths[:last + 1]
    values, pins, previous = [], [], None if kind == "state" else "0" * 64
    for index, path in enumerate(paths):
        require(path.name == prefix + "%06d.json" % index, "journal filenames are not contiguous")
        captured = custody.capture(path)
        value = captured.value(canonical_bytes=True)
        require(type(value) is dict and type(value.get("sequence")) is int and value["sequence"] == index
                and value.get("previous_sha256") == previous, "original journal hash chain differs")
        if kind == "state":
            validate_state(value, authority, values[-1] if values else None)
        else:
            require(value.get("phase") in a.PHASES and value.get("status") in ("PASS", "FAIL", "HOLD", "NOT_PERFORMED")
                    and type(value.get("performed")) is bool, "original ledger event differs")
        values.append(value)
        pins.append(captured.pin)
        previous = digest(value)
    return values, pins


def validate_state(value, authority, previous):
    require(value.get("schema") == "hepta.runtime.maintenance-cell-state.v1"
            and value.get("authority_sha256") == authority, "state requirement authority differs")
    for field, limit in (("rounds", 4), ("calls", 80), ("source_read_bytes", 512 << 10),
                         ("tokens_remaining_for_forecast", TOKENS), ("provider_consumed_sequence", TOKENS)):
        uint(value.get(field), limit)
    for field in ("terminal_requested", "terminal_completed", "halted", "provider_unknown_spend"):
        require(type(value.get(field)) is bool, "state boolean differs")
        if previous is not None:
            require(not previous[field] or value[field], "terminal or unknown state was reset")
    require(not value["terminal_completed"] or value["terminal_requested"], "terminal state lacks a decision")
    require(type(value.get("versions")) is list and value["versions"] and value["versions"][0] == "v0"
            and all(type(item) is str for item in value["versions"])
            and len(value["versions"]) == len(set(value["versions"])), "state versions differ")
    if value.get("model_tokens") is not None:
        uint(value["model_tokens"], TOKENS)
    if value.get("provider_completion_sha256") is not None:
        hexsha(value["provider_completion_sha256"])
    require((value["provider_consumed_sequence"] == 0) == (value["provider_completion_sha256"] is None),
            "model consumption chain anchor differs")
    if value["pending"] is not None:
        pending = value["pending"]
        exact(pending, "round selected_id action version", "pending action fields differ")
        require(pending["round"] == value["rounds"] and pending["action"] in a.ACTIONS
                and pending["version"] in value["versions"], "pending round is not the durable decision")
    if previous is None:
        require(value["rounds"] == value["calls"] == value["provider_consumed_sequence"] == 0
                and value["pending"] is None and value["model_tokens"] is None
                and value["source_read_bytes"] == 0 and value["versions"] == ["v0"]
                and value["tokens_remaining_for_forecast"] == TOKENS
                and not any(value[field] for field in ("terminal_requested", "terminal_completed", "halted", "provider_unknown_spend")),
                "initial state is not an unused frozen cell")
    else:
        require(previous["rounds"] <= value["rounds"] <= previous["rounds"] + 1
                and previous["calls"] <= value["calls"] <= previous["calls"] + 1
                and previous["provider_consumed_sequence"] <= value["provider_consumed_sequence"]
                and value["tokens_remaining_for_forecast"] <= previous["tokens_remaining_for_forecast"]
                and value["versions"][:len(previous["versions"])] == previous["versions"],
                "original round, call, token or version authority was reset")


def observer_snapshot(custody, root, authority, *, active=True, expected=None):
    state_last = None if expected is None else expected["state_sequence"]
    ledger_last = None if expected is None else expected["ledger_sequence"]
    states, state_pins = read_chain(custody, root, "state", authority=authority, last=state_last)
    _ledger, ledger_pins = read_chain(custody, root, "ledger", last=ledger_last)
    state = states[-1]
    if active:
        require(not any(state[field] for field in ("terminal_requested", "terminal_completed", "halted")),
                "terminal or halted observer cannot authorize another inference")
    snapshot = {"actual_round": state["rounds"], "budget_bucket": max(1, state["rounds"]),
        "state_sequence": state["sequence"], "state_sha256": state_pins[-1]["sha256"], "state_chain": state_pins,
        "ledger_sequence": len(ledger_pins) - 1, "ledger_sha256": ledger_pins[-1]["sha256"], "ledger_chain": ledger_pins}
    if expected is not None:
        require(snapshot == expected, "inference snapshot is not the exact original observer prefix")
    return snapshot, state


def observed_usage(value):
    require(type(value) is dict and type(value.get("input_tokens_details")) is dict
            and type(value.get("output_tokens_details")) is dict, "complete original usage details required")
    amount = uint(value.get("input_tokens"))
    cached = uint(value["input_tokens_details"].get("cached_tokens"))
    output = uint(value.get("output_tokens"))
    reasoning = uint(value["output_tokens_details"].get("reasoning_tokens"))
    require(cached <= amount and reasoning <= output and amount + output > 0,
            "usage counters are inconsistent or the missing-usage zero default")
    if "total_tokens" in value:
        require(uint(value["total_tokens"]) == amount + output, "upstream total usage differs")
    return amount + output + reasoning


def original_tool_inventory(request):
    tools = request.get("tools")
    require(type(tools) is list, "original eight-tool inventory is absent")
    prefix = "mcp__hia_maintenance__"
    if len(tools) == 1 and type(tools[0]) is dict and tools[0].get("type") == "namespace":
        namespace = tools[0]
        exact(namespace, "type name description tools", "namespace fields differ")
        require(namespace["name"] == "mcp__hia_maintenance"
                and namespace["description"] == "Tools in the mcp__hia_maintenance namespace.", "namespace identity differs")
        tools, prefix = namespace["tools"], ""
    require(type(tools) is list and len(tools) == len(m.TOOLS), "registered tool count differs")
    expected = {prefix + row["name"]: row for row in m.catalog()}
    seen = set()
    for tool in tools:
        require(type(tool) is dict and set(tool) <= {"type", "name", "description", "parameters", "strict"}
                and tool.get("type") == "function" and tool.get("name") in expected
                and tool["name"] not in seen, "foreign or duplicate model tool")
        row = expected[tool["name"]]
        require(tool.get("parameters") == row["inputSchema"] and tool.get("description") == row["description"]
                and ("strict" not in tool or type(tool["strict"]) is bool), "registered tool schema or description differs")
        seen.add(tool["name"])
    require(seen == set(expected), "model tool inventory is incomplete")


def terminal_sse(raw, cap):
    require(type(raw) is bytes and 0 < len(raw) <= 8 << 20, "complete bounded SSE bytes required")
    require(type(cap) is int and cap >= 16, "invalid original output cap")
    text = raw.decode("utf-8").removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    created, terminal, done = None, None, False
    event, parts = "", []
    for line in text.split("\n")[:-1]:
        if line:
            if line.startswith(":"):
                continue
            field, separator, value = line.partition(":")
            if separator and value.startswith(" "):
                value = value[1:]
            if field == "data":
                parts.append(value)
            elif field == "event":
                event = value
            # id/retry/unknown fields do not alter finite event data or type.
            continue
        if not parts:
            event = ""
            continue
        data = "\n".join(parts)
        dispatched_event, event, parts = event, "", []
        if data == "[DONE]":
            require(terminal is not None and not done, "SSE done precedes or repeats terminal usage")
            done = True
            continue
        require(not done and terminal is None, "SSE data follows terminal response")
        item = strict_json(data)
        kind = item.get("type")
        require(type(kind) is str and dispatched_event in ("", "message", kind), "SSE type or event differs")
        if kind == "response.created":
            response = item["response"]
            require(created is None and response.get("model") == "gpt-6.1-sol"
                    and response.get("status") == "in_progress"
                    and type(response.get("id")) is str and response["id"], "SSE creation identity differs")
            created = response["id"]
        elif kind in ("response.completed", "response.incomplete"):
            response = item["response"]
            require(created is not None and response.get("id") == created
                    and response.get("model") == "gpt-6.1-sol"
                    and response.get("reasoning", {}).get("effort") == "high"
                    and type(response.get("max_output_tokens")) is int
                    and response["max_output_tokens"] == cap, "terminal SSE identity, model or cap differs")
            require((kind == "response.completed" and response.get("status") == "completed")
                    or (kind == "response.incomplete" and response.get("status") == "incomplete"
                        and response.get("incomplete_details", {}).get("reason") == "max_output_tokens"),
                    "terminal SSE disposition differs")
            terminal = response
        else:
            require(created is not None and kind.startswith("response.")
                    and kind not in ("response.failed", "response.error", "error"), "failed or unowned SSE stream")
    require(terminal is not None, "original SSE has no complete terminal usage")
    return terminal


def wire_parts(custody, journal_root, proof):
    exact(proof, "filename journal request_sequence bytes sha256 response_id usage", "wire proof fields differ")
    sequence = uint(proof["request_sequence"])
    expected_name = "%s.request-%016d.wire" % (proof["journal"], sequence)
    require(re.fullmatch(r"task-0[0-7]-(ordinary|ndu)\.jsonl", proof["journal"])
            and proof["filename"] == expected_name and sequence > 0, "wire journal filename differs")
    capture = custody.pin({"path": str(journal_root / expected_name), "bytes": proof["bytes"],
                           "sha256": proof["sha256"], "mode": 0o400}, maximum=25 << 20)
    raw, position = capture.raw, 24
    require(len(raw) >= 24 and raw[:8] == b"HIAWIRE1", "raw wire header differs")
    request, name_length = struct.unpack_from("<QQ", raw, 8)
    require(request == sequence and name_length <= 128 and position + name_length <= len(raw), "wire identity extent differs")
    require(raw[position:position + name_length].decode() == proof["journal"], "wire journal identity differs")
    position += name_length
    parts = []
    for maximum in (8 << 20, 65536, 8 << 20):
        require(position + 8 <= len(raw), "partial raw wire part")
        size = struct.unpack_from("<Q", raw, position)[0]
        position += 8
        require(0 < size <= maximum and position + size <= len(raw), "raw wire part extent differs")
        parts.append(raw[position:position + size])
        position += size
    require(raw[position:position + 8] == b"HIARESP1", "raw response header differs")
    parts.append(raw[position + 8:])
    require(0 < len(parts[-1]) <= 8 << 20, "raw response extent differs")
    return parts


def provider_delivery_profile(value):
    """Verify the pinned CLI's explicit single-attempt provider conversion."""
    exact(value, "schema selection original_api_provider_sha256 original_retry bounded_retry removed_metadata_headers original_compression bounded_compression",
          "provider profile fields differ")
    require(value["schema"] == "hepta.runtime.codex-maintenance-provider-profile.v1"
            and value["original_compression"] == value["bounded_compression"] == "None",
            "provider profile schema or compression differs")
    selection = exact(value["selection"], "model_provider_id original_model_provider_sha256 selected_model_provider_sha256 original selected",
                      "provider selection fields differ")
    require(selection["model_provider_id"] == "openai", "selected provider differs")
    original = hexsha(selection["original_model_provider_sha256"])
    selected = hexsha(selection["selected_model_provider_sha256"])
    require(original != selected, "provider conversion did not bind distinct profiles")
    hexsha(value["original_api_provider_sha256"])
    mappings = (
        (selection["original"], {"request_max_retries": 4, "stream_max_retries": 5, "supports_websockets": True}),
        (selection["selected"], {"request_max_retries": 0, "stream_max_retries": 0, "supports_websockets": False}),
        (value["original_retry"], {"max_attempts": 0, "base_delay_ns": 200000000,
                                 "retry_429": False, "retry_5xx": True, "retry_transport": True}),
        (value["bounded_retry"], {"max_attempts": 1, "base_delay_ns": 200000000,
                                "retry_429": False, "retry_5xx": False, "retry_transport": False}),
    )
    for actual, expected in mappings:
        exact(actual, " ".join(expected), "provider retry profile fields differ")
        require(all(type(actual[key]) is type(wanted) and actual[key] == wanted
                    for key, wanted in expected.items()), "actual provider retry conversion differs")
    # Read from the actual frozen workspace Cargo.toml, not inferred from CLI
    # --version: 17103 bytes, SHA256 a61814138fe26a2bb6cef8854570ad007f6de301b55c170b05f16b17f0e988ef.
    # codex-api inherits version.workspace=true. The CLI independently compares
    # the original provider header to its compiled CARGO_PKG_VERSION.
    require(value["removed_metadata_headers"] == [{"name": "version", "value": "0.144.1"}],
            "compiled provider version metadata differs")


def provider_request_headers(value, original):
    """Validate the exact retained pre-auth header inventory without secrets."""
    exact(value, "schema original removed_delivery_names preserved_scope_names authentication",
          "request header fields differ")
    require(value["schema"] == "hepta.runtime.codex-maintenance-request-headers.v1"
            and value["preserved_scope_names"] == ["openai-organization", "openai-project"]
            and value["authentication"] == "same-official-auth-provider-after-delivery-conversion",
            "header conversion changed authentication scope")
    delivery = {"accept", "version", "session-id", "thread-id", "x-client-request-id",
                "x-codex-window-id", "x-codex-turn-metadata", "traceparent", "tracestate"}
    scope = {"openai-organization", "openai-project"}
    rows = value["original"]
    require(type(rows) is list and 2 <= len(rows) <= 16, "original header inventory extent differs")
    names, total, pins = [], 0, {}
    for row in rows:
        exact(row, "name bytes sha256", "original header record differs")
        name = row["name"]
        require(type(name) is str and name in delivery | scope, "unknown or semantic request header")
        size = uint(row["bytes"], 4096)
        hexsha(row["sha256"])
        if name in delivery:
            require(size > 0, "empty original delivery header")
        total += size
        names.append(name)
        pins[name] = row
    require(names == sorted(set(names)) and total <= 16384 and {"accept", "version"} <= set(names),
            "original header order, duplicates or required metadata differs")
    require(value["removed_delivery_names"] == [name for name in names if name in delivery],
            "header conversion removed a scope or retained delivery metadata")
    expected = {"accept": "text/event-stream", "version": "0.144.1"}
    if "x-codex-turn-metadata" in pins:
        metadata = original.get("client_metadata")
        require(type(metadata) is dict and type(metadata.get("x-codex-turn-metadata")) is str,
                "turn metadata lost its original request binding")
        expected["x-codex-turn-metadata"] = metadata["x-codex-turn-metadata"]
        require(type(strict_json(expected["x-codex-turn-metadata"])) is dict,
                "turn metadata is not the original JSON object")
    for name, text in expected.items():
        raw = text.encode()
        require(pins[name] == {"name": name, "bytes": len(raw), "sha256": digest(raw)},
                "original header value digest differs")


def completion_cost(custody, campaign, admission, admission_sha256, config, identity_value,
                    ingress_capture, completion_capture, previous, spent):
    ingress = ingress_capture.value(canonical_bytes=True)
    completion = completion_capture.value(canonical_bytes=True)
    exact(ingress, "schema sequence previous_completion_sha256 admission_sha256 campaign_sha256 cell_config_sha256 identity context original_request adapted_request_sha256 removed_delivery_metadata_keys provider_profile request_headers observer started_monotonic_ns deadline_monotonic_ns",
          "ingress fields differ")
    exact(completion, "schema sequence previous_completion_sha256 ingress admission_sha256 campaign_sha256 cell_config_sha256 original_request_sha256 observer journal_request_sequence wire_proof usage cumulative_held_or_charged started_monotonic_ns ended_monotonic_ns response_id response_status response_headers generation_response_sha256 generation_response_bytes",
          "completion fields differ")
    require(ingress["schema"] == "hepta.runtime.codex-maintenance-provider-ingress.v1"
            and completion["schema"] == "hepta.runtime.codex-maintenance-provider-completion.v1", "provider receipt schema differs")
    for value in (ingress, completion):
        require(value["admission_sha256"] == admission_sha256
                and value["campaign_sha256"] == admission["campaign_sha256"]
                and value["cell_config_sha256"] == admission["cell_config_sha256"]
                and value["previous_completion_sha256"] == previous, "provider receipt identity or chain differs")
    require(completion["ingress"] == ingress_capture.pin and ingress["sequence"] == completion["sequence"]
            and type(ingress["sequence"]) is int and ingress["sequence"] > 0
            and ingress["identity"] == identity_value and ingress["context"] == admission["context"]
            and ingress["observer"] == completion["observer"], "completion is not for the original ingress")
    snapshot, _state = observer_snapshot(custody, Path(admission["cell_root"]),
        identity_value["public_requirement_sha256"], expected=ingress["observer"])
    require(snapshot["state_chain"][0] == admission["initial_state"]
            and snapshot["ledger_chain"][0] == admission["initial_ledger"], "initial observer anchor differs")
    start = uint(ingress["started_monotonic_ns"])
    end = uint(completion["ended_monotonic_ns"])
    require(config["started_monotonic_ns"] <= start <= end < config["started_monotonic_ns"] + WORK_NS
            and completion["started_monotonic_ns"] == start
            and ingress["deadline_monotonic_ns"] == config["started_monotonic_ns"] + WORK_NS,
            "provider operation changed or exhausted the original deadline")
    original = custody.pin(ingress["original_request"], maximum=8 << 20)
    require(original.path.parent == Path(admission["controller_directory"])
            and original.path.name == "request-%06d.original.json" % ingress["sequence"]
            and completion["original_request_sha256"] == original.pin["sha256"], "original CLI request differs")
    request = original.value()
    provider_delivery_profile(ingress["provider_profile"])
    provider_request_headers(ingress["request_headers"], request)
    original_tool_inventory(request)
    removed = ingress["removed_delivery_metadata_keys"]
    require(type(removed) is list and removed == [key for key in ("client_metadata", "stream_options") if key in removed]
            and all(key in request for key in removed), "delivery-only adaptation differs")
    adapted = {key: value for key, value in request.items() if key not in removed}
    require(digest(adapted) == ingress["adapted_request_sha256"], "adapted original request differs")
    proof = completion["wire_proof"]
    require(proof["journal"] == "task-%02d-%s.jsonl" % (identity_value["task_index"], identity_value["arm"])
            and proof["request_sequence"] == completion["journal_request_sequence"], "wire belongs to another cell or request")
    parts = wire_parts(custody, canonical(campaign["journal_directory"]), proof)
    count_request, counted, generation = map(strict_json, parts[:3])
    input_fields = ("model", "instructions", "input", "tools", "tool_choice", "parallel_tool_calls", "reasoning", "text")
    expected_count = {key: adapted[key] for key in input_fields if key in adapted}
    expected_count["truncation"] = "disabled"
    require(count_request == expected_count, "count did not cover the complete original input")
    require(type(counted) is dict and counted.get("object") == "response.input_tokens", "exact input count missing")
    counted_input = uint(counted.get("input_tokens"))
    cap = uint(generation.get("max_output_tokens"))
    require(counted_input > 0 and cap >= 16 and counted_input + 2 * cap <= TOKENS - spent,
            "original in-flight conservative token bound differs")
    expected_generation = {**adapted, "max_output_tokens": cap, "truncation": "disabled"}
    require(generation == expected_generation and generation.get("model") == "gpt-6.1-sol"
            and generation.get("reasoning", {}).get("effort") == "high", "bounded generation changed the original semantic request")
    terminal = terminal_sse(parts[3], cap)
    usage = completion["usage"]
    charge = observed_usage(usage)
    require(terminal["usage"] == usage == proof["usage"]
            and terminal["id"] == completion["response_id"] == proof["response_id"]
            and usage["input_tokens"] <= counted_input and usage["output_tokens"] <= cap
            and charge <= counted_input + 2 * cap
            and completion["generation_response_sha256"] == digest(parts[3])
            and completion["generation_response_bytes"] == len(parts[3])
            and type(completion["response_status"]) is int and 200 <= completion["response_status"] < 300,
            "original terminal usage, response or conservative charge differs")
    require(uint(completion["cumulative_held_or_charged"], TOKENS) == spent + charge,
            "settled cumulative cost was reset, refunded or invented")
    # Verify the actual settled journal window as well as the wire proof. The
    # mutable append-only journal is captured at this quiescent tool boundary;
    # it is never pinned as though its complete file would remain immutable.
    journal_path = Path(campaign["journal_directory"]) / proof["journal"]
    journal = Captured(journal_path, maximum=32 << 20, mode=0o600)
    try:
        require(journal.raw.endswith(b"\n"), "provider journal has a partial append")
        records = [strict_json(line) for line in journal.raw.splitlines()]
        for index, record in enumerate(records):
            exact(record, "sequence elapsed_ns event", "provider journal record differs")
            require(type(record["sequence"]) is int and record["sequence"] == index, "provider journal sequence differs")
            uint(record["elapsed_ns"])
        require(records[0]["event"] == {"kind": "claim", "identity": identity_value}
                and records[1]["event"] == {"kind": "wire_required"}, "provider journal claim or wire policy differs")
        at = proof["request_sequence"]
        require(at + 3 < len(records) and records[at]["event"] == {
            "kind": "request", "round": snapshot["budget_bucket"], "original": adapted}, "journal request lacks original round authority")
        require(records[at + 1]["event"] == {"kind": "reserved", "count": counted,
                    "wire_body": generation, "maximum_charge": counted_input + 2 * cap}
                and records[at + 2]["event"] == {"kind": "wire_sealed", "proof": proof}
                and records[at + 3]["event"] == {"kind": "completed", "response_id": terminal["id"],
                    "usage": usage, "conservative_charge": charge}, "journal has no exact sealed settlement")
        journal.verify()
    finally:
        journal.close()
    return charge


def public_prompt(task):
    public = {"task_id": task["task_id"], "parent_commit": task["requirement"]["parent_commit"],
        "requirement": task["requirement"]["public"],
        "allowed_existing_symbols": task["requirement"]["allowed_existing_symbols"]}
    return ("Maintain the frozen historical repository project using only its maintenance MCP. "
        "Call maintenance_describe, inspect the original source, and use up to four maintenance_plan "
        "decision rounds to adapt your work to public checks and observed results. Each plan must "
        "include your own preferred continuation and the same explicit forecasts. Read and verify "
        "as needed within a round. Propose a scoped semantic repair when warranted, or retain v0. "
        "Preserve unrelated original code. Finish by calling maintenance_finish with your decision. "
        "The terminal independent assessment is withheld and cannot be used as feedback. "
        "The model is gpt-6.1-sol with high reasoning. The complete conservative model-token "
        "budget is 125000 and the original cell deadline is 1800 seconds.\n" + encoded(public).decode())


def prepare_invocation(prepared, campaign_path, *, python, native, neutral):
    """Freeze real original-loop argv; this function never starts the CLI."""
    custody = Custody()
    try:
        config = custody.pin(prepared["config"]).value()
        admission = custody.pin(prepared["admission"]).value()
        campaign, registered = campaign_authority(custody, campaign_path, config["campaign_sha256"])
        require(config["origin"] == "provider" and config["provider_admitted"] is False
                and config["provider_admission_status"] == STATUS
                and admission["schema"] == ADMISSION_SCHEMA
                and admission["cell_config_sha256"] == prepared["config"]["sha256"]
                and admission["campaign_sha256"] == config["campaign_sha256"], "prepared cell authority differs")
        index = next(i for i, task in enumerate(registered["tasks"]) if task["task_id"] == config["task_id"])
        require(str(canonical(python)) == registered["python"], "original registered Python path differs")
        python_pin = Captured(python, private=False, maximum=128 << 20,
                              mode=stat.S_IMODE(Path(python).lstat().st_mode), keep=False)
        try:
            require(python_pin.pin["sha256"] == registered["python_sha256"] == m.reg.PYTHON_SHA256,
                    "original registered Python executable differs")
        finally:
            python_pin.close()
        require(type(native) is a.NativeNDU, "complete original native evaluator inputs required")
        native.admit()
        neutral = canonical(neutral)
        PrivateRoot(neutral).close()
        require(neutral == Path(campaign_path).parent / "neutral-cwd" and not list(neutral.iterdir()),
                "model working directory is not the frozen empty neutral directory")
        root = Path(config["root"])
        for name in ("cli-state", "cli-logs"):
            (root / name).mkdir(mode=0o700)
        # These arguments retain explicit no-retry intent. The original builtin
        # provider merge can ignore overrides, so the paid CLI must additionally
        # qualify its actual one-request provider instance; argv is no proof.
        overrides = ['model_reasoning_effort="high"', 'model_supports_reasoning_summaries=true',
            'web_search="disabled"', 'approval_policy="never"', 'model_provider="openai"',
            'model_providers.openai.request_max_retries=0', 'model_providers.openai.stream_max_retries=0',
            'sqlite_home=' + json.dumps(str(root / "cli-state")), 'log_dir=' + json.dumps(str(root / "cli-logs"))]
        features = ("shell_tool", "apps", "plugins", "memories", "multi_agent", "browser_use",
            "browser_use_external", "in_app_browser", "computer_use", "image_generation", "code_mode", "code_mode_host")
        overrides.extend("features." + name + "=false" for name in features)
        observer = admission["observer"]["path"]
        mcp_args = ["-I", "-B", observer, "--cell-config", prepared["config"]["path"],
            "--expected-config-sha256", prepared["config"]["sha256"], "--campaign", str(campaign_path),
            "--provider-admission", prepared["admission"]["path"],
            "--expected-provider-admission-sha256", prepared["admission"]["sha256"],
            "--native-evaluator", str(native.binary), "--native-build-receipt", str(native.receipt),
            "--native-source", str(native.source)]
        server = "mcp_servers.hia_maintenance."
        overrides.extend([server + "command=" + json.dumps(str(python)), server + "args=" + json.dumps(mcp_args),
            server + "required=true", server + "enabled_tools=" + json.dumps(list(m.TOOLS)),
            server + "startup_timeout_sec=30", server + "tool_timeout_sec=180"])
        prompt = public_prompt(registered["tasks"][index])
        arguments = ["--json", "--ephemeral", "--ignore-user-config", "--strict-config", "--sandbox", "read-only",
            "--skip-git-repo-check", "--cd", str(neutral), "--model", "gpt-6.1-sol"]
        for override in overrides:
            arguments.extend(["-c", override])
        arguments.append(prompt)
        require(time.monotonic_ns() < config["started_monotonic_ns"] + WORK_NS
                and time.time_ns() < config["deadline_unix_ns"], "original cell expired before CLI invocation preparation")
        invocation = {"schema": "hepta.runtime.codex-maintenance-cli-invocation.v1", "mode": "bounded-responses",
            "campaign": str(campaign_path), "campaign_sha256": config["campaign_sha256"], "task_index": index,
            "arm": config["arm"], "cell_config": prepared["config"]["path"],
            "cell_config_sha256": prepared["config"]["sha256"], "original_arguments_sha256": digest(arguments),
            "public_prompt_sha256": digest(prompt.encode()), "provider_admission": prepared["admission"]}
        custody.verify()
        invocation_pin = write_new(root / "provider-invocation.json", invocation)
        command = [admission["executable"]["path"], "--maintenance-authority", invocation_pin["path"],
                   "--maintenance-authority-sha256", invocation_pin["sha256"], *arguments]
        return {"invocation": invocation_pin, "command": command,
                "arguments": arguments, "public_prompt_sha256": invocation["public_prompt_sha256"],
                "provider_admitted": False, "actual_retry_profile_verified": False,
                "count_requests": 0, "generation_requests": 0}
    finally:
        custody.close()


class ProviderCell(m.Cell):
    """Use the original tools after strict separate authority and cost admission."""
    def __init__(self, config_path, expected_config_sha256, native, *, campaign_path,
                 admission_path, expected_admission_sha256):
        self.custody = Custody()
        self.service_lock = self.router = None
        try:
            self.campaign, self.registration = campaign_authority(self.custody, campaign_path,
                self.custody.capture(config_path).value()["campaign_sha256"])
            admission_capture = self.custody.capture(admission_path)
            require(admission_capture.pin["sha256"] == hexsha(expected_admission_sha256), "provider admission digest differs")
            self.admission, self.admission_sha256 = admission_capture.value(), expected_admission_sha256
            exact(self.admission, "schema campaign_sha256 cell_config_sha256 cell_root context initial_state initial_ledger observer adapter executable controller_directory cli_source",
                  "provider admission fields differ")
            require(self.admission["schema"] == ADMISSION_SCHEMA, "provider admission schema differs")
            config_capture = self.custody.capture(config_path)
            require(config_capture.pin["sha256"] == hexsha(expected_config_sha256)
                    == self.admission["cell_config_sha256"], "provider cell config digest differs")
            self.config = config_capture.value()
            require(self.config["schema"] == "hepta.runtime.maintenance-cell-config.v1"
                    and self.config["origin"] == "provider" and self.config["provider_admitted"] is False
                    and self.config["provider_admission_status"] == STATUS
                    and self.config["campaign_sha256"] == self.admission["campaign_sha256"]
                    and self.config["registration"] == self.campaign["registration"]
                    and self.config["registration_sha256"] == COHORT
                    and self.config["tokens_limit"] == TOKENS and self.config["rounds_limit"] == 4
                    and self.config["mcp_observer_sha256"] == ORIGINAL_FILES["hia_maintenance_mcp.py"]
                    and self.config["provider_observer"] == self.admission["observer"], "provider configuration is not the frozen successor")
            self.root = canonical(self.config["root"])
            PrivateRoot(self.root).close()
            require(str(self.root) == self.admission["cell_root"] and Path(config_path) == self.root / "cell-config.json"
                    and Path(admission_path) == self.root / "provider-admission.json"
                    and self.config["context"] == self.admission["context"]
                    and re.fullmatch(r"maintenance:[0-9a-f]{64}", self.config["context"]), "cell root or context differs")
            index = next(i for i, row in enumerate(self.registration["tasks"]) if row["task_id"] == self.config["task_id"])
            require(self.config["arm"] in a.ARM_NAMES and self.root == Path(campaign_path).parent
                    / "provider-cells" / ("task-%02d-%s" % (index, self.config["arm"])), "cell escaped its one frozen slot")
            self.task = self.registration["tasks"][index]
            self.identity = cell_identity(self.admission["campaign_sha256"], self.campaign,
                                          self.task, index, self.config["arm"])
            start = uint(self.config["started_monotonic_ns"])
            unix = uint(self.config["started_unix_ns"])
            require(self.config["deadline_unix_ns"] == unix + WORK_NS and start <= time.monotonic_ns(),
                    "original observer deadline changed")
            intent = self.custody.capture(self.root / "prepare-intent.json").value()
            require(intent == {"campaign_sha256": self.admission["campaign_sha256"], "task_index": index,
                "arm": self.config["arm"], "started_monotonic_ns": start,
                "started_unix_ns": unix, "deadline_unix_ns": unix + WORK_NS}, "preparation claim or original clock changed")
            observer = self.custody.pin(self.admission["observer"])
            require(observer.path == Path(__file__).resolve(strict=True), "running provider observer is not the pinned source")
            adapter = self.custody.pin(self.admission["adapter"])
            require(adapter.path == HERE / "hia_maintenance_adapter.py"
                    and adapter.pin["sha256"] == ORIGINAL_FILES["hia_maintenance_adapter.py"], "original adapter pin differs")
            for name, expected in ORIGINAL_FILES.items():
                require(self.custody.capture(HERE / name).pin["sha256"] == expected, "staged original observer differs")
            executable = self.custody.pin(self.admission["executable"], private=False, maximum=4 << 30, keep=False)
            require(executable.pin["sha256"] == self.campaign["derived_cli_sha256"]
                    and executable.pin["mode"] & 0o100 and executable.pin["mode"] & ~0o755 == 0,
                    "frozen CLI executable differs")
            source_envelope(self.custody, self.admission["cli_source"], self.campaign)
            self.controller = canonical(self.admission["controller_directory"])
            PrivateRoot(self.controller).close()
            require(str(self.controller) == self.config["controller_directory"]
                    and self.controller == self.root / "controller", "controller output root differs")
            for key, path in (("initial_state", self.root / "state-000000.json"),
                              ("initial_ledger", self.root / "ledger/event-000000.json")):
                require(self.custody.pin(self.admission[key]).path == path, "initial journal location differs")
            require(type(native) is a.NativeNDU, "frozen native evaluator is required for both arms")
            native.admit()
            self.native = native
            descriptor = os.open(self.root / "service.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            self.service_lock = os.fdopen(descriptor, "a+b")
            lock_info = os.fstat(descriptor)
            require(stat.S_ISREG(lock_info.st_mode) and lock_info.st_nlink == 1
                    and lock_info.st_uid == os.geteuid() and stat.S_IMODE(lock_info.st_mode) == 0o600,
                    "observer service lock differs")
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.router = a.VersionRouter(self.root / "project", self.task["requirement"])
            self.oracle = m.reg.controller(Path(self.config["registration"]).parent / "private-oracles.json",
                                           Path(self.registration["python"]))
            require(self.oracle.oracle_sha256 == self.task["requirement"]["oracle_sha256"], "original private oracle authority differs")
            self.ledger = a.Ledger(self.root / "ledger")
            self.read_state()
            self.custody.verify()
        except BaseException:
            self.close()
            raise

    def remaining(self):
        return max(0, min(self.config["deadline_unix_ns"] - time.time_ns(),
            self.config["started_monotonic_ns"] + WORK_NS - time.monotonic_ns()))

    def read_state(self):
        _snapshot, self.state = observer_snapshot(self.custody, self.root,
            self.task["requirement_sha256"], active=False)
        return self.state

    def save_state(self, **changes):
        previous = copy.deepcopy(self.state)
        following = {**previous, **changes, "sequence": previous["sequence"] + 1,
                     "previous_sha256": digest(previous)}
        validate_state(following, self.task["requirement_sha256"], previous)
        pin = write_new(self.root / ("state-%06d.json" % following["sequence"]), following)
        self.custody.pin(pin)
        self.state = following

    def sync_provider_cost(self):
        self.read_state()
        names = [path.name for path in self.controller.iterdir()]
        require(all(re.fullmatch(r"request-[0-9]{6}\.(original|ingress|completion)\.json", name) for name in names),
                "unregistered controller output")
        indices = sorted({int(name[8:14]) for name in names})
        require(indices == list(range(1, len(indices) + 1)) and len(indices) <= TOKENS,
                "provider request receipts were removed, reordered or replaced")
        require(len(indices) >= self.state["provider_consumed_sequence"], "previously consumed provider receipts disappeared")
        spent, previous = 0, None
        for sequence in indices:
            base = self.controller / ("request-%06d" % sequence)
            paths = [Path(str(base) + suffix) for suffix in (".original.json", ".ingress.json", ".completion.json")]
            require(all(path.exists() for path in paths), "original provider ingress has no complete settlement; spend remains unknown")
            ingress, completion = (self.custody.capture(path, maximum=8 << 20) for path in paths[1:])
            value = completion.value(canonical_bytes=True)
            require(value["sequence"] == sequence, "completion sequence differs from its immutable name")
            charge = completion_cost(self.custody, self.campaign, self.admission, self.admission_sha256,
                self.config, self.identity, ingress, completion, previous, spent)
            spent += charge
            previous = completion.pin["sha256"]
            if sequence <= self.state["provider_consumed_sequence"]:
                if sequence == self.state["provider_consumed_sequence"]:
                    require(self.state["provider_completion_sha256"] == previous
                            and self.state["model_tokens"] == spent, "state lost previously settled cost")
                continue
            # Append the cost first. A crash after this append can consume the
            # same receipt once on recovery without duplicating the ledger cost.
            self.ledger = a.Ledger(self.root / "ledger")
            existing = [row for row in self.ledger.events if row["phase"] == "model"
                        and row["receipt_sha256"] == completion.pin["sha256"]]
            if existing:
                require(len(existing) == 1 and existing[0]["status"] == "PASS"
                        and existing[0]["model_tokens"] == charge
                        and existing[0]["start_monotonic_ns"] == value["started_monotonic_ns"]
                        and existing[0]["end_monotonic_ns"] == value["ended_monotonic_ns"],
                        "previous model cost event differs")
            else:
                self.ledger.add("model", "PASS", start=value["started_monotonic_ns"],
                    end=value["ended_monotonic_ns"], receipt=completion.pin["sha256"], tokens=charge)
                root = PrivateRoot(self.root / "ledger")
                os.fsync(root.fd)
                root.close()
            self.save_state(model_tokens=spent, tokens_remaining_for_forecast=TOKENS - spent,
                provider_consumed_sequence=sequence, provider_completion_sha256=previous)
        self.custody.verify()
        return {"settled_requests": len(indices), "known_conservative_tokens": spent if indices else None,
                "provider_admitted_by_preparation": False}

    def retain_provider_hold(self, error):
        if self.state["halted"]:
            return
        began = time.monotonic_ns()
        path = self.root / ("provider-hold-%06d.json" % self.state["sequence"])
        pin = write_new(path, {"schema": "hepta.runtime.maintenance-provider-hold.v1", "status": "HOLD",
            "admission_sha256": self.admission_sha256, "known_settled_tokens": self.state["model_tokens"],
            "error_type": type(error).__name__, "reason": str(error),
            "unknown_usage_is_zero": False, "replacement_or_generation_retry_authorized": False})
        self.ledger.add("model", "HOLD", start=began, end=time.monotonic_ns(), receipt=pin["sha256"], tokens=None)
        self.save_state(halted=True, provider_unknown_spend=True, tokens_remaining_for_forecast=0)

    def invoke(self, name, arguments):
        try:
            settled = self.sync_provider_cost()
            require(settled["settled_requests"] > 0
                    and settled["known_conservative_tokens"] is not None,
                    "business tools require an original completed provider request")
        except (ValueError, KeyError, TypeError, OSError) as error:
            self.retain_provider_hold(error)
            return {"status": "HOLD", "reason": "original provider evidence is incomplete or changed; no retry is authorized",
                    "original_deadline_unchanged": True}
        return super().invoke(name, arguments)

    def public_status(self):
        return {**super().public_status(), "tokens_remaining_for_forecast": self.state["tokens_remaining_for_forecast"],
                "settled_provider_requests": self.state["provider_consumed_sequence"],
                "provider_usage_unknown": self.state["provider_unknown_spend"]}

    def close(self):
        if self.router is not None:
            self.router.close()
            self.router = None
        if self.service_lock is not None:
            self.service_lock.close()
            self.service_lock = None
        self.custody.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cell-config", type=Path, required=True)
    parser.add_argument("--expected-config-sha256", required=True)
    parser.add_argument("--campaign", type=Path, required=True)
    parser.add_argument("--provider-admission", type=Path, required=True)
    parser.add_argument("--expected-provider-admission-sha256", required=True)
    parser.add_argument("--native-evaluator", type=Path, required=True)
    parser.add_argument("--native-build-receipt", type=Path, required=True)
    parser.add_argument("--native-source", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "paid observer requires -I -B and enabled assertions")
    native = a.NativeNDU(args.native_evaluator, args.native_build_receipt, args.native_source)
    cell = ProviderCell(args.cell_config, args.expected_config_sha256, native,
        campaign_path=args.campaign, admission_path=args.provider_admission,
        expected_admission_sha256=args.expected_provider_admission_sha256)
    try:
        m.serve(cell)
    finally:
        cell.close()


if __name__ == "__main__":
    main()
