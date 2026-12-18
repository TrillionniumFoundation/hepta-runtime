# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Finite read-only observation of the original qualification supervisor.

These observations diagnose host capabilities. They are never consumed by the
Worker, keeper, lease policy, or the formal qualification success predicate.
Missing or expired process custody remains unavailable rather than being
reconstructed from a replacement PID or unit.
"""
from __future__ import annotations
import hashlib
import os
from pathlib import Path
import re
import select
import threading
import time

import protocol


def require(value, message):
    if not value:
        raise ValueError(message)


def kernel_read(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        raw = os.read(descriptor, 65537)
        require(len(raw) <= 65536, "kernel context observation exceeds bound")
        return raw
    finally:
        os.close(descriptor)


def bind_origin(origin, request, bindings, boot, uid):
    require(type(origin) is dict and type(request) is dict
            and origin.get("schema") == "hepta.hia.worker-cgroup-origin.v1",
            "original process binding is not an object")
    for field in ("job_id", "request_digest", "subject_sha256"):
        require(origin.get(field) == bindings[field], "original context binding differs: " + field)
    require(origin.get("unit") == bindings["unit"] + ".service"
            and origin.get("boot_id") == boot
            and type(origin.get("supervisor_uid")) is int
            and origin["supervisor_uid"] == uid,
            "original context boot, unit or user differs")
    require(request.get("job_id") == bindings["job_id"]
            and request.get("request_digest") == bindings["request_digest"]
            and type(origin.get("launch_nonce")) is str
            and re.fullmatch("[0-9a-f]{32}", origin["launch_nonce"]) is not None
            and origin["launch_nonce"] == request.get("launch_nonce"),
            "original context launch identity differs")
    pid, ticks = origin.get("supervisor_pid"), origin.get("supervisor_start_ticks")
    require(type(pid) is int and 1 < pid <= 2147483647
            and type(ticks) is str and re.fullmatch("[0-9]{1,20}", ticks) is not None,
            "original context process identity differs")
    return pid, int(ticks)


def observe_original(directory, bindings):
    origin_raw = protocol.capture(directory / "worker-release-cgroup.json")
    request_raw = protocol.capture(directory / "request.json")
    origin, request = protocol.decode(origin_raw), protocol.decode(request_raw)
    boot = kernel_read("/proc/sys/kernel/random/boot_id").decode("ascii").strip()
    pid, ticks = bind_origin(origin, request, bindings, boot, os.geteuid())
    require(protocol.ticks(pid) == ticks, "original supervisor incarnation changed")
    descriptor = os.pidfd_open(pid)
    try:
        require(protocol.ticks(pid) == ticks and not select.select([descriptor], [], [], 0)[0],
                "original supervisor was replaced or already exited")
        root = Path("/proc") / str(pid)
        fields = {}
        for name in ("attr/current", "status", "uid_map", "gid_map", "cgroup"):
            try:
                raw = kernel_read(root / name)
                fields[name] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                                "text": raw.decode(errors="replace")}
            except OSError as error:
                fields[name] = {"read_errno": error.errno}
        namespaces = {}
        for name in ("user", "mnt", "pid", "cgroup", "net"):
            try:
                namespaces[name] = {"original": os.readlink(root / "ns" / name),
                                    "observer": os.readlink(Path("/proc/self/ns") / name)}
            except OSError as error:
                namespaces[name] = {"read_errno": error.errno}
        require(protocol.ticks(pid) == ticks and not select.select([descriptor], [], [], 0)[0],
                "original supervisor exited during context observation")
        require(protocol.capture(directory / "worker-release-cgroup.json") == origin_raw
                and protocol.capture(directory / "request.json") == request_raw,
                "original context bindings changed during observation")
        return {"status": "CAPTURED_ORIGINAL_SUPERVISOR_CONTEXT", "origin": origin,
                "origin_sha256": hashlib.sha256(origin_raw).hexdigest(),
                "request_file_sha256": hashlib.sha256(request_raw).hexdigest(),
                "original_process_alive_before_and_after": True,
                "kernel_fields": fields, "namespaces": namespaces}
    finally:
        os.close(descriptor)


class SupervisorObserver:
    """Sample only this case's original process, for at most thirty seconds."""
    def __init__(self, directory, bindings):
        self.directory, self.bindings = Path(directory), dict(bindings)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, name="original-worker-context", daemon=True)
        self.result = {"schema": "hepta.runtime.original-worker-context-diagnostic.v1",
                       "status": "UNAVAILABLE", "attempts": 0, "diagnostic_only": True,
                       "security_policy_changed": False, "exec_success_proved": False,
                       "lease_release_authorized": False, "replacement_process_observed": False}

    def start(self):
        self.thread.start()

    def run(self):
        deadline = time.monotonic() + 30
        while not self.stop.is_set() and time.monotonic() < deadline:
            self.result["attempts"] += 1
            try:
                captured = observe_original(self.directory, self.bindings)
                self.result.update(captured)
                self.result.pop("last_error", None)
                return
            except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
                self.result["last_error"] = type(error).__name__ + ": " + str(error)
            self.stop.wait(0.01)

    def finish(self):
        self.stop.set()
        if self.thread.ident is not None:
            self.thread.join(timeout=1)
        if self.thread.is_alive():
            return {"schema": self.result["schema"], "status": "UNAVAILABLE",
                    "diagnostic_only": True, "error": "read-only observation did not finish",
                    "security_policy_changed": False, "exec_success_proved": False,
                    "lease_release_authorized": False, "replacement_process_observed": False}
        return dict(self.result)
