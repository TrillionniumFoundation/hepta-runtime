# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded read-only kernel/audit window evidence, with no attribution authority.

The observation belongs to one newly owned qualification case. It never changes
the Worker, unit, policy, original timeout, terminal result or cleanup decision.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import select
import selectors
import signal
import subprocess
import time
import uuid

import protocol as p

STDOUT_LIMIT = 1 << 20
STDERR_LIMIT = 16 << 10
RECORD_LIMIT = 1024
CAPTURE_SECONDS = 3.0
JOURNALCTL = "/usr/bin/journalctl"


def error_value(error):
    return {"error": type(error).__name__ + ": " + str(error),
            "errno": getattr(error, "errno", None)}


def clock_snapshot():
    before = time.monotonic_ns()
    realtime = time.time_ns()
    after = time.monotonic_ns()
    fd = os.open("/proc/sys/kernel/random/boot_id",
                 os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        raw = os.read(fd, 65)
    finally:
        os.close(fd)
    if not raw or len(raw) > 64:
        raise ValueError("boot identity exceeded its observation bound")
    boot = str(uuid.UUID(raw.decode("ascii").strip()))
    return {"boot_id": boot, "realtime_ns": realtime,
            "monotonic_before_ns": before, "monotonic_after_ns": after,
            "observer_pid": os.getpid(), "observer_uid": os.getuid(),
            "observer_euid": os.geteuid()}


def bounded_capture(argv, *, seconds=CAPTURE_SECONDS,
                    stdout_limit=STDOUT_LIMIT, stderr_limit=STDERR_LIMIT):
    """Retain bounded stream prefixes and reap only this owned observer child.

    In particular, do not poll/wait/reap the leader before signaling its group:
    an exited, unreaped leader reserves the original PID/PGID while children may
    still hold the output pipes. No signal is sent after the leader is reaped.
    Killing that group does not prove the absence of escaped descendants.
    """
    if not 0 < seconds <= CAPTURE_SECONDS:
        raise ValueError("observer time bound differs")
    if not 0 <= stdout_limit <= STDOUT_LIMIT or not 0 <= stderr_limit <= STDERR_LIMIT:
        raise ValueError("observer byte bound differs")
    started = time.monotonic()
    deadline = started + seconds
    read_deadline = deadline - min(0.5, seconds / 4)
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    limits = {"stdout": stdout_limit, "stderr": stderr_limit}
    eof = {name: False for name in buffers}
    result = {"argv": list(argv), "budget_seconds": seconds,
              "stream_limits": limits, "command_started": False,
              "exit_code": None, "stop_reason": None,
              "leader_reaped": False, "group_stop_requested": False,
              "process_group_quiescence_verified": False}
    child = None
    pidfd = None
    try:
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 env=p.env(), close_fds=True, start_new_session=True)
        result["command_started"] = True
        result["observer_child_pid"] = child.pid
        pidfd = os.pidfd_open(child.pid)
        with selectors.DefaultSelector() as selector:
            for name in buffers:
                stream = getattr(child, name)
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
            while selector.get_map():
                remaining = read_deadline - time.monotonic()
                if remaining <= 0:
                    result["stop_reason"] = "observation_deadline"
                    break
                stop = False
                for key, _ in selector.select(remaining):
                    name = key.data
                    left = limits[name] - len(buffers[name])
                    try:
                        raw = os.read(key.fd, min(65536, left + 1))
                    except BlockingIOError:
                        continue
                    if not raw:
                        eof[name] = True
                        selector.unregister(key.fileobj)
                    elif len(raw) > left:
                        buffers[name].extend(raw[:left])
                        result["stop_reason"] = name + "_byte_limit"
                        result["excess_byte_observed"] = True
                        stop = True
                        break
                    else:
                        buffers[name].extend(raw)
                if stop:
                    break
    except Exception as error:
        result["observation_error"] = error_value(error)
        result["stop_reason"] = result["stop_reason"] or "observation_error"
    finally:
        if child is not None:
            # pidfd readiness observes exit without reaping or releasing PGID.
            if pidfd is not None:
                wait = min(0.1, max(0, (deadline - time.monotonic()) / 2))
                try:
                    result["leader_exit_observed_before_group_stop"] = bool(
                        select.select([pidfd], [], [], wait)[0])
                except Exception as error:
                    result["leader_observation_error"] = error_value(error)
            try:
                os.killpg(child.pid, signal.SIGKILL)
                result["group_stop_requested"] = True
            except ProcessLookupError:
                result["group_absent_at_stop"] = True
            except Exception as error:
                result["group_stop_error"] = error_value(error)
            for name in buffers:
                stream = getattr(child, name)
                if stream is not None:
                    stream.close()
            try:
                result["exit_code"] = child.wait(timeout=max(0, deadline - time.monotonic()))
                result["leader_reaped"] = True
            except Exception as error:
                result["leader_reap_error"] = error_value(error)
            if pidfd is not None:
                os.close(pidfd)
    result["streams"] = {
        name: {"raw": bytes(raw), "eof_observed": eof[name],
               "prefix_only": not eof[name]}
        for name, raw in buffers.items()}
    result["elapsed_seconds"] = time.monotonic() - started
    result["completion_after_deadline"] = result["elapsed_seconds"] > seconds
    if result["completion_after_deadline"]:
        result["stop_reason"] = result["stop_reason"] or "completion_after_deadline"
    result["command_transport_complete"] = (
        result["leader_reaped"] and all(eof.values())
        and result["stop_reason"] is None)
    return result


def record_shape(raw, boot_id):
    """Validate bounded journal envelopes; never attribute their MESSAGE text."""
    count = 0
    try:
        for line in raw.splitlines():
            if not line:
                raise ValueError("empty journal JSON line")
            count += 1
            if count > RECORD_LIMIT + 1:
                raise ValueError("journal record count exceeded request limit")
            value = p.decode(line)
            if (type(value) is not dict or value.get("_BOOT_ID") != uuid.UUID(boot_id).hex
                    or value.get("_TRANSPORT") not in ("kernel", "audit")):
                raise ValueError("journal record boot or transport differs")
        return {"decoded_record_count": count, "envelopes_valid": True,
                "record_limit_reached": count >= RECORD_LIMIT + 1}
    except Exception as error:
        return {"decoded_record_count": count, "envelopes_valid": False,
                "record_limit_reached": count >= RECORD_LIMIT + 1,
                **error_value(error)}


class KernelAuditWindow:
    def __init__(self, root, bindings):
        self.root = Path(root)
        self.before_raw = None
        self.observation = {
            "schema": "hepta.runtime.original-worker-kernel-audit-window.v1",
            "diagnostic_only": True, "execution_proved": False,
            "lease_release_authorized": False, "permission_cause_determined": False,
            "audit_history_complete": False, "kernel_events_attributed_to_worker": False,
            "failed_exec_child_pid_observed": False, "other_identity_selected": False,
            "original_bindings": {key: bindings[key] for key in (
                "job_id", "unit", "request_digest", "subject_sha256")},
            "observer_identity_is_failed_exec_identity": False,
            "status": "NOT_STARTED"}

    def start(self):
        try:
            self.observation["before_start"] = clock_snapshot()
            self.before_raw = p.canonical({
                "schema": "hepta.runtime.original-worker-kernel-audit-anchor.v1",
                "clock": self.observation["before_start"],
                "original_bindings": self.observation["original_bindings"]})
            name = "kernel-audit-before-start.json"
            p.publish(self.root / name, self.before_raw)
            if p.capture(self.root / name) != self.before_raw:
                raise ValueError("original pre-start observation changed")
            self.observation["anchor"] = {
                "path": name, "bytes": len(self.before_raw),
                "sha256": hashlib.sha256(self.before_raw).hexdigest()}
            self.observation["status"] = "ANCHORED"
        except Exception as error:
            self.observation["status"] = "ANCHOR_UNAVAILABLE"
            self.observation["anchor_error"] = error_value(error)

    def failed(self):
        try:
            self.observation["at_first_failure"] = clock_snapshot()
        except Exception as error:
            self.observation["failure_clock_error"] = error_value(error)

    def finish(self, report):
        """Called after original cleanup; secondary failures preserve its result."""
        report["kernel_audit_window"] = self.observation
        if report.get("status") != "FAIL":
            self.observation["status"] = "NOT_REQUESTED_FOR_SUCCESS"
            return
        try:
            before = self.observation.get("before_start")
            if self.observation["status"] != "ANCHORED" or before is None:
                raise ValueError("original pre-start anchor was not durably retained")
            if p.capture(self.root / "kernel-audit-before-start.json") != self.before_raw:
                raise ValueError("original pre-start anchor changed")
            after = clock_snapshot()
            self.observation["after_original_cleanup"] = after
            if before["boot_id"] != after["boot_id"]:
                raise ValueError("kernel boot changed across the original case")
            realtime_delta = after["realtime_ns"] - before["realtime_ns"]
            monotonic_delta = after["monotonic_before_ns"] - before["monotonic_before_ns"]
            self.observation["wall_clock_delta_consistent"] = (
                realtime_delta >= 0 and monotonic_delta >= 0
                and abs(realtime_delta - monotonic_delta) <= 1_000_000_000)
            if not self.observation["wall_clock_delta_consistent"]:
                raise ValueError("wall clock changed across the original observation window")
            if realtime_delta > 120_000_000_000:
                raise ValueError("original observation window exceeds the two-minute bound")
            # One-second rounding margins retain possible delivery neighbours.
            # They are explicitly not evidence of causality or child identity.
            since = max(0, before["realtime_ns"] // 1_000_000_000 - 1)
            until = (after["realtime_ns"] + 999_999_999) // 1_000_000_000 + 1
            # journalctl's boot descriptor takes 32 hexadecimal digits, while
            # the retained kernel UUID keeps its original canonical spelling.
            argv = [JOURNALCTL, "--system", "--boot=" + uuid.UUID(before["boot_id"]).hex,
                    "--output=json", "--all", "--no-pager", "--quiet",
                    "--since=@" + str(since), "--until=@" + str(until),
                    "--lines=+" + str(RECORD_LIMIT + 1),
                    "_TRANSPORT=kernel", "_TRANSPORT=audit"]
            self.observation["query_window"] = {
                "since_realtime_seconds": since, "until_realtime_seconds": until,
                "same_boot_required": True, "timestamp_is_journal_receive_time": True,
                "per_event_syscall_time_or_pid_binding_established": False}
            captured = bounded_capture(argv)
            streams = captured.pop("streams")
            self.observation["transport"] = captured
            self.observation["original_streams"] = {}
            for stream, item in streams.items():
                raw = item.pop("raw")
                name = "kernel-audit." + stream + ".bin"
                p.publish(self.root / name, raw)
                if p.capture(self.root / name, STDOUT_LIMIT) != raw:
                    raise ValueError("retained kernel observation differs")
                self.observation["original_streams"][stream] = {
                    **item, "path": name, "bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest()}
                if stream == "stdout":
                    self.observation["journal_envelopes"] = record_shape(raw, before["boot_id"])
            shape = self.observation["journal_envelopes"]
            self.observation["status"] = (
                "RAW_WINDOW_RETAINED" if captured["command_transport_complete"]
                and captured["exit_code"] == 0 and shape["envelopes_valid"]
                and not shape["record_limit_reached"] else "PARTIAL_OR_UNAVAILABLE")
        except Exception as error:
            self.observation["status"] = "UNAVAILABLE"
            self.observation["observation_error"] = error_value(error)
