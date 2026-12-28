# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded read-only kernel/audit window evidence, with no attribution authority.

The observation belongs to one newly owned qualification case. It never changes
the Worker, unit, policy, original timeout, terminal result or cleanup decision.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import stat
import sys
import os
from pathlib import Path
import select
import selectors
import signal
import subprocess
import time
import uuid

if __name__ != "__main__":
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



PLATFORM_PROFILE = "unprivileged_userns"
PLATFORM_FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
                   "st_size", "st_mtime_ns", "st_ctime_ns")


def platform_read(path, limit, *, directory=None, keep=True):
    """One bounded read through a new descriptor; never follow the final link."""
    row = {"path": str(path), "status": "UNAVAILABLE", "complete": False}
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=directory)
        before = os.fstat(fd)
        stamp = lambda s: {key: getattr(s, key) for key in PLATFORM_FIELDS}
        row["physical_before"] = stamp(before)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("platform observation is not a regular single-link file")
        hashed, chunks, size = hashlib.sha256(), [], 0
        while True:
            raw = os.read(fd, min(65536, limit - size + 1))
            if not raw:
                break
            size += len(raw)
            if size > limit:
                raise ValueError("platform observation exceeds its byte bound")
            hashed.update(raw)
            if keep:
                chunks.append(raw)
        row["physical_after"] = stamp(os.fstat(fd))
        row["path_after"] = stamp(os.stat(path, dir_fd=directory, follow_symlinks=False))
        if row["physical_before"] != row["physical_after"] or row["physical_after"] != row["path_after"]:
            raise ValueError("platform observation changed during its read")
        row.update(status="OBSERVED", complete=True, bytes=size, sha256=hashed.hexdigest())
        return row, b"".join(chunks) if keep else None
    except Exception as error:
        row.update(error_value(error))
        return row, None
    finally:
        if fd is not None:
            os.close(fd)


def platform_revision(directory):
    """Read one AppArmor namespace-revision record, not an EOF stream.

    ns_revision_read in security/apparmor/apparmorfs.c publishes a decimal
    long plus newline; another read on that fd can wait or return EAGAIN.
    Each before/after observation therefore opens its own descriptor.
    """
    row = {"path": "revision", "status": "UNAVAILABLE", "complete": False,
           "record_protocol": "apparmor-namespace-revision-decimal-line-v1",
           "read_calls": 0, "eof_required": False, "descriptor_closed": False}
    fd = None
    raw = None
    try:
        if type(directory) is not int or directory < 0:
            raise ValueError("revision requires the bound policy directory")
        fd = os.open("revision", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=directory)
        stamp = lambda s: {key: getattr(s, key) for key in PLATFORM_FIELDS}
        before = os.fstat(fd)
        row["physical_before"] = stamp(before)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("revision is not a regular single-link interface")
        row["read_calls"] = 1
        raw = os.read(fd, 32)
        if (re.fullmatch(rb"(?:0|[1-9][0-9]{0,18})\n", raw) is None
                or int(raw[:-1]) > (1 << 63) - 1):
            raise ValueError("revision is not one complete canonical decimal-line record")
        row["physical_after"] = stamp(os.fstat(fd))
        row["path_after"] = stamp(os.stat("revision", dir_fd=directory, follow_symlinks=False))
        if row["physical_before"] != row["physical_after"] or row["physical_after"] != row["path_after"]:
            raise ValueError("revision identity changed during its record read")
        row.update(status="OBSERVED", complete=True, bytes=len(raw),
                   sha256=hashlib.sha256(raw).hexdigest(), revision=int(raw[:-1]))
    except Exception as error:
        row.update(status="UNAVAILABLE", complete=False, **error_value(error))
        raw = None
    finally:
        if fd is not None:
            try:
                os.close(fd)
                row["descriptor_closed"] = True
            except Exception as error:
                row.update(status="UNAVAILABLE", complete=False, **error_value(error))
                raw = None
    return row, raw


def platform_text(path, limit=65536, *, directory=None):
    row, raw = platform_read(path, limit, directory=directory)
    if raw is not None:
        try:
            row["text"] = raw.decode("utf-8")
        except UnicodeError as error:
            row.update(status="UNAVAILABLE", complete=False, **error_value(error))
    return row


def platform_policy():
    """Read the fixed reported profile through a bound AppArmor policy directory.

    Only the known policy magic link is followed. Its raw-data links are parsed
    into directory-relative components and never opened as arbitrary symlinks.
    A later policy observation is not proof of the policy at the failed exec.
    """
    result = {"status": "UNAVAILABLE", "profile": PLATFORM_PROFILE,
              "policy_at_failed_exec_proved": False,
              "source_file_is_loaded_policy": False}
    descriptors = []
    try:
        root = "/sys/kernel/security/apparmor/policy"
        policy = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        descriptors.append(policy)
        result["policy_directory"] = {key: getattr(os.fstat(policy), key) for key in PLATFORM_FIELDS}
        revision, revision_raw = platform_revision(policy)
        result["revision_before"] = revision
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
        profiles = os.open("profiles", flags, dir_fd=policy); descriptors.append(profiles)
        names = []
        with os.scandir(profiles) as entries:
            for entry in entries:
                names.append(entry.name)
                if len(names) > 1024:
                    raise ValueError("loaded profile directory exceeds its bound")
        candidates = [name for name in sorted(names)
                      if re.fullmatch(r"unprivileged_userns\.[0-9]+", name)]
        if len(candidates) != 1:
            raise ValueError("fixed loaded profile is unavailable or not unique")
        name = candidates[0]
        profile = os.open(name, flags, dir_fd=profiles); descriptors.append(profile)
        result["profile_directory"] = name
        result["name"] = platform_text("name", 1024, directory=profile)
        if result["name"].get("text") != PLATFORM_PROFILE + "\n":
            raise ValueError("loaded profile name differs")
        result["mode"] = platform_text("mode", 128, directory=profile)
        result["attach"] = platform_text("attach", 4096, directory=profile)
        links = {}
        for key, leaf in (("raw_data", "raw_data"), ("raw_sha256", "sha256"), ("raw_abi", "abi")):
            link = os.readlink(key, dir_fd=profile)
            match = re.fullmatch(r"\.\./\.\./raw_data/([0-9]+)/" + leaf, link)
            if match is None:
                raise ValueError("loaded policy export link is outside its fixed directory")
            links[key] = {"target": link, "directory": match[1], "leaf": leaf}
        if len({row["directory"] for row in links.values()}) != 1:
            raise ValueError("loaded policy exports select different bundles")
        result["export_links_before"] = links
        pool = os.open("raw_data", flags, dir_fd=policy); descriptors.append(pool)
        bundle = os.open(links["raw_data"]["directory"], flags, dir_fd=pool); descriptors.append(bundle)
        result["export_sha256"] = platform_text("sha256", 256, directory=bundle)
        result["export_abi"] = platform_text("abi", 256, directory=bundle)
        result["export_bytes"], raw = platform_read("raw_data", 256 << 10, directory=bundle)
        if raw is not None:
            result["export_bytes"]["base64"] = base64.b64encode(raw).decode("ascii")
            result["export_sha256_matches_bytes"] = (
                result["export_sha256"].get("text", "").strip()
                == result["export_bytes"]["sha256"])
        result["export_scope"] = "kernel-exported load bundle containing the selected profile"
        result["export_links_after"] = {key: os.readlink(key, dir_fd=profile) for key in links}
        if result["export_links_after"] != {key: row["target"] for key, row in links.items()}:
            raise ValueError("loaded policy export changed during observation")
        revision_after, after_raw = platform_revision(policy)
        result["revision_after"] = revision_after
        if revision_raw is None or revision != revision_after or revision_raw != after_raw:
            raise ValueError("loaded policy revision was unavailable or changed")
        name_after = platform_text("name", 1024, directory=profile)
        mode_after = platform_text("mode", 128, directory=profile)
        if result["name"] != name_after or result["mode"] != mode_after:
            raise ValueError("loaded profile changed during observation")
        result["status"] = "OBSERVED" if raw is not None else "PARTIAL_OR_UNAVAILABLE"
    except Exception as error:
        result.update(error_value(error))
    finally:
        for fd in reversed(descriptors):
            os.close(fd)
    return result


def platform_packages(release):
    observation, raw = platform_read("/var/lib/dpkg/status", 16 << 20)
    wanted = {"apparmor", "apparmor-utils", "libapparmor1",
              "linux-image-" + release, "linux-image-unsigned-" + release,
              "linux-modules-" + release, "linux-modules-extra-" + release}
    result = {"database": observation, "selected_packages": {}, "package_authentication_proved": False}
    if raw is not None:
        try:
            for paragraph in raw.split(b"\n\n"):
                lines = paragraph.splitlines()
                package = [line[9:] for line in lines if line.startswith(b"Package: ")]
                if len(package) == 1 and package[0].decode("ascii") in wanted:
                    name = package[0].decode("ascii")
                    if name in result["selected_packages"] or len(paragraph) > 65536:
                        raise ValueError("selected package record is duplicated or oversized")
                    result["selected_packages"][name] = {
                        "text": paragraph.decode("utf-8"), "bytes": len(paragraph),
                        "sha256": hashlib.sha256(paragraph).hexdigest()}
            result["missing_packages"] = sorted(wanted - set(result["selected_packages"]))
        except Exception as error:
            result.update(error_value(error))
    return result


def platform_context(expected_boot):
    if str(uuid.UUID(expected_boot)) != expected_boot:
        raise ValueError("noncanonical platform boot selector")
    result = {"schema": "hepta.runtime.failed-worker-platform-context.v1",
              "status": "UNAVAILABLE", "diagnostic_only": True,
              "permission_cause_determined": False, "kernel_event_birth_identity_proved": False,
              "boot_image_identity_proved": False, "execution_proved": False,
              "lease_release_authorized": False, "security_policy_changed": False,
              "other_identity_selected": False, "observer_identity_is_failed_exec_identity": False,
              "expected_boot_id": expected_boot, "uid": os.getuid(), "euid": os.geteuid()}
    before = os.uname()
    result["uname_before"] = dict(zip(("sysname", "nodename", "release", "version", "machine"), before))
    boot = platform_text("/proc/sys/kernel/random/boot_id", 64)
    result["boot_before"] = boot
    if boot.get("text") != expected_boot + "\n":
        return result
    release = before.release
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", release) is None:
        raise ValueError("kernel release cannot select a fixed file")
    paths = (
        "/proc/version", "/proc/version_signature",
        "/sys/module/apparmor/parameters/enabled",
        "/sys/module/apparmor/parameters/hash_policy",
        "/sys/module/apparmor/parameters/export_binary",
        "/sys/kernel/security/lsm", "/sys/kernel/security/apparmor/profiles",
        "/sys/kernel/security/apparmor/.ns_name", "/sys/kernel/security/apparmor/.ns_level",
        "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
        "/proc/sys/kernel/apparmor_restrict_unprivileged_unconfined",
        "/etc/apparmor.d/unprivileged_userns", "/etc/apparmor.d/abi/4.0",
        "/boot/config-" + release)
    result["files"] = {path: platform_text(path, 512 << 10) if path == "/boot/config-" + release
                       else platform_text(path) for path in paths}
    notes, raw = platform_read("/sys/kernel/notes", 65536)
    if raw is not None:
        notes["base64"] = base64.b64encode(raw).decode("ascii")
    result["kernel_notes"] = notes
    result["installed_image_file"] = platform_read("/boot/vmlinuz-" + release, 64 << 20, keep=False)[0]
    result["installed_file_is_boot_image_proof"] = False
    result["packages"] = platform_packages(release)
    result["loaded_policy"] = platform_policy()
    result["boot_after"] = platform_text("/proc/sys/kernel/random/boot_id", 64)
    result["uname_after"] = dict(zip(("sysname", "nodename", "release", "version", "machine"), os.uname()))
    if result["boot_after"] == boot and result["uname_after"] == result["uname_before"]:
        result["status"] = "OBSERVED_SAME_BOOT_CONTEXT"
    return result


def capture_platform_context(root, report, observation, deadline):
    """Use only time left after the original journal query in its three seconds."""
    result = {"schema": "hepta.runtime.failed-worker-platform-capture.v1",
              "status": "NOT_REQUESTED_NO_BOUND_REFUSAL", "diagnostic_only": True,
              "permission_cause_determined": False, "kernel_event_birth_identity_proved": False,
              "execution_proved": False, "lease_release_authorized": False,
              "security_policy_changed": False, "other_identity_selected": False,
              "shared_observation_budget_seconds": CAPTURE_SECONDS}
    try:
        files = report.get("failure_observations", {}).get("files", {})
        retained = files.get("worker-release-launch-diagnostic.json", {})
        if retained.get("status") != "retained":
            return result
        if deadline <= time.monotonic():
            result["status"] = "UNAVAILABLE_ORIGINAL_OBSERVER_DEADLINE"
            return result
        if retained.get("path") != "failed-original-worker-release-launch-diagnostic.json":
            raise ValueError("platform input is not the original retained diagnostic")
        raw = p.capture(Path(root) / retained["path"], 65536)
        if len(raw) != retained.get("bytes") or hashlib.sha256(raw).hexdigest() != retained.get("sha256"):
            raise ValueError("original launch diagnostic changed")
        diagnostic = p.decode(raw)
        if diagnostic != retained.get("value"):
            raise ValueError("decoded launch diagnostic changed")
        child, popen = diagnostic.get("child_preexec", {}), diagnostic.get("failed_popen", {})
        record = child.get("record", {})
        boot = observation["before_start"]["boot_id"]
        if not (diagnostic.get("errno") == 13 and type(diagnostic.get("errno")) is int
                and diagnostic.get("error_type") == "PermissionError"
                and re.fullmatch(r"/proc/self/fd/[0-9]+", diagnostic.get("target", ""))
                and child.get("status") == "observed"
                and child.get("child_birth_identity_observed") is True
                and type(child.get("bytes")) is int and child["bytes"] == len(p.canonical(record)[:-1])
                and child.get("sha256") == hashlib.sha256(p.canonical(record)[:-1]).hexdigest()
                and re.fullmatch(r"[1-9][0-9]*", record.get("start_ticks", ""))
                and popen.get("status") == "observed" and popen.get("original_wait_observed") is True
                and popen.get("constructor_returned") is False
                and popen.get("source") == "original_cpython_popen_exception_traceback"
                and type(record.get("pid")) is int and record["pid"] > 0
                and popen.get("child_pid") == record["pid"]
                and record.get("parent_pid") == diagnostic.get("pid")
                and record.get("boot_id") == {"complete": True, "text": boot + "\n"}
                and record.get("kernel_context", {}).get("lsm_current") == {
                    "status": "observed", "value": {"complete": True,
                    "text": PLATFORM_PROFILE + " (enforce)\n"}}):
            return result
        result["original_diagnostic"] = {key: retained[key] for key in ("path", "bytes", "sha256")}
        result["original_bindings"] = observation["original_bindings"]
        result["original_child"] = {"pid": record["pid"], "start_ticks": record.get("start_ticks"),
                                    "boot_id": boot, "target": diagnostic["target"]}
        remaining = deadline - time.monotonic()
        result["remaining_seconds"] = max(0, remaining)
        if remaining <= 0:
            result["status"] = "UNAVAILABLE_ORIGINAL_OBSERVER_DEADLINE"
            return result
        argv = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                "--capture-platform-context", boot]
        captured = bounded_capture(argv, seconds=min(CAPTURE_SECONDS, remaining))
        streams = captured.pop("streams")
        result["transport"] = captured
        result["streams"] = {}
        decoded = None
        for name, row in streams.items():
            raw = row.pop("raw")
            path = "platform-context." + name + ".bin"
            p.publish(Path(root) / path, raw)
            if p.capture(Path(root) / path, STDOUT_LIMIT) != raw:
                raise ValueError("retained platform observation changed")
            result["streams"][name] = {**row, "path": path, "bytes": len(raw),
                                       "sha256": hashlib.sha256(raw).hexdigest()}
            if name == "stdout" and row["eof_observed"] and not row["prefix_only"]:
                try:
                    decoded = p.decode(raw)
                except Exception:
                    pass
        complete = (captured["command_transport_complete"] is True
                    and type(captured["exit_code"]) is int and captured["exit_code"] == 0
                    and type(decoded) is dict
                    and decoded.get("schema") == "hepta.runtime.failed-worker-platform-context.v1"
                    and decoded.get("status") == "OBSERVED_SAME_BOOT_CONTEXT"
                    and decoded.get("expected_boot_id") == boot
                    and decoded.get("boot_before", {}).get("text") == boot + "\n"
                    and decoded.get("boot_after") == decoded.get("boot_before")
                    and decoded.get("uname_after") == decoded.get("uname_before")
                    and type(decoded.get("uid")) is int and decoded["uid"] == os.getuid()
                    and type(decoded.get("euid")) is int and decoded["euid"] == os.geteuid()
                    and decoded.get("diagnostic_only") is True
                    and all(decoded.get(key) is False for key in (
                        "permission_cause_determined", "kernel_event_birth_identity_proved",
                        "boot_image_identity_proved", "execution_proved", "lease_release_authorized",
                        "security_policy_changed", "other_identity_selected",
                        "observer_identity_is_failed_exec_identity")))
        result["status"] = "SAME_BOOT_PLATFORM_CONTEXT_RETAINED" if complete else "PARTIAL_OR_UNAVAILABLE"
    except Exception as error:
        result.update(status="UNAVAILABLE", **error_value(error))
    return result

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
            observation_deadline = time.monotonic() + CAPTURE_SECONDS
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
            self.observation["platform_context"] = capture_platform_context(
                self.root, report, self.observation, observation_deadline)
        except Exception as error:
            self.observation["status"] = "UNAVAILABLE"
            self.observation["observation_error"] = error_value(error)



def kernel_gnu_build_id(raw):
    """Decode bounded native x86-64 .notes; never infer an installed image."""
    if type(raw) is not bytes or not 0 < len(raw) <= 65536 or sys.byteorder != "little":
        raise ValueError("unsupported or oversized native kernel notes")
    offset, records, found = 0, 0, []
    while offset < len(raw):
        if len(raw) - offset < 12:
            raise ValueError("truncated kernel note header")
        namesz, descsz, kind = (int.from_bytes(raw[offset + i:offset + i + 4], "little")
                              for i in (0, 4, 8))
        offset += 12
        if not 0 < namesz <= 256 or descsz > 65536:
            raise ValueError("kernel note extent differs")
        name_end = offset + namesz
        desc_start = (name_end + 3) & ~3
        desc_end = desc_start + descsz
        next_offset = (desc_end + 3) & ~3
        if next_offset > len(raw):
            raise ValueError("truncated kernel note payload")
        name, value = raw[offset:name_end], raw[desc_start:desc_end]
        if any(raw[name_end:desc_start]) or any(raw[desc_end:next_offset]):
            raise ValueError("noncanonical kernel note padding")
        if name == b"GNU\0" and kind == 3:
            if not 1 <= len(value) <= 64:
                raise ValueError("GNU build identifier extent differs")
            found.append(value.hex())
        offset = next_offset
        records += 1
        if records > 256:
            raise ValueError("kernel note record bound exceeded")
    if len(found) != 1:
        raise ValueError("running kernel GNU build identifier unavailable or not unique")
    return {"status": "OBSERVED", "format": "native-little-endian-ELF-notes",
            "name": "GNU", "note_type": 3, "value": found[0],
            "records": records, "installed_image_match_proved": False}


def privileged_platform_context(expected_boot, original_uid):
    """An explicit root observer after failure; it never executes a Worker."""
    if type(expected_boot) is not str or str(uuid.UUID(expected_boot)) != expected_boot:
        raise ValueError("noncanonical original boot selector")
    if type(original_uid) is not int or not 0 < original_uid < (1 << 32):
        raise ValueError("original unprivileged uid selector differs")
    result = {"schema": "hepta.runtime.failed-worker-privileged-platform-context.v1",
              "status": "UNAVAILABLE", "diagnostic_only": True,
              "observer_scope": "separate-post-failure-root-read-only",
              "expected_boot_id": expected_boot, "original_unprivileged_uid": original_uid,
              "uid": os.getuid(), "euid": os.geteuid(),
              "permission_cause_determined": False, "kernel_event_birth_identity_proved": False,
              "boot_image_identity_proved": False, "execution_proved": False,
              "lease_release_authorized": False, "security_policy_changed": False,
              "other_identity_selected": False, "observer_identity_is_failed_exec_identity": False}
    if result["uid"] != 0 or result["euid"] != 0:
        result["status"] = "UNAVAILABLE_ROOT_OBSERVER_NOT_PRESENT"
        return result
    before = os.uname()
    result["uname_before"] = dict(zip(("sysname", "nodename", "release", "version", "machine"), before))
    if before.sysname != "Linux" or before.machine != "x86_64" or sys.byteorder != "little":
        result["status"] = "UNAVAILABLE_UNSUPPORTED_OBSERVER_PLATFORM"
        return result
    boot = platform_text("/proc/sys/kernel/random/boot_id", 64)
    result["boot_before"] = boot
    if boot.get("status") != "OBSERVED" or boot.get("complete") is not True or boot.get("text") != expected_boot + "\n":
        return result
    release = before.release
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", release) is None:
        raise ValueError("kernel release cannot select a fixed file")
    paths = ("/proc/version", "/proc/version_signature", "/proc/self/attr/current",
             "/sys/module/apparmor/parameters/enabled",
             "/sys/module/apparmor/parameters/hash_policy",
             "/sys/module/apparmor/parameters/export_binary",
             "/sys/kernel/security/apparmor/.ns_name",
             "/sys/kernel/security/apparmor/.ns_level",
             "/etc/apparmor.d/unprivileged_userns", "/boot/config-" + release)
    result["files"] = {path: platform_text(path, 512 << 10) if path == "/boot/config-" + release
                       else platform_text(path) for path in paths}
    result["observer_namespaces"] = {}
    for name in ("user", "mnt"):
        try:
            value = os.readlink("/proc/self/ns/" + name)
            if re.fullmatch(name + r":\[[0-9]+\]", value) is None:
                raise ValueError("observer namespace identity differs")
            result["observer_namespaces"][name] = {"status": "OBSERVED", "value": value}
        except Exception as error:
            result["observer_namespaces"][name] = {"status": "UNAVAILABLE", **error_value(error)}
    notes, raw = platform_read("/sys/kernel/notes", 65536)
    if raw is not None:
        notes["base64"] = base64.b64encode(raw).decode("ascii")
        try:
            notes["gnu_build_id"] = kernel_gnu_build_id(raw)
        except Exception as error:
            notes["gnu_build_id"] = {"status": "UNAVAILABLE", **error_value(error)}
    result["kernel_notes"] = notes
    result["installed_image_file"] = platform_read("/boot/vmlinuz-" + release, 64 << 20, keep=False)[0]
    result["installed_file_is_boot_image_proof"] = False
    result["packages"] = platform_packages(release)
    result["loaded_policy"] = platform_policy()
    result["selected_policy_bytes_complete"] = (
        result["loaded_policy"].get("status") == "OBSERVED"
        and result["loaded_policy"].get("export_sha256_matches_bytes") is True)
    result["boot_after"] = platform_text("/proc/sys/kernel/random/boot_id", 64)
    result["uname_after"] = dict(zip(("sysname", "nodename", "release", "version", "machine"), os.uname()))
    if result["boot_after"] == boot and result["uname_after"] == result["uname_before"]:
        result["status"] = "OBSERVED_SAME_BOOT_ROOT_CONTEXT"
    return result

if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--capture-platform-context":
        value = platform_context(sys.argv[2])
    elif (len(sys.argv) == 4 and sys.argv[1] == "--capture-privileged-platform-context"
          and re.fullmatch(r"[1-9][0-9]{0,9}", sys.argv[3])):
        value = privileged_platform_context(sys.argv[2], int(sys.argv[3]))
    else:
        raise SystemExit(2)
    print(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False))
