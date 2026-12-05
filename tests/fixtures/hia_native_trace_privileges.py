#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Private same-UID ptrace observer; never grant capabilities to a HIA entry.

This is external qualification machinery. The only elevated command is setcap
on a fresh private byte-identical strace copy. Native execution never uses sudo.
"""
from __future__ import annotations

import errno
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import select
import signal
import stat
import struct
import subprocess
import time


SCHEMA = "hepta.runtime.private-ptrace-observer.v1"
CAP_PTRACE = 1 << 19
DIRECTORY = "native-trace-observer"
SYSTEM_STRACE = Path("/usr/bin/strace")
SETCAP = Path("/usr/sbin/setcap")
SUDO = Path("/usr/bin/sudo")
SETUP_ENV = {"PATH": "/usr/bin:/usr/sbin", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
QUALIFIED_SCOPE = "EXTERNAL_EXECUTION_OBSERVATION_USING_PINNED_STRACE_TCB"
TRACER_IDENTITY_METHOD = "not_direct_procfs_image_readback"
TRACER_TCB = (
    "The kernel provides truthful procfs UID/capability/session/tracer data and pidfd terminal events.",
    "The qualification controller and runner UID are trusted; no hostile same-UID actor or extra privileged launcher participates.",
    "The complete pinned stock strace image implements its single-D two-fork attachment chain without replacing the tracer image.",
    "The private strace copy, system input, helper and observer are read in full before and after the observed execution.",
    "The observed tracer image is inferred from this launch chain; it is not independently read through the tracer procfs exe link.",
    "The system strace package and kernel are trusted inputs, not a formal or reproducible-source-build proof.",
)


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def stamp(value):
    return [value.st_dev, value.st_ino, value.st_mode, value.st_uid,
            value.st_gid, value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns]


def kernel_identity():
    value = os.uname()
    return {name: getattr(value, name) for name in ("sysname", "release", "version", "machine")}


def capability(path):
    try:
        return os.getxattr(path, "security.capability", follow_symlinks=False)
    except OSError as error:
        if error.errno == errno.ENODATA:
            return b""
        raise


def require_ptrace_capability(raw):
    require(len(raw) in (20, 24), "private tracer capability extent differs")
    words = struct.unpack("<" + "I" * (len(raw) // 4), raw)
    expected = (0x02000001, CAP_PTRACE, 0, 0, 0) if len(raw) == 20 else (
        0x03000001, CAP_PTRACE, 0, 0, 0, 0)
    require(words == expected, "private tracer must have only effective/permitted CAP_SYS_PTRACE")


def validate_file_metadata(info, *, uid, system=False, allow_setuid=False, maximum=16 * 1024 * 1024):
    """Pure metadata admission shared by actual readback and data-only controls."""
    require(stat.S_ISREG(info.st_mode) and info.st_nlink >= 1
            and (system or info.st_nlink == 1), "tracer input is not an ordinary file")
    require(info.st_uid == (0 if system else uid), "tracer input owner differs")
    require(not info.st_mode & 0o022 and (allow_setuid or not info.st_mode & 0o6000),
            "tracer input has writable or set-id permissions")
    require(0 < info.st_size <= maximum, "tracer input extent differs")


def file_record(path, *, system=False, allow_setuid=False, maximum=16 * 1024 * 1024):
    path = Path(path).absolute()
    require(not any(item.is_symlink() for item in (path, *path.parents)),
            "private tracer inputs cannot contain symlinks")
    before = path.stat(follow_symlinks=False)
    validate_file_metadata(before, uid=os.geteuid(), system=system,
                           allow_setuid=allow_setuid, maximum=maximum)
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        require(stamp(os.fstat(descriptor)) == stamp(before), "tracer input changed while opening")
        digest, extent = sha256(), 0
        while block := os.read(descriptor, 1024 * 1024):
            digest.update(block)
            extent += len(block)
        caps = capability(path)
        require(stamp(os.fstat(descriptor)) == stamp(before) == stamp(path.stat(follow_symlinks=False)),
                "tracer input changed while reading")
    finally:
        os.close(descriptor)
    return {"path": str(path), "pin": {"bytes": extent, "sha256": digest.hexdigest()},
            "physical": stamp(before), "capability_hex": caps.hex()}


def private_directory(path):
    path = Path(path).absolute()
    require(path.name == DIRECTORY and not any(item.is_symlink() for item in (path, *path.parents)),
            "private tracer directory path differs")
    value = path.stat(follow_symlinks=False)
    require(stat.S_ISDIR(value.st_mode) and stat.S_IMODE(value.st_mode) == 0o700
            and value.st_uid == os.geteuid(), "private tracer directory must be owned mode 0700")
    return [value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid]


def status_fields(raw):
    require(type(raw) is str and len(raw.encode()) <= 65536, "process status extent differs")
    rows = {}
    for line in raw.splitlines():
        name, separator, value = line.partition(":")
        require(separator and name not in rows, "process status has an invalid or duplicate field")
        rows[name] = value.strip()
    result = {}
    for name in ("Pid", "Tgid", "PPid", "TracerPid", "NoNewPrivs", "Seccomp"):
        require(re.fullmatch(r"[0-9]+", rows.get(name, "")), "process status lacks " + name)
        result[name] = int(rows[name])
    for name in ("Uid", "Gid"):
        values = rows.get(name, "").split()
        require(len(values) == 4 and all(value.isdecimal() for value in values),
                "process status identity differs")
        result[name] = [int(value) for value in values]
    for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        require(re.fullmatch(r"[0-9a-fA-F]{16}", rows.get(name, "")), "process status lacks " + name)
        result[name] = int(rows[name], 16)
    return result


def stat_fields(raw):
    require(type(raw) is str and len(raw.encode()) <= 65536, "process stat extent differs")
    prefix, end = raw.find(" ("), raw.rfind(") ")
    require(prefix > 0 and end > prefix and raw[:prefix].isdecimal(), "process stat identity differs")
    tail = raw[end + 2:].split()
    require(len(tail) >= 20, "process stat is truncated")
    return {"pid": int(raw[:prefix]), "ppid": int(tail[1]), "pgrp": int(tail[2]),
            "session": int(tail[3]), "start_ticks": int(tail[19])}


def proc_text(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(65537)
    require(len(raw) <= 65536, "process observation exceeds its bound")
    return raw.decode("ascii")


def process_record(pid, *, executable=False):
    root = Path("/proc") / str(pid)
    before = proc_text(root / "stat")
    status = proc_text(root / "status")
    result = {"stat_before": before, "status": status}
    if executable:
        descriptor = os.open(root / "exe", os.O_RDONLY | os.O_CLOEXEC)
        try:
            info = os.fstat(descriptor)
            require(stat.S_ISREG(info.st_mode) and 64 <= info.st_size <= 64 * 1024 * 1024,
                    "live native entry extent differs")
            digest, extent = sha256(), 0
            while block := os.read(descriptor, 1024 * 1024):
                digest.update(block)
                extent += len(block)
            require(stamp(os.fstat(descriptor)) == stamp(info), "live native image changed while reading")
            result["executable"] = {"path": os.readlink(root / "exe"), "physical": stamp(info),
                                    "pin": {"bytes": extent, "sha256": digest.hexdigest()}}
        finally:
            os.close(descriptor)
    result["stat_after"] = proc_text(root / "stat")
    stable_process(result, pid)
    return result


def stable_process(record, pid):
    before, after = stat_fields(record["stat_before"]), stat_fields(record["stat_after"])
    fields = status_fields(record["status"])
    require(before == after and before["pid"] == fields["Pid"] == fields["Tgid"] == pid
            and before["ppid"] == fields["PPid"] and before["start_ticks"] > 0,
            "process identity changed during privilege observation")
    return before, fields


def unprivileged_caller(record, uid, gid):
    _, fields = stable_process(record, status_fields(record["status"])["Pid"])
    require(uid > 0 and fields["Uid"] == [uid] * 4 and fields["Gid"] == [gid] * 4
            and all(fields[name] == 0 for name in ("CapEff", "CapPrm", "CapInh", "CapAmb"))
            and fields["NoNewPrivs"] == 0 and fields["CapBnd"] & CAP_PTRACE,
            "private tracer setup requires an unprivileged same-UID caller and available ptrace bound")
    return fields


def load_json(path):
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, "duplicate private tracer receipt key")
            result[key] = value
        return result
    raw = Path(path).read_bytes()
    require(len(raw) <= 131072, "private tracer receipt is oversized")
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(RuntimeError("nonfinite tracer value")))


def selected(execution_directory, observer):
    directory = Path(execution_directory).absolute().parent / DIRECTORY
    if not directory.exists() and not directory.is_symlink():
        return None
    physical = private_directory(directory)
    require({item.name for item in directory.iterdir()} == {"strace", "lease.json"},
            "private tracer directory members differ")
    lease_record = file_record(directory / "lease.json")
    lease = load_json(directory / "lease.json")
    require(set(lease) == {"schema", "observer", "helper", "uid", "gid", "caller", "system_strace",
                          "private_strace", "setup_tools", "kernel", "product_executed", "whole_stack_native"}
            and lease.get("schema") == SCHEMA and lease.get("observer") == observer
            and lease.get("helper") == file_record(__file__)["pin"]
            and lease.get("uid") == os.geteuid() and lease.get("gid") == os.getegid()
            and lease["kernel"] == kernel_identity()
            and lease["product_executed"] is False and lease["whole_stack_native"] is False,
            "private tracer lease source or caller differs")
    unprivileged_caller(lease["caller"], lease["uid"], lease["gid"])
    system = file_record(SYSTEM_STRACE, system=True)
    copied = file_record(directory / "strace")
    require(system == lease["system_strace"] and not system["capability_hex"]
            and copied == lease["private_strace"] and copied["pin"] == system["pin"]
            and stat.S_IMODE(copied["physical"][2]) == 0o500,
            "private tracer complete source, copy or physical identity differs")
    require_ptrace_capability(bytes.fromhex(copied["capability_hex"]))
    require(lease["setup_tools"] == {"sudo": file_record(SUDO, system=True, allow_setuid=True),
                                     "setcap": file_record(SETCAP, system=True)},
            "private tracer setup or cleanup utility changed")
    require(file_record(directory / "lease.json") == lease_record,
            "private tracer lease changed during admission")
    require(private_directory(directory) == physical, "private tracer directory changed during admission")
    return {"lease": lease_record, "definition": lease, "directory_physical": physical}


def set_capability(path, value):
    subprocess.run([str(SUDO), "-n", "--", str(SETCAP), value, str(path)],
                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                   env=SETUP_ENV, check=True, timeout=10)


def prepare(directory, observer):
    directory = Path(directory).absolute()
    require(directory.name == DIRECTORY, "private tracer setup path differs")
    caller = process_record(os.getpid())
    unprivileged_caller(caller, os.geteuid(), os.getegid())
    system = file_record(SYSTEM_STRACE, system=True)
    require(not system["capability_hex"], "system strace must have no file capability")
    setup_tools = {"sudo": file_record(SUDO, system=True, allow_setuid=True),
                   "setcap": file_record(SETCAP, system=True)}
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    private_directory(directory)
    copied = directory / "strace"
    cap_attempted = False
    try:
        with SYSTEM_STRACE.open("rb") as source, copied.open("xb") as output:
            while block := source.read(1024 * 1024):
                output.write(block)
        copied.chmod(0o500)
        before = file_record(copied)
        require(before["pin"] == system["pin"] and not before["capability_hex"]
                and file_record(SYSTEM_STRACE, system=True) == system,
                "private tracer copy differs from its complete system input")
        cap_attempted = True
        set_capability(copied, "cap_sys_ptrace=ep")
        actual = file_record(copied)
        require(actual["pin"] == before["pin"] and actual["physical"][:6] == before["physical"][:6],
                "private tracer changed while granting the sole observation capability")
        require_ptrace_capability(bytes.fromhex(actual["capability_hex"]))
        lease = {"schema": SCHEMA, "observer": observer, "helper": file_record(__file__)["pin"],
                 "uid": os.geteuid(), "gid": os.getegid(), "caller": caller, "kernel": kernel_identity(),
                 "system_strace": system, "private_strace": actual, "setup_tools": setup_tools,
                 "product_executed": False, "whole_stack_native": False}
        with (directory / "lease.json").open("x") as stream:
            json.dump(lease, stream, sort_keys=True, indent=2)
            stream.write("\n")
        return selected(directory.parent / "not-executed", observer)
    except BaseException:
        if cap_attempted and copied.exists() and capability(copied):
            set_capability(copied, "-r")
            require(not capability(copied), "failed setup left a private file capability")
        if copied.exists():
            copied.chmod(0o400)
        raise


def require_native_entry(path):
    entry = file_record(path, maximum=64 * 1024 * 1024)
    require(not entry["capability_hex"], "native entry must have no file capabilities")
    return entry


def tracer_image_identity(profile):
    """Declare a pinned-launch TCB inference, never direct tracer-image readback."""
    lease = profile["definition"]
    return {"method": TRACER_IDENTITY_METHOD, "lease": profile["lease"],
            "private_strace": lease["private_strace"], "system_strace": lease["system_strace"],
            "kernel": lease["kernel"], "assumptions": list(TRACER_TCB), "absolute_proof": False}


def validate_capture(record, profile, entry, pid):
    require(type(record) is dict and set(record) == {
                "schema", "native_pid", "tracer_pidfd_opened", "boot_id", "caller", "native",
                "tracer", "tracer_image_identity", "qualified_scope", "absolute_proof"}
            and record.get("schema") == "hepta.runtime.actual-tracer-privileges.v2"
            and record.get("native_pid") == pid and record.get("tracer_pidfd_opened") is True
            and record.get("qualified_scope") == QUALIFIED_SCOPE
            and record.get("absolute_proof") is False
            and record.get("tracer_image_identity") == tracer_image_identity(profile)
            and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                             record.get("boot_id", "")),
            "actual tracer privilege receipt is incomplete")
    lease = profile["definition"]
    unprivileged_caller(record["caller"], lease["uid"], lease["gid"])
    native_stat, native = stable_process(record["native"], pid)
    tracer_pid = native["TracerPid"]
    require(tracer_pid > 0 and tracer_pid != pid, "native entry lacks an independent attached tracer")
    tracer_stat, tracer = stable_process(record["tracer"], tracer_pid)
    require(native["Uid"] == tracer["Uid"] == [lease["uid"]] * 4
            and native["Gid"] == tracer["Gid"] == [lease["gid"]] * 4
            and all(native[name] == 0 for name in ("CapEff", "CapPrm", "CapInh", "CapAmb"))
            and native["NoNewPrivs"] == 1 and native["Seccomp"] == 2
            and tracer["CapEff"] == tracer["CapPrm"] == CAP_PTRACE
            and tracer["CapInh"] == tracer["CapAmb"] == 0
            and native_stat["pgrp"] == native_stat["session"] == pid
            and tracer_stat["pgrp"] == tracer_stat["session"] == pid,
            "actual native/tracer UID, capability or original process-group boundary differs")
    image = record["native"].get("executable", {})
    require(image.get("path") == entry["path"] and image.get("pin") == entry["pin"]
            and image.get("physical") == entry["physical"],
            "actual unprivileged process is not the independently admitted native entry")



def binding_pid_namespace(raw):
    """Require an explicit namespace tuple; absent support stays unknown."""
    status_fields(raw)
    values = [line.partition(":")[2].split() for line in raw.splitlines()
              if line.partition(":")[0] == "NSpid"]
    require(len(values) == 1 and values[0] and all(
        re.fullmatch(r"[1-9][0-9]{0,9}", value) and int(value) <= 2147483647
        for value in values[0]), "binding process namespace tuple is absent or invalid")
    return [int(value) for value in values[0]]


def binding_fdinfo(raw):
    """Parse only kernel fdinfo data, never infer a PID from the descriptor number."""
    require(type(raw) is str and len(raw.encode("ascii")) <= 65536,
            "binding pidfd fdinfo extent differs")
    rows = {}
    for line in raw.splitlines():
        name, separator, value = line.partition(":")
        require(separator and name and name not in rows, "binding fdinfo field is invalid or duplicate")
        rows[name] = value.strip()
    require(re.fullmatch(r"-?(?:0|[1-9][0-9]{0,9})", rows.get("Pid", "")),
            "binding fdinfo Pid is absent")
    values = rows.get("NSpid", "").split()
    require(values and all(re.fullmatch(r"-?(?:0|[1-9][0-9]{0,9})", value) for value in values),
            "binding fdinfo NSpid is absent")
    return {"pid": int(rows["Pid"]), "nspid": [int(value) for value in values]}


def binding_namespace_record():
    """Read only this observer's namespace links, not privileged tracer links."""
    info = os.stat("/proc", follow_symlinks=False)
    own = os.getpid()
    proc_self = os.readlink("/proc/self")
    pid_namespace = os.readlink("/proc/self/ns/pid")
    mount_namespace = os.readlink("/proc/self/ns/mnt")
    boot_id = proc_text("/proc/sys/kernel/random/boot_id").strip()
    require(stat.S_ISDIR(info.st_mode) and proc_self == str(own)
            and re.fullmatch(r"pid:\[[1-9][0-9]*\]", pid_namespace)
            and re.fullmatch(r"mnt:\[[1-9][0-9]*\]", mount_namespace)
            and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", boot_id),
            "binding observer procfs namespace or boot identity differs")
    return {"proc": [info.st_dev, info.st_ino, info.st_mode], "observer_pid": own,
            "proc_self": proc_self, "pid_namespace": pid_namespace,
            "mount_namespace": mount_namespace, "boot_id": boot_id}


def measure_rejected_attachment(descriptor, child, entry, record, deadline, evidence):
    """One bounded, non-atomic read sequence on an already owned duplicate.

    The caller owns the unreaped Popen child and the held descriptor throughout.
    No external reaper, descriptor closer or hostile same-UID actor is assumed.
    This observes an attachment relation only; it cannot admit the rejected run.
    """
    require(type(deadline) in (int, float) and math.isfinite(deadline),
            "binding requires the original finite capture deadline")

    def read(stage, operation, *args, **kwargs):
        evidence["stage"] = stage
        before = time.monotonic()
        require(before < deadline, "binding original capture deadline elapsed")
        value = operation(*args, **kwargs)
        after = time.monotonic()
        evidence["samples"][stage] = value
        evidence["sample_times"][stage] = {"before": before, "after": after}
        require(after < deadline, "binding original capture deadline elapsed during read")
        return value

    require(type(record) is dict and type(child.pid) is int and child.pid > 0
            and child.returncode is None, "binding lacks an unreaped owned child")
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL,
            "binding requires default SIGCHLD and no external reaper")
    original_native, native_fields = stable_process(record["native"], child.pid)
    tracer_pid = native_fields["TracerPid"]
    require(tracer_pid > 0 and tracer_pid != child.pid, "binding original attached PID is invalid")
    original_tracer, _ = stable_process(record["tracer"], tracer_pid)
    require(record.get("native_pid") == child.pid
            and record["native"].get("executable") == {
                name: entry[name] for name in ("path", "pin", "physical")}
            and entry.get("capability_hex") == "",
            "binding original entry image or owned-child identity differs")
    original_native_ns = binding_pid_namespace(record["native"]["status"])
    original_tracer_ns = binding_pid_namespace(record["tracer"]["status"])
    require(original_native_ns[0] == child.pid and original_tracer_ns[0] == tracer_pid,
            "binding original process namespace projection differs")
    before_namespace = read("namespace_before", binding_namespace_record)
    require(before_namespace["boot_id"] == record["boot_id"],
            "binding original process boot differs")
    before_fd = read("pidfd_identity_before", lambda: stamp(os.fstat(descriptor)))
    before_raw = read("pidfd_info_before", proc_text, Path("/proc/self/fdinfo") / str(descriptor))
    before_info = binding_fdinfo(before_raw)
    require(before_info["pid"] == tracer_pid and before_info["pid"] > 0
            and before_info["nspid"] == original_tracer_ns,
            "binding held pidfd no longer names the captured tracer")
    first_native = read("native_before", process_record, child.pid)
    first_stat, first_status = stable_process(first_native, child.pid)
    require(first_stat == original_native and first_status["TracerPid"] == tracer_pid
            and binding_pid_namespace(first_native["status"]) == original_native_ns,
            "binding owned native birth or first attachment differs")
    fresh_tracer = read("tracer", process_record, tracer_pid)
    tracer_stat, _ = stable_process(fresh_tracer, tracer_pid)
    require(tracer_stat == original_tracer
            and binding_pid_namespace(fresh_tracer["status"]) == original_tracer_ns,
            "binding captured tracer birth or namespace differs")
    last_native = read("native_after", process_record, child.pid)
    last_stat, last_status = stable_process(last_native, child.pid)
    require(last_stat == original_native and last_status["TracerPid"] == tracer_pid
            and binding_pid_namespace(last_native["status"]) == original_native_ns,
            "binding owned native birth or final attachment differs")
    after_raw = read("pidfd_info_after", proc_text, Path("/proc/self/fdinfo") / str(descriptor))
    after_info = binding_fdinfo(after_raw)
    require(after_info == before_info and after_info["pid"] > 0,
            "binding held pidfd disappeared or namespace changed")
    after_fd = read("pidfd_identity_after", lambda: stamp(os.fstat(descriptor)))
    after_namespace = read("namespace_after", binding_namespace_record)
    require(before_fd == after_fd and before_namespace == after_namespace
            and child.returncode is None,
            "binding descriptor, observer namespace or child ownership changed")
    evidence.update(stage="COMPLETE", binding_observed=True,
                    identity_label="attached_tracer_at_measured_binding",
                    original_native_birth=original_native, original_tracer_birth=original_tracer,
                    descriptor_number=descriptor, descriptor_identity=before_fd,
                    original_entry_image_checked=True,
                    same_image_across_future_exec_proved=False)

class RejectedCandidateTerminal:
    """Own at most one duplicate pidfd for rejected, non-authoritative evidence.

    The original TracerPid numeric sample and later pidfd_open are not atomic.
    A terminal event alone proves only this candidate's termination. An explicit
    opt-in may retain a separate bounded attachment relation and same-fd witness.
    This object never supplies a PID or descriptor to a signal/admission path.
    """
    __slots__ = ("_descriptor", "_row", "_binding", "_binding_descriptor")

    def __init__(self):
        self._descriptor = None
        self._binding = None
        self._binding_descriptor = None
        self._row = {
            "schema": "hepta.runtime.rejected-candidate-terminal.v1",
            "status": "REJECTED", "scope": "DIAGNOSTIC_DATA_ONLY",
            "retention_attempted": False, "duplicate_acquired": False,
            "candidate_pid_from_original_sample": None,
            "candidate_terminal": None, "terminal_poll_attempts": 0,
            "pidfd_actual_tracer_identity_proved": False,
            "tracer_terminal_authority": False, "signal_authority": False,
            "admission_authority": False, "absolute_proof": False,
            "source": "duplicate_of_original_numeric_TracerPid_pidfd",
            "duplicate_close_attempted": False, "duplicate_close_succeeded": False,
            "errors": [], "error_overflow": 0,
        }

    def note_error(self, stage, error):
        # Diagnostics must not replace the original capture/cleanup exception.
        try:
            row = {"stage": stage, "type": type(error).__name__}
            if isinstance(error, OSError) and type(error.errno) is int:
                row["errno"] = error.errno
            if len(self._row["errors"]) < 8:
                self._row["errors"].append(row)
            else:
                self._row["error_overflow"] += 1
        except BaseException:
            pass

    def retain(self, descriptor, record):
        """Take ownership immediately after dup, before fallible metadata work."""
        if self._row["retention_attempted"]:
            self.note_error("duplicate_again", RuntimeError("duplicate already attempted"))
            return
        self._row["retention_attempted"] = True
        try:
            self._descriptor = os.dup(descriptor)
            self._row["duplicate_acquired"] = True
            if type(record) is dict and type(record.get("native")) is dict:
                sampled = status_fields(record["native"]["status"])["TracerPid"]
                if sampled > 0:
                    self._row["candidate_pid_from_original_sample"] = sampled
        except BaseException as error:
            # A dup already assigned above remains owned until close(), even
            # if the following collector/metadata operation failed.
            self.note_error("duplicate_or_metadata", error)


    def measure_attachment(self, child, entry, record, deadline):
        """Opt-in once; any incomplete measurement remains candidate-only."""
        if self._binding is not None:
            return
        self._binding = {
            "schema": "hepta.runtime.rejected-tracer-measured-binding.v1",
            "status": "REJECTED", "scope": "DIAGNOSTIC_DATA_ONLY",
            "identity_label": "attached_tracer_at_measured_binding",
            "binding_observed": False, "relation_sampled_atomically": False,
            "terminal_observed_on_same_bound_pidfd": None, "terminal_witness": None,
            "signal_authority": False, "admission_authority": False,
            "absolute_proof": False, "stage": "ELIGIBILITY", "samples": {}, "sample_times": {},
            "trusted_ownership_assumptions": [
                "The original Popen child has no external reaper and default SIGCHLD.",
                "The observer exclusively owns the retained dup until its one close.",
                "Kernel procfs/pidfd and unchanged observer PID/mount namespaces are trusted.",
                "A measured attachment is not a direct tracer image readback or all-time relation.",
            ],
        }
        try:
            require(self._descriptor is not None and self._row["candidate_terminal"] is not True,
                    "binding lacks a still-unobserved retained candidate")
            measure_rejected_attachment(self._descriptor, child, entry, record, deadline, self._binding)
            self._binding_descriptor = self._descriptor
        except BaseException as error:
            self._binding["binding_observed"] = False
            self._binding["error"] = {"type": type(error).__name__}
            if isinstance(error, OSError) and type(error.errno) is int:
                self._binding["error"]["errno"] = error.errno
            self.note_error("measured_attachment", error)

    def _record_bound_terminal(self, descriptor, witness):
        """Keep a separately measured same-held-fd poll result, never authority."""
        binding = self._binding
        if binding is None or not binding["binding_observed"]:
            return
        require(descriptor == self._descriptor == self._binding_descriptor
                and stamp(os.fstat(descriptor)) == binding["descriptor_identity"],
                "bound terminal descriptor ownership or identity differs")
        require(type(witness) is dict and witness.get("descriptor") == descriptor
                and type(witness.get("terminal")) is bool
                and witness.get("terminal") is self._row["candidate_terminal"]
                and type(witness.get("observed_monotonic")) in (int, float)
                and math.isfinite(witness["observed_monotonic"])
                and witness["observed_monotonic"] >= binding["sample_times"]["namespace_after"]["after"]
                and type(witness.get("events")) is list,
                "bound terminal poll witness is incomplete")
        events = witness["events"]
        if witness["terminal"] is True:
            require(events and all(type(item) is list and len(item) == 2
                    and item[0] == descriptor and type(item[1]) is int
                    and item[1] & select.POLLIN
                    and not item[1] & (select.POLLERR | select.POLLNVAL) for item in events),
                    "bound terminal poll does not identify the same held descriptor")
        else:
            require(events == [], "nonterminal poll witness contains events")
        binding["terminal_witness"] = witness
        binding["terminal_observed_on_same_bound_pidfd"] = witness["terminal"]

    def observe(self, deadline):
        """Read only; the caller supplies an already existing cleanup deadline."""
        if self._descriptor is None or self._row["candidate_terminal"] is True:
            return
        try:
            self._row["terminal_poll_attempts"] += 1
            if self._binding_descriptor is None:
                self._row["candidate_terminal"] = terminal(self._descriptor, deadline)
            else:
                descriptor, witness = self._descriptor, {}
                self._row["candidate_terminal"] = terminal(descriptor, deadline, witness=witness)
                self._record_bound_terminal(descriptor, witness)
        except BaseException as error:
            self.note_error("terminal_poll", error)

    def close(self):
        # Retire ownership before close; never retry a numeric descriptor after
        # an error, which could otherwise close a reused descriptor on Linux.
        descriptor, self._descriptor = self._descriptor, None
        if descriptor is None:
            return
        succeeded = False
        try:
            os.close(descriptor)
            succeeded = True
        except BaseException as error:
            self.note_error("duplicate_close", error)
        finally:
            # Metadata collection must never run before the close syscall.
            try:
                self._row["duplicate_close_attempted"] = True
                self._row["duplicate_close_succeeded"] = succeeded
            except BaseException as error:
                try:
                    self.note_error("close_metadata", error)
                except BaseException:
                    pass

    def snapshot(self):
        if not self._row["retention_attempted"]:
            return None
        row = {**self._row, "errors": [dict(item) for item in self._row["errors"]]}
        if self._binding is not None:
            row["measured_attachment"] = json.loads(json.dumps(self._binding))
        return row


class RejectedCaptureSlot(dict):
    """The existing rejected-record dict plus a private owned observation fd."""
    def __init__(self):
        super().__init__()
        self.candidate = RejectedCandidateTerminal()


def capture(child, entry, profile, deadline, *, rejected=None, measure_rejected_binding=False):
    """Observe the real exec transition, not the initial privileged strace."""
    require(type(measure_rejected_binding) is bool
            and (not measure_rejected_binding or type(rejected) is RejectedCaptureSlot),
            "measured rejected binding requires the explicit diagnostic slot")
    until = min(deadline, time.monotonic() + 2)
    last_error = None
    while time.monotonic() < until:
        require(child.poll() is None, "native entry ended before actual privilege evidence")
        descriptor, record = None, None
        try:
            native = process_record(child.pid, executable=True)
            if native["executable"]["path"] != entry["path"]:
                time.sleep(0.002)
                continue
            tracer_pid = status_fields(native["status"])["TracerPid"]
            require(tracer_pid > 0, "native entry has no actual tracer")
            descriptor = os.pidfd_open(tracer_pid, 0)
            tracer = process_record(tracer_pid)
            record = {"schema": "hepta.runtime.actual-tracer-privileges.v2", "native_pid": child.pid,
                      "boot_id": proc_text("/proc/sys/kernel/random/boot_id").strip(),
                      "caller": process_record(os.getpid()), "native": native, "tracer": tracer,
                      "tracer_pidfd_opened": True, "tracer_image_identity": tracer_image_identity(profile),
                      "qualified_scope": QUALIFIED_SCOPE, "absolute_proof": False}
            validate_capture(record, profile, entry, child.pid)
            require(stat_fields(proc_text(Path("/proc") / str(tracer_pid) / "stat"))["start_ticks"]
                    == stat_fields(tracer["stat_before"])["start_ticks"],
                    "attached tracer identity changed after pidfd binding")
            return record, descriptor
        except OSError as error:
            last_error = error
            if descriptor is not None:
                os.close(descriptor)
            time.sleep(0.002)
        except BaseException:
            candidate = rejected.candidate if type(rejected) is RejectedCaptureSlot else None
            if descriptor is not None:
                try:
                    if candidate is not None:
                        try:
                            candidate.retain(descriptor, record)
                        except BaseException as error:
                            try:
                                candidate.note_error("collector", error)
                            except BaseException:
                                pass
                finally:
                    try:
                        os.close(descriptor)
                    except BaseException as error:
                        if candidate is None:
                            raise
                        try:
                            candidate.note_error("original_descriptor_close", error)
                        except BaseException:
                            pass
            if measure_rejected_binding and candidate is not None:
                try:
                    candidate.measure_attachment(child, entry, record, until)
                except BaseException as error:
                    try:
                        candidate.note_error("measured_attachment_collector", error)
                    except BaseException:
                        pass
            if rejected is not None and record is not None:
                try:
                    rejected["record"] = record
                except BaseException:
                    # Diagnostic storage cannot replace the original rejection.
                    pass
            raise
    raise RuntimeError("actual native/tracer privilege evidence was not obtained: " + str(last_error))


def terminal(descriptor, deadline, *, witness=None):
    poller = select.poll()
    poller.register(descriptor, select.POLLIN)
    while True:
        remaining = deadline - time.monotonic()
        events = poller.poll(max(0, int(remaining * 1000)))
        if events:
            require(all(event & select.POLLIN for _, event in events), "tracer pidfd returned an invalid event")
            if witness is not None:
                witness.update(descriptor=descriptor, deadline=deadline, terminal=True,
                               events=[[fd, event] for fd, event in events],
                               observed_monotonic=time.monotonic())
            return True
        if remaining <= 0 or time.monotonic() >= deadline:
            if witness is not None:
                witness.update(descriptor=descriptor, deadline=deadline, terminal=False,
                               events=[], observed_monotonic=time.monotonic())
            return False


def revoke(directory, observer):
    directory = Path(directory).absolute()
    profile = selected(directory.parent / "not-executed", observer)
    require(profile is not None, "private tracer cleanup has no original lease")
    copied = directory / "strace"
    before = profile["definition"]["private_strace"]
    set_capability(copied, "-r")
    require(not capability(copied), "private tracer capability removal is not confirmed")
    copied.chmod(0o400)
    after = file_record(copied)
    require(after["pin"] == before["pin"] and after["physical"][:2] == before["physical"][:2]
            and not after["capability_hex"] and stat.S_IMODE(after["physical"][2]) == 0o400,
            "private tracer cleanup changed bytes or left executable privilege")
    result = {"schema": "hepta.runtime.private-ptrace-observer-cleanup.v1",
              "lease": profile["lease"], "before": before, "after": after,
              "capability_removed": True, "execute_permission_removed": True,
              "product_executed_by_cleanup": False, "whole_stack_native": False}
    with (directory / "cleanup.json").open("x") as stream:
        json.dump(result, stream, sort_keys=True, indent=2)
        stream.write("\n")
    return result
