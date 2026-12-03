#!/usr/bin/env python3
"""Independent owner for trusted upstream-source development gates.

The frozen maintenance adapter and experiment remain unchanged. This observer
uses an actual 16-GiB physical-memory cgroup and preserves inherited RLIMIT_AS,
and promptly reaps already-exited adopted descendants while retaining the main
child with WNOWAIT through final process-group cleanup. It is not an alternate
runner for untrusted maintenance candidates.
"""
from __future__ import annotations
import contextlib
import errno
import hashlib
import importlib.util
import os
from pathlib import Path
import resource
import selectors
import signal
import stat
import subprocess
import time
import types

ORIGINAL_HELPER_SHA256 = "6ad95dc192748a0fa5909e1e1e004aa0f04bc9647fa9ac422558cc255a9749ad"
ORIGINAL_ISOLATION_SHA256 = "e9bf771316a3eb2a21dd4e468007717d5cef207e37dd41b908267f0b50a9f442"
MAX_OUTPUT = 32 << 20
_base = None
_resource_profile = None
isolation = None
_resources_spec = importlib.util.spec_from_file_location(
    "stage8_development_resources", Path(__file__).resolve().with_name("development_resources.py"))
resources = importlib.util.module_from_spec(_resources_spec)
_resources_spec.loader.exec_module(resources)

def require(value, reason):
    if not value:
        raise ValueError(reason)

def _capture(path, expected):
    path = Path(path)
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1 and before.st_uid == os.getuid()
            and before.st_size <= 1 << 20, "original helper custody differs")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        opened = os.fstat(fd)
        require((before.st_dev, before.st_ino) == (opened.st_dev, opened.st_ino),
                "original helper replaced before capture")
        raw = b""
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            raw += part
            require(len(raw) <= 1 << 20, "original helper grew")
        after, named = os.fstat(fd), path.lstat()
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size",
                  "st_mtime_ns", "st_ctime_ns")
        require(all(getattr(before, x) == getattr(after, x) == getattr(named, x)
                    for x in fields) and hashlib.sha256(raw).hexdigest() == expected,
                "original helper bytes or identity changed")
        return raw
    finally:
        os.close(fd)

def configure(original_helper, actual_systemd_properties):
    global _base, _resource_profile, isolation
    require(_base is None and _resource_profile is None,
            "development owner cannot be rebound in a process")
    helper = Path(original_helper)
    original_isolation = helper.with_name("hia_maintenance_isolation.py")
    _capture(helper, ORIGINAL_HELPER_SHA256)
    _capture(original_isolation, ORIGINAL_ISOLATION_SHA256)
    spec = importlib.util.spec_from_file_location("frozen_original_maintenance_owner", helper)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    _capture(helper, ORIGINAL_HELPER_SHA256)
    _capture(original_isolation, ORIGINAL_ISOLATION_SHA256)
    profile = resources.CgroupBudget(actual_systemd_properties)

    class DevelopmentSubreaper(base.isolation.Subreaper):
        def __init__(self):
            super().__init__()
            require(hasattr(os, "P_PIDFD"), "actual Linux pidfd wait ownership required")
            self.early_reaped = []

        def reap_exited_adopted(self, leader_pid):
            for pid in base.isolation.own_children():
                if pid == leader_pid:
                    continue
                fd = None
                try:
                    before = base.isolation.identity(pid)
                    require(before["ppid"] == os.getpid(),
                            "early-reap candidate is not an owned direct child")
                    fd = os.pidfd_open(pid)
                    require(base.isolation.identity(pid) == before,
                            "adopted identity changed while opening pidfd")
                    value = os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if value is None:
                        continue
                    require(value.si_pid == pid and value.si_code in
                            (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED),
                            "pidfd did not observe a terminal adopted child")
                    reaped = os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG)
                    require(reaped is not None and reaped.si_pid == pid
                            and reaped.si_code == value.si_code and reaped.si_status == value.si_status,
                            "exact adopted terminal observation was not reaped")
                    self.early_reaped.append({
                        "identity": before, "si_code": reaped.si_code,
                        "si_status": reaped.si_status, "monotonic_ns": time.monotonic_ns(),
                        "pidfd_owned": True, "sent_signal": False,
                    })
                except ProcessLookupError:
                    pass
                except OSError as error:
                    if error.errno not in (errno.ESRCH, errno.EINTR):
                        raise
                finally:
                    if fd is not None:
                        os.close(fd)

        def cleanup(self, process, deadline):
            result = super().cleanup(process, deadline)
            result["already_exited_adopted_reaped_during_work"] = list(self.early_reaped)
            result["main_child_reaped_early"] = False
            return result

    _base = base
    _resource_profile = profile
    isolation = types.SimpleNamespace(
        Subreaper=DevelopmentSubreaper, SignalBroker=base.isolation.SignalBroker)
    return {
        "original_helper": str(helper), "original_helper_sha256": ORIGINAL_HELPER_SHA256,
        "original_isolation_sha256": ORIGINAL_ISOLATION_SHA256,
        "resource_profile": profile.binding,
        "registered_maintenance_runner_changed": False,
    }

def digest(value):
    return _base.digest(value)

def write_new(path, raw, mode=0o400):
    return _base.write_new(path, raw, mode)

def save_new(path, value):
    return _base.save_new(path, value)

def run_owned(argv, *, cwd, stdin, output, timeout_s, cleanup_s=3,
              pass_fds=(), memory_bytes=512 << 20, maximum_output=MAX_OUTPUT, env=None,
              mediate_signals=False):
    """Retain bounded bytes and reap the actual owned descendant tree."""
    require(type(stdin) is bytes and 0 < timeout_s <= 1800 and cleanup_s == 3,
            "owned execution budget changed")
    require(_base is not None and _resource_profile is not None,
            "development resource profile has not been bound")
    require(memory_bytes == resources.MEMORY_MAX and mediate_signals is False,
            "this development profile cannot replace the frozen maintenance candidate runner")
    resource_before = _resource_profile.snapshot()
    output = Path(output)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    write_new(output / "stdin", stdin)
    began = time.monotonic_ns()
    deadline = began + int(timeout_s * 1_000_000_000)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    report = {"schema": "hepta.runtime.codex-development-owned-call.v1", "argv": list(map(str, argv)),
              "cwd": str(cwd), "start_monotonic_ns": began, "timeout_s": timeout_s,
              "cleanup_s": cleanup_s, "status": "HOLD", "termination_confirmed": False,
              "stdin_sha256": digest(stdin), "money": None,
              "development_resource_binding": _resource_profile.binding,
              "resource_before": resource_before,
              "former_16_gib_address_space_gate_unchanged": "FAIL retained in its original evidence"}
    streams, chunks = {}, {"stdout": bytearray(), "stderr": bytearray()}
    process = None
    ownership, broker = None, None
    selector = selectors.DefaultSelector()
    def limits():
        # Only this independent development observer inherits AS unchanged.
        # Physical memory is bounded by the already verified actual private unit.
        require(resource.getrlimit(resource.RLIMIT_AS) == _resource_profile.address_space,
                "child address-space inheritance changed before exec")
        cpu = max(1, int(timeout_s) + 1)
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        resource.setrlimit(resource.RLIMIT_FSIZE, (maximum_output, maximum_output))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        ownership = isolation.Subreaper()
        if mediate_signals:
            broker = isolation.SignalBroker()
            pass_fds = (*pass_fds, broker.child.fileno())
            env = {**(os.environ if env is None else env),
                   "HIA_MAINTENANCE_SIGNAL_FD": str(broker.child.fileno())}
        process = subprocess.Popen(list(map(str, argv)), cwd=cwd, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True, pass_fds=pass_fds, preexec_fn=limits)
        report["pid"] = process.pid
        report["actual_child_resource_binding"] = _resource_profile.child(process.pid)
        if broker is not None:
            broker.launched(process)
            selector.register(broker.parent, selectors.EVENT_READ, "broker-handoff")
        os.set_blocking(process.stdin.fileno(), False)
        remaining = memoryview(stdin)
        selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
        for label in ("stdout", "stderr"):
            stream = getattr(process, label)
            streams[label] = stream
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, label)
        while True:
            now = time.monotonic_ns()
            require(now < deadline, "owned child exceeded its original deadline")
            for key, _ in selector.select(min(.05, (deadline - now) / 1e9)):
                label = key.data
                if label == "broker-handoff":
                    broker.receive_listener()
                    selector.unregister(broker.parent)
                    selector.register(broker.fd, selectors.EVENT_READ, "broker-notification")
                elif label == "broker-notification":
                    broker.dispatch()
                elif label == "stdin":
                    if remaining:
                        try:
                            count = os.write(key.fd, remaining[:65536])
                            remaining = remaining[count:]
                        except BrokenPipeError:
                            require(False, "child stopped before consuming input")
                    if not remaining:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                else:
                    part = os.read(key.fd, 65536)
                    if not part:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                    else:
                        chunks[label].extend(part)
                        require(sum(map(len, chunks.values())) <= maximum_output,
                                "owned child exceeded aggregate output budget")
            streams_open = any(key.data in ("stdin", "stdout", "stderr")
                               for key in selector.get_map().values())
            ownership.reap_exited_adopted(process.pid)
            exited = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if exited is not None and not streams_open:
                break
        require(broker is None or broker.fd is not None, "worker did not install required signal mediation")
        report["status"] = "RETURNED"
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        work_end = time.monotonic_ns()
        report["work_end_monotonic_ns"] = work_end
        selector.close()
        if process is not None:
            cleanup = ownership.cleanup(process, work_end + cleanup_s * 1_000_000_000)
            report["owned_descendants"] = cleanup
            report["termination_confirmed"] = cleanup["complete"]
            report["returncode"] = process.returncode
            if not cleanup["complete"]:
                report["cleanup_error"] = cleanup["errors"]
            for stream in (process.stdin, process.stdout, process.stderr):
                with contextlib.suppress(OSError):
                    stream.close()
        if broker is not None:
            report["mediated_signals"] = broker.events
            report["signal_listener_installed"] = broker.fd is not None
            broker.close()
        if ownership is not None:
            try:
                ownership.close()
            except ValueError as error:
                report["cleanup_error"] = str(error)
                report["termination_confirmed"] = False
        try:
            resource_after = _resource_profile.snapshot()
            report["resource_after"] = resource_after
            resources.CgroupBudget.verify_interval(resource_before, resource_after)
        except BaseException as error:
            report["resource_error"] = {"type": type(error).__name__, "message": str(error)}
            report["status"] = "HOLD"
        end = time.monotonic_ns()
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        report.update(end_monotonic_ns=end, wall_ns=end - began,
                      cleanup_wall_ns=end - work_end,
                      child_user_ns=round((after.ru_utime - before.ru_utime) * 1e9),
                      child_system_ns=round((after.ru_stime - before.ru_stime) * 1e9))
        report["files"] = {name: write_new(output / name, bytes(data)) for name, data in chunks.items()}
        if end - work_end > cleanup_s * 1_000_000_000:
            report["cleanup_deadline_exceeded"] = True
            report["status"] = "HOLD"
        if report.get("cleanup_error") or not report["termination_confirmed"]:
            report["status"] = "HOLD"
        save_new(output / "receipt.json", report)
    return report, bytes(chunks["stdout"]), bytes(chunks["stderr"])

