"""Independent EXEC-stop kernel probe; never Runtime qualification.

No LSM, namespace or capability configuration is changed. The original sealed
memfd path is retained; the connected-inode protocol is an explicit new design.
"""
import ast
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import stat
import sys
import time
import traceback

PTRACE_SEIZE = 0x4206
PTRACE_DETACH = 17
PTRACE_O_TRACEEXEC = 0x10
PTRACE_O_EXITKILL = 0x100000
PTRACE_EVENT_EXEC = 4
FIXTURE_PIN = (976, "a742d0ef42d30865a3b3036276ff926d5f73bc9dcac7f972cb21885ab503ab94")
ENTRY_PIN = (41555, "b38d9333aec7185ba6f9d75fb69db948873cacdd2530aed891e62ddf1f83f8c1")
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
libc.prctl.restype = ctypes.c_int


def stamp(value):
    return tuple(getattr(value, field) for field in
                 ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def capture(path, expected):
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size == expected[0]
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    primary = None
    try:
        assert stamp(os.fstat(fd)) == stamp(before)
        raw = os.pread(fd, before.st_size + 1, 0)
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == expected
        assert stamp(os.fstat(fd)) == stamp(before) == stamp(path.lstat())
        return raw, stamp(before)
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            os.close(fd)
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note("capture close: " + repr(error))


def put(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    primary = None
    try:
        pending = memoryview(raw)
        while pending:
            count = os.write(fd, pending)
            if count <= 0:
                raise OSError("short write")
            pending = pending[count:]
        os.fsync(fd)
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            os.close(fd)
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note("output close: " + repr(error))
    return pin(raw)


def ptrace(request, pid, data=0):
    ctypes.set_errno(0)
    result = libc.ptrace(request, pid, None, ctypes.c_void_p(data))
    if result == -1:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    assert result == 0


def release_verified(child, deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("same finite case deadline expired before release")
    ptrace(PTRACE_DETACH, child["pid"])


def context(pid):
    prefix = Path("/proc") / str(pid)
    status = (prefix / "status").read_text()
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    process_stat = (prefix / "stat").read_text()
    tail = process_stat[process_stat.rindex(")") + 2:].split()
    return {"pid": pid, "parent_pid": int(tail[1]), "start_ticks": tail[19],
            "state": fields["State"].strip(), "no_new_privs": fields["NoNewPrivs"].strip(),
            "uid": fields["Uid"].strip(), "gid": fields["Gid"].strip(),
            "profile": (prefix / "attr/current").read_text().strip(),
            "user_namespace": os.readlink(prefix / "ns/user"),
            "mount_namespace": os.readlink(prefix / "ns/mnt"),
            "cgroup": (prefix / "cgroup").read_text()}


def wait_event(child, deadline):
    while time.monotonic() < deadline:
        got, status = os.waitpid(child["pid"], os.WNOHANG)
        if got:
            assert got == child["pid"]
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                child["reaped"] = True
            return status
        time.sleep(0.002)
    raise TimeoutError("same finite case deadline expired")


def cleanup(child, end):
    if child is None:
        return {"closed": True, "no_child": True}
    if not child["reaped"]:
        got, status = os.waitpid(child["pid"], os.WNOHANG)
        if got:
            assert got == child["pid"]
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                child["reaped"] = True
    if not child["reaped"]:
        # An unreaped direct child cannot have its PID recycled.
        if child.get("pidfd") is not None:
            signal.pidfd_send_signal(child["pidfd"], signal.SIGKILL)
        else:
            os.kill(child["pid"], signal.SIGKILL)
        status = wait_event(child, end)
        assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
    if time.monotonic() > end:
        raise TimeoutError("one cleanup deadline expired")
    return {"closed": child["reaped"], "within_original_three_seconds": True}


def spawn_gated(image, deadline):
    ready_r, ready_w = os.pipe2(os.O_CLOEXEC)
    gate_r, gate_w = os.pipe2(os.O_CLOEXEC)
    error_r, error_w = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        try:
            os.close(ready_r); os.close(gate_w); os.close(error_r)
            os.setsid()
            assert libc.prctl(39, 0, 0, 0, 0) == 1
            fcntl.fcntl(image, fcntl.F_SETFD, fcntl.fcntl(image, fcntl.F_GETFD) | fcntl.FD_CLOEXEC)
            os.write(ready_w, b"R"); os.close(ready_w)
            assert os.read(gate_r, 2) == b"G"
            os.close(gate_r)
            if time.monotonic() >= deadline:
                raise TimeoutError("child original deadline expired before exec")
            os.execve("/proc/self/fd/" + str(image), ["hia-agent-worker"],
                      {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"})
        except BaseException as error:
            raw = (json.dumps({"type": type(error).__name__, "errno": getattr(error, "errno", None),
                               "message": str(error)}) + "\n").encode()
            try:
                os.write(error_w, raw[:4000])
            finally:
                os._exit(127)
    os.close(ready_w); os.close(gate_r); os.close(error_w)
    child = {"pid": pid, "pidfd": None, "reaped": False, "ready": ready_r, "gate": gate_w, "error": error_r}
    try:
        child["pidfd"] = os.pidfd_open(pid, 0)
        remaining = deadline - time.monotonic()
        assert remaining > 0 and select.select([ready_r], [], [], remaining)[0] == [ready_r]
        assert os.read(ready_r, 2) == b"R"
        child["birth"] = context(pid)
        assert child["birth"]["parent_pid"] == os.getpid()
        assert child["birth"]["no_new_privs"] == "1"
        assert child["birth"]["profile"] == "unprivileged_userns (enforce)"
        return child
    except BaseException as error:
        try:
            cleanup(child, time.monotonic() + 3)
        except BaseException as second:
            error.add_note("spawn cleanup: " + repr(second))
        for key in ("pidfd", "ready", "gate", "error"):
            if child.get(key) is not None:
                try:
                    os.close(child[key])
                except BaseException as second:
                    error.add_note("spawn descriptor close: " + repr(second))
        raise

def one_case(root, name, raw, seal):
    started = time.monotonic()
    case_seconds = 1.0 if name == "expired_deadline_refused" else 8.0
    deadline = started + case_seconds
    directory = root / name
    directory.mkdir(mode=0o700)
    result = {"name": name, "original_case_seconds": 8, "actual_case_seconds": case_seconds,
              "started_monotonic": started,
              "deadline_monotonic": deadline, "qualified": False, "worker_released": False}
    child = None
    image = reference = writer = None
    primary = None
    try:
        reference = seal(raw)
        assert fcntl.fcntl(reference, fcntl.F_GET_SEALS) == 15
        if name == "original_anonymous_memfd":
            image = os.dup(reference)
        else:
            path = directory / "connected-image"
            put(path, raw)
            os.chmod(path, 0o500, follow_symlinks=False)
            image = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            original = os.fstat(image)
            assert stat.S_ISREG(original.st_mode) and stat.S_IMODE(original.st_mode) == 0o500
            assert original.st_nlink == 1 and original.st_size == len(raw)
            if name == "mutation_before_exec":
                os.chmod(path, 0o700, follow_symlinks=False)
                edit = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    assert raw[9] == 0 and os.pwrite(edit, b"\x01", 9) == 1
                    os.fsync(edit)
                finally:
                    os.close(edit)
                os.chmod(path, 0o500, follow_symlinks=False)
            if name == "replaced_locator_keeps_held_inode":
                os.rename(path, directory / "connected-original")
                foreign = bytearray(raw)
                foreign[9] = 1
                put(path, bytes(foreign))
                os.chmod(path, 0o500, follow_symlinks=False)
                result["replacement_locator"] = {"dev": path.stat().st_dev, "ino": path.stat().st_ino}
                assert path.stat().st_ino != original.st_ino
            if name == "existing_writer_refused":
                os.chmod(path, 0o700, follow_symlinks=False)
                writer = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                os.chmod(path, 0o500, follow_symlinks=False)
        child = spawn_gated(image, deadline)
        result["child_birth"] = child["birth"]
        result["execution_gate_opened"] = False
        if name == "seize_failure_does_not_open_gate":
            try:
                ptrace(PTRACE_SEIZE, child["pid"], 1 << 63)
            except OSError as error:
                assert error.errno == errno.EIO
                result.update(expected_refusal={"errno": error.errno, "operation": "PTRACE_SEIZE invalid option"},
                              passed=True)
            else:
                raise AssertionError("invalid seize options were accepted")
        elif name != "original_anonymous_memfd":
            ptrace(PTRACE_SEIZE, child["pid"], PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL)
            result["seize_options"] = PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL
        if name == "seize_failure_does_not_open_gate":
            assert fcntl.fcntl(reference, fcntl.F_GET_SEALS) == 15
            assert os.pread(reference, len(raw) + 1, 0) == raw
            return result
        assert time.monotonic() < deadline and os.write(child["gate"], b"G") == 1
        result["execution_gate_opened"] = True
        os.close(child["gate"]); child["gate"] = None
        status = wait_event(child, deadline)
        result["initial_wait_status"] = status
        if name in ("original_anonymous_memfd", "existing_writer_refused"):
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 127
            failure = json.loads(os.read(child["error"], 4096))
            expected = errno.EACCES if name == "original_anonymous_memfd" else errno.ETXTBSY
            assert failure["errno"] == expected
            result.update(expected_refusal=failure, passed=True)
        else:
            assert os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGTRAP
            assert status >> 16 == PTRACE_EVENT_EXEC
            stopped = context(child["pid"])
            assert stopped["start_ticks"] == child["birth"]["start_ticks"]
            assert stopped["no_new_privs"] == "1" and stopped["profile"] == child["birth"]["profile"]
            assert stopped["cgroup"] == child["birth"]["cgroup"]
            result["exec_stopped_context"] = stopped
            mapped = os.open("/proc/" + str(child["pid"]) + "/exe", os.O_RDONLY | os.O_CLOEXEC)
            mapped_primary = None
            try:
                actual = os.fstat(mapped)
                held = os.fstat(image)
                assert (actual.st_dev, actual.st_ino) == (held.st_dev, held.st_ino) == (original.st_dev, original.st_ino)
                assert actual.st_nlink == 1 and actual.st_size == len(raw)
                assert stat.S_IMODE(actual.st_mode) == 0o500
                observed = os.pread(mapped, len(raw) + 1, 0)
                result["mapped_image"] = {**pin(observed), "dev": actual.st_dev, "ino": actual.st_ino, "mode": stat.S_IMODE(actual.st_mode)}
                if name == "mutation_before_exec":
                    assert observed != raw and observed[9] == 1
                    result.update(expected_refusal="full mapped bytes differ before first Worker instruction", passed=True)
                else:
                    assert observed == os.pread(reference, len(raw) + 1, 0) == raw
                    # Only the private copy's owner write bit is enabled while
                    # stopped, so EACCES cannot masquerade as kernel ETXTBSY.
                    os.fchmod(image, 0o700)
                    denied = None
                    try:
                        candidate = os.open("/proc/" + str(child["pid"]) + "/exe", os.O_WRONLY | os.O_CLOEXEC)
                    except OSError as error:
                        denied = error.errno
                    else:
                        os.close(candidate)
                    finally:
                        os.fchmod(image, 0o500)
                    assert denied == errno.ETXTBSY
                    assert stat.S_IMODE(os.fstat(mapped).st_mode) == 0o500
                    assert os.pread(mapped, len(raw) + 1, 0) == raw
                    result["kernel_write_open_errno"] = denied
                    if name == "expired_deadline_refused":
                        remaining = deadline - time.monotonic()
                        if remaining > 0:
                            time.sleep(remaining)
                        try:
                            release_verified(child, deadline)
                        except TimeoutError as error:
                            result.update(expected_refusal=str(error), passed=True)
                        else:
                            raise AssertionError("expired original deadline released Worker")
                    else:
                        release_verified(child, deadline)
                        result["worker_released"] = True
                        final = wait_event(child, deadline)
                        assert os.WIFEXITED(final) and os.WEXITSTATUS(final) == 7
                        result.update(final_wait_status=final, original_fixture_exit=7, passed=True)
            except BaseException as error:
                mapped_primary = error
                raise
            finally:
                try:
                    os.close(mapped)
                except BaseException as error:
                    if mapped_primary is None:
                        raise
                    mapped_primary.add_note("mapped descriptor close: " + repr(error))
        assert fcntl.fcntl(reference, fcntl.F_GET_SEALS) == 15
        assert os.pread(reference, len(raw) + 1, 0) == raw
    except BaseException as error:
        primary = error
        result.update(passed=False, error=type(error).__name__ + ": " + str(error), traceback=traceback.format_exc())
    finally:
        cleanup_end = time.monotonic() + 3.0
        try:
            result["cleanup"] = cleanup(child, cleanup_end)
        except BaseException as error:
            result["passed"] = False
            result["cleanup_error"] = repr(error)
            if primary is None:
                primary = error
            else:
                primary.add_note("case cleanup: " + repr(error))
        for fd in [writer, image, reference] + ([] if child is None else [child.get(k) for k in ("pidfd", "ready", "gate", "error")]):
            if fd is not None:
                try:
                    os.close(fd)
                except BaseException as error:
                    result["passed"] = False
                    if primary is None:
                        primary = error
                    else:
                        primary.add_note("case descriptor close: " + repr(error))
        result["elapsed_seconds"] = time.monotonic() - started
        if primary is not None:
            result["primary_notes"] = getattr(primary, "__notes__", [])
        try:
            put(directory / "REPORT.json", (json.dumps(result, sort_keys=True, indent=2) + "\n").encode())
        except BaseException as error:
            result["passed"] = False
            if primary is None:
                raise
            primary.add_note("case report save: " + repr(error))
            raise primary
    return result


def tracer_death_case(root, raw, seal):
    name = "tracer_death_before_verification"
    started = time.monotonic()
    deadline = started + 8.0
    directory = root / name
    directory.mkdir(mode=0o700)
    result = {"name": name, "original_case_seconds": 8, "actual_case_seconds": 8,
              "started_monotonic": started, "deadline_monotonic": deadline,
              "qualified": False, "worker_released": False}
    tracer = child = None
    image = reference = None
    notify_r = notify_w = ack_r = ack_w = None
    previous = ctypes.c_int()
    changed_subreaper = False
    primary = None
    try:
        assert libc.prctl(37, ctypes.addressof(previous), 0, 0, 0) == 0
        assert previous.value in (0, 1)
        assert libc.prctl(36, 1, 0, 0, 0) == 0
        changed_subreaper = True
        result["original_subreaper"] = previous.value
        reference = seal(raw)
        assert fcntl.fcntl(reference, fcntl.F_GET_SEALS) == 15
        path = directory / "connected-image"
        put(path, raw)
        os.chmod(path, 0o500, follow_symlinks=False)
        image = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        original = os.fstat(image)
        assert original.st_nlink == 1 and original.st_size == len(raw)
        notify_r, notify_w = os.pipe2(os.O_CLOEXEC)
        ack_r, ack_w = os.pipe2(os.O_CLOEXEC)
        pid = os.fork()
        if pid == 0:
            local_child = None
            try:
                os.close(notify_r)
                os.close(ack_w)
                local_child = spawn_gated(image, deadline)
                ptrace(PTRACE_SEIZE, local_child["pid"], PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL)
                assert time.monotonic() < deadline
                assert os.write(local_child["gate"], b"G") == 1
                os.close(local_child["gate"])
                local_child["gate"] = None
                stopped_status = wait_event(local_child, deadline)
                assert os.WIFSTOPPED(stopped_status) and os.WSTOPSIG(stopped_status) == signal.SIGTRAP
                assert stopped_status >> 16 == PTRACE_EVENT_EXEC
                stopped_context = context(local_child["pid"])
                assert stopped_context["start_ticks"] == local_child["birth"]["start_ticks"]
                assert stopped_context["profile"] == local_child["birth"]["profile"]
                message = {"child": local_child["birth"], "exec_stopped": stopped_context,
                           "status": stopped_status, "seize_options": PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL,
                           "mapped_bytes_verified": False, "worker_released": False}
                encoded = (json.dumps(message, sort_keys=True) + "\n").encode()
                assert len(encoded) <= 4096 and os.write(notify_w, encoded) == len(encoded)
                os.close(notify_w)
                remaining = deadline - time.monotonic()
                assert remaining > 0 and select.select([ack_r], [], [], remaining)[0] == [ack_r]
                assert os.read(ack_r, 2) == b"D"
                # Deliberately die before byte verification and before DETACH.
                # Kernel PTRACE_O_EXITKILL, not a caller-sent signal, must kill it.
                os._exit(77)
            except BaseException as error:
                try:
                    cleanup(local_child, time.monotonic() + 3.0)
                except BaseException as second:
                    error.add_note("tracer failure cleanup: " + repr(second))
                failure = (json.dumps({"tracer_error": repr(error),
                                       "notes": getattr(error, "__notes__", [])}) + "\n").encode()
                try:
                    os.write(notify_w, failure[:4000])
                except BaseException:
                    pass
                os._exit(126)
        tracer = {"pid": pid, "pidfd": os.pidfd_open(pid, 0), "reaped": False}
        os.close(notify_w)
        notify_w = None
        os.close(ack_r)
        ack_r = None
        remaining = deadline - time.monotonic()
        assert remaining > 0 and select.select([notify_r], [], [], remaining)[0] == [notify_r]
        message_raw = os.read(notify_r, 4097)
        assert len(message_raw) <= 4096 and message_raw.endswith(b"\n")
        message = json.loads(message_raw)
        assert set(message) == {"child", "exec_stopped", "status", "seize_options",
                                "mapped_bytes_verified", "worker_released"}
        birth = message["child"]
        assert type(birth["pid"]) is int and birth["pid"] > 1
        assert birth["parent_pid"] == pid
        child = {"pid": birth["pid"], "pidfd": os.pidfd_open(birth["pid"], 0), "reaped": False}
        current = context(child["pid"])
        assert current["start_ticks"] == birth["start_ticks"]
        assert current["parent_pid"] == pid
        assert current["no_new_privs"] == "1" and current["profile"] == "unprivileged_userns (enforce)"
        assert current["cgroup"] == birth["cgroup"]
        assert message["mapped_bytes_verified"] is False and message["worker_released"] is False
        assert message["seize_options"] == PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL
        result["tracer_before_exit"] = message
        assert time.monotonic() < deadline and os.write(ack_w, b"D") == 1
        os.close(ack_w)
        ack_w = None
        tracer_status = wait_event(tracer, deadline)
        assert os.WIFEXITED(tracer_status) and os.WEXITSTATUS(tracer_status) == 77
        child_status = wait_event(child, deadline)
        assert os.WIFSIGNALED(child_status) and os.WTERMSIG(child_status) == signal.SIGKILL
        result.update(tracer_wait_status=tracer_status, child_wait_status=child_status,
                      kernel_exitkill_observed=True, caller_signal_sent_before_observation=False,
                      passed=True)
        assert fcntl.fcntl(reference, fcntl.F_GET_SEALS) == 15
        assert os.pread(reference, len(raw) + 1, 0) == raw
    except BaseException as error:
        primary = error
        result.update(passed=False, error=repr(error), traceback=traceback.format_exc())
    finally:
        cleanup_end = time.monotonic() + 3.0
        for label, process in (("tracer", tracer), ("worker", child)):
            if process is not None:
                try:
                    result[label + "_cleanup"] = cleanup(process, cleanup_end)
                except BaseException as error:
                    result["passed"] = False
                    if primary is None:
                        primary = error
                    else:
                        primary.add_note(label + " cleanup: " + repr(error))
        # A failing tracer may die before publishing its child's PID. Only this
        # probe's own direct/adopted children are eligible; never scan a cgroup.
        try:
            adopted = []
            while True:
                if time.monotonic() > cleanup_end:
                    raise TimeoutError("same three-second adopted-child cleanup deadline expired")
                children_path = Path("/proc/self/task") / str(os.getpid()) / "children"
                children = [int(value) for value in children_path.read_text().split()]
                if not children:
                    break
                for pid in children:
                    birth = context(pid)
                    assert birth["parent_pid"] == os.getpid()
                    handle = os.pidfd_open(pid, 0)
                    process = {"pid": pid, "pidfd": handle, "reaped": False}
                    try:
                        assert context(pid)["start_ticks"] == birth["start_ticks"]
                        adopted.append({"pid": pid, "cleanup": cleanup(process, cleanup_end)})
                    finally:
                        os.close(handle)
            result["extra_adopted_cleanup"] = adopted
        except BaseException as error:
            result["passed"] = False
            if primary is None:
                primary = error
            else:
                primary.add_note("adopted cleanup: " + repr(error))
        for fd in [image, reference, notify_r, notify_w, ack_r, ack_w] + [
                process.get("pidfd") for process in (tracer, child) if process is not None]:
            if fd is not None:
                try:
                    os.close(fd)
                except BaseException as error:
                    result["passed"] = False
                    if primary is None:
                        primary = error
                    else:
                        primary.add_note("tracer-case descriptor close: " + repr(error))
        if changed_subreaper:
            try:
                assert libc.prctl(36, previous.value, 0, 0, 0) == 0
                restored = ctypes.c_int()
                assert libc.prctl(37, ctypes.addressof(restored), 0, 0, 0) == 0
                assert restored.value == previous.value
                result["subreaper_restored"] = True
            except BaseException as error:
                result["passed"] = False
                if primary is None:
                    primary = error
                else:
                    primary.add_note("subreaper restore: " + repr(error))
        result["elapsed_seconds"] = time.monotonic() - started
        if primary is not None:
            result["primary_notes"] = getattr(primary, "__notes__", [])
        try:
            put(directory / "REPORT.json", (json.dumps(result, sort_keys=True, indent=2) + "\n").encode())
        except BaseException as error:
            result["passed"] = False
            if primary is None:
                raise
            primary.add_note("tracer-case report save: " + repr(error))
            raise primary
    return result


def main():
    assert len(sys.argv) == 4 and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
    fixture, entry, output = map(Path, sys.argv[1:])
    assert output.parent.resolve(strict=True) == output.parent
    output.mkdir(mode=0o700, exist_ok=False)
    raw, fixture_stamp = capture(fixture, FIXTURE_PIN)
    entry_raw, entry_stamp = capture(entry, ENTRY_PIN)
    node = next(n for n in ast.parse(entry_raw).body if isinstance(n, ast.FunctionDef) and n.name == "_hr_seal")
    module = ast.Module(body=[node], type_ignores=[])
    namespace = {"_hr_os": os, "_hr_fcntl": fcntl,
                 "_hr_reject": lambda message: (_ for _ in ()).throw(ValueError(message))}
    exec(compile(module, "<captured-original:_hr_seal>", "exec"), namespace)
    current = context(os.getpid())
    assert current["no_new_privs"] == "1" and current["profile"] == "unprivileged_userns (enforce)"
    report = {"schema": "hepta.audit.connected-exec-stop-mechanism-probe.v2", "qualified": False,
              "runtime_modified": False, "policy_modified": False, "new_custody_production_implemented": False,
              "platform": dict(zip(("sysname", "nodename", "release", "version", "machine"), os.uname())),
              "context": current, "inputs": {"fixture": pin(raw), "entry_source": pin(entry_raw)}, "cases": []}
    primary = None
    try:
        for name in ("original_anonymous_memfd", "connected_exec_stop", "mutation_before_exec",
                     "existing_writer_refused", "replaced_locator_keeps_held_inode",
                     "expired_deadline_refused", "seize_failure_does_not_open_gate",
                     "tracer_death_before_verification"):
            result = (tracer_death_case(output, raw, namespace["_hr_seal"])
                      if name == "tracer_death_before_verification"
                      else one_case(output, name, raw, namespace["_hr_seal"]))
            report["cases"].append(result)
            if not result["passed"]:
                raise AssertionError("mechanism case failed: " + name)
        report["passed"] = True
    except BaseException as error:
        primary = error
        report.update(passed=False, error=repr(error))
    finally:
        try:
            assert capture(fixture, FIXTURE_PIN) == (raw, fixture_stamp)
            assert capture(entry, ENTRY_PIN) == (entry_raw, entry_stamp)
            try:
                os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                report["echild"] = True
            else:
                raise AssertionError("unexpected unreaped child")
            report["inputs_content_and_physical_unchanged"] = True
        except BaseException as error:
            report["passed"] = False
            if primary is None:
                primary = error
            else:
                primary.add_note("probe final source/child fence: " + repr(error))
        try:
            receipt = put(output / "REPORT.json", (json.dumps(report, sort_keys=True, indent=2) + "\n").encode())
            print(json.dumps({"passed": report.get("passed", False), "report": receipt,
                              "qualified": False, "case_count": len(report["cases"])}), flush=True)
        except BaseException as error:
            if primary is None:
                primary = error
            else:
                primary.add_note("probe final report/stream: " + repr(error))
    if primary is not None:
        raise primary


if __name__ == "__main__":
    main()

