#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe a real native HIA master owner inside a disposable SSH namespace.

Python creates fixture listeners, requests and observations. The static HIA
composition itself creates its root, forks/executes the original SSH master,
reads diagnostics, authenticates readiness, kills/reaps its original group,
releases its original registry object and removes its root. No passenger or
production endpoint registry is implemented by this qualification fixture.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
U = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def identity(pid):
    raw = (Path("/proc") / str(pid) / "stat").read_text()
    fields = raw[raw.rfind(")") + 2:].split()
    return dict(pid=pid, parent=int(fields[1]), group=int(fields[2]), start_ticks=int(fields[19]))


def request(generation, temp, target, duration_ns):
    now = time.monotonic_ns()
    deadline = now + duration_ns
    values = [os.fsencode(key + "=" + os.environ[key]) for key in
              ("HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "SHELL") if key in os.environ]
    environment = b"".join(Q(len(value)) + value + b"\0" for value in values)
    temp, target = os.fsencode(temp), os.fsencode(target)
    return b"HSMOQ001" + Q(0, generation, 0xC001, 0xC002, 0xC003, os.geteuid(),
        deadline // 10**9, deadline % 10**9, now // 10**9, now % 10**9,
        len(temp), len(target), len(environment), len(values), 0) + temp + target + environment


def advance(initial, kind):
    now = time.monotonic_ns()
    return initial[:8] + Q(kind, *struct.unpack_from("<5Q", initial, 16),
                          0, 0, now // 10**9, now % 10**9, 0, 0, 0, 0, 0)


def decoded(raw):
    assert raw[:8] == b"HSMOR001" and len(raw) >= 256
    words = struct.unpack_from("<32Q", raw)
    assert len(raw) == 256 + words[26] + words[27] and words[31] == 0
    return dict(words=list(words), stage=words[1], failed=words[2], pid=words[8], reaped=words[9],
        released=words[10], root_ownership=words[11], primary=words[12], primary_errno=words[13],
        cleanup_flags=words[14], diagnostic_state=words[18], diagnostic_errno=words[19],
        diagnostic_bytes=words[20], root_device=words[24], root_inode=words[25],
        root=os.fsdecode(raw[256:256 + words[26]]), socket=os.fsdecode(raw[256 + words[26]:]))


class Stall:
    def __init__(self, listen=True):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.connection = None
        self.received = b""
        self.ready = threading.Event()
        self.closed = threading.Event()
        self.thread = None
        if listen:
            self.listener.listen(1)
            self.thread = threading.Thread(target=self.serve, daemon=True)
            self.thread.start()

    def serve(self):
        self.listener.settimeout(4)
        try:
            self.connection, _ = self.listener.accept()
            self.connection.settimeout(3)
            self.received = self.connection.recv(256)
            self.ready.set()
            self.closed.wait(10)
        except (OSError, TimeoutError):
            self.ready.set()

    def close(self):
        self.closed.set()
        if self.connection is not None:
            self.connection.close()
        self.listener.close()
        if self.thread is not None:
            self.thread.join(timeout=5)
            assert not self.thread.is_alive()


class Capsule:
    def __init__(self, executable, folder):
        self.folder = folder
        self.trace = folder / "native.trace"
        self.process = subprocess.Popen(["/usr/bin/strace", "-f", "-qq", "-s", "256", "-e",
            "trace=execve,clone,fork,vfork,setpgid,getpgrp,getpid,prctl,pipe2,fcntl,dup3,read,write,close,"
            "newfstatat,open,openat,readlinkat,getrandom,mkdirat,unlinkat,socket,connect,getsockopt,sendto,poll,"
            "kill,wait4,nanosleep,clock_gettime,pidfd_open,rt_sigaction,rt_sigreturn,exit_group",
            "-o", str(self.trace), str(executable)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0)
        self.original = None
        self.native = None
        self.receipts = []
        until = time.monotonic() + 3
        while self.native is None:
            children = Path(f"/proc/{self.process.pid}/task/{self.process.pid}/children")
            for value in children.read_text().split():
                pid = int(value)
                try:
                    if os.readlink(f"/proc/{pid}/exe") == str(executable):
                        self.native = identity(pid)
                        break
                except FileNotFoundError:
                    pass
            assert time.monotonic() < until and self.process.poll() is None, "native capsule did not start"
            if self.native is None:
                time.sleep(.002)

    def send(self, wire):
        self.process.stdin.write(Q(len(wire)) + wire)
        self.process.stdin.flush()

    def exact(self, size, timeout):
        data = b""
        until = time.monotonic() + timeout
        while len(data) < size:
            remaining = until - time.monotonic()
            assert remaining > 0, "native owner frame deadline"
            ready, _, _ = select.select([self.process.stdout], [], [], remaining)
            assert ready, "native owner frame timeout"
            part = os.read(self.process.stdout.fileno(), size - len(data))
            assert part, ("native owner exited before result", self.process.poll(),
                          self.process.stderr.read() if self.process.poll() is not None else b"")
            data += part
        return data

    def receive(self, timeout=8):
        size = U(self.exact(8, timeout))
        assert 256 <= size <= 512, size
        raw = self.exact(size, timeout)
        self.receipts.append(raw)
        (self.folder / (f"result-{len(self.receipts)}.bin")).write_bytes(raw)
        return decoded(raw)

    def observe_original(self, pid=None):
        until = time.monotonic() + 3
        while True:
            candidates = [pid] if pid is not None else [int(value) for value in
                Path(f"/proc/{self.native['pid']}/task/{self.native['pid']}/children").read_text().split()]
            for candidate in candidates:
                try:
                    value = identity(candidate)
                    if value["parent"] == self.native["pid"] and value["group"] == candidate:
                        self.original = value
                        return value
                except FileNotFoundError:
                    pass
            assert time.monotonic() < until, "original native master was not observable"
            time.sleep(.002)

    def close_input(self):
        if not self.process.stdin.closed:
            self.process.stdin.close()

    def close(self):
        self.close_input()
        code = self.process.wait(timeout=8)
        stderr = self.process.stderr.read()
        extra = self.process.stdout.read()
        (self.folder / "stderr.bin").write_bytes(stderr)
        (self.folder / "extra.bin").write_bytes(extra)
        assert code == 0 and not stderr and not extra, (code, stderr, extra)
        return dict(returncode=code, stderr=PIN(self.folder / "stderr.bin"), trace=PIN(self.trace))


def trace_lines(path):
    pending, records = {}, []
    for line in path.read_text().splitlines():
        found = re.fullmatch(r"(\d+)\s+(.*)", line)
        assert found, line
        pid, body = int(found[1]), found[2]
        resumed = re.match(r"<\.\.\. \w+ resumed>(.*)", body)
        if resumed:
            assert pid in pending, line
            body = pending.pop(pid) + resumed[1].lstrip()
        if "<unfinished ...>" in body:
            assert pid not in pending
            pending[pid] = body.split("<unfinished ...>")[0].rstrip()
            continue
        body = re.sub(r"\)\s+= ", ") = ", body)
        records.append((pid, body))
    # A process killed during a blocked syscall can have no resumed record.
    for pid, prefix in pending.items():
        assert any(p == pid and "killed by SIGKILL" in body for p, body in records), (pid, prefix)
    return records


def verify_trace(capsule, result, target, ready):
    records = trace_lines(capsule.trace)
    native, master = capsule.native["pid"], result["pid"]
    ssh = [(pid, body) for pid, body in records if body.startswith('execve("/usr/bin/ssh",')]
    assert len(ssh) == 1 and ssh[0][0] == master
    assert '"-N", "-n", "' + target + '"' in ssh[0][1], ssh[0]
    assert any(pid == master and body == "setpgid(0, 0) = 0" for pid, body in records)
    master_calls = [body for pid, body in records if pid == master]
    exec_at = next(i for i, body in enumerate(master_calls) if body.startswith('execve("/usr/bin/ssh",'))
    before_exec = master_calls[:exec_at]
    assert sum('"/dev/null"' in body and body.startswith("open(") for body in before_exec) == 2
    for fd in (0, 1, 2):
        assert any(re.match(r"dup3\(\d+, " + str(fd) + r", 0\) = " + str(fd) + r"$", body)
                   for body in before_exec)
    calls = [body for pid, body in records if pid == native]
    assert any(body == "fork() = " + str(master) for body in calls)
    signals = [i for i, body in enumerate(calls) if body.startswith(f"kill(-{master}, SIGKILL)")]
    waits = [i for i, body in enumerate(calls) if body.startswith(f"wait4({master},")]
    assert len(signals) == 1 and waits and signals[0] < waits[0]
    completed = [i for i in waits if re.search(r"= " + str(master) + r"$", calls[i])]
    assert len(completed) == 1 and result["reaped"] == result["released"] == 1
    pipes = [re.match(r"pipe2\(\[(\d+), (\d+)\], O_CLOEXEC\) = 0$", body) for body in calls]
    pipes = [match for match in pipes if match]
    assert len(pipes) == 2
    diagnostic_fd = int(pipes[0][1])
    reads = [re.search(r"= (\d+)$", body) for body in calls if body.startswith(f"read({diagnostic_fd},")]
    count = sum(int(match[1]) for match in reads if match)
    assert count == result["diagnostic_bytes"], (count, result["diagnostic_bytes"])
    removals = [i for i, body in enumerate(calls) if body.startswith('unlinkat(AT_FDCWD, "' + result["root"]
                + '", AT_REMOVEDIR)')]
    if result["root_ownership"] == 3:
        assert len(removals) == 1 and removals[0] > completed[0] and calls[removals[0]].endswith("= 0")
    if ready:
        assert any("SO_PEERCRED" in body and "pid=" + str(master) in body for body in calls)
    return dict(original_pid=master, original_group_signals=len(signals), original_wait_completed=1,
        diagnostic_read_bytes=count, root_removals=len(removals), actual_ssh_execs=1,
        negative_original_group_signal_before_first_original_wait=True,
        root_removal_only_after_confirmed_original_wait=True)


def worker(spec):
    settings = json.loads(spec.read_bytes())
    out, executable = Path(settings["output"]), Path(settings["executable"])
    assert PIN(executable) == settings["executable_identity"] and os.getuid() == os.geteuid() != 0
    names = ["ready-retire", "ready-eof", "already-exited-master", "root-unknown-entry", "root-mode-changed",
             "cancel-before-ready", "stop-before-ready", "original-deadline", "diagnostic-eof",
             "diagnostic-overflow", "deadline-plus-root-error", "diagnostic-drain-deadline"]
    report = dict(schema="hepta.runtime.ssh-master-owner.execution.v1", status="RUNNING", cases=[],
        executable=PIN(executable), qualifier=PIN(Path(__file__)), uid=os.getuid(), euid=os.geteuid(),
        master_created_and_reaped_by_native_composition=True, fixture_master_spawn=False,
        native_master_lifecycle_qualified=False, complete_master_passenger_composition=False,
        endpoint_singleflight_integrated=False, production_registry_integrated=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False,
        production_activated=False, cleanup_errors=[])
    save(out / "worker-report.json", report)
    for index, name in enumerate(names):
        folder = out / name
        folder.mkdir()
        parent = Path(tempfile.mkdtemp(prefix="hmo-", dir="/tmp"))
        event = dict(name=name, parent=str(parent), original_parent_identity=dict(device=parent.stat().st_dev,
                     inode=parent.stat().st_ino), passed=False)
        report["cases"].append(event)
        stall = capsule = None
        escaped = None
        root_identity = None
        try:
            target = settings["target"]
            duration = 5_000_000_000
            if name in ("cancel-before-ready", "stop-before-ready", "original-deadline", "deadline-plus-root-error"):
                stall = Stall()
                target = f"ssh://{os.environ['USER']}@127.0.0.1:{stall.port}"
                if name in ("original-deadline", "deadline-plus-root-error"):
                    duration = 500_000_000
            if name == "diagnostic-eof":
                stall = Stall(listen=False)
                target = f"ssh://{os.environ['USER']}@127.0.0.1:{stall.port}"
            if name == "diagnostic-overflow":
                target = "hia-owner-noisy"
            if name == "diagnostic-drain-deadline":
                target = "hia-owner-escaped"
                duration = 500_000_000
            wire = request(index + 1, parent, target, duration)
            (folder / "request.bin").write_bytes(wire)
            capsule = Capsule(executable, folder)
            event["native_capsule"] = capsule.native
            started = time.monotonic()
            capsule.send(wire)
            if stall is not None and stall.thread is not None:
                assert stall.ready.wait(3) and stall.received.startswith(b"SSH-2.0-OpenSSH_")
                event["actual_ssh_identification"] = stall.received.decode().strip()
                event["original_master"] = capsule.observe_original()
                roots = list(parent.iterdir())
                assert len(roots) == 1
                if name == "deadline-plus-root-error":
                    root_identity = roots[0].stat()
                    (roots[0] / "fixture-only").write_bytes(b"must-not-be-recursively-deleted\n")
                if name in ("cancel-before-ready", "stop-before-ready"):
                    selected = signal.SIGUSR1 if name == "cancel-before-ready" else signal.SIGUSR2
                    assert identity(capsule.native["pid"]) == capsule.native
                    os.kill(capsule.native["pid"], selected)
                    event["fixture_notification_signal"] = selected.name
            result = capsule.receive(9)
            ready = result["stage"] == 0
            if ready:
                assert name in names[:5] and result["failed"] == 0 and result["root_ownership"] == 2
                assert result["reaped"] == result["released"] == 0 and result["diagnostic_state"] == 0
                event["ready"] = result
                event["original_master"] = capsule.observe_original(result["pid"])
                root, address = Path(result["root"]), Path(result["socket"])
                root_identity = root.stat()
                assert root_identity.st_dev == result["root_device"] and root_identity.st_ino == result["root_inode"]
                assert stat.S_IMODE(root_identity.st_mode) == 0o700 and root_identity.st_uid == os.geteuid()
                assert stat.S_ISSOCK(address.lstat().st_mode)
                tick = advance(wire, 2)
                (folder / "tick-request.bin").write_bytes(tick)
                capsule.send(tick)
                event["tick"] = capsule.receive()
                assert event["tick"]["stage"] == 1 and event["tick"]["reaped"] == 0
                if name == "already-exited-master":
                    descriptor = os.pidfd_open(result["pid"])
                    try:
                        assert identity(result["pid"]) == event["original_master"]
                        os.kill(result["pid"], signal.SIGTERM)
                        assert select.select([descriptor], [], [], 3)[0]
                    finally:
                        os.close(descriptor)
                    event["fixture_original_exit_observed_without_wait"] = True
                if name == "root-unknown-entry":
                    (root / "fixture-only").write_bytes(b"must-not-be-recursively-deleted\n")
                if name == "root-mode-changed":
                    root.chmod(0o705)
                if name == "ready-eof":
                    capsule.close_input()
                else:
                    retire = advance(wire, 1)
                    (folder / "retire-request.bin").write_bytes(retire)
                    capsule.send(retire)
                result = capsule.receive()
            event["elapsed_seconds"] = time.monotonic() - started
            event["result"] = result
            assert result["stage"] == 2 and result["reaped"] == result["released"] == 1
            expected_primary = {"cancel-before-ready": 5, "stop-before-ready": 6, "original-deadline": 1,
                "diagnostic-eof": 7, "diagnostic-overflow": 8, "deadline-plus-root-error": 1,
                "diagnostic-drain-deadline": 1}.get(name, 0)
            expected_cleanup = 8 if name in ("root-unknown-entry", "root-mode-changed", "deadline-plus-root-error") else (
                4 if name == "diagnostic-drain-deadline" else 0)
            assert result["primary"] == expected_primary, (name, result)
            assert result["cleanup_flags"] == expected_cleanup, (name, result)
            assert result["failed"] == int(bool(expected_primary or expected_cleanup))
            if name == "diagnostic-overflow":
                assert result["diagnostic_state"] == 3 and 8388608 < result["diagnostic_bytes"] <= 8396800
            elif name == "diagnostic-drain-deadline":
                assert result["diagnostic_state"] == 4 and event["elapsed_seconds"] >= 3
                escaped_pid = int(Path(settings["escape_pidfile"]).read_text().strip())
                escaped = identity(escaped_pid)
                assert escaped["group"] == escaped_pid and escaped_pid != result["pid"]
                assert Path(f"/proc/{escaped_pid}/cmdline").read_bytes() == b"/usr/bin/sleep\x0030\x00"
                event["escaped_fixture_descendant"] = escaped
                os.kill(escaped_pid, signal.SIGKILL)
                event["escaped_fixture_recovery_after_native_terminal"] = True
                escaped = None
            else:
                assert result["diagnostic_state"] == 1, (name, result)
            event["native_close"] = capsule.close()
            event["actual_kernel_control"] = verify_trace(capsule, result, target, ready)
            if expected_cleanup & 8:
                root = Path(result["root"])
                info = root.stat()
                assert root_identity is not None and (info.st_dev, info.st_ino) == (root_identity.st_dev, root_identity.st_ino)
                assert result["root_ownership"] == 2
                root.chmod(0o700)
                for entry in root.iterdir():
                    if entry.name == "fixture-only":
                        assert entry.read_bytes() == b"must-not-be-recursively-deleted\n"
                    else:
                        assert entry.name == "c" and stat.S_ISSOCK(entry.lstat().st_mode)
                    entry.unlink()
                root.rmdir()
                event["fixture_root_recovery_after_native_refusal"] = True
            else:
                assert result["root_ownership"] == 3 and not Path(result["root"]).exists()
            assert not list(parent.iterdir())
            parent.rmdir()
            event.update(passed=True, original_private_root_removed=True,
                request=PIN(folder / "request.bin"), results=[PIN(folder / f"result-{i + 1}.bin")
                    for i in range(len(capsule.receipts))])
        except BaseException as error:
            event["error"] = repr(error)
            report["status"] = "FAIL"
            save(out / "worker-report.json", report)
            raise
        finally:
            if stall is not None:
                stall.close()
            if escaped is not None:
                try:
                    assert identity(escaped["pid"]) == escaped
                    os.kill(escaped["pid"], signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if capsule is not None and capsule.process.poll() is None:
                capsule.close_input()
                try:
                    capsule.process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    report["cleanup_errors"].append(name + ": native capsule still retains custody")
            if parent.exists() and not list(parent.iterdir()):
                parent.rmdir()
            save(out / "worker-report.json", report)
    assert not report["cleanup_errors"]
    report.update(status="NATIVE_MASTER_OWNER_PASS", native_master_lifecycle_qualified=True)
    save(out / "worker-report.json", report)
    print(json.dumps(dict(status=report["status"], passed=len(report["cases"]), report=PIN(out / "worker-report.json"))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", type=Path)
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    if args.worker:
        return worker(args.worker)
    root, build, out = args.runtime.resolve(strict=True), args.build.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, mode=0o700, exist_ok=False)
    retained = root / "authoring/public_service_status_v1/retained_public_fixture"
    assert PIN(retained / "public_fixture.py") == json.loads((retained / "SOURCE.json").read_bytes())["source"]
    spec = importlib.util.spec_from_file_location("master_owner_private_ssh", retained / "public_fixture.py")
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    metadata = json.loads((build / "BUILD.json").read_bytes())
    executable = build / "master-owner"
    assert PIN(executable) == metadata["executable"]
    private = out / "private"
    private.mkdir(mode=0o700)
    ssh = fixture.PrivateSSH(private)
    ssh.environment = {"HOME": ssh.user.pw_dir, "USER": ssh.user.pw_name, "LOGNAME": ssh.user.pw_name,
        "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C", "SHELL": "/bin/sh"}
    report = dict(status="RUNNING", schema="hepta.runtime.ssh-master-owner.private-fixture.v1",
        build=PIN(build / "BUILD.json"), qualifier=PIN(Path(__file__)), ssh_before=ssh.before,
        current_unix_master_transport_qualified=False, public_route_qualified=False,
        production_activated=False, cleanup_errors=[])
    save(out / "report.json", report)
    try:
        ssh.start()
        escape_pidfile = private / "escaped-diagnostic.pid"
        escape_script = private / "escaped-diagnostic.sh"
        escape_script.write_text("#!/bin/sh\n/usr/bin/setsid /usr/bin/sleep 30 &\n"
            + "printf '%s\\n' \"$!\" > '" + str(escape_pidfile) + "'\nwait\n")
        escape_script.chmod(0o700)
        config_path = ssh.private_ssh / "config"
        config = config_path.read_text()
        prefix = ("Host hia-owner-noisy\n  HostName 127.0.0.1\n  ProxyCommand /bin/sh -c "
            "'/usr/bin/dd if=/dev/zero bs=8192 count=1025 status=none >&2; /usr/bin/sleep 30'\n"
            "Host hia-owner-escaped\n  HostName 127.0.0.1\n  ProxyCommand " + str(escape_script) + "\n")
        config_path.write_text(prefix + config + "  LogLevel DEBUG1\n")
        spec_path = out / "worker.json"
        save(spec_path, dict(output=str(out), executable=str(executable), executable_identity=PIN(executable),
                             target=ssh.target, escape_pidfile=str(escape_pidfile)))
        result = subprocess.run(ssh.command([sys.executable, str(Path(__file__)), "--worker", str(spec_path)], "master-owner"),
                                capture_output=True, env=ssh.environment, timeout=110)
        (out / "worker.stdout").write_bytes(result.stdout)
        (out / "worker.stderr").write_bytes(result.stderr)
        assert result.returncode == 0, result.stderr
        observed = json.loads((out / "worker-report.json").read_bytes())
        assert observed["status"] == "NATIVE_MASTER_OWNER_PASS" and not observed["cleanup_errors"]
        report.update(status="NATIVE_MASTER_OWNER_PASS", passed=len(observed["cases"]),
                      worker_report=PIN(out / "worker-report.json"))
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        report["cleanup_errors"] = ssh.close()
        report["ssh_after"] = ssh.account_configuration()
        report["account_configuration_unchanged"] = report["ssh_after"] == ssh.before
        if not report["cleanup_errors"]:
            for name in ("client_key", "host_key"):
                (private / name).unlink(missing_ok=True)
            report["ephemeral_private_keys_removed"] = True
        else:
            report["status"] = "FAIL"
        save(out / "report.json", report)
    assert report["status"] == "NATIVE_MASTER_OWNER_PASS"
    print(json.dumps(dict(status=report["status"], passed=report["passed"], output=str(out))))


if __name__ == "__main__":
    main()
