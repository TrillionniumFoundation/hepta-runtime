#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe the native master/isolated-passenger composition on private real SSH."""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import select
import shutil
import signal
import struct
import subprocess
import sys
import time

Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
U = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]


def pin(path):
    with path.open("rb") as source:
        return dict(bytes=path.stat().st_size, sha256=hashlib.file_digest(source, "sha256").hexdigest())


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


def compress(path):
    target = path.with_name(path.name + ".gz")
    with path.open("rb") as source, target.open("xb") as sink:
        with gzip.GzipFile(fileobj=sink, mode="wb", filename="", mtime=0, compresslevel=9) as zipped:
            shutil.copyfileobj(source, zipped, 1 << 20)
    return dict(raw=pin(path), compressed=pin(target))


class Capsule:
    def __init__(self, executable, folder, original):
        self.folder, self.original, self.frames = folder, original, []
        self.trace = folder / "native.trace"
        journal = os.open(folder / "native-calls.bin", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        assert journal == 3, "dedicated worker must supply the original observer as FD 3"
        try:
            self.process = subprocess.Popen(["/usr/bin/strace", "-f", "-qq", "-s", "256", "-e",
                "trace=execve,clone,fork,vfork,setpgid,getpgrp,getpid,gettid,prctl,pipe2,fcntl,dup3,read,write,close,"
                "newfstatat,open,openat,readlinkat,getrandom,mkdirat,unlinkat,socket,connect,getsockopt,sendto,poll,"
                "kill,wait4,nanosleep,clock_gettime,pidfd_open,rt_sigaction,rt_sigreturn,exit,exit_group",
                "-o", str(self.trace), str(executable)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, pass_fds=(journal,), bufsize=0)
        finally:
            os.close(journal)
        self.native = None
        until = time.monotonic() + 5
        while self.native is None:
            for item in Path(f"/proc/{self.process.pid}/task/{self.process.pid}/children").read_text().split():
                pid = int(item)
                try:
                    if os.readlink(f"/proc/{pid}/exe") == str(executable):
                        self.native = original.identity(pid)
                        break
                except FileNotFoundError:
                    pass
            assert time.monotonic() < until and self.process.poll() is None, "native capsule did not start"
            if self.native is None:
                time.sleep(.002)

    def send(self, raw):
        self.process.stdin.write(Q(len(raw)) + raw)
        self.process.stdin.flush()

    def exact(self, size, timeout):
        data, until = bytearray(), time.monotonic() + timeout
        while len(data) < size:
            remaining = until - time.monotonic()
            assert remaining > 0 and select.select([self.process.stdout], [], [], remaining)[0], "native frame timeout"
            part = os.read(self.process.stdout.fileno(), size - len(data))
            assert part, ("native exited before result", self.process.poll())
            data.extend(part)
        return bytes(data)

    def frame(self, timeout=12):
        size = U(self.exact(8, timeout))
        assert size <= 8388608
        raw = self.exact(size, timeout)
        self.frames.append(raw)
        (self.folder / ("result-" + str(len(self.frames)) + ".bin")).write_bytes(raw)
        return raw

    def passenger(self, master):
        until = time.monotonic() + 5
        while True:
            taskroot = Path(f"/proc/{self.native['pid']}/task")
            for task in taskroot.iterdir():
                try:
                    children = (task / "children").read_text().split()
                except FileNotFoundError:
                    continue
                for item in children:
                    pid = int(item)
                    if pid == master:
                        continue
                    try:
                        identity = self.original.identity(pid)
                        argv = Path(f"/proc/{pid}/cmdline").read_bytes()
                        if identity["group"] == pid and argv.startswith(b"ssh\0") and b"ControlMaster=no\0" in argv:
                            return identity
                    except FileNotFoundError:
                        pass
            assert time.monotonic() < until, "original isolated mux passenger not observed"
            time.sleep(.002)

    def finish(self):
        self.process.stdin.close()
        code = self.process.wait(timeout=15)
        stderr, extra = self.process.stderr.read(), self.process.stdout.read()
        (self.folder / "stderr.bin").write_bytes(stderr)
        (self.folder / "extra.bin").write_bytes(extra)
        assert code == 0 and not stderr and not extra, (code, stderr, extra)
        self.process.stdout.close(); self.process.stderr.close()
        return dict(exit_code=code, stderr=pin(self.folder / "stderr.bin"), extra=pin(self.folder / "extra.bin"))


def trace_control(capsule, ready, final, target):
    records = capsule.original.trace_lines(capsule.trace)
    ssh = [(index, pid, text) for index, (pid, text) in enumerate(records)
           if text.startswith('execve("/usr/bin/ssh",')]
    assert len(ssh) == 2, ssh
    master, passenger = ssh[0][1], ssh[1][1]
    assert master == ready["pid"] and master != passenger
    assert '"-N", "-n", "' + target + '"' in ssh[0][2]
    assert '"ControlMaster=no"' in ssh[1][2] and '"ProxyCommand=/usr/bin/false"' in ssh[1][2]
    assert '"' + ready["socket"] + '"' in ssh[1][2]
    for pid in (master, passenger):
        assert any(p == pid and line == "setpgid(0, 0) = 0" for p, line in records)
    master_kill = [i for i, (_, line) in enumerate(records) if line.startswith("kill(-" + str(master) + ", SIGKILL)")]
    master_wait = [i for i, (_, line) in enumerate(records) if line.startswith("wait4(" + str(master) + ",")
                   and line.endswith(" = " + str(master))]
    passenger_wait = [i for i, (_, line) in enumerate(records) if line.startswith("wait4(" + str(passenger) + ",")
                      and line.endswith(" = " + str(passenger))]
    assert len(master_kill) == len(master_wait) == len(passenger_wait) == 1
    assert passenger_wait[0] < master_kill[0] < master_wait[0]
    assert not any(pid == passenger and line.startswith("connect(") and "AF_INET" in line
                   for pid, line in records), "passenger must not open a replacement TCP transport"
    assert U(final, 224 + 72) == U(final, 224 + 80) == 1 and U(final, 224 + 88) == 3
    assert not Path(ready["root"]).exists()
    return dict(master_pid=master, passenger_pid=passenger, ssh_exec_count=2,
        original_passenger_wait_index=passenger_wait[0], original_master_group_kill_index=master_kill[0],
        original_master_wait_index=master_wait[0], no_passenger_tcp_reconnection=True)


def journal_summary(path):
    count, modules = 0, {}
    with path.open("rb") as source:
        while prefix := source.read(8):
            assert len(prefix) == 8
            size = U(prefix)
            raw = source.read(size)
            assert len(raw) == size and raw[:8] == b"HSSJRN01" and U(raw, 8) == size
            assert size == 128 + 2 * (U(raw, 80) + U(raw, 88) + U(raw, 96))
            module = U(raw, 48)
            modules[module] = modules.get(module, 0) + 1
            count += 1
    assert all(value in modules for value in range(1, 13))
    return dict(native_calls=count, modules=modules, complete_before_and_after_bytes=True)


def worker(spec_path):
    settings = json.loads(spec_path.read_bytes())
    out, root, executable = Path(settings["output"]), Path(settings["runtime"]), Path(settings["executable"])
    assert pin(executable) == settings["executable_identity"]
    old = load(root / "authoring/ssh_master_lifecycle/qualify_owner.py", "mx_original_fixture")
    report = dict(schema="hepta.runtime.ssh-mux-capture.execution.v1", status="RUNNING", cases=[], cleanup_errors=[])
    for number, name in enumerate(settings["cases"]):
        folder = out / name; folder.mkdir()
        parent = Path("/tmp") / ("hia-mx-" + str(os.getpid()) + "-" + str(number)); parent.mkdir(mode=0o700)
        capsule, event = None, dict(name=name, passed=False)
        report["cases"].append(event)
        try:
            duration = 1500000000 if name == "original-deadline" else 20000000000
            initial = old.request(100 + number, parent, settings["target"], duration)
            (folder / "initial.bin").write_bytes(initial)
            capsule = Capsule(executable, folder, old)
            event["capsule"] = capsule.native
            capsule.send(initial)
            ready = old.decoded(capsule.frame())
            assert ready["stage"] == ready["failed"] == ready["reaped"] == ready["released"] == 0
            event["ready"] = ready
            master_identity = old.identity(ready["pid"])
            assert master_identity["group"] == ready["pid"]
            event["master_identity"] = master_identity
            if name == "binary-stdout-stderr-exit":
                data = bytes(range(256)) * 1024 + b"end\0"
                command = b"/bin/cat; printf '\\000suffix\\377'; printf 'stderr\\000tail\\377' >&2; exit 7"
                expected_out, expected_err = data + b"\0suffix\xff", b"stderr\0tail\xff"
            else:
                data, command, expected_out, expected_err = b"", b"/bin/sleep 30", b"", b""
            request = b"HSPIN001" + Q(0, U(initial, 16), len(command), len(data), *([0] * 11)) + command + data
            assert len(request) == 128 + len(command) + len(data)
            (folder / "passenger.bin").write_bytes(request)
            capsule.send(request)
            if name in ("cancel-original", "stop-original", "original-master-exit"):
                event["passenger_identity"] = capsule.passenger(ready["pid"])
                if name == "original-master-exit":
                    assert old.identity(ready["pid"]) == master_identity
                    os.kill(ready["pid"], signal.SIGTERM)
                    event["fixture_original_master_sigterm"] = True
                else:
                    sig = signal.SIGUSR1 if name == "cancel-original" else signal.SIGUSR2
                    assert old.identity(capsule.native["pid"]) == capsule.native
                    os.kill(capsule.native["pid"], sig)
                    event["fixture_private_notification"] = sig.name
            final = capsule.frame()
            assert final[:8] == b"HSPMR001" and U(final, 8) == 0
            assert len(final) == 224 + U(final, 80)
            stdout, stderr = capsule.frame(), capsule.frame()
            released, summary = capsule.frame(), capsule.frame()
            assert released[:8] == b"HSPMR001" and U(released, 8) == 1 and U(released, 48) == 0
            assert not any(released[168:208])
            assert summary[:8] == b"HSMXJ001" and len(summary) == 128
            assert U(summary, 8) == U(summary, 16) == U(summary, 24) == U(summary, 32) == 1
            assert U(summary, 40) == U(summary, 48) == U(summary, 56) == U(summary, 64) == 1
            assert U(summary, 72) == U(summary, 88) == 0
            if name == "binary-stdout-stderr-exit":
                assert U(final, 16) == 0 and U(final, 168) == 7 << 8
                assert stdout == expected_out and stderr == expected_err
            elif name == "original-master-exit":
                # A transport process can complete with exit 255. Capture
                # preserves that status; diagnostic EOF alone is not cancel.
                assert U(final, 16) == U(final, 72) == 0 and U(final, 168) != 0
            else:
                assert U(final, 16) == 1 and not stdout and not stderr
            event["close"] = capsule.finish()
            event["kernel"] = trace_control(capsule, ready, final, settings["target"])
            event["native"] = journal_summary(folder / "native-calls.bin")
            event["journal"] = compress(folder / "native-calls.bin")
            event["trace"] = compress(capsule.trace)
            event["frames"] = [pin(folder / ("result-" + str(i + 1) + ".bin")) for i in range(len(capsule.frames))]
            event["final_words"] = list(struct.unpack_from("<28Q", final))
            event["original_request_deadline"] = [U(initial, 56), U(initial, 64)]
            assert [U(final, 104), U(final, 112)] == event["original_request_deadline"]
            assert not list(parent.iterdir())
            parent.rmdir()
            event["passed"] = True
        except BaseException as error:
            event["error"] = repr(error); report["status"] = "FAIL"
            save(out / "worker-report.json", report)
            raise
        finally:
            if capsule is not None and capsule.process.poll() is None:
                if not capsule.process.stdin.closed:
                    capsule.process.stdin.close()
                try:
                    capsule.process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    report["cleanup_errors"].append(name + ": original native custody still pending")
            if parent.exists() and not list(parent.iterdir()):
                parent.rmdir()
            save(out / "worker-report.json", report)
    report.update(status="NATIVE_MUX_CAPTURE_PASS", physical_original_masters=len(report["cases"]),
        physical_original_passengers=len(report["cases"]), endpoint_singleflight_integrated=False,
        original_cancel_before_queue_bound=False, outer_caller_future_integrated=False,
        public_async_integrated=False, current_unix_master_transport_qualified=False,
        public_route_qualified=False, production_activated=False)
    assert not report["cleanup_errors"]
    save(out / "worker-report.json", report)
    print(json.dumps(dict(status=report["status"], passed=len(report["cases"]), report=pin(out / "worker-report.json"))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", type=Path)
    parser.add_argument("--cases", nargs="+", choices=("binary-stdout-stderr-exit", "cancel-original", "stop-original",
                        "original-deadline", "original-master-exit"), default=["binary-stdout-stderr-exit"])
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    if args.worker:
        return worker(args.worker)
    root, build, out = args.runtime.resolve(strict=True), args.build.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, mode=0o700, exist_ok=False)
    metadata = json.loads((build / "BUILD.json").read_bytes())
    assert all(pin(root / name) == value for name, value in metadata["inputs"].items())
    executable = build / "mux-capture"
    assert pin(executable) == metadata["executable"]
    retained = root / "authoring/public_service_status_v1/retained_public_fixture"
    assert pin(retained / "public_fixture.py") == json.loads((retained / "SOURCE.json").read_bytes())["source"]
    fixture = load(retained / "public_fixture.py", "mx_private_ssh")
    private = out / "private"; private.mkdir(mode=0o700)
    ssh = fixture.PrivateSSH(private)
    ssh.environment = {"HOME": ssh.user.pw_dir, "USER": ssh.user.pw_name, "LOGNAME": ssh.user.pw_name,
        "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C", "SHELL": "/bin/sh"}
    report = dict(schema="hepta.runtime.ssh-mux-capture.private-fixture.v1", status="RUNNING",
        build=pin(build / "BUILD.json"), qualifier=pin(Path(__file__)), ssh_before=ssh.before, cleanup_errors=[])
    save(out / "report.json", report)
    try:
        ssh.start()
        settings = out / "worker.json"
        save(settings, dict(output=str(out), runtime=str(root), executable=str(executable),
            executable_identity=pin(executable), cases=args.cases, target=ssh.target))
        result = subprocess.run(ssh.command([sys.executable, str(Path(__file__)), "--worker", str(settings)], "mux-capture"),
                                capture_output=True, env=ssh.environment, timeout=170)
        (out / "worker.stdout").write_bytes(result.stdout); (out / "worker.stderr").write_bytes(result.stderr)
        assert result.returncode == 0, result.stderr
        observed = json.loads((out / "worker-report.json").read_bytes())
        assert observed["status"] == "NATIVE_MUX_CAPTURE_PASS" and not observed["cleanup_errors"]
        report.update(status=observed["status"], passed=len(observed["cases"]), worker=pin(out / "worker-report.json"))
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
    assert report["status"] == "NATIVE_MUX_CAPTURE_PASS"
    print(json.dumps(dict(status=report["status"], passed=report["passed"], output=str(out))))


if __name__ == "__main__":
    main()
