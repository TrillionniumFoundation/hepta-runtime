#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe real native endpoint gating around original OpenSSH master owners.

Python owns only disposable SSH listeners, invocation fixtures and observers.
The static HIA composition acquires its own original ticket before any root or
master exists, releases at authenticated READY, and retires each original group.
"""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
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


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def wait_until(predicate, timeout=5):
    until = time.monotonic() + timeout
    while True:
        value = predicate()
        if value:
            return value
        assert time.monotonic() < until, "original observation deadline"
        time.sleep(.002)


def registry(fd):
    fcntl.lockf(fd, fcntl.LOCK_EX)
    try:
        raw = os.pread(fd, os.fstat(fd).st_size, 0)
        if not any(raw):
            return dict(records=[], live_count=0, capacity=len(raw), used=64, raw=raw)
        assert raw[:8] == b"HSEW0001" and U(raw, 8) == 7
        records, at = [], 64
        while at < U(raw, 24):
            size = U(raw, at + 80)
            records.append(dict(ticket=U(raw, at), owner=U(raw, at + 8), sequence=U(raw, at + 16),
                phase=U(raw, at + 24), deadline=[U(raw, at + 32), U(raw, at + 40)],
                target=raw[at + 128:at + 128 + size].decode()))
            at += 128 + ((size + 7) // 8) * 8
        assert at == U(raw, 24) and len(records) == U(raw, 32)
        return dict(records=records, live_count=len(records), capacity=len(raw), used=at, raw=raw)
    finally:
        fcntl.lockf(fd, fcntl.LOCK_UN)


class Forward:
    """Hold only the first real TCP connection, then relay exact SSH bytes."""
    def __init__(self, port):
        self.destination = port
        self.socket = socket.socket()
        self.socket.bind(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        self.socket.listen(64)
        self.socket.settimeout(.1)
        self.release = threading.Event()
        self.first = threading.Event()
        self.stop = threading.Event()
        self.threads = []
        self.connections = []
        self.errors = []
        self.thread = threading.Thread(target=self.accept, daemon=True)
        self.thread.start()

    def accept(self):
        while not self.stop.is_set():
            try:
                peer, _ = self.socket.accept()
            except socket.timeout:
                continue
            except OSError:
                if self.stop.is_set():
                    break
                raise
            self.connections.append(peer)
            index = len(self.connections)
            task = threading.Thread(target=self.relay, args=(peer, index), daemon=True)
            self.threads.append(task)
            task.start()

    def relay(self, peer, index):
        other = None
        try:
            if index == 1:
                self.first.set()
                while not self.stop.is_set() and not self.release.wait(.05):
                    pass
            if self.stop.is_set():
                return
            other = socket.create_connection(("127.0.0.1", self.destination), timeout=5)
            peer.setblocking(True)
            other.setblocking(True)
            while not self.stop.is_set():
                readable, _, _ = select.select([peer, other], [], [], .1)
                for source in readable:
                    raw = source.recv(65536)
                    if not raw:
                        return
                    (other if source is peer else peer).sendall(raw)
        except (OSError, TimeoutError) as error:
            if not self.stop.is_set():
                self.errors.append(repr(error))
        finally:
            peer.close()
            if other is not None:
                other.close()

    def close(self):
        self.stop.set()
        self.release.set()
        self.socket.close()
        self.thread.join(timeout=3)
        for task in self.threads:
            task.join(timeout=3)
        assert not self.thread.is_alive() and all(not task.is_alive() for task in self.threads)


def capsule_class(base):
    class Capsule(base.Capsule):
        def __init__(self, executable, folder, fd):
            self.folder, self.trace = folder, folder / "native.trace"
            folder.mkdir()
            self.process = subprocess.Popen(["/usr/bin/strace", "-f", "-qq", "-s", "256", "-e",
                "trace=execve,clone,fork,vfork,setpgid,getpgrp,prctl,pipe2,dup3,mkdirat,unlinkat,"
                "socket,connect,getsockopt,sendto,kill,wait4,ftruncate", "-o", str(self.trace),
                str(executable), str(fd)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, pass_fds=(fd,), bufsize=0)
            self.original = self.native = None
            self.receipts = []

            def observe():
                assert self.process.poll() is None, self.process.stderr.read()
                children = Path(f"/proc/{self.process.pid}/task/{self.process.pid}/children")
                for value in children.read_text().split():
                    pid = int(value)
                    try:
                        if os.readlink(f"/proc/{pid}/exe") == str(executable):
                            caught = re.search(r"^SigCgt:\s+([0-9a-f]+)$",
                                Path(f"/proc/{pid}/status").read_text(), re.M)
                            if caught and int(caught[1], 16) & 0xA00 == 0xA00:
                                return base.identity(pid)
                    except FileNotFoundError:
                        pass
                return None
            self.native = wait_until(observe, 4)

        def children(self):
            return [int(value) for value in Path(
                f"/proc/{self.native['pid']}/task/{self.native['pid']}/children").read_text().split()]

        def receive(self, timeout=35):
            size = U(self.exact(8, timeout))
            assert 128 <= size <= 512, size
            raw = self.exact(size, timeout)
            self.receipts.append(raw)
            (self.folder / f"result-{len(self.receipts)}.bin").write_bytes(raw)
            if raw[:8] == b"HSER0001":
                return dict(endpoint=True, status=U(raw, 8), reason=U(raw, 16),
                    ticket=U(raw, 40), owner=U(raw, 32), deadline=[U(raw, 64), U(raw, 72)],
                    diagnostic=raw[128:].decode())
            return dict(endpoint=False, **base.decoded(raw))

        def close(self):
            self.close_input()
            code = self.process.wait(timeout=8)
            events = self.process.stderr.read()
            extra = self.process.stdout.read()
            (self.folder / "endpoint-events.bin").write_bytes(events)
            (self.folder / "extra.bin").write_bytes(extra)
            assert code == 0 and not extra and len(events) % 256 == 0, (code, extra, events[-256:])
            decoded = []
            for at in range(0, len(events), 256):
                raw = events[at:at + 256]
                assert raw[:8] == b"HSER0001" and U(raw, 24) == 7
                decoded.append(dict(status=U(raw, 8), reason=U(raw, 16), owner=U(raw, 32),
                    ticket=U(raw, 40), sequence=U(raw, 48), phase=U(raw, 56),
                    deadline=[U(raw, 64), U(raw, 72)], clock_ns=U(raw, 80) * 10**9 + U(raw, 88),
                    live_count=U(raw, 96), revision=U(raw, 112)))
            assert decoded and all(decoded[i]["clock_ns"] <= decoded[i + 1]["clock_ns"]
                                   for i in range(len(decoded) - 1))
            return dict(returncode=code, events=decoded, events_identity=PIN(self.folder / "endpoint-events.bin"),
                        trace=PIN(self.trace))
    return Capsule


def verify_trace(base, capsule, result, target):
    records = base.trace_lines(capsule.trace)
    native = capsule.native["pid"]
    calls = [body for pid, body in records if pid == native]
    ssh = [(pid, body) for pid, body in records if body.startswith('execve("/usr/bin/ssh",')]
    if result["endpoint"]:
        assert not ssh and not any(body.startswith(("fork(", "mkdirat(")) for body in calls)
        return dict(actual_original_master_count=0, actual_root_count=0)
    master = result["pid"]
    assert len(ssh) == 1 and ssh[0][0] == master and '"-N", "-n", "' + target + '"' in ssh[0][1]
    assert any(pid == master and body == "setpgid(0, 0) = 0" for pid, body in records)
    signal_at = [i for i, body in enumerate(calls) if body.startswith(f"kill(-{master}, SIGKILL)")]
    waits = [i for i, body in enumerate(calls) if body.startswith(f"wait4({master},")]
    confirmed = [i for i in waits if re.search(r"= " + str(master) + r"$", calls[i])]
    removed = [i for i, body in enumerate(calls) if body.startswith('unlinkat(AT_FDCWD, "' +
        result["root"] + '", AT_REMOVEDIR)') and body.endswith("= 0")]
    assert len(signal_at) == len(confirmed) == len(removed) == 1 and waits
    assert signal_at[0] < waits[0] and confirmed[0] < removed[0]
    assert result["reaped"] == result["released"] == 1 and result["root_ownership"] == 3
    return dict(actual_original_master_count=1, actual_root_count=1,
        negative_original_group_before_first_wait=True, confirmed_wait_before_root_removal=True)


def worker(spec):
    settings = json.loads(spec.read_bytes())
    out, executable, root = (Path(settings[name]) for name in ("output", "executable", "runtime"))
    assert PIN(executable) == settings["executable_identity"] and os.getuid() == os.geteuid() != 0
    base = load(root / "authoring/ssh_master_lifecycle/qualify_owner.py", "endpoint_original_master_observer")
    Capsule = capsule_class(base)
    report = dict(schema="hepta.runtime.ssh-endpoint-setup.actual-masters.v1", status="RUNNING", cases=[],
        executable=PIN(executable), qualifier=PIN(Path(__file__)), original_observer=PIN(Path(base.__file__)),
        master_created_and_reaped_by_native_composition=True, endpoint_policy_executed_by_hia=True,
        fixture_master_spawn=False, private_signal_tokens=True, private_memfd_registry=True,
        production_endpoint_registry_integrated=False, complete_master_passenger_composition=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False,
        cleanup_errors=[])
    save(out / "worker-report.json", report)
    generation = 1
    names = ["32-ready-masters-overlap", "queued-original-deadline-and-next-original-setup",
             "queued-cancel-isolated-from-sibling", "queued-stop-isolated-from-sibling",
             "queued-eof-releases-original-ticket", "different-target-bypasses-stalled-setup",
             "expired-free-lock-postcheck", "pre-cancelled-admission", "pre-stopped-admission"]
    for name in names:
        folder = out / name
        folder.mkdir()
        parent = Path(tempfile.mkdtemp(prefix="hes-", dir="/tmp"))
        fd = os.memfd_create("hia-endpoint-setup-original", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        os.ftruncate(fd, 64)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        entries = []
        proxy = stall = None
        event = dict(name=name, passed=False, registry_device=os.fstat(fd).st_dev,
                     registry_inode=os.fstat(fd).st_ino, requests=[])
        report["cases"].append(event)

        def launch(target, duration=30_000_000_000, pre_signal=None):
            nonlocal generation
            index = len(entries)
            directory = parent / str(index)
            directory.mkdir()
            wire = base.request(generation, directory, target, duration)
            generation += 1
            cap = Capsule(executable, folder / str(index), fd)
            row = dict(owner=U(wire, 16), target=target, native_capsule=cap.native, parent=str(directory),
                       original_deadline=[U(wire, 56), U(wire, 64)])
            entries.append((cap, wire, row))
            event["requests"].append(row)
            (cap.folder / "request.bin").write_bytes(wire)
            if pre_signal:
                assert base.identity(cap.native["pid"]) == cap.native
                os.kill(cap.native["pid"], pre_signal)
                row["fixture_pre_signal"] = pre_signal.name
            cap.send(wire)
            return cap, wire, row

        def ready(entry):
            cap, wire, row = entry
            value = cap.receive()
            assert not value["endpoint"] and value["stage"] == 0 and value["failed"] == 0, value
            row["ready"] = value
            row["original_master"] = cap.observe_original(value["pid"])
            # The inherited registry descriptor must be closed by actual exec.
            for path in Path(f"/proc/{value['pid']}/fd").iterdir():
                try:
                    info = path.stat()
                    assert (info.st_dev, info.st_ino) != (event["registry_device"], event["registry_inode"])
                except FileNotFoundError:
                    pass
            return value

        def retire(entry):
            cap, wire, row = entry
            retire_wire = base.advance(wire, 1)
            (cap.folder / "retire-request.bin").write_bytes(retire_wire)
            cap.send(retire_wire)

        def terminal(entry, primary=0, endpoint_reason=None):
            cap, wire, row = entry
            value = cap.receive()
            if endpoint_reason is not None:
                assert value["endpoint"] and value["status"] == 5 and value["reason"] == endpoint_reason, value
                assert value["owner"] == row["owner"] and value["deadline"] == row["original_deadline"]
                assert not cap.children() and not list(Path(row["parent"]).iterdir())
            else:
                assert not value["endpoint"] and value["stage"] == 2 and value["primary"] == primary, value
                assert value["cleanup_flags"] == 0 and value["reaped"] == value["released"] == 1
                assert value["root_ownership"] == 3 and not Path(value["root"]).exists()
            row["terminal"] = value
            row["native_close"] = cap.close()
            row["actual_kernel_control"] = verify_trace(base, cap, value, row["target"])
            row["request"] = PIN(cap.folder / "request.bin")
            row["results"] = [PIN(cap.folder / f"result-{i + 1}.bin") for i in range(len(cap.receipts))]

        try:
            if name in (names[0], names[2], names[3], names[4]):
                proxy = Forward(settings["ssh_port"])
                known = Path(settings["private_known_hosts"])
                with known.open("a") as stream:
                    stream.write(f"[127.0.0.1]:{proxy.port} " + settings["host_public_key"] + "\n")
                target = f"ssh://{os.environ['USER']}@127.0.0.1:{proxy.port}"
                first = launch(target)
                assert proxy.first.wait(4)
                wait_until(lambda: registry(fd)["live_count"] == 1)
                first[2]["original_master"] = first[0].observe_original()
                count = 32 if name == names[0] else 3
                for _ in range(count - 1):
                    launch(target)
                snapshot = wait_until(lambda: (state if (state := registry(fd))["live_count"] == count else None))
                assert [record["phase"] for record in snapshot["records"]] == [3] + [1] * (count - 1)
                assert len(proxy.connections) == 1
                for cap, _, row in entries[1:]:
                    assert not cap.children() and not list(Path(row["parent"]).iterdir())
                event["blocked_before_ready"] = {key: value for key, value in snapshot.items() if key != "raw"}
                (folder / "registry-blocked.bin").write_bytes(snapshot["raw"])
                if name != names[0]:
                    if name == names[4]:
                        entries[1][0].close_input()
                        reason = 2
                    else:
                        selected = signal.SIGUSR1 if name == names[2] else signal.SIGUSR2
                        os.kill(entries[1][0].native["pid"], selected)
                        reason = 1 if selected == signal.SIGUSR1 else 2
                    terminal(entries[1], endpoint_reason=reason)
                    retained = registry(fd)
                    assert [record["owner"] for record in retained["records"]] == [entries[0][2]["owner"], entries[2][2]["owner"]]
                    assert retained["records"][0]["phase"] == 3 and retained["records"][1]["phase"] == 1
                proxy.release.set()
                live_entries = [entry for entry in entries if "terminal" not in entry[2]]
                for entry in live_entries:
                    ready(entry)
                current = registry(fd)
                assert current["live_count"] == 0 and current["used"] == 64 and not any(current["raw"][64:])
                for cap, _, row in live_entries:
                    assert base.identity(row["original_master"]["pid"]) == row["original_master"]
                    assert cap.children() == [row["original_master"]["pid"]]
                assert len(proxy.connections) == len(live_entries)
                event["simultaneous_original_ready_masters"] = len(live_entries)
                event["registry_live_count_while_all_original_masters_active"] = current["live_count"]
                event["actual_registry_capacity"] = current["capacity"]
                if name == names[0]:
                    assert current["capacity"] >= 8192
                for entry in live_entries:
                    retire(entry)
                for entry in live_entries:
                    terminal(entry)
            elif name == names[1]:
                stall = base.Stall()
                target = f"ssh://{os.environ['USER']}@127.0.0.1:{stall.port}"
                first = launch(target, 8_000_000_000)
                assert stall.ready.wait(3) and stall.received.startswith(b"SSH-2.0-OpenSSH_")
                first[2]["original_master"] = first[0].observe_original()
                second = launch(target, 180_000_000)
                terminal(second, endpoint_reason=3)
                assert registry(fd)["live_count"] == 1
                os.kill(first[0].native["pid"], signal.SIGUSR1)
                terminal(first, primary=5)
                assert registry(fd)["live_count"] == 0
                third = launch(target, 180_000_000)
                third[2]["original_master"] = third[0].observe_original()
                terminal(third, primary=1)
                event["queued_request_spawned_no_original_child"] = True
                event["next_request_spawned_exactly_one_new_original_master"] = True
            elif name == names[5]:
                stall = base.Stall()
                first = launch(f"ssh://{os.environ['USER']}@127.0.0.1:{stall.port}", 8_000_000_000)
                assert stall.ready.wait(3)
                first[2]["original_master"] = first[0].observe_original()
                second = launch(settings["target"])
                ready(second)
                current = registry(fd)
                assert current["live_count"] == 1 and current["records"][0]["owner"] == first[2]["owner"]
                assert base.identity(first[2]["original_master"]["pid"]) == first[2]["original_master"]
                event["different_target_ready_while_original_target_setup_stalled"] = True
                retire(second)
                terminal(second)
                os.kill(first[0].native["pid"], signal.SIGUSR1)
                terminal(first, primary=5)
            else:
                selected = signal.SIGUSR1 if name == names[7] else signal.SIGUSR2 if name == names[8] else None
                item = launch(settings["target"], -1 if selected is None else 30_000_000_000, selected)
                terminal(item, endpoint_reason=4 if selected is None else 1 if selected == signal.SIGUSR1 else 2)
            final = registry(fd)
            assert final["live_count"] == 0 and final["used"] == 64 and not any(final["raw"][64:])
            (folder / "registry-terminal.bin").write_bytes(final["raw"])
            event["terminal_registry"] = PIN(folder / "registry-terminal.bin")
            event["actual_transition_count"] = sum(len(row["native_close"]["events"]) for _, _, row in entries)
            event["passed"] = True
        except BaseException as error:
            event["error"] = repr(error)
            report["status"] = "FAIL"
            save(out / "worker-report.json", report)
            raise
        finally:
            if proxy is not None:
                proxy.release.set()
            for cap, _, row in entries:
                if cap.process.poll() is None:
                    cap.close_input()
                    try:
                        cap.process.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        report["cleanup_errors"].append(name + ": original native owner retained")
                directory = Path(row["parent"])
                if directory.exists() and not list(directory.iterdir()):
                    directory.rmdir()
            if proxy is not None:
                proxy.close()
                event["fixture_forward_errors"] = proxy.errors
            if stall is not None:
                stall.close()
            os.close(fd)
            if parent.exists() and not list(parent.iterdir()):
                parent.rmdir()
            save(out / "worker-report.json", report)
    assert not report["cleanup_errors"] and all(event["passed"] for event in report["cases"])
    report["status"] = "NATIVE_ENDPOINT_MASTER_PASS"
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
    fixture = load(retained / "public_fixture.py", "endpoint_private_ssh_fixture")
    metadata = json.loads((build / "BUILD.json").read_bytes())
    assert all(PIN(root / name) == identity for name, identity in metadata["inputs"].items())
    executable = build / "endpoint-master"
    assert PIN(executable) == metadata["executable"]
    private = out / "private"
    private.mkdir(mode=0o700)
    ssh = fixture.PrivateSSH(private)
    ssh.environment = {"HOME": ssh.user.pw_dir, "USER": ssh.user.pw_name, "LOGNAME": ssh.user.pw_name,
        "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C", "SHELL": "/bin/sh"}
    report = dict(status="RUNNING", schema="hepta.runtime.ssh-endpoint-setup.private-fixture.v1",
        build=PIN(build / "BUILD.json"), qualifier=PIN(Path(__file__)), ssh_before=ssh.before,
        production_endpoint_registry_integrated=False, current_unix_master_transport_qualified=False,
        public_route_qualified=False, production_activated=False, cleanup_errors=[])
    save(out / "report.json", report)
    try:
        ssh.start()
        spec_path = out / "worker.json"
        save(spec_path, dict(output=str(out), runtime=str(root), executable=str(executable),
            executable_identity=PIN(executable), target=ssh.target, ssh_port=ssh.port,
            private_known_hosts=str(ssh.private_ssh / "known_hosts"),
            host_public_key=" ".join((private / "host_key.pub").read_text().split()[:2])))
        result = subprocess.run(ssh.command([sys.executable, "-B", str(Path(__file__)), "--worker", str(spec_path)],
                                           "endpoint-master"), capture_output=True, env=ssh.environment, timeout=150)
        (out / "worker.stdout").write_bytes(result.stdout)
        (out / "worker.stderr").write_bytes(result.stderr)
        assert result.returncode == 0, result.stderr
        observed = json.loads((out / "worker-report.json").read_bytes())
        assert observed["status"] == "NATIVE_ENDPOINT_MASTER_PASS" and not observed["cleanup_errors"]
        report.update(status=observed["status"], passed=len(observed["cases"]), worker_report=PIN(out / "worker-report.json"))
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
    assert report["status"] == "NATIVE_ENDPOINT_MASTER_PASS"
    assert all(PIN(root / name) == identity for name, identity in metadata["inputs"].items())
    print(json.dumps(dict(status=report["status"], passed=report["passed"], output=str(out))))


if __name__ == "__main__":
    main()
