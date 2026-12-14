#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise native master readiness against actual SSH and bounded socket peers.

The observer owns fixture processes and namespaces. The static executable
executes the HIA decisions and every readiness syscall; it never starts a
command or performs an SSH authentication itself.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import time

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
PROBE = struct.pack(">6I", 8, 1, 4, 8, 0x10000004, 1)


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def identity(pid):
    raw = (Path("/proc") / str(pid) / "stat").read_text()
    tail = raw[raw.rfind(")") + 2:].split()
    return dict(pid=pid, parent=int(tail[1]), group=int(tail[2]), start_ticks=int(tail[19]))


def retire(process, original):
    observed = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    assert identity(process.pid) == original and original["group"] == process.pid
    signal_error = None
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError as error:
        signal_error = repr(error)
    result = process.wait(timeout=5)
    assert not (Path("/proc") / str(process.pid)).exists()
    ready, _, _ = select.select([process.stderr], [], [], 2)
    assert ready, "original diagnostic pipe did not close after owned group reap"
    diagnostic = process.stderr.read(8388609)
    assert len(diagnostic) <= 8388608
    return dict(original=original, observed_exited_without_reap=observed is not None,
                original_wait_returncode=result, group_signal_error=signal_error,
                diagnostic_bytes=len(diagnostic)), diagnostic


def peer(spec):
    settings = json.loads(spec.read_bytes())
    kind = settings["kind"]
    address = settings["socket"]
    stream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stream.bind(address)
    stream.listen(1)
    connection, _ = stream.accept()
    connection.settimeout(5)
    try:
        if kind == "deadline":
            time.sleep(5)
            return
        if kind == "hello-eof":
            connection.close()
            time.sleep(2)
            return
        hello = struct.pack(">2I", 1, 3 if kind == "hello-version" else 4)
        if kind == "hello-short":
            hello = hello[:4]
        if kind == "hello-large":
            hello += bytes(65536-len(hello))
        packet = struct.pack(">I", len(hello)) + hello
        if kind == "packet-too-short":
            packet = struct.pack(">I", 3)
        if kind == "packet-too-long":
            packet = struct.pack(">I", 65537)

        def send(raw):
            if kind == "fragmented":
                for byte in raw:
                    connection.sendall(bytes([byte]))
                    time.sleep(.012)
            else:
                connection.sendall(raw)

        send(packet)
        if kind in ("hello-version", "hello-short", "packet-too-short", "packet-too-long"):
            time.sleep(2)
            return
        incoming = b""
        while len(incoming) < 24:
            part, ancillary, flags, _ = connection.recvmsg(24-len(incoming), 1024)
            assert part and not ancillary and flags == 0
            incoming += part
        assert incoming == PROBE
        Path(settings["probe"]).write_bytes(incoming)
        if kind == "root-after-ready":
            Path(address).parent.chmod(0o705)
        alive = struct.pack(">3I", 0x80000005, 2 if kind == "alive-sequence" else 1,
                            os.getpid()+1 if kind == "alive-pid" else os.getpid())
        if kind == "alive-size":
            alive += b"extra"
        send(struct.pack(">I", len(alive)) + alive)
        time.sleep(2)
    except (BrokenPipeError, ConnectionResetError):
        time.sleep(2)
    finally:
        connection.close()
        stream.close()


def worker(spec):
    settings = json.loads(spec.read_bytes())
    out, executable = Path(settings["output"]), Path(settings["executable"])
    assert PIN(executable) == settings["executable_identity"]
    cases = [("real-ssh", 0), ("real-ssh-wrong-pid", 4), ("real-ssh-wrong-root", 1),
             ("real-ssh-root-mode", 1), ("fragmented", 0), ("hello-large", 0),
             ("hello-version", 7), ("hello-short", 7), ("packet-too-short", 6),
             ("packet-too-long", 6), ("alive-sequence", 8), ("alive-pid", 8),
             ("alive-size", 8), ("root-after-ready", 1), ("hello-eof", 14), ("deadline", 11)]
    cases += [("real-ssh-abandon-before-open",16), ("real-ssh-abandon-before-connect",16),
              ("real-ssh-abandon-before-hello",16)]
    report = dict(schema="hepta.runtime.ssh-master-control.execution.v1", status="RUNNING",
        executable=PIN(executable), qualifier=PIN(Path(__file__)), uid=os.getuid(), euid=os.geteuid(),
        native_controls=True, actual_ssh_master_cases=7, synthetic_socket_peer_cases=12,
        master_processes_owned_by_fixture=True, current_unix_master_transport_qualified=False,
        public_route_qualified=False, production_activated=False, cases=[], cleanup_errors=[])
    assert report["uid"] == report["euid"] != 0
    save(out / "worker-report.json", report)
    for index, (name, expected_reason) in enumerate(cases):
        folder = out / name
        folder.mkdir()
        root = Path("/tmp") / ("hs-" + secrets.token_hex(8))
        root.mkdir(mode=0o700)
        before = root.stat()
        address = root / "c"
        process = None
        original = None
        pidfd = None
        event = dict(name=name, expected_reason=expected_reason, root=str(root),
                     root_device=before.st_dev, root_inode=before.st_ino)
        report["cases"].append(event)
        try:
            if name.startswith("real-ssh"):
                argv = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
                        "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no",
                        "-o", "ControlMaster=yes", "-S", str(address), "-o", "ControlPersist=no",
                        "-o", "ForkAfterAuthentication=no", "-o", "ClearAllForwardings=yes",
                        "-o", "PermitLocalCommand=no", "-o", "RemoteCommand=none", "-N", "-n",
                        settings["target"]]
                process = subprocess.Popen(argv, executable="/usr/bin/ssh", stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=os.environ, process_group=0)
                event["master_argv"] = argv
            else:
                peer_spec = folder / "peer.json"
                save(peer_spec, dict(kind=name, socket=str(address), probe=str(folder / "observed-probe.bin")))
                process = subprocess.Popen([sys.executable, str(Path(__file__)), "--peer", str(peer_spec)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                    env=os.environ, process_group=0)
                event["protocol_peer_is_fixture"] = True
            original = identity(process.pid)
            assert original["parent"] == os.getpid() and original["group"] == process.pid
            pidfd = os.pidfd_open(process.pid)
            if name.startswith("real-ssh-"):
                until = time.monotonic()+5
                while True:
                    try:
                        info = address.lstat()
                        if stat.S_ISSOCK(info.st_mode) and info.st_nlink == 1:
                            break
                    except FileNotFoundError:
                        pass
                    assert time.monotonic() < until, "original fixture master did not publish"
                    time.sleep(.005)
            if name == "real-ssh-root-mode":
                root.chmod(0o600)
            pid = process.pid + (1 if name == "real-ssh-wrong-pid" else 0)
            ino = before.st_ino + (1 if name == "real-ssh-wrong-root" else 0)
            now = time.monotonic_ns()
            deadline = now + (150000000 if name == "deadline" else 5000000000)
            root_raw, address_raw = os.fsencode(root), os.fsencode(address)
            wire = b"HSMCQ001" + Q(0, index+1, 0x51, 0xA1, pid, os.geteuid(), before.st_dev, ino,
                deadline//1000000000, deadline%1000000000, len(root_raw), len(address_raw),
                now//1000000000, now%1000000000, 0) + root_raw + address_raw
            full = Q(pidfd) + wire
            (folder / "request.bin").write_bytes(full)
            trace = folder / "native.trace"
            command = ["/usr/bin/strace", "-f", "-qq", "-s", "512", "-e",
                "trace=execve,newfstatat,socket,connect,getsockopt,read,sendto,close,poll,clock_gettime",
                "-o", str(trace), str(executable)]
            fixture_mode = {"real-ssh-abandon-before-open":1, "real-ssh-abandon-before-connect":2,
                            "real-ssh-abandon-before-hello":3}.get(name,0)
            if fixture_mode:
                command.append(str(fixture_mode))
                event["native_parent_selection_fixture"] = fixture_mode
            started = time.monotonic()
            result = subprocess.run(command, input=full, capture_output=True, pass_fds=(pidfd,), timeout=8)
            event.update(elapsed_seconds=time.monotonic()-started, returncode=result.returncode)
            (folder / "result.bin").write_bytes(result.stdout)
            (folder / "stderr.bin").write_bytes(result.stderr)
            event.update(request=PIN(folder / "request.bin"), result=PIN(folder / "result.bin"),
                         stderr=PIN(folder / "stderr.bin"), trace=PIN(trace))
            assert result.returncode == 0 and not result.stderr, (name, result.returncode, result.stderr)
            header = struct.unpack("<16Q", result.stdout)
            event["native_result"] = list(header)
            assert result.stdout[:8] == b"HSMCR001" and header[1] == int(expected_reason!=0)
            assert header[2:6] == (index+1, 0x51, 0xA1, pid) and header[6] == expected_reason, (name, header)
            lines = trace.read_text().splitlines()
            assert sum("execve(" in line for line in lines) == 1
            if expected_reason == 0:
                assert header[12:14] == (4, 1) and header[10] != 0
                assert any("SO_PEERCRED" in line and "pid=" + str(pid) in line for line in lines)
            if name == "fragmented":
                assert sum("read(" in line and line.endswith(" = 1") for line in lines) >= 10
            if fixture_mode:
                sockets = [line for line in lines if "socket(AF_UNIX," in line]
                assert not any("sendto(" in line for line in lines)
                if fixture_mode==1:
                    assert not sockets and not any("connect(" in line for line in lines)
                else:
                    assert len(sockets)==1
                    descriptor = int(re.search(r"= (\d+)$",sockets[0])[1])
                    assert sum(re.search(rf"close\({descriptor}\)\s+= 0$",line) is not None for line in lines)==1
                    if fixture_mode==2:
                        assert not any("connect(" in line for line in lines)
                    else:
                        assert any("SO_PEERCRED" in line and "pid="+str(pid) in line for line in lines)
            if not name.startswith("real-ssh") and name in ("fragmented", "hello-large", "alive-sequence",
                    "alive-pid", "alive-size", "root-after-ready"):
                assert (folder / "observed-probe.bin").read_bytes() == PROBE
            event["passed"] = True
        finally:
            if process is not None:
                try:
                    if original is None:
                        original = identity(process.pid)
                    receipt, diagnostic = retire(process, original)
                    event["fixture_retirement"] = receipt
                    (folder / "master.stderr").write_bytes(diagnostic)
                except BaseException as error:
                    report["cleanup_errors"].append(repr(error))
            if pidfd is not None:
                os.close(pidfd)
            try:
                current = root.lstat()
                assert stat.S_ISDIR(current.st_mode) and current.st_uid == os.geteuid()
                assert (current.st_dev,current.st_ino) == (before.st_dev,before.st_ino)
                if stat.S_IMODE(current.st_mode) != 0o700:
                    root.chmod(0o700)
                    event["fixture_restored_own_mode"] = True
                try:
                    info = address.lstat()
                    assert stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid()
                    address.unlink()
                except FileNotFoundError:
                    pass
                root.rmdir()
                event["owned_directory_removed"] = True
            except BaseException as error:
                report["cleanup_errors"].append(repr(error))
            save(out / "worker-report.json", report)
    assert not report["cleanup_errors"], report["cleanup_errors"]
    report["status"] = "NATIVE_CONTROL_PASS"
    save(out / "worker-report.json", report)
    print(json.dumps(dict(status=report["status"], passed=len(report["cases"]))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", type=Path)
    parser.add_argument("--peer", type=Path)
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    if args.worker:
        return worker(args.worker)
    if args.peer:
        return peer(args.peer)
    root, build, out = args.runtime.resolve(strict=True), args.build.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, mode=0o700, exist_ok=False)
    retained = root / "authoring/public_service_status_v1/retained_public_fixture"
    assert PIN(retained / "public_fixture.py") == json.loads((retained / "SOURCE.json").read_bytes())["source"]
    spec = importlib.util.spec_from_file_location("master_control_private_ssh", retained / "public_fixture.py")
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    metadata = json.loads((build / "BUILD.json").read_bytes())
    executable = build / "master-control"
    assert PIN(executable) == metadata["executable"]
    private = out / "private"
    private.mkdir(mode=0o700)
    ssh = fixture.PrivateSSH(private)
    ssh.environment = {"HOME": ssh.user.pw_dir, "USER": ssh.user.pw_name, "LOGNAME": ssh.user.pw_name,
        "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C", "SHELL": "/bin/sh"}
    report = dict(status="RUNNING", schema="hepta.runtime.ssh-master-control.private-fixture.v1",
        build=PIN(build / "BUILD.json"), qualifier=PIN(Path(__file__)), ssh_before=ssh.before,
        current_unix_master_transport_qualified=False, public_route_qualified=False,
        production_activated=False, cleanup_errors=[])
    save(out / "report.json", report)
    try:
        ssh.start()
        spec_path = out / "worker.json"
        save(spec_path, dict(output=str(out), executable=str(executable), executable_identity=PIN(executable), target=ssh.target))
        result = subprocess.run(ssh.command([sys.executable, str(Path(__file__)), "--worker", str(spec_path)], "master-control"),
                                capture_output=True, env=ssh.environment, timeout=100)
        (out / "worker.stdout").write_bytes(result.stdout)
        (out / "worker.stderr").write_bytes(result.stderr)
        assert result.returncode == 0, result.stderr
        observed = json.loads((out / "worker-report.json").read_bytes())
        assert observed["status"] == "NATIVE_CONTROL_PASS" and not observed["cleanup_errors"]
        report.update(status="NATIVE_CONTROL_PASS", passed=len(observed["cases"]), worker_report=PIN(out / "worker-report.json"))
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
    assert report["status"] == "NATIVE_CONTROL_PASS"
    print(json.dumps(dict(status=report["status"], passed=report["passed"], output=str(out))))


if __name__ == "__main__":
    main()
