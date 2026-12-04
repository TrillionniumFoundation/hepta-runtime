# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact original broker/application and fault-bound HIA stream-status evidence."""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import base64
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    repo = root.parents[2]
    out = args.output.absolute()
    out.mkdir(mode=0o700)
    package_dir = args.package.resolve(strict=True)
    elf = package_dir / "hia-stream-final-status"
    package = json.loads((package_dir / "PACKAGE.json").read_bytes())
    broker_file = repo / "src/mcp/runtime/stream_broker.py"
    cases = {}
    terminal_magic = b"HIHSSQ01"
    live_magic = b"HIHSLQ01"


    def load(name, path):
        mod = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
        exec(compile(path.read_bytes(), str(path), "exec"), mod.__dict__)
        return mod


    broker = load("broker_oracle", broker_file)
    transfer = load("sender_oracle", repo / "deploy/stream_handoff.py")
    canonical = lambda x: json.dumps(x, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    assert sha256(elf.read_bytes()).hexdigest() == package["elf_sha256"]


    def write_json(path, value):
        path.write_bytes(canonical(value) + b"\n")


    def open_lent(path):
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_CLOEXEC), "rb", closefd=True) as file:
            return fcntl.fcntl(file.fileno(), fcntl.F_DUPFD_CLOEXEC, 20)


    def lend_directory(path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            return fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 20)
        finally:
            os.close(fd)


    def start_native(name, state, sockdir, session, *, magic=live_magic, inject=None):
        place = out / name
        place.mkdir(mode=0o700)
        (place / "stdin").write_bytes(magic + session.encode() + b"\0")
        traced = ["execve", "socket", "readlink", "connect", "getsockopt", "sendto", "recvfrom", "ppoll",
                  "fstat", "openat", "newfstatat", "pread64", "clock_gettime", "write"]
        argv = ["/usr/bin/strace", "--kill-on-exit", "-qq", "-yy", "-s", "100", "-e", "trace=" + ",".join(traced),
                "-o", str(place / "syscalls")]
        if inject:
            argv += ["-e", "inject=" + inject]
        argv += [str(elf)]
        descriptors = {3: lend_directory(state)}
        if sockdir is not None:
            descriptors[4] = lend_directory(sockdir)
        descriptors[0] = open_lent(place / "stdin")
        fd = os.open(place / "stdout", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        descriptors[1] = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 20)
        os.close(fd)
        fd = os.open(place / "stderr", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
        descriptors[2] = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 20)
        os.close(fd)
        actions = [(os.POSIX_SPAWN_DUP2, parent, child) for child, parent in descriptors.items()]
        # In the no-fd4 arm, do not accidentally lend another fixture descriptor.
        if sockdir is None:
            actions.insert(0, (os.POSIX_SPAWN_CLOSE, 4))
        before = time.monotonic()
        try:
            pid = os.posix_spawn(argv[0], argv, {}, file_actions=actions)
        finally:
            for fd in descriptors.values():
                os.close(fd)
        return place, pid, argv, before


    def end_native(name, run, expected, *, reference=None, connects=None, sent=None):
        place, pid, argv, before = run
        while time.monotonic() - before < 13:
            finished, status = os.waitpid(pid, os.WNOHANG)
            if finished:
                break
            time.sleep(0.012)
        else:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            raise TimeoutError(name)
        elapsed = time.monotonic() - before
        raw = (place / "stdout").read_bytes()
        trace = (place / "syscalls").read_text()
        record = {"argv": argv, "pid": pid, "exit": os.waitstatus_to_exitcode(status), "elapsed": elapsed,
                  "stdout_sha256": sha256(raw).hexdigest(),
                  "trace_sha256": sha256(trace.encode()).hexdigest()}
        write_json(place / "process.json", record)
        assert record["exit"] == expected[0], (name, record, raw[:80], (place / "stderr").read_text())
        assert raw[:8] == b"HIHSSR01", (name, raw[:80])
        assert struct.unpack_from("<3Q", raw, 8) == (*expected, len(raw) - 32), (name, raw[:32])
        if reference is not None:
            assert raw[32:] == canonical(reference), (name, raw[32:120])
        else:
            assert len(raw) == 32
        lines = trace.splitlines()
        assert len([row for row in lines if row.startswith("execve(")]) == 1
        assert not [row for row in lines if row.startswith("openat(") and any(k in row for k in ("O_WRONLY","O_RDWR","O_CREAT"))]
        connecting = [line for line in lines if line.startswith("connect(")]
        wire = [line for line in lines if line.startswith("sendto(")]
        if connects is not None:
            assert len(connecting) == connects, (name, connecting)
        if sent is not None:
            assert len(wire) == sent, (name, wire)
        for line in connecting:
            assert '/proc/self/fd/4/control.sock' in line and "AF_UNIX" in line
        for line in wire:
            assert 'MSG_NOSIGNAL' in line and 'status' in line and 'write' not in line
        cases[name] = record
        return trace, elapsed


    def native(name, state, socket_dir, session, expected, **options):
        args = {key: options.pop(key) for key in ("magic", "inject") if key in options}
        return end_native(name, start_native(name, state, socket_dir, session, **args), expected, **options)


    def fixture(label, pids):
        d = out / label
        d.mkdir(mode=0o700)
        sockets = d / "s"
        sockets.mkdir(mode=0o700)
        assert len(os.fsencode(sockets / "control.sock")) < 108
        session = "stream-" + sha256((out.name + label).encode()).hexdigest()
        state = d / "state"
        state.mkdir(mode=0o700)
        home = state / "stream_handoffs"
        home.mkdir(mode=0o700)
        job = home / session
        job.mkdir(mode=0o700)
        request = {"schema": "native-stream-handoff-v1", "session_id": session, "socket_root": str(sockets),
                   "application_identities": [broker.identity(pid) for pid in pids],
                   "created_unix_ms": int(time.time() * 1000)}
        broker.atomic(job / "request.json", request, True)
        return d, state, sockets, job, session, request


    def original(d, state, session, contact, name, **extra):
        data = canonical({"op": contact, "state_dir": str(state), "session_id": session, **extra})
        argv = [sys.executable, "-I", "-S", "-B", str(broker_file)]
        with subprocess.Popen(argv, cwd=d, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as proc:
            stdout, stderr = proc.communicate(data, timeout=12)
        (d / f"{name}.stdin").write_bytes(data)
        (d / f"{name}.stdout").write_bytes(stdout)
        (d / f"{name}.stderr").write_bytes(stderr)
        write_json(d / f"{name}.json", {"argv": argv, "pid": proc.pid, "exit": proc.returncode})
        assert proc.returncode == 0, stderr
        return json.loads(stdout)


    def wait_for(path, predicate, timeout=5):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if path.is_file() and predicate(path):
                return
            time.sleep(.012)
        raise TimeoutError(path)


    app_argv = [sys.executable, "-I", "-S", "-B", str(root / "fixture_application.py")]
    with subprocess.Popen(app_argv, cwd=out, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as app:
        daemon = None
        run = None
        try:
            assert select.select([app.stdout], [], [], 6)[0]
            announce = app.stdout.readline()
            (out / "application-identities.raw").write_bytes(announce)
            workers = json.loads(announce)
            pids = [workers["leader"], *workers["workers"]]
            assert len(pids) == 64 and pids[0] == app.pid
            d, state, sockets, job, session, request = fixture("r", pids)
            daemon_argv = [sys.executable, "-I", "-S", "-B", str(broker_file), "--daemon", str(job)]
            with (d / "daemon.out").open("wb") as stdout, (d / "daemon.err").open("wb") as stderr:
                daemon = subprocess.Popen(daemon_argv, cwd=d, stdout=stdout, stderr=stderr)
            wait_for(job / "ready.json", lambda _: True)
            waiting = original(d, state, session, "status", "original-waiting")
            assert waiting["state"] == "waiting_for_owner" and waiting["all_applications_alive"]
            native("real-waiting", state, sockets, session, (0,0), reference=waiting, connects=1, sent=1)
            native("terminal-ABI-while-live", state, None, session, (3,4), magic=terminal_magic, connects=0, sent=0)
            native("missing-socket-root", state, None, session, (2,10), connects=0, sent=0)
            received_in_attach = {"stdin_writer":app.stdin.fileno(),"stdout_reader":app.stdout.fileno(),
                                  "stderr_reader":app.stderr.fileno()}
            with ExitStack() as history:
                for key in ("stdout", "stderr"):
                    file = d / (key + ".history")
                    file.write_bytes((key + "-历史\n").encode())
                    file.chmod(0o400)
                    received_in_attach[key+"_history"] = history.enter_context(file.open("rb")).fileno()
                ack = transfer.transfer(sockets/"handoff.sock",session,received_in_attach,pids,acknowledge_quiesced_io=True)
            for pipe in (app.stdin, app.stdout, app.stderr):
                pipe.close()
            write_json(d / "actual-transfer-ack.json", ack)
            assert ack["receipt_sha256"]==sha256((job/"handoff_receipt.json").read_bytes()).hexdigest()
            accepted = original(d, state, session, "status", "original-accepted")
            assert accepted["state"]=="accepted" and accepted["all_applications_alive"]
            assert accepted["application_identities"] == request["application_identities"]
            native("real-accepted",state,sockets,session,(0,0),reference=accepted,connects=1,sent=1)
            trace, _ = native("real-send-eintr", state, sockets, session, (0, 0), reference=accepted,
                              connects=1, sent=2, inject="sendto:error=EINTR:when=1")
            assert "EINTR" in trace and "ppoll(" in trace
            trace,_=native("real-recv-eintr",state,sockets,session,(0,0),reference=accepted,connects=1,sent=1,
                           inject="recvfrom:error=EINTR:when=1")
            assert "EINTR" in trace and "ppoll(" in trace
            run=start_native("real-exit-during-connect",state,sockets,session,inject="connect:delay_enter=1s:when=1")
            wait_for(run[0]/"syscalls", lambda file: 'newfstatat(4<' in file.read_text() and '"control.sock"' in file.read_text())
            wrote=original(d,state,session,"write","original-input-write",request_id="round33-input-01",
                           data_base64=base64.b64encode(b"63-workers\n").decode())
            assert wrote["state"]=="confirmed" and wrote["bytes_written"]==11
            assert app.wait(timeout=6)==daemon.wait(timeout=6)==0
            final=original(d,state,session,"status","original-final")
            assert final["state"]=="exited" and final["output_complete"]
            trace,_=end_native("real-exit-during-connect",run,(0,0),reference=final,connects=1,sent=0)
            run=None
            assert "ENOENT" in trace and "(DELAYED)" in trace,trace
            native("real-terminal-preferred",state,None,session,(0,0),reference=final,connects=0,sent=0)
            native("real-terminal-old-frame",state,None,session,(0,0),magic=terminal_magic,reference=final,connects=0,sent=0)
            assert (job/"stdout.log").read_bytes()=="stdout-历史\nlive-output:63-workers\n".encode()
            assert (job/"stderr.log").read_bytes()=="stderr-历史\nlive-stderr\n".encode()
            write_json(out/"actual.json", {"app": {"argv":app_argv,"pid":app.pid,"exit":app.returncode},
                                          "broker":{"argv":daemon_argv,"pid":daemon.pid,"exit":daemon.returncode},
                                          "live_waiting_sha":sha256(canonical(waiting)).hexdigest(),
                                          "live_accepted_sha":sha256(canonical(accepted)).hexdigest(),
                                          "final_sha":sha256((job/"final.json").read_bytes()).hexdigest(),
                                          "applications":len(pids),"descriptors":len(received_in_attach)})
        finally:
            if run:
                try:
                    if not os.waitpid(run[1], os.WNOHANG)[0]:
                        os.kill(run[1], signal.SIGKILL)
                        os.waitpid(run[1], 0)
                except (ChildProcessError, ProcessLookupError):
                    pass
            if daemon and daemon.poll() is None:
                daemon.kill()
                daemon.wait(timeout=4)
            if app.poll() is None:
                app.stdin.close()
                try:
                    app.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    os.killpg(app.pid, signal.SIGKILL)
                    app.wait(timeout=4)


    def peer_case(label, fault, expected, *, listens=True, sent=1, connects=1, injection=None):
        d,state,sockets,job,session,request=fixture(label,[os.getpid()])
        bound = sockets / "control.sock"
        admit = sockets
        expected_pid = os.getpid()
        transport = None
        accept_thread = None
        captured = {}
        stopped = threading.Event()
        if fault=="peer-pid":
            expected_pid+=1
        broker.atomic(job/"ready.json", {"ready": fault!="not-ready", "pid": expected_pid,"session_id":session}, True)
        response={"state":"accepted","session_id":session,"application_identities":request["application_identities"]}
        if fault=="wrong-directory":
            admit=d/"wrong"
            admit.mkdir(mode=0o700)
        if fault=="wrong-session":
            response["session_id"]="stream-"+"1"*64
        if fault=="wrong-applications":
            response["application_identities"]=[]
        if fault=="error-field":
            response["error"]="fixture failure"
        if fault=="wire-terminal":
            response["state"]="exited"
        payload=canonical(response)
        if fault=="invalid-json":
            payload=b'{"state":"accepted",'
        if fault=="oversized":
            payload=b"x"*(128*1024+1)

        def accept():
            try:
                with transport.accept()[0] as conn:
                    conn.settimeout(5)
                    if fault=="no-reply":
                        captured["request"]=conn.recv(128)
                        stopped.wait(12)
                        return
                    captured["request"]=conn.recv(128)
                    if not captured["request"] or fault=="close":
                        return
                    if fault=="ready-replaced":
                        broker.atomic(job/"ready.json",{"ready":True,"pid":expected_pid,"session_id":session})
                    if fault=="socket-replaced":
                        bound.rename(sockets/"old.sock")
                        with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as newer:
                            newer.bind(str(bound))
                            bound.chmod(0o600)
                            conn.sendall(payload)
                        return
                    conn.sendall(payload)
            except BaseException as error:
                captured["error"]=repr(error)

        try:
            if listens:
                transport=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
                transport.bind(str(bound))
                bound.chmod(0o666 if fault=="socket-mode" else 0o600)
                transport.listen()
                transport.settimeout(2)
                if connects:
                    accept_thread=threading.Thread(target=accept)
                    accept_thread.start()
            ref = response if expected == (0,0) else None
            trace,elapsed=native("case-"+label,state,admit,session,expected,
                                 reference=ref,connects=connects,sent=sent,inject=injection)
        finally:
            stopped.set()
            if accept_thread:
                accept_thread.join(6)
                assert not accept_thread.is_alive()
            if transport:
                transport.close()
            (d/"captured.request").write_bytes(captured.get("request",b""))
            (d/"response.fixture").write_bytes(payload)
            write_json(d/"server.json",{"pid":os.getpid(),"expected_peer_pid":expected_pid,
                                      "error":captured.get("error"),"fault":fault})
        assert "error" not in captured, (label,captured)
        assert captured.get("request",b"") == (b'{"op": "status"}' if sent else b""), (label,captured)
        if fault=="no-reply":
            assert 7.75 <= elapsed < 8.9 and "ppoll(" in trace, elapsed


    peer_case("p","peer-pid",(2,11),sent=0)
    peer_case("q","wrong-directory",(2,10),connects=0,sent=0)
    peer_case("s","not-ready",(2,10),connects=0,sent=0)
    peer_case("t","socket-mode",(2,10),connects=0,sent=0)
    peer_case("u","no-socket",(2,10),listens=False,connects=0,sent=0)
    peer_case("i","wrong-session",(2,13))
    peer_case("a","wrong-applications",(2,13))
    peer_case("e","error-field",(2,13))
    peer_case("x","wire-terminal",(2,13))
    peer_case("j","invalid-json",(2,13))
    peer_case("b","oversized",(2,13))
    peer_case("c","close",(2,13))
    peer_case("y","ready-replaced",(2,10))
    peer_case("z","socket-replaced",(2,10))
    peer_case("g","no-reply",(2,12),injection="ppoll:error=EINTR:when=1")

    result = {"scope":"actual legacy-broker live status and HIA-authorized terminal recheck, not public registration",
              "cases":cases,"application":json.loads((out/"actual.json").read_bytes()),
              "artifact_sha256":package["elf_sha256"],"provider_calls":0}
    write_json(out/"RESULT.json",result)
    print(json.dumps({"cases":len(cases),"artifact":package["elf_sha256"]}))


if __name__ == "__main__":
    main()
