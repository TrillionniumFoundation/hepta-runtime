"""Actual Unix-socket/EOF/exception qualification in an isolated temporary directory."""
import argparse
import io
import json
import os
from pathlib import Path
import selectors
import signal
import socket
import struct
import subprocess
import sys
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
NATIVE_LEDGER_MANIFEST = None

def persist(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as stream:
        stream.write(json.dumps(value, sort_keys=True, indent=2).encode() + b"\n")
        stream.flush()
        os.fsync(stream.fileno())

def append(path, value):
    with Path(path).open("ab", buffering=0) as stream:
        stream.write(json.dumps(value, sort_keys=True).encode() + b"\n")
        os.fsync(stream.fileno())

class LifecycleProvider:
    def __init__(self, marker, fail=False):
        self.marker, self.fail = marker, fail

    def close(self):
        append(self.marker, {"close": True, "pid": os.getpid()})
        if self.fail:
            raise ValueError("fixture cleanup failure")

def child_transport(mode, directory):
    from weight_runtime import transport
    from weight_runtime.session import Session
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    marker = root / "close.jsonl"
    class Dispatcher:
        def __init__(self, session_id):
            self.session = Session(session_id)
            if not mode.startswith("daemon_"):
                self.session.provider = LifecycleProvider(marker, fail=mode == "primary_and_cleanup_error")
        def handle(self, request):
            if mode.startswith("daemon_") and request["id"] == "open":
                self.session.provider = LifecycleProvider(marker)
            if mode.startswith("daemon_") and request["id"] == "raise":
                raise RuntimeError("fixture accepted client exception")
            return {"id": request["id"], "ok": True, "result": {"fixture": True}}
    transport.Dispatcher = Dispatcher
    if mode == "daemon_exception_fixture":
        class Connection:
            def __enter__(self): return self
            def __exit__(self, *_args): pass
            def getsockopt(self, *_args): return struct.pack("3i", os.getpid(), os.getuid(), os.getgid())
            def settimeout(self, _timeout): pass
            def makefile(self, _mode): return io.BytesIO(b'{"id":"raise","op":"inspect","params":{}}\n')
        class Server:
            def bind(self, name): Path(name).touch()
            def listen(self, _backlog): pass
            def settimeout(self, _timeout): pass
            def accept(self): return Connection(), None
            def close(self): append(root / "server_close.jsonl", {"closed": True})
        transport.socket.socket = lambda *_args, **_kwargs: Server()
    if mode in ("input_exception", "primary_and_cleanup_error"):
        class FailingInput:
            def readline(self, _limit):
                raise RuntimeError("fixture input failure")
        sys.stdin = SimpleNamespace(buffer=FailingInput())
    args = SimpleNamespace(session_id="fixture-session", max_request_ms=5000,
                           socket=str(root / "worker.sock"), lifetime_s=10)
    try:
        code = transport.serve(args) if mode.startswith("daemon_") else transport.stdio(args)
        result = {"result": code, "exception": None}
    except BaseException as error:
        result = {"exception": type(error).__name__, "message": str(error),
                  "notes": getattr(error, "__notes__", [])}
    persist(root / "outcome.json", result)
    if mode == "stdout_broken":
        # Preserve the error observation without a second interpreter-shutdown
        # BrokenPipeError. This happens only after the transport's finally ran.
        os.dup2(2, 1)

def spawn(mode, state, **kwargs):
    command = [sys.executable, "-B", str(Path(__file__).resolve()), "--child", mode, "--state", str(state)]
    if NATIVE_LEDGER_MANIFEST is not None:
        command.extend(["--native-ledger-manifest", str(NATIVE_LEDGER_MANIFEST)])
    return subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}, **kwargs)

def read_event(process, timeout=8):
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        if not selector.select(timeout):
            process.kill()
            raise AssertionError("child did not reach qualification window")
        line = process.stdout.readline()
    if not line:
        raise AssertionError("child exited early: " + process.stderr.read().decode())
    return json.loads(line)

def test_transport(root):
    evidence = []
    failures = []
    root.mkdir(parents=True, exist_ok=True)
    try:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.close()
        facility = {"available": True}
    except OSError as error:
        facility = {"available": False, "errno": error.errno, "error": str(error),
                    "native_socket_verified": False, "fallback": "explicit socket fixture for daemon control flow"}
    persist(root / "SOCKET_FACILITY.json", facility)
    daemon_mode = "daemon_exception" if facility["available"] else "daemon_exception_fixture"
    for mode in ("eof", "input_exception", "primary_and_cleanup_error", "stdout_broken", daemon_mode):
        state = root / mode
        state.mkdir(parents=True, exist_ok=True)
        child = spawn("transport_" + mode, state)
        try:
            if mode == "daemon_exception":
                first = {"id": "open", "op": "open", "params": {"input_roots": [str(state)], "output_root": str(state / "artifacts")}}
                child.stdin.write(json.dumps(first).encode() + b"\n")
                child.stdin.flush()
                assert read_event(child)["ok"] is True
                connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                connection.settimeout(5)
                connection.connect(str(state / "worker.sock"))
                connection.sendall(b'{"id":"raise","op":"inspect","params":{}}\n')
                assert connection.recv(4096) == b""
                connection.close()
                child.stdin.close()
                assert child.wait(timeout=8) == 0
                stderr = child.stderr.read().decode()
            elif mode == "daemon_exception_fixture":
                first = {"id": "open", "op": "open", "params": {"input_roots": [str(state)], "output_root": str(state / "artifacts")}}
                _stdout, stderr_raw = child.communicate(input=json.dumps(first).encode() + b"\n", timeout=8)
                assert child.returncode == 0, stderr_raw.decode()
                stderr = stderr_raw.decode()
                assert len((state / "server_close.jsonl").read_text().splitlines()) == 1
            elif mode == "stdout_broken":
                child.stdout.close()
                child.stdin.write(b'{"id":"probe","op":"probe","params":{}}\n')
                child.stdin.close()
                assert child.wait(timeout=8) == 0
                stderr = child.stderr.read().decode()
            else:
                _stdout, stderr_raw = child.communicate(input=b"", timeout=8)
                assert child.returncode == 0, stderr_raw.decode()
                stderr = stderr_raw.decode()
            outcome = json.loads((state / "outcome.json").read_text())
            calls = len((state / "close.jsonl").read_text().splitlines()) if (state / "close.jsonl").exists() else 0
            expected = None if mode == "eof" else "BrokenPipeError" if mode == "stdout_broken" else "RuntimeError"
            entry = {"mode": mode, "outcome": outcome, "provider_close_calls": calls,
                     "socket_removed": not (state / "worker.sock").exists(), "stderr": stderr}
            evidence.append(entry)
            persist(root / "OBSERVATIONS.json", evidence)
            if calls != 1 or outcome["exception"] != expected or not entry["socket_removed"]:
                failures.append(entry)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=8)
    persist(root / "OBSERVATIONS.json", evidence)
    assert not failures, failures
    return {"cases": evidence, "socket_facility": facility}

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--child")
    parser.add_argument("--state")
    parser.add_argument("--run")
    args = parser.parse_args()
    if args.child:
        assert args.child.startswith("transport_")
        child_transport(args.child.removeprefix("transport_"), args.state)
    else:
        destination = Path(args.run).resolve()
        result = test_transport(destination)
        assert result["socket_facility"]["available"] is True, "actual socket access is required for this qualification"
        result["native_unix_socket_transport_qualified"] = True
        result["passed"] = True
        persist(destination / "RESULT.json", result)
        print(json.dumps(result, sort_keys=True), flush=True)
