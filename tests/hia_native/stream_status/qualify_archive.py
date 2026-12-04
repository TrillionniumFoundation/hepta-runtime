# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify the native terminal archive against real broker I/O and identity changes."""
import argparse
import base64
from contextlib import ExitStack
import fcntl
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import struct
import subprocess
import sys
import time


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def record(path, value):
    path.write_bytes(canonical(value) + b"\n")


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def wait_for(predicate, description, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(.01)
    raise TimeoutError(description)


def start_native(elf, place, state, session, stream, offset, limit, inject):
    place.mkdir(mode=0o700)
    frame = b"HIHARQ01" + session.encode() + b"\0" + struct.pack("<3Q", stream, offset, limit)
    (place / "stdin").write_bytes(frame)
    argv = ["/usr/bin/strace", "--kill-on-exit", "-qq", "-yy", "-s", "100", "-e",
            "trace=execve,openat,fstat,newfstatat,pread64,write,socket,connect", "-o", str(place / "syscalls")]
    if inject:
        argv += ["-e", "inject=" + inject]
    argv.append(str(elf))
    with ExitStack() as files:
        state_fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        files.callback(os.close, state_fd)
        sources = [files.enter_context((place / name).open(mode)).fileno()
                   for name, mode in (("stdin", "rb"), ("stdout", "xb"), ("stderr", "xb"))]
        sources.append(state_fd)
        actions = []
        for target, source in enumerate(sources):
            lent = fcntl.fcntl(source, fcntl.F_DUPFD_CLOEXEC, 20)
            files.callback(os.close, lent)
            actions.append((os.POSIX_SPAWN_DUP2, lent, target))
        pid = os.posix_spawn(argv[0], argv, {}, file_actions=actions)
    return pid, argv


def stop_child(pid):
    try:
        if not os.waitpid(pid, os.WNOHANG)[0]:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
    except ChildProcessError:
        pass


def native(elf, out, label, state, session, cases, *, stream=0, offset=0, limit=16384,
           expected=(0, 0), reference=None, inject=None, mutate=None):
    place = out / label
    start = time.monotonic()
    pid, argv = start_native(elf, place, state, session, stream, offset, limit, inject)
    status = None

    def finished():
        nonlocal status
        child, value = os.waitpid(pid, os.WNOHANG)
        if child:
            status = os.waitstatus_to_exitcode(value)
        return bool(child)

    try:
        if mutate:
            trace = place / "syscalls"
            wait_for(lambda: trace.exists() and any(
                line.startswith("pread64(") and ".log>" in line for line in trace.read_text().splitlines()
            ), "archive pread entry in " + label)
            mutate()
        wait_for(finished, label)
    finally:
        if status is None:
            stop_child(pid)
    raw = (place / "stdout").read_bytes()
    trace = (place / "syscalls").read_bytes()
    details = {"argv": argv, "pid": pid, "exit": status, "elapsed": time.monotonic() - start,
               "raw_sha256": sha256(raw).hexdigest(), "trace_sha256": sha256(trace).hexdigest()}
    record(place / "process.json", details)
    body = b"" if reference is None else canonical(reference)
    if reference is not None:
        (place / "expected.json").write_bytes(body)
    assert status == expected[0], (label, details, raw[:120])
    assert raw == b"HIHSSR01" + struct.pack("<3Q", *expected, len(body)) + body, (label, raw[:120])
    lines = trace.splitlines()
    assert sum(line.startswith(b"execve(") for line in lines) == 1
    assert not any(line.startswith((b"socket(", b"connect(")) for line in lines)
    assert not any(line.startswith(b"openat(") and any(flag in line for flag in (b"O_WRONLY", b"O_RDWR", b"O_CREAT"))
                   for line in lines)
    assert not any(line.startswith(b"write(") and not line.startswith(b"write(1<") for line in lines)
    if expected == (3, 4):
        assert not any(b"stdout.log" in line or b"stderr.log" in line for line in lines)
    if inject:
        assert b"INJECTED" in trace or b"DELAYED" in trace
    cases[label] = details


def original(out, broker, state, session, label, operation, **arguments):
    request = {"op": operation, "state_dir": str(state), "session_id": session, **arguments}
    argv = [sys.executable, "-I", "-S", "-B", str(broker)]
    with subprocess.Popen(argv, cwd=out, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as child:
        stdout, stderr = child.communicate(canonical(request), timeout=6)
    for suffix, raw in (("stdin", canonical(request)), ("stdout", stdout), ("stderr", stderr)):
        (out / f"{label}.{suffix}").write_bytes(raw)
    record(out / f"{label}.json", {"argv": argv, "pid": child.pid, "exit": child.returncode})
    assert child.returncode == 0, stderr
    return json.loads(stdout)


def make_archive(elf, output, repo, cases):
    fixture = output / "fixture"
    fixture.mkdir(mode=0o700)
    sockets = fixture / "s"
    sockets.mkdir(mode=0o700)
    assert len(os.fsencode(sockets / "control.sock")) < 108, "use a shorter output path"
    st = fixture / "state"
    session = "stream-" + sha256(os.fsencode(output)).hexdigest()
    job = st / "stream_handoffs" / session
    job.mkdir(mode=0o700, parents=True)
    broker_file = repo / "src/mcp/runtime/stream_broker.py"
    broker = load_module("archive_broker_oracle", broker_file)
    sender = load_module("archive_sender_oracle", repo / "deploy/stream_handoff.py")
    payload = (
        "import sys\n"
        r"assert sys.stdin.buffer.read() == b'archive\n'" "\n"
        "sys.stdout.buffer.write(bytes(range(256)) * 161)\n"
        r"sys.stderr.buffer.write(b'live\0stderr\n')"
    )
    app_cmd = [sys.executable, "-I", "-S", "-B", "-c", payload]
    daemon_cmd = [sys.executable, "-I", "-S", "-B", str(broker_file), "--daemon", str(job)]
    with ExitStack() as stack:
        app = stack.enter_context(subprocess.Popen(app_cmd, cwd=fixture, stdin=subprocess.PIPE,
                                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE))
        stack.callback(lambda: app.kill() if app.poll() is None else None)
        request = {"schema": "native-stream-handoff-v1", "session_id": session, "socket_root": str(sockets),
                   "application_identities": [broker.identity(app.pid)], "created_unix_ms": time.time_ns() // 1_000_000}
        broker.atomic(job / "request.json", request, True)
        daemon = stack.enter_context(subprocess.Popen(daemon_cmd, cwd=fixture,
            stdout=stack.enter_context((fixture / "daemon.stdout").open("xb")),
            stderr=stack.enter_context((fixture / "daemon.stderr").open("xb"))))
        stack.callback(lambda: daemon.kill() if daemon.poll() is None else None)
        wait_for((job / "ready.json").is_file, "original broker readiness")
        native(elf, output, "waiting", st, session, cases, expected=(3, 4))
        descriptors = {"stdin_writer": app.stdin.fileno(), "stdout_reader": app.stdout.fileno(),
                       "stderr_reader": app.stderr.fileno()}
        histories = {"stdout": b"archive:stdout\0" * 1100, "stderr": b"archive:stderr\xff"}
        with ExitStack() as history_files:
            for key, data in histories.items():
                source = fixture / (key + ".history")
                source.write_bytes(data)
                source.chmod(0o400)
                descriptors[key + "_history"] = history_files.enter_context(source.open("rb")).fileno()
            ack = sender.transfer(sockets / "handoff.sock", session, descriptors, [app.pid],
                                  acknowledge_quiesced_io=True)
        record(fixture / "actual-transfer.json", ack)
        assert ack["receipt_sha256"] == sha256((job / "handoff_receipt.json").read_bytes()).hexdigest()
        for pipe in (app.stdin, app.stdout, app.stderr):
            pipe.close()
        native(elf, output, "accepted", st, session, cases, expected=(3, 4))
        write = original(fixture, broker_file, st, session, "original-write", "write",
                         request_id="archive-qualify-01", data_base64=base64.b64encode(b"archive\n").decode())
        assert write["state"] == "confirmed" and write["bytes_written"] == 8
        assert original(fixture, broker_file, st, session, "original-close", "close")["state"] == "input_closed"
        assert app.wait(timeout=6) == daemon.wait(timeout=6) == 0
        record(fixture / "actual-processes.json",
               {"app": {"argv": app_cmd, "pid": app.pid, "exit": app.returncode},
                "broker": {"argv": daemon_cmd, "pid": daemon.pid, "exit": daemon.returncode},
                "descriptors": len(descriptors), "final_sha256": sha256((job / "final.json").read_bytes()).hexdigest()})
    assert (job / "stdout.log").read_bytes() == histories["stdout"] + bytes(range(256)) * 161
    assert (job / "stderr.log").read_bytes() == histories["stderr"] + b"live\0stderr\n"
    return fixture, st, job, session, broker_file, len(histories["stdout"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    out = args.output.absolute()
    out.mkdir(mode=0o700)
    package = args.package.resolve(strict=True)
    elf = package / "hia-stream-final-status"
    digest = sha256(elf.read_bytes()).hexdigest()
    assert digest == json.loads((package / "PACKAGE.json").read_bytes())["elf_sha256"]
    cases = {}
    fixture, state, job, session, broker, history_size = make_archive(
        elf, out, Path(__file__).resolve().parents[3], cases)

    def check(label, directory, selected=0, offset=0, limit=16384, **options):
        if "expected" not in options:
            reference = original(fixture, broker, directory, session, "old-" + label, "read",
                                 stream=("stdout", "stderr")[selected], offset=offset,
                                 limit=max(1, min(16384, limit)))
            options["reference"] = reference
        native(elf, out, label, directory, session, cases, stream=selected, offset=offset, limit=limit, **options)

    size = (job / "stdout.log").stat().st_size
    for label, stream, offset, limit in (
        ("default", 0, 0, 16384), ("zero-limit", 0, 12, 0), ("max-u64-limit", 0, 9, (1 << 64) - 1),
        ("cross-boundary", 0, history_size - 5, 16), ("stderr", 1, 0, 1000),
        ("eof-empty", 0, size, 16384), ("eof-one-byte", 0, size - 1, 16384)
    ):
        check(label, state, stream, offset, limit)
    check("past-eof", state, offset=size + 1, expected=(2, 15))
    check("invalid-cursor", state, offset=(1 << 64) - 1, expected=(2, 15))
    check("invalid-stream", state, selected=2, expected=(2, 14))
    check("archive-eintr", state, offset=2, limit=5, inject="pread64:error=EINTR:when=3")

    def clone(label):
        directory = out / (label + "-state")
        shutil.copytree(state, directory)
        return directory, directory / job.relative_to(state)

    for fault in ("symlink", "fifo", "shared-mode", "hardlink"):
        directory, copied = clone(fault)
        archive = copied / "stdout.log"
        archive.rename(copied / "original-log")
        if fault == "symlink":
            archive.symlink_to("original-log")
        elif fault == "fifo":
            os.mkfifo(archive, 0o600)
        elif fault == "shared-mode":
            archive.write_bytes(b"unadmitted")
            archive.chmod(0o640)
        else:
            os.link(copied / "original-log", archive)
        check(fault, directory, expected=(2, 16))

    directory, copied = clone("missing")
    (copied / "stdout.log").unlink()
    check("missing-empty", directory)
    check("missing-invalid", directory, offset=1, expected=(2, 15))

    directory, copied = clone("sparse")
    huge = (1 << 32) + 29
    with (copied / "stdout.log").open("wb") as log:
        log.seek(huge)
        log.write(b"\xfa\x00end")
    check("sparse-u64", directory, offset=huge - 2, limit=25)

    directory, copied = clone("incomplete")
    final = copied / "final.json"
    data = json.loads(final.read_bytes())
    data.update(stdout_eof=False, output_complete=False)
    record(final, data)
    check("incomplete-stdout", directory, offset=size)
    check("incomplete-stderr", directory, selected=1)

    for name in ("stdout.log", "final.json", "request.json"):
        label = "replace-" + name.split(".")[0]
        directory, copied = clone(label)
        selected = copied / name
        replacement = copied / "replacement"
        shutil.copy2(selected, replacement)
        check(label, directory, expected=(2, 7), inject="pread64:delay_exit=700ms:when=3",
              mutate=lambda: replacement.replace(selected))

    directory, copied = clone("same-size-mutation")
    archive = copied / "stdout.log"

    def change_in_place():
        metadata = archive.stat()
        with archive.open("r+b") as stream:
            stream.write(b"!")  # Preserve the inode and extent.
        os.utime(archive, ns=(metadata.st_atime_ns, metadata.st_mtime_ns))

    check("same-size-mutation", directory, expected=(2, 7), inject="pread64:delay_exit=700ms:when=3",
          mutate=change_in_place)

    result = {"scope": "original app and Unix broker, terminal archive only; not a deployed MCP route",
              "app": json.loads((fixture / "actual-processes.json").read_bytes()),
              "elf_sha256": digest, "cases": cases, "provider_calls": 0}
    record(out / "RESULT.json", result)
    print(json.dumps({"cases": len(cases), "elf_sha256": digest}))


if __name__ == "__main__":
    main()

