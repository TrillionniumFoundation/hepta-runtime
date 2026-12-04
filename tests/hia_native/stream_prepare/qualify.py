#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the native prepare intent with procfs and the original record writer."""
import argparse
from contextlib import ExitStack
import ctypes
import fcntl
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import struct
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[3]
HEADER = struct.Struct("<8sQQQQ")


def fixture():
    """Own the entire test process tree; closed pipes release living leaves."""
    libc = ctypes.CDLL(None)
    assert libc.prctl(15, b"app) leader", 0, 0, 0) == 0
    ready_read, ready_write = os.pipe()
    end_read, end_write = os.pipe()
    children = []
    for index in range(63):
        pid = os.fork()
        if pid == 0:
            os.close(ready_read)
            os.close(end_write)
            grandchild = 0
            if index == 0:
                grandchild = os.fork()
            if index != 0 or grandchild > 0:
                os.write(ready_write, f"{os.getpid()} {grandchild}\n".encode())
            os.close(ready_write)
            os.read(end_read, 1)
            if grandchild > 0:
                os.waitpid(grandchild, 0)
            os._exit(0)
        children.append(pid)
    zombie = os.fork()
    if zombie == 0:
        os._exit(0)
    children.append(zombie)
    os.waitid(os.P_PID, zombie, os.WEXITED | os.WNOWAIT)
    os.close(ready_write)
    os.close(end_read)
    with os.fdopen(ready_read) as ready:
        routes = {int(pid): int(grand) for pid, grand in (line.split() for line in ready)}
    print(json.dumps({"leader": os.getpid(), "leaves": children[:-1],
                      "grandchild": routes[children[0]], "zombie": zombie}), flush=True)
    try:
        sys.stdin.buffer.read()
    finally:
        os.close(end_write)
        for pid in children:
            os.waitpid(pid, 0)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def frame(key, pids):
    return struct.pack("<8sQQ", b"HIHSPQ01", len(key), len(pids)) + key + struct.pack(
        "<" + "Q" * len(pids), *pids)


def observed_state(path):
    info = path.lstat()
    entry = [info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns]
    if stat.S_ISLNK(info.st_mode):
        entry.append(os.readlink(path))
    elif stat.S_ISREG(info.st_mode):
        entry.append(sha256(path.read_bytes()).hexdigest())
    elif stat.S_ISDIR(info.st_mode):
        entry.append({child.name: observed_state(child) for child in sorted(path.iterdir())})
    return entry


def wait(pid):
    expires = time.monotonic() + 25
    while time.monotonic() < expires:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            return os.waitstatus_to_exitcode(status)
        time.sleep(0.005)
    os.kill(pid, signal.SIGTERM)
    os.waitpid(pid, 0)
    raise TimeoutError(f"native prepare fixture did not finish: pid {pid}")


def spawn(argv, root, request, stdout, stderr):
    with ExitStack() as stack:
        source = os.open(root, os.O_RDONLY | os.O_NOFOLLOW)
        stack.callback(os.close, source)
        borrowed = fcntl.fcntl(source, fcntl.F_DUPFD_CLOEXEC, 10)
        stack.callback(os.close, borrowed)
        return os.posix_spawnp(argv[0], argv, os.environ, file_actions=[
            (os.POSIX_SPAWN_DUP2, borrowed, 3),
            (os.POSIX_SPAWN_OPEN, 0, request, os.O_RDONLY, 0),
            (os.POSIX_SPAWN_OPEN, 1, stdout, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
            (os.POSIX_SPAWN_OPEN, 2, stderr, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600),
        ])


def wait_for_record_open(path):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        if path.exists() and re.search(r'openat\([^\n]+"request\.json".* = [0-9]+', path.read_text()):
            return
        time.sleep(0.002)
    raise TimeoutError("request opened trace did not arrive")


def qualify():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    output = args.evidence.resolve()
    output.mkdir(mode=0o700)
    binary = args.executable.resolve()
    legacy = ROOT / "src/mcp/runtime/stream_broker.py"
    spec = importlib.util.spec_from_file_location("legacy_stream_broker", legacy)
    broker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(broker)
    worker = subprocess.Popen([sys.executable, "-I", "-S", "-B", __file__, "--fixture"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    results = []
    try:
        assert select.select([worker.stdout], [], [], 8)[0], "process fixture not ready"
        raw_fixture = worker.stdout.readline()
        (output / "FIXTURE.json").write_bytes(raw_fixture)
        fixture_info = json.loads(raw_fixture)
        lead, grand = fixture_info["leader"], fixture_info["grandchild"]
        assert broker.is_descendant(grand, lead)
        assert int(Path(f"/proc/{grand}/stat").read_text().rsplit(")", 1)[-1].split()[1]) != lead

        def intent(key, pids):
            session = "stream-" + sha256(key).hexdigest()
            socket_root = f"/run/user/{os.getuid()}/hepta-runtime-streams/"
            socket_root += sha256(session.encode()).hexdigest()[:24]
            return {"schema": "native-stream-handoff-v1", "session_id": session,
                    "application_identities": [broker.identity(pid) for pid in pids],
                    "socket_root": socket_root}

        def case(name, wire, expected, *, value=None, reused=0, setup=None, trace=False, after_open=None):
            place = output / name
            place.mkdir(mode=0o700)
            root = place / "state"
            root.mkdir(mode=0o700)
            if setup:
                root = setup(root) or root
            before = observed_state(root)
            request, stdout, stderr = (str(place / file) for file in ("request", "stdout", "stderr"))
            Path(request).write_bytes(wire)
            argv = [str(binary)]
            if trace:
                trace_options = ["--inject=pread64:delay_exit=800ms"] if after_open else []
                argv = ["strace", "-f", "-qq", "-s", "160", "-o", str(place / "SYS.txt"),
                        *trace_options, *argv]
            pid = spawn(argv, str(root), request, stdout, stderr)
            try:
                if after_open:
                    wait_for_record_open(place / "SYS.txt")
                    after_open(root, place)
                    before = observed_state(root)
            finally:
                code = wait(pid)
            raw = Path(stdout).read_bytes()
            actual = None
            if code != 64 and len(raw) >= HEADER.size:
                magic, embedded, reason, size, flag = HEADER.unpack_from(raw)
                actual = [magic.decode(), embedded, reason, size, flag]
            row = {"name": name, "pid": pid, "argv": argv, "exit": code, "header": actual,
                   "stdout_sha256": sha256(raw).hexdigest(), "state_unchanged": observed_state(root) == before}
            result = place / "RECEIPT.json"
            result.write_text(json.dumps(row, sort_keys=True) + "\n")
            assert row["state_unchanged"], name
            assert code == expected[0] and not Path(stderr).read_bytes(), row
            if code == 64:
                assert not raw, row
            else:
                payload = canonical(value) if value is not None else b""
                assert actual == ["HIHSPR01", code, expected[1], len(payload), reused], row
                assert raw[HEADER.size:] == payload, row
                if value is not None:
                    (place / "original-body.json").write_bytes(payload)
            if trace:
                calls = (place / "SYS.txt").read_text()
                assert len(re.findall(r"\bexecve\(", calls)) == 1, calls
                assert not re.search(r"O_(?:RDWR|WRONLY|CREAT|TRUNC)|\b(?:socket|connect|kill|mkdir|rename)\(", calls), calls
                assert re.search(r'\bopenat\([^\n]+"request\.json"', calls), calls
                assert "pread64(" in calls and "/proc" in calls, calls
                assert all(line.split("write(", 1)[1].startswith("1,")
                           for line in calls.splitlines() if re.search(r"\bwrite\(", line)), calls
            results.append(row)

        key, pids = b"prepare-snapshot-\xc3\xa9\0", [lead, grand]
        stable = intent(key, pids)
        base_name = "stream_handoffs"
        session_id = stable["session_id"]
        accepted = (0, 0)

        def write_record(root, value, transform=None):
            job = root / base_name / session_id
            job.mkdir(parents=True, mode=0o700)
            record = job / "request.json"
            broker.atomic(record, value, create=True)
            if transform:
                transform(record)

        def old_with(values):
            return {**stable, "created_unix_ms": 1700000000000, **values}

        def empty_base(root):
            (root / base_name).mkdir()

        def no_record(root):
            (root / base_name / session_id).mkdir(parents=True)

        def replace_with_symlink(record):
            target = record.with_name("other.json")
            record.rename(target)
            record.symlink_to(target.name)

        def replace_with_invalid_json(record):
            record.write_bytes(b"{unterminated")

        def unsafe_root(root):
            root.chmod(0o755)

        def regular_fd(root):
            file = root / "not-a-directory"
            file.write_bytes(b"owned fixture")
            return file

        def bad_base(root):
            (root / base_name).symlink_to(".", target_is_directory=True)

        def symlink_session(root):
            base = root / base_name
            base.mkdir()
            (base / session_id).symlink_to(".", target_is_directory=True)

        case("fresh-real-grandchild", frame(key, pids), accepted, value=stable)
        case("fresh-existing-container", frame(key, pids), accepted, value=stable, setup=empty_base)
        sole_key = b"a"
        case("single-pid", frame(sole_key, [lead]), accepted, value=intent(sole_key, [lead]))
        max_key = ("\U0001f30d" * 64).encode()
        full = [lead, grand, *fixture_info["leaves"][:-1]]
        assert len(full) == 64 and len(max_key) == 256
        case("max-key-and-64-identities", frame(max_key, full), accepted, value=intent(max_key, full))
        case("original-record-reuse", frame(key, pids), accepted, value=stable, reused=1, trace=True,
             setup=lambda root: write_record(root, old_with({"extra": {"session_id": "ignored"}})))
        def replace_record(root, place):
            record = root / base_name / session_id / "request.json"
            old_inode = record.stat().st_ino
            pending = record.with_name("candidate")
            with pending.open("xb") as replacement:
                replacement.write(record.read_bytes())
            os.replace(pending, record)
            new_inode = record.stat().st_ino
            assert old_inode != new_inode
            (place / "REPLACEMENT.json").write_text(json.dumps({
                "old_inode": old_inode, "new_inode": new_inode, "monotonic_ns": time.monotonic_ns()}) + "\n")

        case("replace-record-after-open", frame(key, pids), (2, 6), trace=True,
             setup=lambda root: write_record(root, old_with({})), after_open=replace_record)

        def pad_record(record):
            with record.open("ab") as stream:
                stream.write(b" " * (256 * 1024 - record.stat().st_size))

        case("maximum-record-reuse", frame(key, pids), accepted, value=stable, reused=1,
             setup=lambda root: write_record(root, old_with({}), pad_record))
        exiting = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c",
                                    "import sys; sys.stdin.buffer.read()"], stdin=subprocess.PIPE)
        try:
            transient = [os.getpid(), exiting.pid]
            assert broker.is_descendant(exiting.pid, transient[0])
            original = intent(key, transient)

            def release_application(root, place):
                del root
                exiting.stdin.close()
                status = exiting.wait(timeout=5)
                assert status == 0
                (place / "APPLICATION-EXIT.json").write_text(json.dumps({
                    "pid": exiting.pid, "exit": status, "monotonic_ns": time.monotonic_ns()}) + "\n")

            case("application-exits-during-read", frame(key, transient), (2, 5), trace=True,
                 setup=lambda root: write_record(root, original), after_open=release_application)
        finally:
            exiting.stdin.close()
            exiting.wait(timeout=5)
        for name, value in (("session_id", session_id[:-1] + "g"), ("schema", "other"),
                            ("application_identities", stable["application_identities"][::-1]),
                            ("socket_root", "/tmp/noncanonical"),
                            ("application_ticks", {**stable["application_identities"][0], "start_ticks": 1})):
            overlay = {name: value}
            if name == "application_ticks":
                overlay = {"application_identities": [value, stable["application_identities"][1]]}
            case("conflict-" + name, frame(key, pids), (2, 7),
                 setup=lambda root: write_record(root, old_with(overlay)))
        for name, transform, reason in (
                ("malformed-json", replace_with_invalid_json, 7),
                ("oversized-record", lambda record: record.write_bytes(b"x" * (256 * 1024 + 1)), 7),
                ("record-hardlink", lambda record: os.link(record, record.with_name("extra")), 6),
                ("record-symlink", replace_with_symlink, 6),
                ("record-mode", lambda record: record.chmod(0o644), 6)):
            case(name, frame(key, pids), (2, reason),
                 setup=lambda root: write_record(root, old_with({}), transform))
        for name, setup, reason in (
                ("missing-record", no_record, 7), ("controller-mode", unsafe_root, 6),
                ("controller-not-dir", regular_fd, 6), ("base-symlink", bad_base, 6),
                ("session-symlink", symlink_session, 6)):
            case(name, frame(key, pids), (2, reason), setup=setup)
        for name, bad_key, bad_pids, reason in (
                ("empty-key", b"", pids, 1), ("bad-utf8", b"\xfe", pids, 1),
                ("zero-pids", key, [], 1), ("reserved-pid", key, [1], 1),
                ("pid-out-of-u32", key, [2**32], 1), ("duplicate-pid", key, [lead, lead], 2),
                ("nonexistent-pid", key, [2**32 - 1], 3), ("zombie-pid", key, [lead, fixture_info["zombie"]], 3),
                ("reversed-ancestry", key, [grand, lead], 4),
                ("siblings-not-descendants", key, fixture_info["leaves"][:2], 4)):
            case(name, frame(bad_key, bad_pids), (2, reason))
        valid = frame(key, pids)
        for name, wire in (("key-size", frame(b"x" * 257, pids)), ("count-size", frame(key, [lead] * 65)),
                           ("wrong-magic", b"WRONG001" + valid[8:]), ("truncated", valid[:-1]),
                           ("trailing", valid + b"x")):
            case(name, wire, (64, None))
    finally:
        worker.stdin.close()
        status = worker.wait(timeout=8)
        worker.stdout.close()
        (output / "FIXTURE-EXIT.json").write_text(json.dumps({"pid": worker.pid, "exit": status}) + "\n")
        assert status == 0
    result = {"schema": "hepta.runtime.stream-prepare.controls.v1", "cases": len(results),
              "executable_sha256": sha256(binary.read_bytes()).hexdigest(),
              "original_broker_sha256": sha256(legacy.read_bytes()).hexdigest(),
              "launch_authority": False, "results": results}
    (output / "RESULT.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(f"{len(results)} native stream prepare intent controls passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--fixture"]:
        fixture()
    else:
        qualify()
