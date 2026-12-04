#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual SCM_RIGHTS custody and recovery qualification for the HIA receiver."""
import argparse
import array
import copy
import ctypes
import fcntl
import hashlib
import importlib.util
import json
import mmap
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("handoff_contract", ROOT / "deploy/stream_handoff.py")
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def record(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
    path.chmod(0o600)


def until(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(.01)
    raise TimeoutError("bounded native observation expired")


LAUNCH = """import os,sys
a=os.dup(int(sys.argv[2]));b=os.dup(int(sys.argv[3]))
os.dup2(a,3);os.dup2(b,4)
os.set_inheritable(3,True);os.set_inheritable(4,True)
for fd in set((a,b,int(sys.argv[2]),int(sys.argv[3])))-{3,4}:os.close(fd)
os.execv(sys.argv[1],[sys.argv[1]])
"""


class Fixture:
    def __init__(self, output, name, executable, histories=False):
        self.root = output / name
        self.root.mkdir(mode=0o700)
        self.job = self.root / "job"
        self.sockets = self.root / "s"
        self.job.mkdir(mode=0o700)
        self.sockets.mkdir(mode=0o700)
        self.exe = executable
        self.app = subprocess.Popen(["/usr/bin/sleep", "120"], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True)
        self.app_identity = H.identity(self.app.pid)
        self.receivers = []
        self.logs = []
        self.extra = []
        self.descriptors = {"stdin_writer": self.app.stdin.fileno(), "stdout_reader": self.app.stdout.fileno(),
                            "stderr_reader": self.app.stderr.fileno()}
        if histories:
            for role, data in (("stdout_history", b"prior stdout\n"), ("stderr_history", b"prior stderr\n")):
                p = self.root / role
                p.write_bytes(data)
                p.chmod(0o600)
                fd = os.open(p, os.O_RDONLY | os.O_CLOEXEC)
                self.extra.append(fd)
                self.descriptors[role] = fd
        self.session = "stream-" + hashlib.sha256(name.encode()).hexdigest()
        self.request = {"schema": "native-stream-handoff-v1", "session_id": self.session,
                        "application_identities": [self.app_identity], "socket_root": str(self.sockets),
                        "created_unix_ms": int(time.time()*1000)}
        record(self.job / "request.json", self.request)
        self.observations = {"case": name, "app_identity": self.app_identity, "session": self.session}

    def launch(self, ready=True):
        job = os.open(self.job, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        endpoints = os.open(self.sockets, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        out = (self.root / ("receiver-%d.stdout" % len(self.receivers))).open("xb")
        err = (self.root / ("receiver-%d.stderr" % len(self.receivers))).open("xb")
        self.logs += [out, err]
        try:
            child = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", LAUNCH, str(self.exe),
                                      str(job), str(endpoints)], stdin=subprocess.PIPE, stdout=out, stderr=err,
                                     pass_fds=(job, endpoints), close_fds=True)
        finally:
            os.close(job)
            os.close(endpoints)
        child.stdin.write(b"HIHHOQ01")
        child.stdin.close()
        expected = H.identity(child.pid)
        self.receivers.append((child, expected))
        self.receiver = child
        self.observations.setdefault("receiver_identities", []).append(expected)
        if ready:
            path = self.job / "handoff_native_ready.json"
            def observed():
                if child.poll() is not None:
                    raise AssertionError(("receiver startup exit", child.returncode,
                                          (self.root / ("receiver-%d.stdout" % (len(self.receivers)-1))).read_bytes().hex()))
                return path.exists()
            until(observed)
            value = json.loads(path.read_text())
            assert value["receiver_identity"] == expected
            assert value["scope"] == "handoff_receiver_only"
            self.observations["ready"] = value
        return child

    def manifest(self, descriptors=None):
        descriptors = self.descriptors if descriptors is None else descriptors
        return {"handoff_id": self.session, "sender_io_quiesced": True, "sender_identity": H.identity(os.getpid()),
                "application_identities": [self.app_identity], "history_finalized": True,
                "descriptors": [{"role": role, "identity": H.history_description(fd) if role.endswith("_history")
                                 else H.pipe_description(fd)} for role, fd in descriptors.items()]}

    def raw(self, message=None, descriptors=None, packet=None, lose_ack=False):
        descriptors = list(self.descriptors.values()) if descriptors is None else list(descriptors)
        data = json.dumps(self.manifest() if message is None else message).encode() if packet is None else packet
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
            conn.settimeout(10)
            conn.connect(str(self.sockets / "handoff.sock"))
            peer = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            assert peer[0] == self.receiver.pid and peer[1] == os.getuid()
            sent = conn.sendmsg([data], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", descriptors))])
            self.observations.setdefault("sends", []).append({"bytes": len(data), "sent": sent, "rights": len(descriptors)})
            self.observations["sent_descriptor_identities"] = [
                {"device": os.fstat(fd).st_dev, "inode": os.fstat(fd).st_ino,
                 "access": fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE} for fd in descriptors]
            if lose_ack:
                return None
            return json.loads(conn.recv(128*1024))

    def transfer(self):
        return H.transfer(self.sockets / "handoff.sock", self.session, self.descriptors, [self.app.pid],
                          acknowledge_quiesced_io=True)

    def status(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
            conn.settimeout(10)
            conn.connect(str(self.sockets / "control.sock"))
            conn.sendall(b'{"op":"status"}')
            return json.loads(conn.recv(128*1024))

    def fd_table(self):
        root = Path("/proc") / str(self.receiver.pid)
        rows = []
        for path in sorted((root / "fd").iterdir(), key=lambda p: int(p.name)):
            try:
                info = path.stat()
                flags = int(next(line for line in (root / "fdinfo" / path.name).read_text().splitlines()
                                 if line.startswith("flags:")).split()[1], 8)
                rows.append({"fd": int(path.name), "device": info.st_dev, "inode": info.st_ino,
                             "kind": stat.S_IFMT(info.st_mode), "access": flags & os.O_ACCMODE,
                             "cloexec": bool(flags & os.O_CLOEXEC), "nonblock": bool(flags & os.O_NONBLOCK)})
            except FileNotFoundError:
                pass
        return rows

    def held(self, roles=None):
        described = self.manifest()["descriptors"]
        if roles is not None:
            described = [item for item in described if item["role"] in roles]
        result = {}
        table = self.fd_table()
        for item in described:
            identity = item["identity"]
            result[item["role"]] = [row for row in table if all(row[key] == identity[key]
                                                               for key in ("device", "inode", "access"))]
        return result

    def accepted(self, ack):
        assert ack["accepted"] is True and ack["handoff_id"] == self.session, ack
        receipt = self.job / "handoff_receipt.json"
        assert ack["receipt_sha256"] == sha(receipt)
        data = json.loads(receipt.read_text())
        assert data["receiver_identity"] == self.receivers[-1][1]
        held = self.held()
        for role, rows in held.items():
            if role.endswith("_history"):
                assert rows == [], ("history fd retained after seed", role, rows)
            else:
                assert len(rows) == 1 and rows[0]["cloexec"] and rows[0]["nonblock"], (role, rows)
        self.observations.update(ack=ack, receipt=data, receipt_sha256=sha(receipt), accepted_fd_custody=held)
        return data

    def rejected_without_custody(self, ack):
        assert "error" in ack and "accepted" not in ack, ack
        assert not (self.job / "handoff_receipt.json").exists()
        until(lambda: all(not rows for rows in self.held().values()))
        held = self.held()
        assert all(not rows for rows in held.values()), held
        for identity in self.observations["sent_descriptor_identities"]:
            assert not [row for row in self.fd_table() if all(row[key] == identity[key]
                                                            for key in ("device", "inode", "access"))], identity
        value = self.status()
        assert value["owner_accepted"] is False, value
        self.observations.update(error_reply=ack, after_error_held=held, after_error_status=value)

    def stop_receiver(self):
        child, expected = self.receivers[-1]
        self.stop(child, expected)

    @staticmethod
    def stop(child, expected):
        if child.poll() is None:
            assert H.identity(child.pid) == expected
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                assert H.identity(child.pid) == expected
                child.kill()
                child.wait(timeout=3)
        assert not (Path("/proc") / str(child.pid)).exists()

    def close(self):
        record(self.root / "OBSERVED.json", self.observations)
        for child, expected in reversed(self.receivers):
            self.stop(child, expected)
        self.stop(self.app, self.app_identity)
        for f in (self.app.stdin, self.app.stdout, self.app.stderr):
            f.close()
        for fd in self.extra:
            os.close(fd)
        for f in self.logs:
            f.close()
        self.observations["cleanup"] = {"app_exit": self.app.returncode,
                                        "receiver_exits": [child.returncode for child, _ in self.receivers],
                                        "owned_processes_absent": True}
        record(self.root / "OBSERVED.json", self.observations)


def case_valid(f):
    f.launch()
    f.accepted(f.transfer())
    value = f.status()
    assert value["owner_accepted"] is True and value["owner_identity"] == H.identity(os.getpid())
    f.observations["status"] = value


def case_history(f):
    f.launch()
    receipt = f.accepted(f.transfer())
    for stream in ("stdout", "stderr"):
        assert (f.job / (stream + ".log")).read_bytes() == (f.root / (stream + "_history")).read_bytes()
        assert receipt["history_seed"][stream]["reused"] is False


def case_history_large(f):
    source = f.root / "stdout_history"
    # Exercise the original streaming domain beyond the one-shot SHA cap.
    source.write_bytes(bytes(range(256)) * (9*4096) + b"history boundary")
    assert source.stat().st_size > 8*1024*1024
    case_history(f)
    f.observations["large_history_bytes"] = source.stat().st_size


def case_history_reuse(f):
    for stream in ("stdout", "stderr"):
        p = f.job / (stream + ".log")
        p.write_bytes((f.root / (stream + "_history")).read_bytes())
        p.chmod(0o600)
    f.launch()
    receipt = f.accepted(f.transfer())
    assert all(row["reused"] is True for row in receipt["history_seed"].values())


def case_pre_receipt(f):
    conflict = f.job / "stdout.log"
    conflict.write_bytes(b"different finalized archive")
    conflict.chmod(0o600)
    before = conflict.stat()
    f.launch()
    f.rejected_without_custody(f.raw())
    assert conflict.read_bytes() == b"different finalized archive"
    assert conflict.stat().st_ino == before.st_ino
    conflict.unlink()
    f.accepted(f.transfer())


def case_post_receipt(f):
    f.launch()
    conflict = f.job / ".handoff-state.new"
    conflict.mkdir(mode=0o700)
    reply = f.raw()
    assert "error" in reply and "accepted" not in reply, reply
    receipt = f.job / "handoff_receipt.json"
    assert receipt.exists()
    digest = sha(receipt)
    held = f.held()
    assert all(len(rows) == 1 for rows in held.values()), held
    persisted = json.loads((f.job / "state.json").read_text())
    status = f.status()
    f.observations.update(error_reply=reply, post_receipt_held=held, post_receipt_persisted=persisted,
                          post_receipt_status=status, post_receipt_sha256=digest)
    record(f.root / "POST_RECEIPT_OBSERVED.json", f.observations)
    assert persisted["owner_accepted"] is False
    assert "error" in status and "owner_accepted" not in status, status
    conflict.rmdir()
    ack = f.transfer()
    assert ack["recovered"] is True
    f.accepted(ack)
    assert sha(receipt) == digest
    assert f.held() == held
    assert json.loads((f.job / "state.json").read_text())["owner_accepted"] is True


def case_ack_loss(f):
    f.launch()
    f.raw(lose_ack=True)
    until(lambda: (f.job / "handoff_receipt.json").exists())
    until(lambda: json.loads((f.job / "state.json").read_text())["owner_accepted"])
    held = f.held()
    digest = sha(f.job / "handoff_receipt.json")
    ack = f.transfer()
    assert ack["recovered"] is True
    f.accepted(ack)
    assert f.held() == held and sha(f.job / "handoff_receipt.json") == digest


def case_new_sender(f):
    f.launch()
    code = """import importlib.util,json,sys
spec=importlib.util.spec_from_file_location('sender',sys.argv[1]);h=importlib.util.module_from_spec(spec);spec.loader.exec_module(h)
fds=json.loads(sys.argv[4]);ack=h.transfer(sys.argv[2],sys.argv[3],fds,[int(sys.argv[5])],acknowledge_quiesced_io=True)
print(json.dumps({'ack':ack,'sender':h.identity(__import__('os').getpid())}))
"""
    results = []
    for _ in range(2):
        p = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code, str(ROOT / "deploy/stream_handoff.py"),
                            str(f.sockets / "handoff.sock"), f.session, json.dumps(f.descriptors), str(f.app.pid)],
                           pass_fds=tuple(f.descriptors.values()), capture_output=True, timeout=15, check=True)
        results.append(json.loads(p.stdout))
    assert results[0]["sender"] != results[1]["sender"]
    receipt = f.accepted(results[1]["ack"])
    assert results[1]["ack"]["recovered"] is True and receipt["sender_identity"] == results[0]["sender"]
    f.observations["sender_restart"] = results


def negative(f, kind):
    f.launch()
    message = f.manifest()
    rights = list(f.descriptors.values())
    packet = None
    if kind == "quiescence":
        message["sender_io_quiesced"] = False
    elif kind == "stale_sender":
        message["sender_identity"]["start_ticks"] += 1
    elif kind == "stale_inode":
        message["descriptors"][0]["identity"]["inode"] += 1
    elif kind == "role_access":
        message["descriptors"][0]["identity"]["access"] = 0
    elif kind == "wrong_stdio":
        r, w = os.pipe()
        f.extra += [r, w]
        rights[0] = w
        message["descriptors"][0]["identity"] = H.pipe_description(w)
    elif kind == "regular_for_pipe":
        p = f.root / "regular"
        p.write_bytes(b"data")
        fd = os.open(p, os.O_RDONLY | os.O_CLOEXEC)
        f.extra.append(fd)
        rights[1] = fd
        s = os.fstat(fd)
        message["descriptors"][1]["identity"] = {"device": s.st_dev, "inode": s.st_ino, "access": 0}
    elif kind == "six_rights":
        rights += rights
    elif kind == "ctrunc":
        rights += rights + rights[:1]
    elif kind == "empty_rights":
        packet = b""
    elif kind == "packet_trunc":
        packet = b" " * (128*1024+1)
    else:
        raise ValueError(kind)
    f.rejected_without_custody(f.raw(message, rights, packet=packet))


def case_receipt_only(f):
    f.launch()
    f.accepted(f.transfer())
    old = sha(f.job / "handoff_receipt.json")
    sockets = {p: p.stat().st_ino for p in (f.sockets / "handoff.sock", f.sockets / "control.sock")}
    f.stop_receiver()
    for p, inode in sockets.items():
        assert p.stat().st_ino == inode
        p.unlink()
    child = f.launch(ready=False)
    assert child.wait(timeout=5) == 2
    raw = (f.root / "receiver-1.stdout").read_bytes()
    assert struct.unpack("<8sQQQ", raw) == (b"HIHHOR01", 2, 5, 0), raw.hex()
    assert sha(f.job / "handoff_receipt.json") == old
    f.observations["receipt_alone_diagnostic"] = raw.hex()


def startup_refusal(f, kind):
    listener = None
    if kind == "private_socket_directory":
        f.sockets.chmod(0o755)
        reason = 2
    elif kind == "existing_socket":
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        listener.bind(str(f.sockets / "handoff.sock"))
        before = (f.sockets / "handoff.sock").stat().st_ino
        reason = 6
    elif kind == "existing_receipt":
        (f.job / "handoff_receipt.json").write_bytes(b"KEEP")
        reason = 5
    else:
        raise ValueError(kind)
    try:
        child = f.launch(ready=False)
        assert child.wait(timeout=5) == 2
        raw = (f.root / "receiver-0.stdout").read_bytes()
        assert struct.unpack("<8sQQQ", raw) == (b"HIHHOR01", 2, reason, 0), raw.hex()
        if kind == "existing_socket":
            assert (f.sockets / "handoff.sock").stat().st_ino == before
        if kind == "existing_receipt":
            assert (f.job / "handoff_receipt.json").read_bytes() == b"KEEP"
        f.observations["startup_diagnostic"] = raw.hex()
    finally:
        if listener is not None:
            listener.close()


def case_receipt_changed(f):
    f.launch()
    f.accepted(f.transfer())
    receipt = f.job / "handoff_receipt.json"
    expected = receipt.stat()
    data = receipt.read_bytes().replace(b'"same_pipe_objects":true', b'"same_pipe_objects":null')
    assert len(data) == expected.st_size
    receipt.write_bytes(data)
    os.utime(receipt, ns=(expected.st_atime_ns, expected.st_mtime_ns))
    status = f.status()
    assert "error" in status and "owner_accepted" not in status, status
    held = f.held()
    assert all(len(rows) == 1 for rows in held.values())
    f.observations.update(changed_receipt_status=status, changed_receipt_held=held)


CASES = [("valid", case_valid, False), ("history", case_history, True),
         ("history_large", case_history_large, True), ("history_reuse", case_history_reuse, True),
         ("pre_receipt", case_pre_receipt, True), ("post_receipt", case_post_receipt, False),
         ("ack_loss", case_ack_loss, False), ("new_sender", case_new_sender, True),
         ("receipt_only", case_receipt_only, False), ("receipt_changed", case_receipt_changed, False)]
CASES += [(name, lambda f, kind=name: negative(f, kind), False) for name in
          ("quiescence", "stale_sender", "stale_inode", "role_access", "wrong_stdio", "regular_for_pipe",
           "six_rights", "ctrunc", "empty_rights", "packet_trunc")]
CASES += [(name, lambda f, kind=name: startup_refusal(f, kind), False) for name in
          ("private_socket_directory", "existing_socket", "existing_receipt")]


def peer_policy_controls(executable):
    # Call the exact admitted HIA owner image with explicit kernel observations.
    # These are native policy unit controls, not a live cross-UID peer test.
    code = (executable.parent / "owner.bin").read_bytes()
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
    libc.mmap.restype = ctypes.c_void_p
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    size = (len(code) + 4095) & -4096
    address = libc.mmap(None, size, mmap.PROT_READ | mmap.PROT_WRITE, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS, -1, 0)
    assert address != ctypes.c_void_p(-1).value
    try:
        ctypes.memmove(address, code, len(code))
        assert libc.mprotect(address, size, mmap.PROT_READ | mmap.PROT_EXEC) == 0
        call = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                                ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t)(address)
        rows = []
        for name, uid, credential_bytes, expected_action in (
                ("same_uid_before_recv", os.getuid(), 12, 17),
                ("different_uid_before_recv", os.getuid()+1, 12, 30),
                ("short_peer_credentials", os.getuid(), 11, 30)):
            request = ctypes.create_string_buffer(b"HIHHOQ01", 8)
            action = ctypes.create_string_buffer(64)
            workspace = ctypes.create_string_buffer(4*1024*1024)
            struct.pack_into("<Q", workspace, 0, 54)
            struct.pack_into("<Q", workspace, 16, os.getuid())
            struct.pack_into("<Q", workspace, 56, 9)
            struct.pack_into("<II", workspace, 1280, os.getpid(), uid)
            struct.pack_into("<Q", workspace, 1296, credential_bytes)
            returned = call(request, 8, action, 64, workspace, len(workspace))
            operation = struct.unpack_from("<Q", action)[0]
            phase = struct.unpack_from("<Q", workspace)[0]
            reason = struct.unpack_from("<Q", workspace, 136)[0]
            assert returned == 16 and operation == expected_action
            assert phase == (55 if expected_action == 17 else 400)
            if expected_action != 17:
                assert reason == 21
            rows.append({"case": name, "result": "passed", "native_return": returned,
                         "next_phase": phase, "action": operation, "reason": reason})
        return {"image_sha256": hashlib.sha256(code).hexdigest(), "scope": "native_policy_injected_observation",
                "live_cross_uid_test": False, "cases": rows}
    finally:
        assert libc.munmap(address, size) == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--case", action="append")
    args = parser.parse_args()
    args.output.mkdir(mode=0o700)
    rows = []
    failed = False
    for name, run, histories in CASES:
        if args.case and name not in args.case:
            continue
        fixture = Fixture(args.output, name, args.binary, histories)
        try:
            run(fixture)
            rows.append({"case": name, "result": "passed"})
        except BaseException:
            failed = True
            rows.append({"case": name, "result": "failed", "traceback": traceback.format_exc()})
            fixture.observations["failure"] = rows[-1]
        finally:
            fixture.close()
        print(json.dumps(rows[-1]), flush=True)
    policy = None
    try:
        policy = peer_policy_controls(args.binary)
    except BaseException:
        failed = True
        policy = {"result": "failed", "scope": "native_policy_injected_observation", "traceback": traceback.format_exc()}
    print(json.dumps({"peer_policy_controls": policy}), flush=True)
    report = {"schema": "hepta.runtime.stream-handoff-native.qualification.v1", "elf_sha256": sha(args.binary),
              "scope": "handoff_receiver_only", "cases": rows, "result": "failed" if failed else "passed",
              "actual_scm_rights": True, "cross_uid_live_test": False,
              "peer_policy_controls": policy,
              "test_sha256": sha(Path(__file__)), "legacy_controls_separate": True}
    record(args.output / "RESULT.json", report)
    raise SystemExit(1 if failed else 0)


if __name__ == "__main__":
    main()
