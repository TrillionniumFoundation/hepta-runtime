#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise native handoff ingress with actual Linux descriptors and the old sender."""

import argparse
import array
from contextlib import ExitStack
import fcntl
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
from threading import Thread
import time


ROOT = Path(__file__).resolve().parents[3]
SESSION = "stream-" + "7" * 64
WRITE = b"stream ingress\x00\xff\n"
ERROR = b"visible stderr\n"
PACKET = 128 * 1024
LAUNCH = """
import fcntl, os, sys
incoming, owner = (fcntl.fcntl(int(fd), fcntl.F_DUPFD_CLOEXEC, 10) for fd in sys.argv[1:3])
os.dup2(incoming, 3)
os.dup2(owner, 4)
os.closerange(5, max(incoming, owner, *map(int, sys.argv[1:3])) + 1)
os.execv(sys.argv[3], sys.argv[3:])
"""


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def digest(data):
    return sha256(data).hexdigest()


def save(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n")


def read_exact(fd, length):
    result = b""
    deadline = time.monotonic() + 5
    while len(result) < length:
        if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
            raise TimeoutError("application pipe did not make progress")
        block = os.read(fd, length - len(result))
        if not block:
            raise EOFError("application pipe ended early")
        result += block
    return result


def close(fd):
    os.close(fd)


def receive(sock, stack):
    raw, control, flags, _ = sock.recvmsg(PACKET, socket.CMSG_SPACE(24), socket.MSG_CMSG_CLOEXEC)
    handles = []
    for level, kind, data in control:
        assert (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS)
        values = array.array("i", data)
        for fd in values:
            stack.callback(close, fd)
            handles.append(fd)
    assert not (flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
    return raw, handles


def start_capsule(binary, request, client_endpoint, owner_endpoint, trace, injection):
    command = [
        "/usr/bin/strace", "-f", "-qq", "-yy", "-s", "128", "-o", str(trace),
        "-e", "trace=getsockopt,recvmsg,sendmsg,write,fcntl,openat,newfstatat,ppoll,exit",
    ]
    if injection:
        command.append("--inject=" + injection)
    command.append(str(binary))
    argv = [sys.executable, "-I", "-S", "-B", "-c", LAUNCH,
            str(client_endpoint.fileno()), str(owner_endpoint.fileno()), *command]
    process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               pass_fds=(client_endpoint.fileno(), owner_endpoint.fileno()))
    process.stdin.write(request)
    process.stdin.close()
    process.stdin = None
    return process, argv


def test(args):
    base = args.output.resolve()
    base.mkdir(mode=0o700)
    binary = args.package.resolve() / "hia-stream-ingress"
    component = json.loads((binary.parent / "PACKAGE.json").read_bytes())
    assert component["elf_sha256"] == digest(binary.read_bytes())
    assert component["handoff_commit"] is False
    sender_path = ROOT / "deploy/stream_handoff.py"
    sender = load("original_transfer", sender_path)
    if args.prepare is not None:
        prepare = load("original_prepare_control", ROOT / "tests/hia_native/stream_prepare/qualify_publication.py")
        broker = load("original_lifecycle_primitives", ROOT / "src/mcp/runtime/stream_broker.py")
        prepare_binary = args.prepare.resolve()
        prepare_manifest = json.loads((prepare_binary.parent / "PACKAGE.json").read_bytes())
        assert prepare_manifest["elf_sha256"] == digest(prepare_binary.read_bytes())
        assert prepare_manifest["prepare_compiler"] == component["ingress_compiler"]
    rows = []

    def run(label, expected=(0, 0), *, role_count=3, change=None, fault=None,
            original=False, wait=False, prepared=False, lose_reply=False):
        directory = base / label
        directory.mkdir(mode=0o700)
        endpoint_path = directory / "h"
        assert len(os.fsencode(endpoint_path)) < 108, endpoint_path
        trace = directory / "syscalls"
        start = time.monotonic()
        session = SESSION
        publication = None
        app_cmd = ["/bin/sh", "-c", 'printf "visible stderr\\n" >&2; exec /bin/cat']
        with ExitStack() as guard:
            app = guard.enter_context(subprocess.Popen(
                app_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
            handles = {"stdin_writer": app.stdin.fileno(), "stdout_reader": app.stdout.fileno(),
                       "stderr_reader": app.stderr.fileno()}
            if role_count == 2:
                del handles["stderr_reader"]
            for name, contents in (("stdout_history", "old résumé\n".encode()), ("stderr_history", b"old stderr\n")):
                if role_count == 5:
                    path = directory / name
                    path.write_bytes(contents)
                    handles[name] = guard.enter_context(path.open("rb")).fileno()

            if prepared:
                campaign = prepare.Campaign(prepare_binary, directory)
                state = campaign.group("p")
                key = b"round41 native published request"
                stable = prepare.original_intent(key, [app.pid])
                session = stable["session_id"]
                reservation = campaign.start(state, "l", key, [app.pid], operation=b"HIHSPL01")
                campaign.finish(reservation, (0, 0, 3), intent=stable)
                original_record = prepare.request_path(state, stable)
                trusted_raw = original_record.read_bytes()
                request = json.loads(trusted_raw)
                publication = {"request_sha256": digest(trusted_raw),
                               "reservation": campaign.rows[-1], "session_id": session}
                assert request["native_launch_intent"]["unit"] == (
                    "hepta-stream-" + digest(session.encode())[:20] + ".service")
            else:
                request = {"session_id": session, "schema": "native-stream-handoff-v1",
                           "application_identities": [sender.identity(app.pid)], "created_unix_ms": 1}
            manifest = {
                "handoff_id": session, "sender_io_quiesced": True,
                "sender_identity": sender.identity(os.getpid()),
                "application_identities": request["application_identities"],
                "descriptors": [{"role": role, "identity": (sender.history_description(fd)
                                 if role.endswith("_history") else sender.pipe_description(fd))}
                                for role, fd in handles.items()],
                "history_finalized": True,
            }
            descriptor_fds = list(handles.values())
            receiver, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            guard.enter_context(receiver)
            guard.enter_context(peer)
            receiver.settimeout(8)
            acceptor = guard.enter_context(sender.listener(endpoint_path))
            acceptor.settimeout(5)
            trusted_owner_pid = os.getpid()
            actual_sender = {}
            if original:
                def legacy_send():
                    try:
                        actual_sender["result"] = sender.transfer(
                            endpoint_path, session, handles, [app.pid], acknowledge_quiesced_io=True)
                    except Exception as error:
                        actual_sender["error"] = repr(error)
                thread = Thread(target=legacy_send, daemon=True)
                thread.start()
            else:
                client = guard.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET))
                client.settimeout(5)
                client.connect(str(endpoint_path))
            source = guard.enter_context(acceptor.accept()[0])

            if change == "session":
                manifest["handoff_id"] = "stream-" + "6" * 64
            elif change == "consent":
                manifest["sender_io_quiesced"] = False
            elif change == "application":
                manifest["application_identities"] = [sender.identity(os.getpid())]
            elif change == "peer":
                manifest["sender_identity"] = sender.identity(app.pid)
            elif change == "peer_ticks":
                manifest["sender_identity"]["start_ticks"] += 1
            elif change == "leader_ticks":
                request["application_identities"][0]["start_ticks"] += 1
            elif change == "duplicate_role":
                manifest["descriptors"][1]["role"] = "stdin_writer"
            elif change == "wrong_role":
                manifest["descriptors"][0]["role"] = "foo"
            elif change == "wrong_pipe":
                other_r, other_w = os.pipe()
                guard.callback(close, other_r)
                guard.callback(close, other_w)
                descriptor_fds[1] = other_r
                manifest["descriptors"][1]["identity"] = sender.pipe_description(other_r)
            elif change == "wrong_direction":
                other_r, other_w = os.pipe()
                guard.callback(close, other_r)
                guard.callback(close, other_w)
                descriptor_fds[0] = other_r
                manifest["descriptors"][0]["identity"] = sender.pipe_description(other_r)
            elif change == "bad_inode":
                manifest["descriptors"][1]["identity"]["inode"] += 1
            elif change == "unfinalized":
                manifest["history_finalized"] = False
            elif change == "history_size":
                manifest["descriptors"][-1]["identity"]["size"] += 1
            elif change == "wrong_owner":
                trusted_owner_pid = app.pid
            elif change == "six_fds":
                descriptor_fds += descriptor_fds[:6-len(descriptor_fds)]
            elif change == "truncated_fds":
                descriptor_fds += descriptor_fds * 3
            elif change == "no_fds":
                descriptor_fds.clear()
            elif change == "one_fd":
                descriptor_fds = descriptor_fds[:1]

            request_body = trusted_raw if prepared else json.dumps(request, sort_keys=True).encode()
            if change == "max_request":
                request_body += b" " * (256 * 1024 - len(request_body))
            frame = struct.pack("<8sQQ", b"HIHSIQ01", len(request_body), trusted_owner_pid) + request_body
            (directory / "trusted-request.bin").write_bytes(frame)
            child, argv = start_capsule(binary, frame, source, peer, trace, fault)
            guard.enter_context(child)
            source.close()
            peer.close()
            if not original and not wait and change != "wrong_owner":
                raw = json.dumps(manifest).encode()
                if change in ("oversize", "max_packet"):
                    cap = PACKET + int(change == "oversize")
                    raw += b" " * (cap - len(raw))
                elif change == "bad_json":
                    raw = b"{not json"
                rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", descriptor_fds))]
                assert client.sendmsg([raw], rights) == len(raw)
                (directory / "submitted.packet").write_bytes(raw)

            forwarded = guard.enter_context(ExitStack())
            wire, fds = receive(receiver, forwarded)
            reply, error = child.communicate(timeout=8)
            (directory / "actual-receipt.bin").write_bytes(reply)
            (directory / "stderr").write_bytes(error)
            elapsed = time.monotonic() - start
            assert not error, (label, error)
            if lose_reply:
                assert not reply and child.returncode == 74
                status, reason = 74, 0
            else:
                assert len(reply) == 24, (label, child.returncode, reply)
                magic, status, reason = struct.unpack("<8sQQ", reply)
                assert magic == b"HIHSIR01" and (status, reason) == expected and child.returncode == status, (
                    label, child.returncode, status, reason, wire)
            if expected[0] == 0:
                assert len(fds) == role_count + 1, (label, fds)
                assert json.loads(wire) == manifest, label
                if not original:
                    assert wire == (directory / "submitted.packet").read_bytes()
                (directory / "forwarded.packet").write_bytes(wire)
                for role, received in zip(handles, fds[1:], strict=True):
                    assert os.get_inheritable(received) is False
                    assert os.path.samestat(os.fstat(received), os.fstat(handles[role]))
                    assert fcntl.fcntl(received, fcntl.F_GETFL) == fcntl.fcntl(handles[role], fcntl.F_GETFL)
                    if role.endswith("_history"):
                        desc = sender.history_description(received)
                        assert desc == next(row["identity"] for row in manifest["descriptors"]
                                            if row["role"] == role)
                if original:
                    assert thread.is_alive() and actual_sender == {}
                    if not lose_reply:
                        ack = {"accepted": True, "handoff_id": session, "fixture_owner_only": True}
                        if prepared:
                            # Use the independent original validation, archive and durable
                            # receipt primitives in the fixture owner, not in ingress.
                            assert not (original_record.parent / "handoff_receipt.json").exists()
                            pipe_roles = manifest["descriptors"][:3]
                            broker.validate_app_stdio(request["application_identities"][0], pipe_roles)
                            seeds = {}
                            for row, received_fd in zip(manifest["descriptors"][3:], fds[4:], strict=True):
                                name = row["role"].split("_", 1)[0]
                                seeds[name] = broker.seed_archive(original_record.parent, name,
                                                                  received_fd, row["identity"])
                            receipt = {"session_id": session, "sender_identity": manifest["sender_identity"],
                                       "application_identities": request["application_identities"],
                                       "descriptors": manifest["descriptors"], "history_seed": seeds,
                                       "same_pipe_objects": True, "history_finalized": True,
                                       "accepted_unix_ms": time.time_ns() // 1000000}
                            record = original_record.parent / "handoff_receipt.json"
                            broker.atomic(record, receipt, True)
                            ack = {"accepted": True, "handoff_id": session,
                                   "receipt_sha256": digest(record.read_bytes())}
                            publication["private_fixture_owner_ack"] = ack
                            assert original_record.read_bytes() == trusted_raw
                        with socket.socket(fileno=os.dup(fds[0])) as original_connection:
                            original_connection.sendall(json.dumps(ack).encode())
                            thread.join(5)
                        assert actual_sender == {"result": ack}, actual_sender
                assert os.write(fds[1], WRITE) == len(WRITE)
                assert read_exact(fds[2], len(WRITE)) == WRITE
                if role_count >= 3:
                    assert read_exact(fds[3], len(ERROR)) == ERROR
            else:
                assert wire == b"" and not fds
            if wait:
                assert 4.9 <= elapsed < 6.5, elapsed
            forwarded.close()
            if lose_reply:
                thread.join(5)
                assert not thread.is_alive() and "AmbiguousTransferError" in actual_sender["error"], actual_sender
            app.stdin.close()
            assert app.wait(timeout=5) == 0
            raw_trace = trace.read_bytes()
            assert b"MSG_CMSG_CLOEXEC" in raw_trace if change != "wrong_owner" and not wait else b"recvmsg(" not in raw_trace
            sends = [line for line in raw_trace.splitlines() if b"sendmsg(" in line]
            assert len(sends) == int(expected[0] == 0 or reason == 8)
            if fault:
                assert b"INJECTED" in raw_trace
            save(directory / "process.json", {"pid": child.pid, "argv": argv, "exit": child.returncode,
                                               "app_pid": app.pid, "app_argv": app_cmd,
                                               "app_returncode": app.returncode})
            rows.append({"case": label, "private_result": [status, reason],
                         "forwards": len(sends), "forwarded_fds": len(fds),
                         "wire_sha256": digest(wire), "trace_sha256": digest(raw_trace),
                         "seconds": elapsed, "capsule_pid": child.pid, "application_pid": app.pid,
                         "private_fixture_publication": publication, "sender_result": actual_sender})
            save(base / "PROGRESS.json", rows)

    run("old-two", role_count=2, original=True)
    run("old-five", role_count=5, original=True)
    run("raw-eintr", fault="recvmsg:error=EINTR:when=1")
    run("raw-limit", change="max_packet")
    run("req-limit", change="max_request")
    for idx, (change, reason) in enumerate((
        ("one_fd", 3), ("no_fds", 3), ("six_fds", 3), ("truncated_fds", 3), ("oversize", 3),
        ("session", 4), ("consent", 4), ("application", 4), ("bad_json", 4), ("peer", 5),
        ("peer_ticks", 5), ("leader_ticks", 7), ("duplicate_role", 6), ("wrong_role", 6),
        ("wrong_pipe", 7), ("wrong_direction", 6), ("bad_inode", 6),
        ("unfinalized", 6), ("history_size", 6), ("wrong_owner", 1),
    )):
        run(f"n{idx:02d}", (2, reason), change=change,
            role_count=5 if change in ("unfinalized", "history_size") else 3)
    run("no-replay", (2, 8), fault="sendmsg:error=EIO:when=1")
    run("deadline", (2, 2), wait=True)
    run("lost-result", original=True, lose_reply=True, fault="write:error=EIO:when=1")
    if args.prepare is not None:
        run("reserved", role_count=5, original=True, prepared=True)
    save(base / "RESULT.json", {
        "scope": "private native ingress only; no durable acceptance or production owner",
        "elf_sha256": component["elf_sha256"], "original_sender_sha256": digest(sender_path.read_bytes()),
        "application_stdout_sha256": digest(WRITE), "application_stderr_sha256": digest(ERROR),
        "provider_calls": 0, "cases": rows,
    })


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--prepare", type=Path)
    test(parser.parse_args())
