#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the private native observation/effect chain with separate processes.

The fixture owns its local scratch state and does not run an installed
transport, real service scheduler, or production cancellation path.
"""

import argparse
import ctypes
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

from qualify_append import INVALID, WAIT, Pump, append_frame, load_images
from qualify_binding import pack, sha, word
from qualify_completion import frame, reply
from qualify_lifecycle import Lifecycle
from qualify_schedule import Schedule
from qualify_terminal import Native, encode


OBSERVER_PIN = "8b9ac5cad1252078f30101a3cab422779814d3a6e407bacdff609d6307212cef"
SENDER = r"""
import socket, sys
with socket.socket(fileno=int(sys.argv[1])) as peer:
    wire = sys.stdin.buffer.read()
    if wire:
        assert peer.send(wire) == len(wire)
        assert peer.recv(1) == b"\x01"
"""


def identity():
    pid = os.getpid()
    ticks = int(Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()[19])
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    return {"kind":"proc_start_ticks", "value":boot + ":" + str(ticks)}


def physical_observation(args, schedule, terminal, lifecycle):
    request_job = "private-owned-observation"
    unit = "hepta-runtime-job-" + request_job
    nonce, digest = "a"*32, "b"*64
    remote = args.output / "remote" / "jobs" / request_job
    remote.mkdir(parents=True)
    request = {"job_dir":str(remote), "job_id":request_job, "unit":unit,
               "request_digest":digest, "launch_nonce":nonce, "terminal_publication_protocol":1}
    (remote / "request.json").write_text(encode(request))
    (remote / "launch.json").write_text(encode({"backend":"detached"}))
    (remote / "started.json").write_text(encode({"job_id":request_job, "launch_nonce":nonce,
        "supervisor_uid":os.geteuid(), "supervisor_pid":os.getpid(), "supervisor_identity":identity()}))
    terminal_raw = encode({"job_id":request_job, "launch_nonce":nonce, "terminal_publication_protocol":1,
                           "exit_code":0, "output_complete":True, "output_durable":True}).encode()

    # Observe separate actual ELF processes before and after both publications.
    row = {"case":"physical-owned", "route":3, "flags":3, "job":request_job}
    action, wait, flags, plan = schedule.schedule(0, row, 48, 2)
    assert (action, wait, flags) == (0, 0, 127)
    deadline, facts, preflight = (word(plan, i) for i in (0, 8, 16))
    assert (deadline, facts, preflight) == (10, 63, 28)
    action, stage, _, child = schedule.schedule(1, row, flags, 2)
    assert (action, stage) == (1, 0)
    events = []
    worker = schedule.child(row, events, child, 0)
    action, window, _, _ = schedule.schedule(2, row, flags, 2, extra=worker)
    assert (action, window) == (2, 2)
    start = time.monotonic_ns()
    fields = tuple(request[k].encode() for k in ("job_dir", "job_id", "unit", "request_digest"))
    native_wire = b"HIAJOBQ1" + pack(1, 0, 0, 16384, *map(len, fields), facts) + b"".join(fields)
    assert sha(args.observer.read_bytes()) == OBSERVER_PIN
    snapshots = []
    result = b""
    for i, expected in enumerate(("running", "finalizing", "succeeded")):
        action, admitted, _, _ = schedule.schedule(5, row, flags)
        assert (action, admitted) == (6, facts)
        observed = subprocess.run([args.observer], input=native_wire, capture_output=True,
                                  timeout=deadline, env={"PATH":""})
        assert observed.returncode == 0 and not observed.stderr, observed.stderr
        (args.output / f"snapshot-{i}.native.stdout").write_bytes(observed.stdout)
        canonical = terminal.canonical(observed.stdout)
        projected, terminal_calls, _ = terminal.project(row, canonical)
        lifecycle_value, lifecycle_calls, _ = lifecycle.project({**row,"flags":1}, projected["value"].encode())
        result = lifecycle_value["value"].encode()
        assert json.loads(result)["state"] == expected
        elapsed = time.monotonic_ns() - start
        action, stage, _, child = schedule.schedule(3, row, flags, window, elapsed, result)
        assert (action, stage) == (1, 2)
        worker = schedule.child(row, events, child, stage)
        action, argument, _, payload = schedule.schedule(4, row, flags, window, elapsed, result, worker)
        snapshots.append({"state":expected,"elapsed_ns":elapsed,"raw_sha256":sha(observed.stdout),
                          "terminal_calls":terminal_calls,"lifecycle_calls":lifecycle_calls,
                          "poll_action":action})
        if i == 2:
            assert (action, argument, payload) == (3, 0, result)
        else:
            assert (action, argument, payload) == (4, 100, b"")
            if i == 0:
                (remote / "exit.json").write_bytes(terminal_raw)
            else:
                (remote / "exit.witness.json").write_text(encode({
                    "job_id":request_job,"launch_nonce":nonce, "terminal_publication_protocol":1,
                    "exit_sha256":sha(terminal_raw)}))
            time.sleep(argument / 1000)
    return request_job, result, {"snapshots":snapshots, "original_native_job_sha256":OBSERVER_PIN,
                                "control_sha256":sha(native_wire), "worker_requests":events}


def completion_payload(completion, wire):
    code, raw = completion.call("completion", wire)
    assert code == len(raw) >= 32
    return reply(raw)


def audit_transfer(args, completion, images, job, value, *, wait_after_accept, sync_failure):
    label = f"cancel-after-pump-wait-{wait_after_accept}" + ("-eio" if sync_failure else "")
    root = args.output / label
    peer_fd, owner_fd = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    pid = None
    waits = 0
    stamp = 1796390045123 + wait_after_accept
    line = completion_payload(completion, frame(1, "local", job, 2, stamp))
    success = False
    wire = append_frame(root, line)
    try:
        owner_fd.settimeout(5)
        with subprocess.Popen([sys.executable, "-I", "-B", "-c", SENDER, str(peer_fd.fileno())],
                              pass_fds=(peer_fd.fileno(),), stdin=subprocess.PIPE) as sender:
            pid = sender.pid
            peer_fd.close()
            try:
                sender.stdin.write(wire)
                sender.stdin.close()
                accepted = owner_fd.recv(65536)
                assert accepted == wire
                owner_input = ctypes.create_string_buffer(accepted)
                with Pump(args.audit_library, images) as pump:
                    code = pump.invoke(pump.owner, owner_input, len(accepted))
                    token = 0
                    while code == WAIT:
                        next_token = pump.pending_token(pump.owner)
                        assert next_token > token and waits < 8
                        token = next_token
                        waits += 1
                        if waits == wait_after_accept:
                            sender.terminate()
                            assert sender.wait(timeout=5) == -signal.SIGTERM
                            assert owner_fd.recv(1) == b""
                            assert pump.pending_token(pump.owner) == token
                        assert pump.resume(pump.owner, token + 1, 2) == INVALID
                        assert pump.pending_token(pump.owner) == token
                        code = pump.resume(pump.owner, token, 2)
                    assert waits >= wait_after_accept and sender.returncode == -signal.SIGTERM
                    assert owner_input.raw == accepted + b"\0"
                    assert 32 <= code < 0xffff0000
                    observed = ctypes.string_at(pump.output(pump.owner), code)
                    assert observed[:8] == b"HRCFGM01" and word(observed, 16) == 0
                    assert word(observed, 24) == code-32
                    success = word(observed, 8) == 0 and code == 32
                    assert pump.release(pump.owner) == 0
            finally:
                if sender.poll() is None:
                    sender.kill()
                    sender.wait(timeout=5)
    finally:
        peer_fd.close()
        owner_fd.close()
    assert success is not sync_failure
    path = root / "audit" / "events.jsonl"
    assert path.read_bytes() == line  # Even EIO after write does not permit replay.
    projected = completion_payload(completion, frame(2, "local", job, success, len(value), value))
    check = json.loads(projected)
    assert check.pop("audit_recorded") is success
    if sync_failure:
        assert check.pop("audit_warning") == (
            "Existing job observation retained; audit unavailable. No new job was launched.")
    assert check == json.loads(value)
    # A new fixture owner reads the original inode contents on a different
    # request. It never resubmits the prior event, including after EIO.
    later = completion_payload(completion, frame(1, "local", job, 2, stamp+1))
    with Pump(args.audit_library, images) as restarted:
        assert restarted.drive(append_frame(root, later))[0] is True
    assert path.read_bytes() == line + later
    return {"case":label,"cancelled_sender_pid":pid,"sender_signal":signal.SIGTERM,
            "continuation_waits":waits,"audit_recorded":success,"first_event_sha256":sha(line),
            "separate_restart_event_sha256":sha(later),"retained_value_sha256":sha(projected)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("schedule", "terminal", "lifecycle", "completion", "append", "carrier",
                 "observer", "audit-library", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--sync-failure", action="store_true")
    args = parser.parse_args()
    args.output = args.output.absolute()
    args.output.mkdir()
    schedule = Schedule(SimpleNamespace(native=args.schedule, carrier=args.carrier))
    terminal = Native(SimpleNamespace(native=args.terminal, carrier=args.carrier))
    lifecycle = Lifecycle(SimpleNamespace(native=args.lifecycle, carrier=args.carrier))
    completion = Native(SimpleNamespace(native=args.completion, carrier=args.carrier))
    images = load_images(args.append, completion.carrier)
    try:
        before = set(os.listdir("/proc/self/fd"))
        job, value, physical = physical_observation(args, schedule, terminal, lifecycle)
        stages = (1,) if args.sync_failure else (1, 2)
        cases = [audit_transfer(args, completion, images, job, value,
                                wait_after_accept=stage, sync_failure=args.sync_failure) for stage in stages]
        assert set(os.listdir("/proc/self/fd")) == before
    finally:
        for module in (schedule, terminal, lifecycle, completion):
            module.close()
        for image in images.values():
            image.close()
    report = {"status":"PASS", "physical_status":physical, "cases":cases,
              "public_route_qualified":False, "production_restart_qualified":False,
              "fixture_requester_cancellation":True}
    (args.output / "RESULT.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"PASS: 3 actual observer snapshots, {len(cases)} fixture-owned cancelled audit transfers")


if __name__ == "__main__":
    main()
