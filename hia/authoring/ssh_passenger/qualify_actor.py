#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe real isolated children through the original native asynchronous API.

The Python process and C capsule are fixtures. They never implement child
cleanup or fabricate an actor effect receipt. Captured native policy journals
contain every input/work/output byte; syscall traces use the declared filter.
"""
import argparse
import ctypes
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shlex
import signal
import struct
import subprocess
import time

Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
U = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]
PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
TRACE = "execve,clone,fork,vfork,setpgid,getpgrp,kill,wait4,waitid,close,exit,exit_group"


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def command(program, argv, flags=7):
    values = [b"PATH=/usr/bin:/bin", b"LANG=C", b"LC_ALL=C"]
    program = os.fsencode(program)
    args = [os.fsencode(value) for value in argv]
    payload = program + b"\0" + b"".join(Q(len(value)) + value + b"\0" for value in args + values)
    return b"HSDCMD01" + Q(len(program), len(args), len(values), flags, 64 + len(payload), 0, 0) + payload


def identity(pid):
    raw = (Path("/proc") / str(pid) / "stat").read_text()
    fields = raw[raw.rfind(")") + 2:].split()
    return dict(pid=pid, state=fields[0], parent=int(fields[1]), group=int(fields[2]), start_ticks=int(fields[19]))


def wait_for(predicate, seconds=10):
    deadline = time.monotonic() + seconds
    while True:
        value = predicate()
        if value:
            return value
        assert time.monotonic() < deadline, "original observation deadline exceeded"
        time.sleep(.003)


def trace_lines(path):
    pending, records = {}, []
    for line in path.read_text().splitlines():
        found = re.fullmatch(r"(\d+)\s+(.*)", line)
        assert found, line
        pid, body = int(found[1]), found[2]
        resumed = re.match(r"<\.\.\. \w+ resumed>(.*)", body)
        if resumed:
            assert pid in pending, line
            body = pending.pop(pid) + resumed[1].lstrip()
        if "<unfinished ...>" in body:
            assert pid not in pending
            pending[pid] = body.split("<unfinished ...>")[0].rstrip()
            continue
        records.append((pid, re.sub(r"\)\s+= ", ") = ", body)))
    for pid, prefix in pending.items():
        assert any(p == pid and "killed by SIGKILL" in body for p, body in records), (pid, prefix)
    return records


def validate_trace(rows, original, killed):
    pid = original["pid"]
    child = [body for who, body in rows if who == pid]
    assert "setpgid(0, 0) = 0" in child and "getpgrp() = " + str(pid) in child
    group_at = child.index("setpgid(0, 0) = 0")
    exec_at = next(i for i, body in enumerate(child) if body.startswith("execve("))
    assert group_at < exec_at
    signals = [i for i, (_, body) in enumerate(rows) if body.startswith(f"kill(-{pid}, SIGKILL)")]
    assert len(signals) == int(killed), (pid, signals, killed)
    waits = [i for i, (_, body) in enumerate(rows) if body.startswith(f"wait4({pid},") and re.search(r"= " + str(pid) + r"$", body)]
    assert len(waits) == 1, (pid, waits)
    if killed:
        assert signals[0] < waits[0] and rows[signals[0]][1].endswith("= 0")
        assert not any(body.startswith(f"kill({pid},") for _, body in rows)
    return dict(original_pid=pid, original_group=pid, group_before_exec=True,
        negative_original_group_signals=len(signals), original_wait_confirmed=1,
        group_signal_precedes_confirmed_original_wait=bool(killed))


class Capsule:
    def __init__(self, executable, folder, observer=True):
        self.folder = folder
        folder.mkdir()
        self.frames = (folder / "api-frames.bin").open("xb")
        self.stderr = (folder / "capsule.stderr").open("xb")
        self.journal = folder / "native-calls.bin"
        self.trace = folder / "native.trace"
        self.process = subprocess.Popen(["/usr/bin/strace", "-f", "-qq", "-s", "256", "-e", "trace=" + TRACE,
            "-o", str(self.trace), str(executable), str(self.journal), "on" if observer else "off"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.stderr, bufsize=0)
        self.live = set()
        self.last = None
        self.calls = 0
        self.started = time.monotonic()
        self.observer = observer

    def read(self, length):
        output, deadline = bytearray(), time.monotonic() + 15
        while len(output) < length:
            left = deadline - time.monotonic()
            assert left > 0 and self.process.poll() is None, "original API capsule did not reply"
            assert select.select([self.process.stdout], [], [], left)[0], "original API reply deadline"
            chunk = os.read(self.process.stdout.fileno(), min(length - len(output), 65536))
            assert chunk, "original API capsule EOF"
            output.extend(chunk)
        return bytes(output)

    def call(self, op, slot=0, *, frame=b"", input=b"", deadline=0, entry=1):
        request = b"HSPFQ001" + Q(op, slot, deadline & ((1 << 64) - 1), deadline >> 64, entry, len(frame), len(input)) + frame + input
        self.frames.write(Q(0, len(request)) + request)
        submitted = Q(len(request)) + request
        written = 0
        while written < len(submitted):
            count = self.process.stdin.write(submitted[written:])
            assert count and count > 0
            written += count
        response = self.read(U(self.read(8)))
        self.frames.write(Q(1, len(response)) + response)
        assert response[:8] == b"HSPFR001" and U(response, 8) == len(response)
        assert U(response, 16) == op and U(response, 24) == slot
        words = list(struct.unpack_from("<64Q", response))
        assert words[4] in (0, 1), (op, slot, words[4])
        if op == 1:
            self.live.add(slot)
        if op == 4:
            self.live.remove(slot)
        self.calls += 1
        self.last = words
        return dict(words=words, stdout=response[512:512 + words[15]], stderr=response[512 + words[15]:])

    def submit(self, slot, program, args, data=b"", duration=10_000_000_000, entry=1, flags=7):
        deadline = time.monotonic_ns() + duration
        self.call(1, slot, frame=command(program, args, flags), input=data, deadline=deadline, entry=entry)
        return deadline

    def done(self, slot, caller=True):
        def step():
            result = self.call(2 if caller else 5, slot)
            return result if result["words"][4] == 0 else None
        return wait_for(step)

    def finish(self):
        for slot in list(self.live):
            self.call(4, slot)
        final = wait_for(lambda: (value if (value := self.call(7))["words"][4] == 0 else None))
        again = self.call(7)
        assert again["words"][4] == 0 and final["words"][47] == final["words"][48] + 1 == 1
        assert final["words"][36] == 0
        assert final["words"][32] == final["words"][33]
        self.call(9)
        self.process.stdin.close()
        assert self.process.wait(timeout=5) == 0
        self.frames.close(); self.stderr.close()
        assert (self.folder / "capsule.stderr").stat().st_size == 0
        files = {}
        for path in (self.journal, self.folder / "api-frames.bin", self.trace):
            raw = path.read_bytes()
            compressed = path.with_name(path.name + ".gz")
            compressed.write_bytes(gzip.compress(raw, compresslevel=9, mtime=0))
            assert gzip.decompress(compressed.read_bytes()) == raw
            files[path.name] = dict(raw=PIN(path), gzip=PIN(compressed))
        assert self.observer == (self.journal.stat().st_size != 0)
        assert time.monotonic() - self.started < 60, "original per-application budget exceeded"
        return dict(files=files, api_calls=self.calls, elapsed_seconds=time.monotonic() - self.started,
            original_join_persisted=True, original_owner_clear_tid=final["words"][48],
            final_context_error=final["words"][36], final_allocated=final["words"][32],
            final_freed=final["words"][33], original_children_spawned=final["words"][34],
            original_children_reaped=final["words"][35], observer_enabled=self.observer)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, build, out = args.runtime.resolve(strict=True), args.build.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    receipt = json.loads((build / "BUILD.json").read_bytes())
    assert all(PIN(root / name) == identity for name, identity in receipt["inputs"].items())
    executable = build / "passenger-fixture"
    assert PIN(executable) == receipt["fixture"]
    libc = ctypes.CDLL(None, use_errno=True)
    assert libc.prctl(36, 1, 0, 0, 0) == 0, "private fixture subreaper"
    report = dict(schema="hepta.runtime.ssh-passenger-actor.actual.v1", status="RUNNING",
        build=PIN(build / "BUILD.json"), qualifier=PIN(Path(__file__)), executable=PIN(executable),
        library=receipt["elf"], cases=[], syscall_filter=TRACE,
        fixture_process_is_subreaper=True, production_process_settings_unchanged=True,
        complete_master_passenger_composition=False, public_async_integrated=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    active = None

    def record(name, capsule, **details):
        terminal = capsule.finish()
        event = dict(name=name, status="PASS", native_close=terminal, **details)
        report["cases"].append(event)
        save(out / "report.json", report)
        print(json.dumps(dict(case=name, status="PASS", applications=len(report["cases"])), sort_keys=True), flush=True)
        return event

    def live_request(capsule, slot, duration=10_000_000_000):
        path = capsule.folder / ("ready-" + str(slot))
        command_text = ("trap '' TERM; /bin/sleep 30 & child=$!; printf '%s %s\\n' \"$$\" \"$child\" > "
                        + shlex.quote(str(path)) + "; wait")
        deadline = capsule.submit(slot, "/bin/sh", ["sh", "-c", command_text], duration=duration)
        wait_for(lambda: path.exists() and len(path.read_text().split()) == 2)
        pid, descendant = map(int, path.read_text().split())
        original, child = identity(pid), identity(descendant)
        assert original["group"] == child["group"] == pid and child["parent"] == pid
        snapshot = capsule.call(8, slot)["words"]
        assert snapshot[20] == snapshot[21] == pid and snapshot[24] == 1
        assert snapshot[26] == 1 and snapshot[27] == 0 and snapshot[29] != snapshot[30]
        return dict(slot=slot, deadline=deadline, original=original, descendant=child, before=snapshot)

    def reap_descendant(request):
        pid = request["descendant"]["pid"]
        until = time.monotonic() + 5
        while True:
            got, status = os.waitpid(pid, os.WNOHANG)
            if got:
                assert got == pid and os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
                return dict(pid=pid, status=status, fixture_reaped_original_descendant=True)
            assert time.monotonic() < until
            time.sleep(.003)

    try:
        save(out / "report.json", report)
        name = "concurrent-binary-pipes-and-original-guard"
        active = Capsule(executable, out / name)
        data = (bytes(range(256)) + b"\0\xffHIA\n") * 1024
        deadline = active.submit(0, "/bin/sh", ["sh", "-c", "cat; printf 'diagnostic\\n' >&2; exit 7"], data)
        result = active.done(0); raw = active.done(0, False)
        assert result["stdout"] == data and result["stderr"] == b"diagnostic\n"
        assert result["words"][10] == 0 and result["words"][13] == 7 << 8
        assert raw["words"][27] == raw["words"][38] == 1 and raw["words"][24] == raw["words"][46] == 0
        pid = raw["words"][20]
        event = record(name, active, request_deadline=deadline, original_pid=pid, final=raw["words"])
        event["kernel"] = validate_trace(trace_lines(active.trace), dict(pid=pid), False)

        for name, trigger, observer in (("active-cancel-original-group", "cancel", True),
                                        ("caller-drop-independent-owner", "drop", True),
                                        ("observer-off-original-group", "cancel", False)):
            active = Capsule(executable, out / name, observer)
            request = live_request(active, 0)
            active.call(3 if trigger == "cancel" else 4)
            if trigger == "cancel":
                caller = active.done(0)
                raw = active.done(0, False)
                assert caller["words"][10] == 1 and not caller["stdout"] and not caller["stderr"]
                assert raw["words"][27] == raw["words"][38] == raw["words"][43] == 1
                assert raw["words"][24] == raw["words"][46] == 0
                request["terminal"] = raw["words"]
            else:
                value = wait_for(lambda: (x if (x := active.call(8))["words"][34] == x["words"][35] == x["words"][27] == 1 else None))
                request["terminal"] = value["words"]
            request["descendant_reap"] = reap_descendant(request)
            event = record(name, active, requests=[request])
            event["kernel"] = validate_trace(trace_lines(active.trace), request["original"], True)

        name = "original-caller-deadline-through-independent-cleanup"
        active = Capsule(executable, out / name)
        path = active.folder / "ready"
        text = "printf '%s\\n' \"$$\" > " + shlex.quote(str(path)) + "; exec /bin/sleep 30"
        deadline = active.submit(0, "/bin/sh", ["sh", "-c", text], duration=350_000_000)
        wait_for(path.exists); pid = int(path.read_text())
        before = identity(pid)
        result = active.done(0); raw = active.done(0, False)
        assert result["words"][10] == 1 and result["words"][11] in (703, 403)
        assert not result["stdout"] and not result["stderr"]
        assert raw["words"][38] == raw["words"][43] == raw["words"][27] == 1
        event = record(name, active, original_deadline=deadline, original=before, caller=result["words"], terminal=raw["words"])
        event["kernel"] = validate_trace(trace_lines(active.trace), before, True)

        name = "37-simultaneous-original-groups-freeze-and-unique-join"
        active = Capsule(executable, out / name)
        requests = [live_request(active, slot, 30_000_000_000) for slot in range(37)]
        for request in requests:
            current = identity(request["original"]["pid"])
            assert current["start_ticks"] == request["original"]["start_ticks"] and current["state"] != "Z"
        assert len({request["original"]["group"] for request in requests}) == 37
        active.call(6)
        active.submit(37, "/bin/sleep", ["sleep", "30"])
        refused = active.done(37)
        assert refused["words"][10] == 1 and refused["words"][20] == refused["words"][26] == 0
        assert refused["words"][28] == 1
        for request in requests:
            raw = active.done(request["slot"], False)
            assert raw["words"][38] == raw["words"][43] == raw["words"][27] == 1
            request["terminal"] = raw["words"]
            request["descendant_reap"] = reap_descendant(request)
        event = record(name, active, simultaneous_original_groups=37, requests=requests, refused_after_freeze=refused["words"])
        rows = trace_lines(active.trace)
        event["kernel"] = [validate_trace(rows, request["original"], True) for request in requests]
        assert event["native_close"]["original_children_spawned"] == event["native_close"]["original_children_reaped"] == 37

        for name, program, argv, entry, expected_errno in (
            ("one-shot-entry-refusal-before-fork", "/bin/sleep", ["sleep", "30"], 3, 13),
            ("actual-exec-enoent-after-group-confirmation", str(out / "absent-executable"), ["absent"], 1, 2)):
            active = Capsule(executable, out / name)
            active.submit(0, program, argv, entry=entry)
            result = active.done(0)
            assert result["words"][10] == 1 and result["words"][12] == expected_errno
            assert result["words"][26] == 1 and result["words"][27] == int(entry == 1)
            event = record(name, active, terminal=result["words"])
            assert event["native_close"]["original_children_spawned"] == 0
            rows = trace_lines(active.trace)
            forks = [(pid, body) for pid, body in rows if body.startswith("fork()")]
            assert len(forks) == int(entry == 1)
            if forks:
                pid = int(forks[0][1].split(" = ")[-1])
                event["kernel"] = validate_trace(rows, dict(pid=pid), False)

        name = "bounded-output-overflow-reaps-original-group"
        active = Capsule(executable, out / name)
        active.submit(0, "/bin/sh", ["sh", "-c", "/usr/bin/head -c 8388609 /dev/zero; exec /bin/sleep 30"], duration=15_000_000_000)
        result = active.done(0); raw = active.done(0, False)
        assert result["words"][10] == 1 and not result["stdout"] and not result["stderr"]
        assert raw["words"][38] == raw["words"][43] == raw["words"][27] == 1
        event = record(name, active, caller=result["words"], terminal=raw["words"], original_output_limit=8388608)
        event["kernel"] = validate_trace(trace_lines(active.trace), dict(pid=raw["words"][20]), True)
        report["status"] = "NATIVE_PASSENGER_ACTOR_PASS"
        report["applications"] = len(report["cases"])
        report["actual_original_children"] = sum(case["native_close"]["original_children_spawned"] for case in report["cases"])
        save(out / "report.json", report)
        print(json.dumps({key: report[key] for key in ("status", "applications", "actual_original_children")}))
    except BaseException as error:
        report["status"] = "FAIL"
        report["failure"] = repr(error)
        report["active_original_capsule"] = None if active is None else dict(pid=active.process.pid, folder=str(active.folder), exited=active.process.poll())
        save(out / "report.json", report)
        raise


if __name__ == "__main__":
    main()
