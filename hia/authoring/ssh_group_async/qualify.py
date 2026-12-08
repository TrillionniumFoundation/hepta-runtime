#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe real nonblocking original-group effects and replay all pure HIA calls."""
import argparse
import copy
import ctypes
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
U = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]
Q = lambda value: struct.pack("<Q", value)
WAIT, TERMINAL = 0xFFFFFFDF, 160


def records(raw):
    assert len(raw) % 1168 == 0
    events = []
    for at in range(0, len(raw), 1168):
        index, size = struct.unpack_from("<QQ", raw, at)
        record = raw[at + 16:at + 1168]
        assert size == 1152 and record[:8] == b"HGAJ0001"
        assert tuple(U(record, offset) for offset in (8, 32, 40, 48, 56)) == (1152, 128, 256, 160, 0)
        events.append(dict(index=index, serial=U(record, 16), result=U(record, 24),
            input=record[64:192], work=record[192:448], output=record[448:608],
            after_input=record[608:736], after_work=record[736:992], after_output=record[992:1152]))
    return events


def replay(module, event, session):
    ctypes.memmove(session._workspace, event["work"], 256)
    ctypes.memmove(session._output, event["output"], 160)
    code, output, work = session.invoke_raw(event["input"])
    assert code == event["result"] and work == event["after_work"] and output == event["after_output"]
    assert event["input"] == event["after_input"]


def validate(module, events, physical):
    latest, starts, deadlines, counts = {}, {}, {}, {}
    with module.session(output_capacity=160, workspace_capacity=256) as session:
        for event in events:
            index = event["index"]
            assert index < physical["original_children"]
            before = latest.get(index)
            assert event["serial"] == (before["serial"] + 1 if before else 1)
            assert event["work"] == (before["after_work"] if before else bytes(256))
            assert event["output"] == (before["after_output"] if before else bytes(160))
            replay(module, event, session)
            request, work, result = event["input"], event["after_work"], event["after_output"]
            if before is None:
                assert request[:8] == b"HSGCQ001" and U(request, 8) == 0
                starts[index] = tuple(U(request, at) for at in (16, 24, 32, 40))
                assert starts[index][0] == index + 1
                deadlines[index] = (U(request, 96) + 3, U(request, 104)) if U(request, 56) == 0 else (0, 0)
                counts[index] = dict(kill=0, wait=0, timer=0, timer_error=0, restarts=0)
            elif request[:8] == b"HSGCQ001":
                assert U(request, 8) == 1 and before["result"] == TERMINAL
                assert U(before["after_output"], 48) == 4 and U(before["after_output"], 144) == 24
                assert tuple(U(request, at) for at in (16, 24, 32, 40)) == starts[index]
                counts[index]["restarts"] += 1
            else:
                assert request[:8] == b"HSGCA001" and before["result"] == WAIT
                prior = before["after_output"]
                assert U(request, 8) == starts[index][0]
                assert U(request, 16) == U(prior, 16) and U(request, 24) == U(prior, 8)
                kind, value = U(request, 24), U(request, 32)
                if kind == 1:
                    assert U(prior, 24) == ((-starts[index][3]) & ((1 << 64) - 1)) and U(prior, 32) == 9
                    assert value == 0
                    counts[index]["kill"] += 1
                elif kind == 2:
                    assert U(prior, 24) == starts[index][3] and U(prior, 32) == 1
                    assert value in (0, starts[index][3], (1 << 64) - 4)
                    counts[index]["wait"] += 1
                else:
                    assert kind == 3 and U(prior, 24) == 0 and 0 < U(prior, 32) <= 10000000
                    if value == 0:
                        counts[index]["timer"] += 1
                    else:
                        assert physical["mode"] == "timer-resource-error" and value == (1 << 64) - 24
                        counts[index]["timer_error"] += 1
            assert tuple(U(work, at) for at in (8, 24, 32, 40)) == starts[index]
            assert tuple(U(work, at) for at in (72, 80)) == deadlines[index]
            assert event["result"] in (WAIT, TERMINAL)
            if event["result"] == WAIT:
                assert result[:8] == b"HSGCE001" and U(result, 8) in (1, 2, 3)
            else:
                assert result[:8] == b"HSGCR001"
            latest[index] = event
    assert len(latest) == physical["original_children"]
    if "requests" in physical:
        assert len(physical["requests"]) == len(latest)
        for index, row in enumerate(physical["requests"]):
            last, count = latest[index], counts[index]
            assert row["pid"] == starts[index][3] and row["calls"] == last["serial"]
            assert all(row[key] == count[key] for key in ("kill", "wait", "timer"))
            assert row["close"] == bool(row["timer"])
            assert row["expirations"] == bool(row["timer"])
            assert row["deadline"] == list(deadlines[index])
            assert last["result"] == TERMINAL and U(last["after_output"], 8) == 0
            assert U(last["after_output"], 72) == 1 and U(last["after_output"], 104) == 9
        assert sum(row["timer_error"] for row in counts.values()) == physical["timer_create_failures"]
        assert sum(row["restarts"] for row in counts.values()) == physical["timer_create_failures"]
    else:
        assert physical["mode"] == "already-reaped" and physical["fixture_original_wait_before_adapter"] is True
        assert physical["pid"] == starts[0][3] and physical["calls"] == 1
        assert physical["kill"] == physical["wait"] == physical["reason"] == 0
        assert latest[0]["result"] == TERMINAL and U(latest[0]["after_output"], 104) == 7 << 8
    return dict(native_calls=len(events), original_children=len(latest), counters=counts,
                original_deadlines={str(index): value for index, value in deadlines.items()},
                native_bytes_replayed_exactly=True, kernel_effects_replayed=False)


def trace_check(rows, physical):
    pids = {item["pid"] for item in physical["requests"]}
    signals = [(at, caller, body) for at, caller, body in rows if body.startswith("kill(")]
    assert len(signals) == len(pids)
    controllers = {caller for _, caller, _ in signals}
    assert len(controllers) == 1
    controller = controllers.pop()
    own = [(at, body) for at, caller, body in rows if caller == controller]
    assert not any(body.startswith(("nanosleep(", "clock_nanosleep(", "waitid(")) for _, body in own)
    for pid in pids:
        selected = [(at, body) for at, _, body in signals if body == f"kill(-{pid}, SIGKILL) = 0"]
        assert len(selected) == 1
        waits = [(at, body) for at, body in own if body.startswith(f"wait4({pid},")]
        assert waits and all(", WNOHANG, NULL)" in body for _, body in waits)
        assert selected[0][0] < min(at for at, _ in waits)
        assert sum(body.endswith(f" = {pid}") for _, body in waits) == 1
        assert any(caller == pid and body == "setpgid(0, 0) = 0" for _, caller, body in rows)
        assert any(caller == pid and body == f"getpgrp() = {pid}" for _, caller, body in rows)
    assert len([row for row in rows if row[2].startswith("execve(")]) == 1
    return dict(controller=controller, original_groups=sorted(pids),
                every_signal_targets_original_group=True, every_wait_original_pid_wnohang=True,
                no_blocking_wait_or_sleep=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, build, out = args.runtime.resolve(strict=True), args.build.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    construction = json.loads((build / "BUILD.json").read_bytes())
    assert construction["status"] == "PASS"
    assert all(PIN(root / name) == pin for name, pin in construction["inputs"].items())
    assert PIN(build / "group-async.so") == construction["runtime_object"]
    assert PIN(build / "group-async-fixture") == construction["private_fixture"]
    manifest = build / construction["local_manifest"]
    assert PIN(manifest) == construction["manifest"]
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_loader import NativeModule
    module = NativeModule(manifest, manifest_sha256=construction["manifest"]["sha256"])
    original = root / "authoring/ssh_original_group/qualify.py"
    spec = importlib.util.spec_from_file_location("original_group_trace", original)
    observer = importlib.util.module_from_spec(spec); spec.loader.exec_module(observer)
    cases, data, negatives, traced = [], {}, [], None
    for name in ("parallel", "timer-resource-error", "already-reaped", "trace"):
        folder = out / name; folder.mkdir()
        command = [str(build / "group-async-fixture"), str(folder / "native-calls.bin"), name]
        if name == "trace":
            command = ["strace", "-f", "-qq", "-s", "256", "-e",
                "trace=process,signal,wait4,setpgid,getpgrp,prctl,timerfd_create,timerfd_settime,read,close,epoll_wait,epoll_ctl,clock_gettime,nanosleep,clock_nanosleep",
                "-o", str(folder / "native.trace")] + command
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            stdout, stderr = proc.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL); stdout, stderr = proc.communicate()
            (folder / "stdout").write_bytes(stdout); (folder / "stderr").write_bytes(stderr)
            raise
        (folder / "stdout").write_bytes(stdout); (folder / "stderr").write_bytes(stderr)
        assert proc.returncode == 0 and stderr == b"", (name, proc.returncode, stderr)
        physical = json.loads(stdout)
        assert physical["mode"] == name
        if name == "parallel":
            assert physical["original_children"] == 32 and physical["timer_owners"] > 0
            assert physical["premature_reads_without_receipt"] > 0
        if name == "timer-resource-error":
            assert physical["original_children"] == 32 and physical["timer_create_failures"] == 1
        journal = (folder / "native-calls.bin").read_bytes()
        (folder / "native-calls.bin.gz").write_bytes(gzip.compress(journal, mtime=0))
        calls = records(journal)
        checked = validate(module, calls, physical)
        data[name] = (calls, physical)
        trace = None
        if name == "trace":
            traced = observer.events((folder / "native.trace").read_text())
            trace = trace_check(traced, physical)
        cases.append(dict(name=name, exit_code=proc.returncode, argv=command,
            stdout=PIN(folder / "stdout"), stderr=PIN(folder / "stderr"),
            native_journal=PIN(folder / "native-calls.bin"), compressed_journal=PIN(folder / "native-calls.bin.gz"),
            physical=physical, replay=checked, kernel_trace=trace,
            trace=PIN(folder / "native.trace") if trace else None))
    events, physical = data["parallel"]
    initial = next(i for i, row in enumerate(events) if row["serial"] == 1)
    wait = next(i for i, row in enumerate(events) if row["input"][:8] == b"HSGCA001" and U(row["input"], 24) == 2)
    timer = next(i for i, row in enumerate(events) if row["input"][:8] == b"HSGCA001" and U(row["input"], 24) == 3)
    variants = (
        ("change-original-child-capability", initial, "input", 32),
        ("change-original-generation", initial, "input", 16),
        ("renew-first-cleanup-deadline", initial, "after_work", 72),
        ("replace-negative-original-group-with-leader", initial, "after_output", 24),
        ("substitute-wait-sequence", wait, "input", 16),
        ("substitute-original-wait-pid", wait, "after_work", 40),
        ("acknowledge-timer-with-another-effect", timer, "input", 24),
    )
    for name, index, field, offset in variants:
        changed = copy.deepcopy(events)
        raw = changed[index][field]
        replacement = (U(raw, offset) + 1) & ((1 << 64) - 1)
        assert replacement != U(raw, offset)
        changed[index][field] = raw[:offset] + Q(replacement) + raw[offset + 8:]
        try:
            validate(module, changed, physical)
        except AssertionError:
            negatives.append(dict(name=name, rejected=True, synthetic_mutation=True))
        else:
            raise AssertionError("modified native receipt admitted: " + name)
    for name, changed, receipt in (
        ("omit-actual-timer-completion", events[:timer] + events[timer + 1:], physical),
        ("falsify-timer-physical-counter", events, copy.deepcopy(physical)),
    ):
        if name == "falsify-timer-physical-counter":
            target = next(row for row in receipt["requests"] if row["timer"] > 0)
            target["timer"] = 0
        try:
            validate(module, changed, receipt)
        except AssertionError:
            negatives.append(dict(name=name, rejected=True, synthetic_mutation=True))
        else:
            raise AssertionError("modified physical receipt admitted: " + name)
    physical = data["trace"][1]
    original_pid = physical["requests"][0]["pid"]
    for name, changed in (
        ("omit-original-group-signal", [row for row in traced if not row[2].startswith(f"kill(-{original_pid},")]),
        ("signal-reaped-leader-number-instead-of-group", [(at, pid, text.replace(f"kill(-{original_pid},", f"kill({original_pid},")) for at, pid, text in traced]),
        ("replace-nonblocking-original-wait", [(at, pid, text.replace(", WNOHANG, NULL)", ", 0, NULL)")) for at, pid, text in traced]),
    ):
        try:
            trace_check(changed, physical)
        except AssertionError:
            negatives.append(dict(name=name, rejected=True, synthetic_mutation=True))
        else:
            raise AssertionError("modified kernel custody admitted: " + name)
    result = dict(schema="hepta.runtime.ssh-group-async.actual.v1", status="NATIVE_GROUP_ASYNC_PASS",
        build=PIN(build / "BUILD.json"), qualifier=PIN(Path(__file__)), original_trace_reader=PIN(original),
        native_loader=PIN(root / "scripts/hia_native_loader.py"), cases=cases,
        original_children=sum(case["physical"]["original_children"] for case in cases),
        native_calls=sum(case["replay"]["native_calls"] for case in cases),
        negative_controls=negatives, kernel_effects_replayed=0,
        original_hia_source_and_image_unchanged=True, first_three_second_deadline_preserved=True,
        timer_receipts_require_actual_expiration=True, one_physical_effect_per_continuation=True,
        per_child_persistent_group_owner=True, runtime_libc_required=False,
        master_public_async_integrated=False, original_cancel_before_queue_bound=False,
        outer_caller_future_integrated=False, current_d5_qualified=False,
        public_route_qualified=False, production_activated=False)
    (out / "report.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status=result["status"], original_children=result["original_children"],
        native_calls=result["native_calls"], negative_controls=len(negatives), report=PIN(out / "report.json"))))


if __name__ == "__main__":
    main()
