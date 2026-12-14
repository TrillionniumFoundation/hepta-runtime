#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Re-read complete native journals and original process-group observations."""
import argparse
import ctypes
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

U = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]
Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
LABELS = {1: "admission", 2: "child", 3: "core", 4: "io", 5: "future"}


def frames(raw):
    at, records = 0, []
    while at < len(raw):
        assert len(raw) - at >= 8
        size = U(raw, at); at += 8
        assert 128 <= size <= len(raw) - at
        records.append(raw[at:at + size]); at += size
    assert at == len(raw)
    return records


def api_bindings(raw):
    at, pending, bindings, slots = 0, None, {}, {}
    while at < len(raw):
        direction, size = struct.unpack_from("<2Q", raw, at); at += 16
        assert size <= len(raw) - at
        body = raw[at:at + size]; at += size
        if direction == 0:
            assert pending is None and body[:8] == b"HSPFQ001"
            pending = body
        else:
            assert direction == 1 and pending is not None and body[:8] == b"HSPFR001"
            assert U(body, 8) == size and body[16:32] == pending[8:24]
            op, slot = U(pending, 8), U(pending, 16)
            if op == 1:
                cap = U(body, 48)
                assert cap and slot not in slots and cap not in bindings
                slots[slot] = cap
                bindings[cap] = dict(slot=slot, deadline=U(pending, 24) + (U(pending, 32) << 64))
            cap = U(body, 48)
            if cap:
                assert cap == slots[slot]
                pid, group = U(body, 160), U(body, 168)
                if pid and group:
                    assert pid == group
                    assert bindings[cap].get("pid", pid) == pid
                    bindings[cap]["pid"] = pid
            pending = None
    assert pending is None and at == len(raw)
    return bindings


def decode(record):
    assert record[:8] == b"HSSJRN01" and U(record, 8) == len(record)
    i, w, o = U(record, 80), U(record, 88), U(record, 96)
    size = i + w + o
    assert len(record) == 128 + 2 * size
    return dict(policy=U(record, 48), sequence=U(record, 40), serial=U(record, 64), metadata=U(record, 56),
        result=U(record, 72), input=record[128:128 + i], work=record[128 + i:128 + i + w],
        output=record[128 + i + w:128 + size], after_input=record[128 + size:128 + size + i],
        after_work=record[128 + size + i:128 + size + i + w], after_output=record[128 + size + i + w:])


def replay(module, event, cache):
    i, w, o = len(event["input"]), len(event["work"]), len(event["output"])
    key = event["policy"], w, o
    if key not in cache:
        cache[key] = module.session(output_capacity=o, workspace_capacity=w)
    session = cache[key]
    ctypes.memmove(session._workspace, event["work"], w)
    ctypes.memmove(session._output, event["output"], o)
    code, output, work = session.invoke_raw(event["input"])
    assert code == event["result"] and output == event["after_output"] and work == event["after_work"]
    assert event["input"] == event["after_input"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "execution", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, build, execution = (getattr(args, name).resolve(strict=True) for name in ("runtime", "build", "execution"))
    out = args.output.absolute(); out.mkdir(parents=True, exist_ok=False)
    report = json.loads((execution / "report.json").read_bytes())
    construction = json.loads((build / "BUILD.json").read_bytes())
    assert report["status"] == "NATIVE_PASSENGER_ACTOR_PASS" and report["build"] == PIN((build / "BUILD.json").read_bytes())
    qualifier = root / "authoring/ssh_passenger/qualify_actor.py"
    assert report["qualifier"] == PIN(qualifier.read_bytes())
    spec = importlib.util.spec_from_file_location("ssh_passenger_physical_observer", qualifier)
    observer = importlib.util.module_from_spec(spec); spec.loader.exec_module(observer)
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_loader import NativeModule
    modules, cache, inputs = {}, {}, {}
    for policy, label in LABELS.items():
        manifest = Path(construction["members"][label]["manifest_path"])
        expected = construction["members"][label]["manifest"]
        assert PIN(manifest.read_bytes()) == expected
        modules[policy] = NativeModule(manifest, manifest_sha256=expected["sha256"])
    cases, mutations = [], []
    baseline = None
    for case in report["cases"]:
        folder = execution / case["name"]
        data = {}
        for name, expected in case["native_close"]["files"].items():
            compressed = (folder / (name + ".gz")).read_bytes()
            assert PIN(compressed) == expected["gzip"]
            raw = gzip.decompress(compressed)
            assert PIN(raw) == expected["raw"] and (folder / name).read_bytes() == raw
            data[name] = raw
            inputs[case["name"] + "/" + name + ".gz"] = PIN(compressed)
        binding = api_bindings(data["api-frames.bin"])
        events = sorted((decode(raw) for raw in frames(data["native-calls.bin"])), key=lambda event: event["sequence"])
        assert [event["sequence"] for event in events] == list(range(1, len(events) + 1))
        assert bool(events) == case["native_close"]["observer_enabled"]
        counters = {label: 0 for label in LABELS.values()}
        cleanup, reaped, deadlines = {}, {}, {}
        for event in events:
            assert event["policy"] in modules
            replay(modules[event["policy"]], event, cache)
            counters[LABELS[event["policy"]]] += 1
            if event["policy"] == 2:
                request, work, output = event["input"], event["after_work"], event["after_output"]
                assert len(request) == 128 and len(work) == 512 and len(output) == 576
                original = U(request, 24) - 4352
                assert original in binding and "pid" in binding[original]
                pid, op = binding[original]["pid"], U(request, 8)
                assert event["result"] == 576
                if op == 5:
                    assert U(output, 24) == 1 and U(output, 32) == 3
                    assert U(event["work"], 104) == U(event["work"], 32) == 0
                    assert U(work, 72) + (U(work, 80) << 64) == U(request, 64) + (U(request, 72) << 64) + 3000000000
                    cleanup[pid] = cleanup.get(pid, 0) + 1
                    deadlines[pid] = U(work, 72) + (U(work, 80) << 64)
                    if baseline is None:
                        baseline = event
                assert U(output, 32) != 2, "legacy pre-signal try_wait effect reached"
                if U(work, 64):
                    assert U(work, 72) + (U(work, 80) << 64) == deadlines[pid]
                if op in (8, 9) and U(request, 48) == 0:
                    reaped[pid] = reaped.get(pid, 0) + 1
                    assert U(work, 48) == U(work, 176) == 1
                if op == 10:
                    assert reaped.get(pid) == 1 and U(work, 104) == 0
                if op == 13:
                    assert reaped.get(pid) == 1 and U(work, 88) == U(work, 96) == 0
            if event["policy"] == 5 and U(event["input"], 8) == 0:
                original = U(event["input"], 16)
                assert original in binding
                assert U(event["input"], 56) + (U(event["input"], 64) << 64) == binding[original]["deadline"]
        rows = observer.trace_lines(folder / "native.trace")
        if events:
            assert all(count == 1 for count in reaped.values()) and all(count == 1 for count in cleanup.values())
            assert len(reaped) == case["native_close"]["original_children_spawned"]
            for pid in reaped:
                observer.validate_trace(rows, dict(pid=pid), pid in cleanup)
        if case["name"] == "37-simultaneous-original-groups-freeze-and-unique-join":
            assert case["simultaneous_original_groups"] == len(cleanup) == len(reaped) == 37
            assert case["refused_after_freeze"][10] == 1 and case["refused_after_freeze"][20] == 0
        cases.append(dict(name=case["name"], complete_native_calls=len(events), policy_calls=counters,
            original_process_bindings=binding, original_group_cleanup=cleanup, original_wait_confirmations=reaped,
            first_cleanup_deadlines=deadlines, all_actual_native_input_work_output_replayed=True,
            actual_kernel_effects_replayed=False, observer_enabled=case["native_close"]["observer_enabled"]))
    assert baseline is not None
    for name, field, offset, value in (
        ("replace-group-kill-with-legacy-trywait", "after_output", 32, 2),
        ("extend-first-cleanup-deadline", "after_work", 72, U(baseline["after_work"], 72) + 1),
        ("fabricate-reaped-child-before-original-wait", "after_work", 48, 1),
        ("release-guard-before-original-wait", "after_work", 88, 0),
        ("rewrite-original-child-capability", "input", 24, U(baseline["input"], 24) + 8),
        ("invent-original-clock", "input", 64, U(baseline["input"], 64) + 1)):
        changed = dict(baseline)
        raw = changed[field]
        changed[field] = raw[:offset] + Q(value) + raw[offset + 8:]
        try:
            replay(modules[2], changed, cache)
        except AssertionError:
            mutations.append(dict(name=name, rejected=True, synthetic_mutation=True))
        else:
            raise AssertionError("mutated native custody evidence was admitted: " + name)
    selected = next(case for case in report["cases"] if case["name"] == "active-cancel-original-group")
    rows = observer.trace_lines(execution / selected["name"] / "native.trace")
    original = selected["requests"][0]["original"]
    pid = original["pid"]
    for name, chosen in (
        ("missing-original-group-signal", [(p, body) for p, body in rows if not body.startswith(f"kill(-{pid},")]),
        ("signal-only-original-leader", [(p, body.replace(f"kill(-{pid},", f"kill({pid},")) for p, body in rows]),
        ("missing-confirmed-original-wait", [(p, body) for p, body in rows if not body.startswith(f"wait4({pid},")]),
        ("missing-actual-setpgid", [(p, body) for p, body in rows if p != pid or not body.startswith("setpgid(")])):
        try:
            observer.validate_trace(chosen, original, True)
        except AssertionError:
            mutations.append(dict(name=name, rejected=True, synthetic_mutation=True))
        else:
            raise AssertionError("mutated physical custody evidence admitted: " + name)
    for session in cache.values():
        session.close()
    result = dict(schema="hepta.runtime.ssh-passenger-actor.actual-read.v1", status="NATIVE_PASSENGER_READ_PASS",
        reader=PIN(Path(__file__).read_bytes()), observer=PIN(qualifier.read_bytes()),
        execution=PIN((execution / "report.json").read_bytes()), build=PIN((build / "BUILD.json").read_bytes()),
        cases=cases, inputs=inputs, negative_controls=mutations, all_complete_policy_bytes_equal=True,
        native_calls=sum(case["complete_native_calls"] for case in cases), kernel_applications_replayed=0,
        complete_master_passenger_composition=False, public_async_integrated=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "report.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: result[key] for key in ("status", "native_calls", "kernel_applications_replayed")}, sort_keys=True))


if __name__ == "__main__":
    main()
