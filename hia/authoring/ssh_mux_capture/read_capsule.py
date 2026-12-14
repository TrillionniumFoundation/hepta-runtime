#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay every exact pure HIA call; check cross-owner custody against real traces."""
import argparse
import ctypes
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace

Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
U = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]
LABELS = {1: "admission", 2: "child", 3: "core", 4: "io", 5: "future", 6: "parent",
          7: "master", 8: "root", 9: "wire", 10: "control", 11: "group", 12: "wire"}


def pin(path):
    with path.open("rb") as source:
        return dict(bytes=path.stat().st_size, sha256=hashlib.file_digest(source, "sha256").hexdigest())


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


def records(path):
    digest, total = hashlib.sha256(), 0
    with gzip.open(path, "rb") as source:
        while prefix := source.read(8):
            assert len(prefix) == 8
            size = U(prefix)
            assert 128 <= size <= 4 * 1024 * 1024
            raw = source.read(size)
            assert len(raw) == size and raw[:8] == b"HSSJRN01" and U(raw, 8) == size
            digest.update(prefix); digest.update(raw); total += len(prefix) + size
            i, w, o = U(raw, 80), U(raw, 88), U(raw, 96)
            extent = i + w + o
            assert size == 128 + 2 * extent
            yield dict(policy=U(raw, 48), sequence=U(raw, 40), serial=U(raw, 64), metadata=U(raw, 56),
                result=U(raw, 72), input=raw[128:128 + i], work=raw[128 + i:128 + i + w],
                output=raw[128 + i + w:128 + extent], after_input=raw[128 + extent:128 + extent + i],
                after_work=raw[128 + extent + i:128 + extent + i + w], after_output=raw[128 + extent + i + w:])
    return dict(bytes=total, sha256=digest.hexdigest())


def replay(module, event, cache):
    w, o = len(event["work"]), len(event["output"])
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
    physical = json.loads((execution / "report.json").read_bytes())
    construction = json.loads((build / "BUILD.json").read_bytes())
    assert physical["status"] == "NATIVE_MUX_CAPTURE_PASS" and physical["build"] == pin(build / "BUILD.json")
    assert physical["worker"] == pin(execution / "worker-report.json")
    worker = json.loads((execution / "worker-report.json").read_bytes())
    qualifier = root / "authoring/ssh_mux_capture/qualify_capsule.py"
    assert pin(qualifier) == physical["qualifier"]
    observer = load(qualifier, "mx_physical_observer")
    original = load(root / "authoring/ssh_master_lifecycle/qualify_owner.py", "mx_original_trace")
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_loader import NativeModule
    modules, cache = {}, {}
    for policy, label in LABELS.items():
        member = construction["members"][label]
        manifest = Path(member["manifest_path"])
        assert pin(manifest) == member["manifest"]
        metadata = json.loads(manifest.read_bytes())
        assert pin(manifest.parent / metadata["image"]) == member["image"]
        modules[policy] = NativeModule(manifest, manifest_sha256=member["manifest"]["sha256"])
    constants = json.loads((root / "native/ssh_mux_capture_owner_composition.json").read_bytes())["constants"]
    cases, negatives, candidates = [], [], {}
    for case in worker["cases"]:
        assert case["passed"]
        folder = execution / case["name"]
        assert pin(folder / "native-calls.bin.gz") == case["journal"]["compressed"]
        assert pin(folder / "native.trace.gz") == case["trace"]["compressed"]
        with gzip.open(folder / "native.trace.gz", "rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        assert digest == case["trace"]["raw"]["sha256"] and pin(folder / "native.trace") == case["trace"]["raw"]
        for index, expected in enumerate(case["frames"], 1):
            assert pin(folder / ("result-" + str(index) + ".bin")) == expected
        initial = (folder / "initial.bin").read_bytes()
        ready, final = (folder / "result-1.bin").read_bytes(), (folder / "result-2.bin").read_bytes()
        assert ready[:8] == b"HSMOR001" and final[:8] == b"HSPMR001"
        passenger, generation = U(final, 48), U(final, 56)
        counts = {str(policy): 0 for policy in LABELS}
        sequences, serials, obligations = set(), {}, {}
        admissions, identities = {}, {}
        source = records(folder / "native-calls.bin.gz")
        while True:
            try:
                event = next(source)
            except StopIteration as completed:
                assert completed.value == case["journal"]["raw"]
                break
            policy, seq, request, output = event["policy"], event["sequence"], event["input"], event["after_output"]
            assert policy in modules and seq not in sequences
            sequences.add(seq)
            serials.setdefault(event["metadata"], []).append(event["serial"])
            replay(modules[policy], event, cache)
            counts[str(policy)] += 1
            if policy == 1 and U(request, 8) == 0:
                admissions[U(request, 16)] = (U(request, 24), U(request, 56) + (U(request, 64) << 64))
            if policy == 2:
                assert U(request, 24) == passenger + 4352 and U(request, 32) == generation
                operation = U(request, 8)
                if operation in (8, 9) and U(request, 48) == 0:
                    assert "passenger_reaped" not in obligations
                    obligations["passenger_reaped"] = seq
                    assert U(event["after_work"], 48) == U(event["after_work"], 176) == 1
                if operation == 13:
                    obligations["passenger_guard_released"] = seq
                if operation == 5:
                    assert U(output, 32) == 3 and U(event["work"], 32) == U(event["work"], 104) == 0
                    assert U(event["after_work"], 72) + (U(event["after_work"], 80) << 64) == (
                        U(request, 64) + (U(request, 72) << 64) + 3000000000)
                    candidates.setdefault("child_cleanup", event)
            if policy == 6:
                if request[:8] == b"HSPMQ001" and U(request, 8) == 0:
                    assert request[128:] == ready
                    assert (U(request, 88), U(request, 96)) == (passenger, generation)
                    assert request[16:72] == initial[16:72]
                    obligations["parent_initialized"] = seq
                    candidates.setdefault("parent_initial", event)
                if request[:8] == b"HSPMA001" and U(request, 24) == 1:
                    if U(request, 32) == 0:
                        assert request[128:136] == b"HSSRES01" and U(request, 208) == generation
                        obligations["original_passenger_terminal"] = seq
                        assert output[64:72] == b"HSMOQ001" and U(output, 72) == 1
                        candidates.setdefault("parent_retire", event)
                    else:
                        assert U(request, 32) == 1 and U(request, 40) == 0
                        assert U(output, 8) in (2, 4)
                        if U(output, 8) == 2:
                            assert output[64:72] == b"HSMOQ001" and U(output, 72) == 2
                            candidates.setdefault("parent_pending", event)
                if event["result"] < 0xFFFF0000:
                    assert output[:8] == b"HSPMR001"
                    stage = U(output, 8)
                    if stage == 0:
                        obligations["parent_complete"] = seq
                        assert output[:event["result"]] == final
                        assert U(event["after_work"], constants["W_PASS_DONE"]) == 1
                        candidates.setdefault("parent_complete", event)
                    else:
                        assert stage == 1 and not any(output[168:208])
                        obligations["parent_released"] = seq
                        candidates.setdefault("parent_released", event)
            if policy == 11 and event["result"] == 160:
                obligations["master_original_group_complete"] = seq
            if policy == 8 and request[:8] == b"HSMRQ001" and U(request, 8) == 1:
                obligations["master_root_remove"] = seq
        assert sequences == set(range(1, len(sequences) + 1))
        assert all(sorted(values) == list(range(1, len(values) + 1)) for values in serials.values())
        assert admissions[passenger] == (generation, U(initial, 56) * 1000000000 + U(initial, 64))
        chain = ("passenger_reaped", "passenger_guard_released", "original_passenger_terminal",
                 "master_original_group_complete", "master_root_remove", "parent_complete", "parent_released")
        assert all(key in obligations for key in chain), obligations
        assert [obligations[key] for key in chain] == sorted(obligations[key] for key in chain), obligations
        assert counts == {str(key): value for key, value in case["native"]["modules"].items()}
        capsule = SimpleNamespace(trace=folder / "native.trace", original=original)
        settings = json.loads((execution / "worker.json").read_bytes())
        observed = observer.trace_control(capsule, case["ready"], final, settings["target"])
        assert observed == case["kernel"]
        cases.append(dict(name=case["name"], native_calls=len(sequences), policy_calls=counts,
            original_passenger=passenger, generation=generation, custody_sequence=obligations,
            complete_native_bytes_replayed=True, actual_kernel_effects_replayed=False,
            journal=case["journal"], trace=case["trace"]))
    mutations = (
        ("replace-original-passenger-before-initialization", "parent_initial", "input", 88, lambda b: U(b, 88) + 8),
        ("extend-original-deadline", "parent_initial", "input", 64, lambda b: (U(b, 64) + 1) % 1000000000),
        ("retire-master-while-original-passenger-pending", "parent_pending", "after_output", 72, lambda b: 1),
        ("replace-original-terminal-passenger-generation", "parent_retire", "input", 208, lambda b: U(b, 208) + 1),
        ("fabricate-passenger-terminal-before-master-retire", "parent_retire", "after_work", constants["W_PASS_DONE"], lambda b: 0),
        ("publish-complete-with-master-still-owned", "parent_complete", "after_output", 224 + 80, lambda b: 0),
        ("retain-output-borrow-after-original-release", "parent_released", "after_output", 176, lambda b: 1),
        ("legacy-pre-signal-trywait", "child_cleanup", "after_output", 32, lambda b: 2),
        ("extend-original-group-cleanup-budget", "child_cleanup", "after_work", 72, lambda b: U(b, 72) + 1),
    )
    for name, selected, field, offset, mutate in mutations:
        event = dict(candidates[selected]); raw = event[field]
        replacement = mutate(raw)
        assert replacement != U(raw, offset)
        event[field] = raw[:offset] + Q(replacement) + raw[offset + 8:]
        try:
            replay(modules[event["policy"]], event, cache)
        except AssertionError:
            negatives.append(dict(name=name, rejected=True, synthetic_mutation=True))
        else:
            raise AssertionError("modified native custody admitted: " + name)
    chosen = worker["cases"][0]
    folder = execution / chosen["name"]
    rows = original.trace_lines(folder / "native.trace")
    master, passenger = chosen["kernel"]["master_pid"], chosen["kernel"]["passenger_pid"]
    first_wait = next(row for row in rows if row[1].startswith(f"wait4({passenger},") and row[1].endswith(f" = {passenger}"))
    wrong_order = [row for row in rows if row != first_wait] + [first_wait]
    variants = (
        ("missing-original-master-group-signal", [row for row in rows if not row[1].startswith(f"kill(-{master},")]),
        ("signal-master-leader-without-original-group", [(pid, text.replace(f"kill(-{master},", f"kill({master},")) for pid, text in rows]),
        ("master-retire-before-original-passenger-wait", wrong_order),
        ("remove-passenger-reconnection-refusal", [(pid, text.replace('"ProxyCommand=/usr/bin/false"', '"ProxyCommand=none"')) for pid, text in rows]),
        ("missing-original-passenger-setpgid", [row for row in rows if row[0] != passenger or not row[1].startswith("setpgid(")]),
    )
    final = (folder / "result-2.bin").read_bytes()
    settings = json.loads((execution / "worker.json").read_bytes())
    for name, changed in variants:
        capsule = SimpleNamespace(trace=None, original=SimpleNamespace(trace_lines=lambda ignored: changed))
        try:
            observer.trace_control(capsule, chosen["ready"], final, settings["target"])
        except AssertionError:
            negatives.append(dict(name=name, rejected=True, synthetic_mutation=True))
        else:
            raise AssertionError("modified physical custody admitted: " + name)
    for session in cache.values():
        session.close()
    result = dict(schema="hepta.runtime.ssh-mux-capture.actual-read.v1", status="NATIVE_MUX_READ_PASS",
        reader=pin(Path(__file__)), qualifier=pin(qualifier), original_trace_reader=pin(root / "authoring/ssh_master_lifecycle/qualify_owner.py"),
        execution=pin(execution / "report.json"), build=pin(build / "BUILD.json"), cases=cases,
        native_calls=sum(row["native_calls"] for row in cases), negative_controls=negatives,
        kernel_applications_replayed=0, endpoint_singleflight_integrated=False,
        original_cancel_before_queue_bound=False, outer_caller_future_integrated=False,
        public_async_integrated=False, current_unix_master_transport_qualified=False,
        public_route_qualified=False, production_activated=False)
    (out / "report.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status=result["status"], native_calls=result["native_calls"], negative_controls=len(negatives))))


if __name__ == "__main__":
    main()
