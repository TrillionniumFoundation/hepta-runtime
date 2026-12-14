#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Export exact owner syscall observations without OpenSSH credential reads.

Every native owner's line and every original master's pre-exec line is kept
byte-for-byte. Subsequent OpenSSH reads are private to the disposable SSH
fixture and are not published. The complete execution report still pins the
original trace; the projection is separately identified and rechecked.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
from types import SimpleNamespace

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
U = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]


def project(raw, native, master):
    chosen, positions = [], []
    before_exec, exec_pending = True, False
    for index, line in enumerate(raw.splitlines(keepends=True)):
        match = re.fullmatch(rb"(\d+)\s+(.*)\n", line)
        assert match, line
        pid, body = int(match[1]), match[2]
        process_record = body.startswith((b"execve(", b"<... execve resumed>", b"+++ ", b"--- "))
        if pid == native or (pid == master and before_exec) or process_record:
            chosen.append(line)
            positions.append(index)
        if pid == master:
            if body.startswith(b'execve("/usr/bin/ssh",'):
                exec_pending = True
            if exec_pending and re.search(rb"= 0$", body):
                before_exec = False
                exec_pending = False
    assert not before_exec
    return b"".join(chosen), dict(original_lines=index + 1, selected_lines=len(chosen),
        selected_line_positions_sha256=hashlib.sha256(struct.pack("<" + "Q" * len(positions), *positions)).hexdigest(),
        all_original_owner_lines_kept=True, original_master_preexec_lines_kept=True,
        later_ssh_credential_reads_omitted=True, selected_lines_byte_exact=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "execution", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, execution, out = args.runtime.resolve(strict=True), args.execution.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    qualifier = root / "authoring/ssh_master_lifecycle/qualify_owner.py"
    spec = importlib.util.spec_from_file_location("native_master_owner_observer", qualifier)
    observer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(observer)
    raw_report = (execution / "worker-report.json").read_bytes()
    report = json.loads(raw_report)
    assert report["status"] == "NATIVE_MASTER_OWNER_PASS" and report["qualifier"] == PIN(qualifier.read_bytes())
    cases = []
    for event in report["cases"]:
        name = event["name"]
        original = execution / name / "native.trace"
        raw = original.read_bytes()
        assert PIN(raw) == event["native_close"]["trace"]
        projected, proof = project(raw, event["native_capsule"]["pid"], event["result"]["pid"])
        path = out / (name + "-native.trace")
        path.write_bytes(projected)
        initial = (execution / name / "request.bin").read_bytes()
        target = initial[128 + U(initial, 88):128 + U(initial, 88) + U(initial, 96)].decode()
        capsule = SimpleNamespace(native=event["native_capsule"], trace=path)
        observed = observer.verify_trace(capsule, event["result"], target, "ready" in event)
        assert observed == event["actual_kernel_control"]
        actual = observer.trace_lines(original)
        retained = observer.trace_lines(path)
        native = event["native_capsule"]["pid"]
        assert [row for row in actual if row[0] == native] == [row for row in retained if row[0] == native]
        cases.append(dict(name=name, original_trace=PIN(raw), projection=PIN(projected), proof=proof,
                          original_owner_records_identical=True, actual_kernel_control=observed))
    event = report["cases"][0]
    baseline = observer.trace_lines(out / (event["name"] + "-native.trace"))
    native, master = event["native_capsule"]["pid"], event["result"]["pid"]
    target_wire = (execution / event["name"] / "request.bin").read_bytes()
    target = target_wire[128 + U(target_wire, 88):128 + U(target_wire, 88) + U(target_wire, 96)].decode()
    signal_at = next(i for i, (pid, body) in enumerate(baseline) if pid == native and body.startswith(f"kill(-{master},"))
    wait_at = next(i for i, (pid, body) in enumerate(baseline) if pid == native and body.startswith(f"wait4({master},")
                   and re.search(r"= " + str(master) + r"$", body))
    root_at = next(i for i, (pid, body) in enumerate(baseline) if pid == native and body.startswith(
        'unlinkat(AT_FDCWD, "' + event["result"]["root"] + '", AT_REMOVEDIR)'))
    peer_at = next(i for i, (pid, body) in enumerate(baseline) if pid == native and "SO_PEERCRED" in body)
    variants = []
    variants.append(("missing-original-group-signal", baseline[:signal_at] + baseline[signal_at + 1:], event["result"]))
    changed = list(baseline)
    changed[signal_at] = (native, changed[signal_at][1].replace(f"kill(-{master},", f"kill(-{master + 1},"))
    variants.append(("foreign-group-signal", changed, event["result"]))
    variants.append(("missing-confirmed-original-wait", baseline[:wait_at] + baseline[wait_at + 1:], event["result"]))
    changed = list(baseline)
    removed = changed.pop(root_at)
    changed.insert(wait_at, removed)
    variants.append(("root-removal-before-original-wait", changed, event["result"]))
    wrong = dict(event["result"], diagnostic_bytes=event["result"]["diagnostic_bytes"] + 1)
    variants.append(("diagnostic-byte-count-differs", baseline, wrong))
    changed = list(baseline)
    changed[peer_at] = (native, changed[peer_at][1].replace("pid=" + str(master), "pid=" + str(master + 1)))
    variants.append(("foreign-authenticated-peer", changed, event["result"]))
    rejected = []
    for name, rows, result in variants:
        raw = "".join(f"{pid} {body}\n" for pid, body in rows).encode()
        path = out / ("reject-" + name + ".trace")
        path.write_bytes(raw)
        try:
            observer.verify_trace(SimpleNamespace(native=event["native_capsule"], trace=path), result, target, True)
        except AssertionError:
            rejected.append(dict(name=name, rejected=True, synthetic_mutation=True, projection=PIN(raw)))
        else:
            raise AssertionError("mutated observation was admitted: " + name)
    result = dict(schema="hepta.runtime.ssh-master-owner.trace-projection.v1", status="NATIVE_OWNER_TRACE_PASS",
        execution_report=PIN(raw_report), qualifier=PIN(Path(__file__).read_bytes()),
        original_observer=PIN(qualifier.read_bytes()), cases=cases, negative_controls=rejected,
        projected_traces_are_not_unfiltered_original_traces=True, physical_effects_replayed=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "report.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status=result["status"], actual_projections=len(cases), rejected=len(rejected),
                         report=PIN((out / "report.json").read_bytes()))))


if __name__ == "__main__":
    main()
