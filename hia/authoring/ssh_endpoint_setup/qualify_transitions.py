#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independently read native transition bytes and original kernel observations."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
from types import SimpleNamespace

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
U = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_case(case):
    requests = {request["owner"]: request for request in case["requests"]}
    assert len(requests) == len(case["requests"])
    events = [dict(event) for request in case["requests"] for event in request["native_close"]["events"]]
    events.sort(key=lambda event: event["revision"])
    live, maximum, highest, revision, clock = {}, 0, 0, 0, 0
    original = {}
    counts = dict(waiting_admissions=0, reserved_admissions=0, held_permits=0,
                  ready_releases=0, failed_setup_releases=0, refused_before_spawn=0)
    for event in events:
        owner, ticket, status, reason = (event[name] for name in ("owner", "ticket", "status", "reason"))
        assert event["revision"] > revision and event["clock_ns"] >= clock
        revision, clock = event["revision"], event["clock_ns"]
        assert owner in requests and event["deadline"] == requests[owner]["original_deadline"]
        target = requests[owner]["target"]
        deadline = event["deadline"][0] * 10**9 + event["deadline"][1]
        if owner in original:
            assert ticket == original[owner]["ticket"] and event["sequence"] > original[owner]["sequence"]
        if ticket:
            original[owner] = dict(ticket=ticket, sequence=event["sequence"])
        if status in (1, 2) and owner not in live:
            assert reason == 0 and ticket > highest and event["sequence"] == 1
            same = [other for other in live.values() if other["target"] == target]
            if status == 1:
                assert same and event["phase"] == 1 and clock < deadline
                counts["waiting_admissions"] += 1
            else:
                assert not same and event["phase"] == 2
                counts["reserved_admissions"] += 1
            highest = ticket
            live[owner] = dict(target=target, ticket=ticket, phase=status)
        elif status == 2:
            assert owner in live and live[owner]["phase"] == 1 and event["phase"] == 2 and reason == 0
            same = [other for key, other in live.items() if key != owner and other["target"] == target]
            assert all(other["phase"] == 1 and other["ticket"] > ticket for other in same)
            live[owner]["phase"] = 2
        elif status == 3:
            assert owner in live and live[owner]["phase"] == 2 and event["phase"] == 3 and reason == 0
            assert clock < deadline
            assert all(other["phase"] == 1 or other["target"] != target for key, other in live.items() if key != owner)
            live[owner]["phase"] = 3
            counts["held_permits"] += 1
        elif status == 4:
            assert owner in live and live[owner]["phase"] == 3 and event["phase"] == 3
            if reason == 0:
                assert "ready" in requests[owner] and requests[owner]["ready"]["stage"] == 0
                counts["ready_releases"] += 1
            else:
                assert reason == 5 and "ready" not in requests[owner]
                assert not requests[owner]["terminal"]["endpoint"] and requests[owner]["terminal"]["stage"] == 2
                counts["failed_setup_releases"] += 1
            del live[owner]
        elif status == 5:
            assert requests[owner]["terminal"]["endpoint"] and requests[owner]["terminal"]["reason"] == reason
            if ticket == 0:
                assert owner not in live and reason in (1, 2) and event["phase"] == event["sequence"] == 0
            else:
                assert owner in live
                if reason == 4:
                    assert live[owner]["phase"] == event["phase"] == 2
                    # This actual fixture uses expiration for the free-lock case.
                    assert clock >= deadline
                else:
                    assert live[owner]["phase"] == event["phase"] == 1 and reason in (1, 2, 3)
                    if reason == 3:
                        assert clock >= deadline
                del live[owner]
            counts["refused_before_spawn"] += 1
        else:
            raise AssertionError("unexpected physical transition")
        assert event["live_count"] == len(live)
        maximum = max(maximum, len(live))
    assert not live
    if case["name"] == "32-ready-masters-overlap":
        assert len(requests) == maximum == counts["held_permits"] == counts["ready_releases"] == 32
        assert case["simultaneous_original_ready_masters"] == 32
        assert case["registry_live_count_while_all_original_masters_active"] == 0
        assert len({request["original_master"]["pid"] for request in requests.values()}) == 32
        assert counts["waiting_admissions"] == 31
    return dict(event_count=len(events), maximum_live_tickets=maximum, **counts,
        original_deadlines_exact=True, original_ticket_sequences_exact=True,
        same_target_setup_mutual_exclusion=True, original_ticket_FIFO=True, terminal_no_live_ticket=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "execution", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, execution, out = args.runtime.resolve(strict=True), args.execution.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    qualifier = root / "authoring/ssh_endpoint_setup/qualify_master.py"
    original = root / "authoring/ssh_master_lifecycle/qualify_owner.py"
    module = load(qualifier, "endpoint_master_execution_reader")
    base = load(original, "endpoint_original_kernel_reader")
    raw_report = (execution / "worker-report.json").read_bytes()
    report = json.loads(raw_report)
    assert report["status"] == "NATIVE_ENDPOINT_MASTER_PASS"
    assert report["qualifier"] == PIN(qualifier.read_bytes()) and report["original_observer"] == PIN(original.read_bytes())
    cases, inputs = [], {}
    for case in report["cases"]:
        for index, request in enumerate(case["requests"]):
            folder = execution / case["name"] / str(index)
            wire = (folder / "request.bin").read_bytes()
            assert PIN(wire) == request["request"] and wire[:8] == b"HSMOQ001"
            assert U(wire, 16) == request["owner"] and [U(wire, 56), U(wire, 64)] == request["original_deadline"]
            assert wire[128 + U(wire, 88):128 + U(wire, 88) + U(wire, 96)].decode() == request["target"]
            events_raw = (folder / "endpoint-events.bin").read_bytes()
            assert PIN(events_raw) == request["native_close"]["events_identity"] and len(events_raw) % 256 == 0
            actual = []
            for at in range(0, len(events_raw), 256):
                raw = events_raw[at:at + 256]
                assert raw[:8] == b"HSER0001" and U(raw, 24) == 7 and U(raw, 120) == 0
                actual.append(dict(status=U(raw, 8), reason=U(raw, 16), owner=U(raw, 32),
                    ticket=U(raw, 40), sequence=U(raw, 48), phase=U(raw, 56),
                    deadline=[U(raw, 64), U(raw, 72)], clock_ns=U(raw, 80) * 10**9 + U(raw, 88),
                    live_count=U(raw, 96), revision=U(raw, 112)))
            assert actual == request["native_close"]["events"]
            for i, expected in enumerate(request["results"], 1):
                raw = (folder / f"result-{i}.bin").read_bytes()
                assert PIN(raw) == expected
                if raw[:8] == b"HSMOR001":
                    value = dict(endpoint=False, **base.decoded(raw))
                    assert value == request["terminal"] or value == request.get("ready")
                else:
                    assert raw[:8] == b"HSER0001" and U(raw, 8) == 5
                    value = dict(endpoint=True, status=U(raw, 8), reason=U(raw, 16),
                        ticket=U(raw, 40), owner=U(raw, 32), deadline=[U(raw, 64), U(raw, 72)], diagnostic=raw[128:].decode())
                    assert value == request["terminal"]
                inputs[str((folder / f"result-{i}.bin").relative_to(execution))] = PIN(raw)
            trace = (folder / "native.trace").read_bytes()
            assert PIN(trace) == request["native_close"]["trace"]
            observed = module.verify_trace(base, SimpleNamespace(native=request["native_capsule"], trace=folder / "native.trace"),
                                           request["terminal"], request["target"])
            assert observed == request["actual_kernel_control"]
            for name in ("request.bin", "endpoint-events.bin", "native.trace"):
                inputs[str((folder / name).relative_to(execution))] = PIN((folder / name).read_bytes())
        terminal = (execution / case["name"] / "registry-terminal.bin").read_bytes()
        assert PIN(terminal) == case["terminal_registry"] and terminal[:8] == b"HSEW0001"
        assert U(terminal, 24) == 64 and U(terminal, 32) == 0 and not any(terminal[64:])
        inputs[case["name"] + "/registry-terminal.bin"] = PIN(terminal)
        blocked = execution / case["name"] / "registry-blocked.bin"
        if blocked.exists():
            inputs[case["name"] + "/registry-blocked.bin"] = PIN(blocked.read_bytes())
        cases.append(dict(name=case["name"], passed=True, **validate_case(case)))

    original_case = report["cases"][0]
    variants = []
    changed = copy.deepcopy(original_case)
    changed["requests"][0]["native_close"]["events"] = [e for e in changed["requests"][0]["native_close"]["events"] if e["status"] != 4]
    variants.append(("same-target-successor-without-original-READY-release", changed))
    changed = copy.deepcopy(original_case)
    changed["requests"][1]["target"] += "-different-endpoint"
    variants.append(("waiting-ticket-rebound-to-another-target", changed))
    changed = copy.deepcopy(original_case)
    changed["requests"][1]["native_close"]["events"][1]["deadline"][0] += 1
    variants.append(("original-deadline-extended-after-wait", changed))
    changed = copy.deepcopy(original_case)
    for event in changed["requests"][1]["native_close"]["events"]:
        if event["status"] == 3:
            event["ticket"] += 1
    variants.append(("held-acknowledgement-substitutes-original-ticket", changed))
    changed = copy.deepcopy(original_case)
    changed["requests"][1]["native_close"]["events"][0]["status"] = 2
    changed["requests"][1]["native_close"]["events"][0]["phase"] = 2
    variants.append(("second-reservation-while-original-setup-held", changed))
    changed = copy.deepcopy(original_case)
    changed["simultaneous_original_ready_masters"] = 10
    variants.append(("MaxSessions-sized-active-master-count-gate", changed))
    changed = copy.deepcopy(original_case)
    changed["requests"][1]["native_close"]["events"][0]["live_count"] += 1
    variants.append(("registry-live-count-invented", changed))
    rejected = []
    for name, case in variants:
        try:
            validate_case(case)
        except AssertionError:
            raw = (json.dumps(case, sort_keys=True, indent=2) + "\n").encode()
            path = out / ("reject-" + name + ".json")
            path.write_bytes(raw)
            rejected.append(dict(name=name, rejected=True, synthetic_mutation=True, input=PIN(raw)))
        else:
            raise AssertionError("semantic mutation was admitted: " + name)
    result = dict(schema="hepta.runtime.ssh-endpoint-setup.transition-readback.v1", status="NATIVE_ENDPOINT_TRANSITIONS_PASS",
        execution_report=PIN(raw_report), qualifier=PIN(Path(__file__).read_bytes()),
        original_qualifier=PIN(qualifier.read_bytes()), original_master_observer=PIN(original.read_bytes()),
        cases=cases, inputs=inputs, negative_controls=rejected, physical_effects_replayed=False,
        trace_is_complete_for_declared_syscall_filter=True, trace_does_not_include_all_syscalls=True,
        production_endpoint_registry_integrated=False, complete_master_passenger_composition=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    (out / "RESULT.json").write_bytes(raw)
    print(json.dumps(dict(status=result["status"], cases=len(cases), actual_native_invocations=sum(len(c["requests"]) for c in report["cases"]),
                         rejected=len(rejected), result=PIN(raw))))


if __name__ == "__main__":
    main()
