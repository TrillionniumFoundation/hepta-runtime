#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe native original-child retirement, then test native receipt refusals.

The static capsule creates, signals and reaps its own fixed child tree. Python
only starts that executable and inspects its bytes and kernel trace. The second
group explicitly uses synthetic receipts to exercise otherwise rare failures.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
U = lambda raw, offset=0: struct.unpack_from("<Q", raw, offset)[0]
MAXIMUM, WAIT, INVALID = (1 << 64) - 1, 0xFFFFFFDF, 0xFFFFFFFF
TRACE = "process,signal,wait4,waitid,setpgid,getpgrp,prctl,write"


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def events(raw):
    complete, pending = [], {}
    for index, line in enumerate(raw.splitlines()):
        match = re.match(r"^(\d+)\s+(.*)$", line)
        if not match:
            continue
        pid, body = int(match[1]), match[2]
        resumed = re.match(r"^<\.\.\. (\w+) resumed>(.*)$", body)
        if resumed:
            start, prior = pending.pop(pid)
            assert prior.startswith(resumed[1] + "("), (prior, body)
            complete.append((start, pid, re.sub(r"\s+=\s+", " = ", prior.rstrip() + resumed[2].lstrip())))
        elif body.endswith("<unfinished ...>"):
            assert pid not in pending
            pending[pid] = index, body.removesuffix("<unfinished ...>")
        elif re.match(r"^\w+\(", body):
            complete.append((index, pid, re.sub(r"\s+=\s+", " = ", body)))
    # A killed pause/nanosleep has no syscall return, which is not a wait receipt.
    assert all(body.startswith(("pause(", "nanosleep(")) for _, body in pending.values()), pending
    return sorted(complete)


def check_capture(directory, mode, executable):
    raw, trace = directory.joinpath(f"{mode}.bin").read_bytes(), directory.joinpath(f"{mode}.trace").read_text()
    assert directory.joinpath(f"{mode}.stderr").read_bytes() == b""
    count = 2 if mode == 5 else 1
    assert len(raw) == (count + 1) * 160
    results, meta = [raw[i * 160:(i + 1) * 160] for i in range(count)], raw[-160:]
    assert meta[:8] == b"HSGCF001" and U(meta, 8) == mode and U(meta, 120) == count
    controller, original, group, descendant = [U(meta, at) for at in (16, 24, 32, 40)]
    assert controller > 1 and original > 1 and group == original and controller != original
    for result in results:
        assert result[:8] == b"HSGCR001" and U(result, 16) == mode + 1
        assert U(result, 24) and U(result, 32) and U(result, 40) == original
        assert U(result, 48) == (0, 0, 0, 1, 0, 2)[mode]
        assert U(result, 8) == (0, 0, 0, 1, 0, 1)[mode]
        assert U(result, 72) == (1, 1, 1, 0, 1, 0)[mode]
        assert U(result, 80) == (0, 0, 0, 1, 0, 0)[mode]
        assert U(result, 56) == (0, 0, 0, 0, 3, 0)[mode]
        assert U(result, 64) == U(result, 144) == U(result, 152) == 0
    assert U(meta, 72) == (1, 1, 0, 0, 1, 0)[mode]
    assert (U(meta, 80) >= 1) == (mode in (0, 1, 4))
    assert U(meta, 96) == 1 and U(meta, 104) == (mode == 5)
    assert U(meta, 144) == 0
    records = events(trace)
    own = [(at, body) for at, pid, body in records if pid == controller]
    original_calls = [(at, body) for at, pid, body in records if pid == original]
    assert sum(body.startswith("execve(") for _, _, body in records) == 1
    assert any(body.startswith(f'execve("{executable}",') for _, body in own)
    assert any(body.startswith("fork()") and body.endswith(f"= {original}") for _, body in own)
    assert any(body == "setpgid(0, 0) = 0" for _, body in original_calls)
    assert any(body == f"getpgrp() = {original}" for _, body in original_calls)
    group_signals = [(at, body) for at, body in own if body.startswith(f"kill(-{original}, SIGKILL)")]
    original_waits = [(at, body) for at, body in own if body.startswith(f"wait4({original},")]
    result_writes = [(at, body) for at, body in own if body.startswith('write(1, "HSGCR001')]
    assert len(result_writes) == count
    assert all(body.startswith(f"kill(-{original}, SIGKILL)") for _, body in own if body.startswith("kill("))
    if mode in (0, 1, 4):
        assert len(group_signals) == 1 and original_waits
        assert group_signals[0][0] < min(at for at, _ in original_waits)
        assert any(body.endswith(f"= {original}") for _, body in original_waits)
        assert max(at for at, _ in original_waits) < result_writes[0][0]
        if mode == 4:
            assert "= -1 ESRCH" in group_signals[0][1]
        else:
            assert group_signals[0][1].endswith("= 0")
    elif mode in (2, 3):
        assert not group_signals and U(meta, 56) == original
        assert any(body.endswith(f"= {original}") for _, body in original_waits)
        if mode == 3:
            assert any("= -1 ECHILD" in body for _, body in original_waits)
    else:
        assert len(group_signals) == 1 and original_waits
        assert result_writes[-1][0] < group_signals[0][0] < original_waits[0][0]
        assert results[0][88:128] == results[1][88:128], "repeat changed cleanup deadline or sequence"
        assert U(meta, 128) == 9
    if mode in (0, 1):
        assert descendant > 1 and U(meta, 112) == 9 and U(meta, 152) == descendant
        assert any(re.match(rf"^{descendant}\s+\+\+\+ killed by SIGKILL", line) for line in trace.splitlines())
        assert any(body.startswith(f"wait4({descendant},") and body.endswith(f"= {descendant}")
                   for _, body in own), "original adopted descendant has no actual wait receipt"
    if mode in (1, 4):
        assert U(meta, 48) == original
        nonconsuming = [(at, body) for at, body in own if body.startswith(f"waitid(P_PID, {original},")]
        assert len(nonconsuming) == 1 and "WNOWAIT" in nonconsuming[0][1]
        assert nonconsuming[0][0] < group_signals[0][0]
    # A later /proc lookup of these bare numbers could observe PID reuse. The
    # creating parent's actual original wait is the identity-bound evidence.
    return dict(mode=mode, name=("live leader and descendant", "unreaped exited leader and live descendant",
        "confirmed earlier original reap", "prior ECHILD from explicitly preconsumed fixture child",
        "missing original group still confirms original wait", "expired persisted deadline and repeat")[mode],
        passed=True, original_pid=original, original_group=group, descendant_pid=descendant,
        hia_signal_count=U(meta, 72), hia_wait_count=U(meta, 80), hia_poll_count=U(meta, 88),
        fixture_recovery_after_results=bool(U(meta, 104)),
        result=PIN(directory / f"{mode}.bin"), trace=PIN(directory / f"{mode}.trace"))


def request(**changes):
    values = dict(operation=0, generation=7, registry=11, child=13, pid=123456, isolated=1,
                  reaped=0, failed=0, deadline_set=0, deadline_sec=0, deadline_ns=0,
                  now_sec=100, now_ns=100, status=0, reserved=0)
    values.update(changes)
    return b"HSGCQ001" + Q(*values.values())


def ack(effect, value=0, status=0, seconds=100, nanos=101):
    return b"HSGCA001" + Q(7, U(effect, 16), U(effect, 8), value & MAXIMUM, status,
                          seconds, nanos, 0, 0, 0, 0, 0, 0, 0, 0)


def control_cases(module):
    cases = []

    def pass_case(name):
        cases.append(dict(name=name, passed=True, synthetic_receipts=True, physical_effects_executed=False))

    def invoke(session, wire, expected):
        code, output, work = session.invoke_raw(wire)
        assert code == expected, (code, expected, wire.hex(), output.hex())
        return output, work

    def session():
        return module.session(output_capacity=160, workspace_capacity=256)

    for changes in (dict(generation=0), dict(registry=0), dict(child=0), dict(pid=0), dict(pid=1 << 31),
                    dict(isolated=0), dict(reaped=2), dict(failed=2), dict(deadline_set=2),
                    dict(deadline_ns=1000000000), dict(now_ns=1000000000), dict(now_sec=MAXIMUM-2),
                    dict(status=1), dict(reserved=1)):
        with session() as s:
            _, work = invoke(s, request(**changes), INVALID)
            assert work == bytes(256)
        pass_case("initial-refusal-" + json.dumps(changes, sort_keys=True))
    with session() as s:
        effect, baseline = invoke(s, request(), WAIT)
        assert U(effect, 8) == 1 and U(effect, 24) == (-123456 & MAXIMUM) and U(effect, 32) == 9
        assert U(baseline, 72) == 103 and U(baseline, 80) == 100
        original = ack(effect)
        for offset, value, label in ((8, 8, "generation"), (16, 2, "sequence"), (24, 2, "operation"),
                                    (32, 1, "positive-signal-return"), (40, 1, "signal-status"),
                                    (48, 99, "clock-seconds"), (56, 99, "clock-nanoseconds"),
                                    (56, 1000000000, "nanoseconds-range"), (64, 1, "reserved")):
            bad = original[:offset] + Q(value) + original[offset+8:]
            _, work = invoke(s, bad, INVALID)
            assert work == baseline
            pass_case("ack-refusal-" + label)
        _, work = invoke(s, request(operation=1), INVALID)
        assert work == baseline
        pass_case("restart-refused-during-pending-effect")
        effect, baseline = invoke(s, original, WAIT)
        assert U(effect, 8) == 2 and U(effect, 24) == 123456
        for value, status, label in ((123457, 0, "foreign-pid"), (123456, 127, "stop-is-not-reap"),
                                     (-4096, 0, "invalid-errno"), (0, 1, "status-without-reap")):
            _, work = invoke(s, ack(effect, value, status), INVALID)
            assert work == baseline
            pass_case("wait-refusal-" + label)
        result, final = invoke(s, ack(effect, 123456, 9), 160)
        assert U(result, 72) == 1 and U(result, 104) == 9
        _, work = invoke(s, ack(effect, 123456, 9), INVALID)
        assert work == final
        pass_case("completed-reap-refuses-replayed-ack")
    with session() as s:
        effect, _ = invoke(s, request(), WAIT)
        effect, _ = invoke(s, ack(effect, -3, seconds=104), WAIT)
        assert U(effect, 8) == 2
        result, _ = invoke(s, ack(effect, 123456, seconds=104), 160)
        assert U(result, 8) == 0 and U(result, 56) == 3 and U(result, 72) == 1
        pass_case("signal-error-and-late-clock-still-confirm-original-wait")
    with session() as s:
        effect, _ = invoke(s, request(), WAIT)
        effect, _ = invoke(s, ack(effect, -1), WAIT)
        result, _ = invoke(s, ack(effect, -10), 160)
        assert U(result, 48) == 3 and U(result, 56) == 1 and U(result, 64) == 10 and U(result, 80) == 1
        repeated, _ = invoke(s, request(operation=1, now_ns=200), 160)
        assert U(repeated, 48) == 1 and repeated[88:128] == result[88:128]
        pass_case("failed-wait-retains-custody-and-refuses-later-signal")
    for reaped in (False, True):
        with session() as s:
            effect, _ = invoke(s, request(), WAIT)
            effect, _ = invoke(s, ack(effect), WAIT)
            effect, _ = invoke(s, ack(effect, 0), WAIT)
            assert U(effect, 8) == 3 and U(effect, 32) == 10000000
            effect, _ = invoke(s, ack(effect, seconds=103, nanos=100), WAIT)
            assert U(effect, 8) == 2, "late wake omitted original wait"
            result, _ = invoke(s, ack(effect, 123456 if reaped else 0, seconds=103, nanos=100), 160)
            assert U(result, 72) == reaped and U(result, 48) == (0 if reaped else 2)
            repeated, _ = invoke(s, request(operation=1, now_sec=200), 160)
            assert repeated[88:128] == result[88:128]
            pass_case("final-wait-before-timeout-" + ("reaped" if reaped else "custody-retained"))
    with session() as s:
        effect, _ = invoke(s, request(deadline_set=1, deadline_sec=100, deadline_ns=200), WAIT)
        effect, _ = invoke(s, ack(effect), WAIT)
        effect, _ = invoke(s, ack(effect, nanos=150), WAIT)
        assert U(effect, 8) == 3 and U(effect, 32) == 50
        pass_case("poll-capped-to-original-remaining-fifty-nanoseconds")
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--captured", type=Path)
    parser.add_argument("--capture-job", default=None)
    args = parser.parse_args()
    root, build, out = args.runtime.resolve(strict=True), args.build.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    metadata = json.loads((build / "BUILD.json").read_bytes())
    executable = build / "original-group"
    assert PIN(executable) == metadata["executable"] and PIN(build / "group.bin") == metadata["image"]
    assert metadata["inputs"] == {name: PIN(root / name) for name in metadata["inputs"]}
    inputs = {"build": PIN(build / "BUILD.json"), "qualifier": PIN(Path(__file__)),
              "loader": PIN(root / "scripts/hia_native_loader.py")}
    captures = args.captured.resolve(strict=True) if args.captured else out
    report = dict(schema="hepta.runtime.ssh-original-group.qualification.v1", status="RUNNING",
        build=metadata, inputs=inputs, retained_capture_job=args.capture_job,
        capture_reexecuted=not bool(args.captured), cases=[], receipt_controls=[],
        native_retirement_control_qualified=False, current_unix_master_transport_qualified=False,
        public_route_qualified=False, production_activated=False)
    save(out / "report.json", report)
    for mode in range(6):
        if not args.captured:
            command = ["/usr/bin/strace", "-f", "-s", "200", "-o", str(out / f"{mode}.trace"),
                       "-e", "trace=" + TRACE, str(executable), str(mode)]
            result = subprocess.run(command, capture_output=True, timeout=10, start_new_session=True)
            (out / f"{mode}.bin").write_bytes(result.stdout)
            (out / f"{mode}.stderr").write_bytes(result.stderr)
            assert result.returncode == 0 and result.stderr == b"", (mode, result.returncode, result.stderr)
        report["cases"].append(check_capture(captures, mode, executable))
        save(out / "report.json", report)
        print("NATIVE_ORIGINAL_GROUP_PASS", mode, flush=True)
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_loader import NativeModule
    manifest = Path(metadata["manifest_path"])
    assert PIN(manifest) == metadata["manifest"]
    with NativeModule(manifest, manifest_sha256=metadata["manifest"]["sha256"]) as module:
        report["receipt_controls"] = control_cases(module)
    assert inputs == {"build": PIN(build / "BUILD.json"), "qualifier": PIN(Path(__file__)),
                      "loader": PIN(root / "scripts/hia_native_loader.py")}
    assert PIN(executable) == metadata["executable"] and PIN(build / "group.bin") == metadata["image"]
    report.update(status="NATIVE_ORIGINAL_GROUP_PASS", native_retirement_control_qualified=True)
    save(out / "report.json", report)
    print(json.dumps(dict(status=report["status"], actual_process_cases=len(report["cases"]),
                         synthetic_receipt_controls=len(report["receipt_controls"]), report=PIN(out / "report.json"))))


if __name__ == "__main__":
    main()
