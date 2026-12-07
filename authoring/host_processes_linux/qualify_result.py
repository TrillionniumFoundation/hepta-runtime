#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Pass real SSH stdout through the HIA result/serde/pretty continuation.

The observer transports requested child spans and cached delivery receipts.
Every parser, result decision, error message and pretty-printed byte comes
from the actual compiled HIA child image.
"""
import argparse
import base64
import ctypes
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
U = lambda raw, offset=0: struct.unpack_from("<Q", raw, offset)[0]
FIRST_ERROR, CALL, DELIVERY = 0xFFFF0000, 0xFFFFFFF0, 0xFFFFFFCD


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def frame(stdout=b"", stderr=b"", code=0):
    return b"HPRRQ001" + Q(0, 0, 0, code, len(stdout), len(stderr), 0) + stdout + stderr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler", "bootstrap", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    captured = parser.add_mutually_exclusive_group(required=True)
    captured.add_argument("--ssh-report", type=Path)
    captured.add_argument("--native-capture", type=Path)
    args = parser.parse_args()
    root, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    names = ("host_processes_result", "serde_error", "serde_json", "host_processes_result_pretty",
             "host_processes_result_error")
    paths = ["native/" + name + ".hepta" for name in names]
    paths += ["scripts/hia_native_build.py", "scripts/hia_native_loader.py",
              "authoring/host_processes_linux/qualify_result.py"]
    before = {path: PIN(root / path) for path in paths}
    capture_cases, data_inputs = [], {}
    if args.native_capture:
        capture_report = args.native_capture / "report.json"
        data_inputs["native-capture-report"] = capture_report
        source = json.loads(capture_report.read_bytes())
        assert source["status"] == "NATIVE_CAPTURE_PASS" and not source["cleanup_errors"]
        target = source["target"].encode()
        for label in ("real-helper-success", "real-helper-empty-page", "original-twenty-second-deadline"):
            path = args.native_capture / label / "stdout.bin"
            recorded = next(row for row in source["cases"] if row["name"] == label)
            assert recorded["passed"] and PIN(path) == recorded["stdout"]
            raw = path.read_bytes()
            assert raw[:8] == b"HPCPR001" and U(raw, 56) == 0
            assert len(raw) == 64 + U(raw, 40) + U(raw, 48)
            wire = b"HPRRQ001" + raw[8:56] + Q(len(target)) + raw[64:] + target
            if label == "original-twenty-second-deadline":
                assert raw[8:] == Q(1, 703, 0, 0, 0, 0, 0)
                # This is the fixed actor's frozen direct contract. Current
                # Unix owned-master semantics remain a separate obligation.
                expected = b"direct SSH original deadline expired; no automatic retry"
                is_error = 1
            else:
                assert raw[8:40] == Q(0, 0, 0, 0) and U(raw, 48) == 0
                expected = json.dumps(json.loads(raw[64:]), sort_keys=True, ensure_ascii=False, indent=2).encode()
                is_error = 0
            capture_cases.append((label, wire, expected, is_error))
            data_inputs["native-capture-" + label] = path
    else:
        data_inputs["ssh-report"] = args.ssh_report
        ssh = json.loads(args.ssh_report.read_bytes())
        assert ssh["exit_code"] == 0 and ssh["stderr"]["bytes"] == 0
        actual = base64.b64decode(ssh["stdout_base64"], validate=True)
        assert hashlib.sha256(actual).hexdigest() == ssh["stdout"]["sha256"]
    before.update({name: PIN(path) for name, path in data_inputs.items()})
    (out / "build").mkdir()
    shutil.copytree(args.bootstrap, out / "build/bootstrap")
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_build import NativeBuild
    from hia_native_loader import NativeModule
    builder = NativeBuild(args.compiler, out / "build")
    manifests = {name: builder.compile(name.replace("_", "-"), root / ("native/" + name + ".hepta"),
                                      standalone=None) for name in names}
    modules = {name: NativeModule(path, manifest_sha256=PIN(path)["sha256"]) for name, path in manifests.items()}
    report = dict(schema="hepta.runtime.host-processes-linux.result-execution.v1", status="RUNNING",
        inputs=before, manifests={name: PIN(path) for name, path in manifests.items()},
        public_route_qualified=False, production_activated=False, production_transport_implemented=False,
        retained_native_capture=bool(args.native_capture), ssh_application_reexecuted=False,
        current_unix_master_transport_qualified=False,
        cases=[])
    save(out / "report.json", report)

    def execute(label, wire):
        folder = out / label
        folder.mkdir()
        (folder / "request.bin").write_bytes(wire)
        cached, events = {}, []
        with modules[names[0]].session(output_capacity=2 << 20, workspace_capacity=4 << 20) as session:
            for step in range(50):
                code, result, workspace = session.invoke_raw(wire)
                if code != CALL:
                    assert code < FIRST_ERROR, (label, code, events, result[:128].hex())
                    assert result[:8] == b"HRCFGM01" and code == 32 + U(result, 24)
                    result = result[:code]
                    (folder / "result.bin").write_bytes(result)
                    save(folder / "events.json", events)
                    return result, events
                action = workspace[256:368]
                assert U(action) == 3544385963668164680
                sequence, role, redelivery, input_at, input_size, output_at, output_capacity = struct.unpack_from("<7Q", action, 8)
                assert role < 4 and input_at + input_size <= len(workspace) and output_at + output_capacity <= len(workspace)
                incoming = workspace[input_at:input_at + input_size]
                if redelivery:
                    assert sequence in cached and cached[sequence][0] == incoming
                else:
                    assert sequence not in cached
                    child_code, child_output, _ = modules[names[role + 1]].invoke_raw(incoming,
                        output_capacity=2 << 20, workspace_capacity=4 << 20)
                    assert child_code < FIRST_ERROR, (label, role, child_code, incoming.hex())
                    cached[sequence] = incoming, child_code, child_output[:child_code]
                    (folder / f"child-{sequence}-request.bin").write_bytes(incoming)
                    (folder / f"child-{sequence}-result.bin").write_bytes(child_output[:child_code])
                _, child_code, payload = cached[sequence]
                if len(payload) > output_capacity:
                    completion = DELIVERY
                else:
                    ctypes.memmove(ctypes.addressof(session._workspace) + output_at, payload, len(payload))
                    completion = child_code
                for offset, value in ((64, sequence), (72, completion), (96, len(payload))):
                    ctypes.memmove(ctypes.addressof(session._workspace) + 256 + offset, Q(value), 8)
                events.append(dict(sequence=sequence, role=role, redelivery=redelivery,
                                   native_child_code=child_code, completion=completion, bytes=len(payload)))
        raise AssertionError((label, "result continuation did not terminate"))

    def check(label, wire, expected, is_error):
        result, events = execute(label, wire)
        assert U(result, 8) == is_error and result[32:] == expected, (label, result[32:], expected)
        report["cases"].append(dict(name=label, passed=True, events=events,
                                   request=PIN(out / label / "request.bin"), result=PIN(out / label / "result.bin")))
        save(out / "report.json", report)
        print("NATIVE_RESULT_PASS", label, flush=True)
        return events

    try:
        if args.native_capture:
            for label, wire, expected, is_error in capture_cases:
                events = check(label, wire, expected, is_error)
                if label == "real-helper-success":
                    assert any(event["redelivery"] for event in events), "retained completed result was not redelivered"
                elif is_error:
                    assert len(events) == 1 and events[0]["role"] == 3, "transport error reached a JSON child"
        else:
            events = check("actual-ssh-helper-stdout", frame(actual),
                           json.dumps(json.loads(actual), sort_keys=True, ensure_ascii=False, indent=2).encode(), 0)
            assert any(event["redelivery"] for event in events), "retained oversized result delivery was not exercised"
            for index, value in enumerate((None, True, False, 0, -1, "quote\" slash\\ newline\n雪😀",
                                           [], {}, [1, {"b": 2, "a": "x"}], {"a": [], "b": {}, "c": [True]})):
                raw = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
                check(f"json-value-{index}", frame(raw), json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2).encode(), 0)
            prefix = b"operator process request failed (do not blindly retry a signal): "
            for index, stderr in enumerate((b"native helper missing\n", b"", b"invalid \xff stderr")):
                check(f"process-error-{index}", frame(b"ignored non-json", stderr, 127),
                      prefix + stderr.decode("utf-8", "replace").encode(), 1)
            for index, raw in enumerate((b"", b"{", b"[1,]", b"true false")):
                result, events = execute(f"json-invalid-{index}", frame(raw))
                assert U(result, 8) == 1 and result[32:] and len(events) == 1 and events[0]["role"] == 0
                report["cases"].append(dict(name=f"json-invalid-{index}", passed=True, events=events,
                                           error_text=result[32:].decode()))
        builder._recheck()
        assert before == {**{path: PIN(root / path) for path in paths},
                          **{name: PIN(path) for name, path in data_inputs.items()}}
        report["status"] = "NATIVE_RESULT_PASS"
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        for module in modules.values():
            module.close()
        save(out / "report.json", report)
    print(json.dumps(dict(status=report["status"], passed=len(report["cases"]), output=str(out))))


if __name__ == "__main__":
    main()
