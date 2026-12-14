#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile and execute public host selectors and the retained typed call owner.

Installed configuration and transport replies in this observer are explicit
fixtures. They establish neither installed authority nor public SSH routing.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys

Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
U = lambda raw, offset=0: struct.unpack_from("<Q", raw, offset)[0]
PIN = lambda path: {"bytes": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
FIRST_ERROR, CALL, DELIVERY, DROPPED = 0xFFFF0000, 0xFFFFFFF0, 0xFFFFFFCD, 0xFFFFFFF7


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def message(body, status=0):
    return b"HRCFGM01" + Q(status, 0, len(body)) + body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler", "bootstrap", "probes", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    sources = {
        "frontend": root / "native/public_host_processes_frontend.hepta",
        "config": root / "native/public_host_processes_config_v1.hepta",
        "params": root / "native/host_processes_params.hepta",
        "gateway": root / "native/host_processes_call.hepta",
        "prior-selector": args.probes / "prior.hepta",
        "current-selector": args.probes / "current.hepta",
    }
    inputs = {name: PIN(path) for name, path in sources.items()}
    baseline_registry = root / "authoring/host_processes_public/retained_registry.json"
    require(PIN(baseline_registry) == {"bytes": 19611,
            "sha256": "1e5d021ae7a48df2882f302a94618272091dcbf0f03afb87b5462dff4aff67b1"},
            "complete retained registry fixture differs")
    paths = (root / "scripts/hia_native_build.py", root / "scripts/hia_native_loader.py",
             baseline_registry, Path(__file__))
    inputs.update({str(path): PIN(path) for path in paths})
    (out / "build").mkdir()
    shutil.copytree(args.bootstrap, out / "build/bootstrap")
    sys.path.insert(0, str(root / "scripts"))
    import hia_native_build
    from hia_native_loader import NativeModule
    require(hia_native_build.HEPTA_GENERATION_SHA256 ==
            "bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0",
            "independent compiler generation pin is absent")
    builder = hia_native_build.NativeBuild(args.compiler, out / "build")
    manifests = {}
    for name, source in sources.items():
        manifests[name] = builder.compile(name, source, standalone=None)
        print("COMPILED", name, flush=True)
    modules = {name: NativeModule(path, manifest_sha256=PIN(path)["sha256"])
               for name, path in manifests.items()}
    report = dict(schema="hepta.runtime.public-host-processes.native-policy.v1", status="RUNNING",
                  inputs=inputs, manifests={name: PIN(path) for name, path in manifests.items()},
                  installed_configuration_fixture=True, transport_capture_fixture=True,
                  public_route_qualified=False, whole_runtime_replaced=False,
                  production_activated=False, cases=[])

    def record(name, **detail):
        report["cases"].append(dict(name=name, passed=True, **detail))
        save(out / "report.json", report)

    def params(value):
        raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        wire = b"HPPRQ001" + Q(len(raw), 1) + raw
        code, result, _ = modules["params"].invoke_raw(wire, output_capacity=2 << 20, workspace_capacity=4 << 20)
        require(code == 256 and result[:8] == b"HPPRR001", (code, result[:128].hex()))
        extent = 256 + U(result, 56 if U(result, 8) == 0 else 72)
        return code, result[:extent]

    def invoke_config(wire):
        code, result, _ = modules["config"].invoke_raw(wire, output_capacity=2 << 20, workspace_capacity=4 << 20)
        require(code < FIRST_ERROR and result[:8] == b"HRCFGM01", (code, result[:128].hex()))
        require(code == 32 + U(result, 24), "native config result extent differs")
        return code, result[:code]

    def gateway(value, *, configuration_error=None, policy_error=None, cancel=False, large=False,
                malformed_capture=None, forged_sequence=False):
        raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        wire = b"HPCGQ002" + Q(1, len(raw), 0, 0, 0) + raw
        target = b"fixture-host-target"
        expected_result = (b"x" * 1500 if large else b"native-result-fixture")
        events, cache = [], {}
        with modules["gateway"].session(output_capacity=2 << 20, workspace_capacity=4 << 20) as session:
            for step in range(64):
                code, result, workspace = session.invoke_raw(wire)
                if code != CALL:
                    if code >= FIRST_ERROR:
                        return code, b"", events
                    require(result[:8] == b"HRCFGM01" and code == 32
                            and 32 + U(result, 24) <= len(result),
                            (code, result[:128].hex()))
                    return code, result[:32 + U(result, 24)], events
                action = workspace[256:368]
                require(action[:8] == b"HPCGA001", "gateway action identity differs")
                sequence, role, redelivery, input_at, input_size, output_at, output_capacity = struct.unpack_from("<7Q", action, 8)
                require(input_at + input_size <= len(workspace)
                        and output_at + output_capacity <= len(workspace), "gateway child span escaped")
                incoming = workspace[input_at:input_at + input_size]
                if redelivery:
                    require(sequence in cache and cache[sequence][0] == incoming,
                            "delivery repeated a child operation")
                else:
                    require(sequence not in cache, "gateway reused a child sequence")
                    if role == 0:
                        require(incoming[:8] == b"HPPRQ001", "typed child magic differs")
                        response = params(value)
                    elif role == 1:
                        require(incoming == b"HRCFGQ01" + Q(16, 0), "installed owner query differs")
                        payload = message(configuration_error or b"explicit-installed-snapshot-fixture",
                                          1 if configuration_error is not None else 0)
                        response = len(payload), payload
                    elif role == 2:
                        require(incoming[:8] == b"HPCFQ001", "host policy child magic differs")
                        host_size = U(incoming, 8)
                        require(incoming[32:32 + host_size] == value["host"].encode(), "configured host changed")
                        if configuration_error is not None:
                            response = invoke_config(incoming)
                        else:
                            payload = message(policy_error, 1) if policy_error is not None else message(
                                b"HPCFI001" + Q(0, len(target)) + target)
                            response = len(payload), payload
                    elif role == 3:
                        after = value.get("after_pid") or 0
                        limit = value.get("limit")
                        limit = 64 if limit is None else max(1, min(limit, 128))
                        expected = b"HPCPQ001" + Q(0, len(target), 32, 20000000000, 0, 0, 0)
                        expected += target + b"HPNQ0001" + Q(after, limit, 0)
                        require(incoming == expected, "native gateway changed fixed capture request")
                        payload = b"HPCPR001" + Q(0, 0, 0, 0, 2, 0, 0) + b"{}"
                        if malformed_capture is not None:
                            payload = bytearray(payload)
                            payload[malformed_capture] ^= 1
                            payload = bytes(payload)
                        response = (DROPPED, b"") if cancel else (64, payload)
                    elif role == 4:
                        require(incoming == b"HPRRQ001" + Q(0, 0, 0, 0, 2, 0, len(target)) + b"{}" + target,
                                "native gateway changed retained capture or configured target")
                        payload = message(expected_result)
                        response = len(payload), payload
                    else:
                        raise AssertionError(("unexpected child", role))
                    cache[sequence] = incoming, response
                _, (child_code, payload) = cache[sequence]
                completion = DELIVERY if len(payload) > output_capacity else child_code
                if completion != DELIVERY:
                    ctypes.memmove(ctypes.addressof(session._workspace) + output_at, payload, len(payload))
                receipt_sequence = sequence + 1 if forged_sequence else sequence
                for offset, word in ((64, receipt_sequence), (72, completion), (96, len(payload))):
                    ctypes.memmove(ctypes.addressof(session._workspace) + 256 + offset, Q(word), 8)
                events.append(dict(sequence=sequence, role=role, redelivery=redelivery,
                                   completion=completion, bytes=len(payload)))
        raise AssertionError("gateway did not terminate")

    save(out / "report.json", report)
    try:
        registry = json.loads(baseline_registry.read_bytes())["source_registration"]
        registered = {row["name"]: row["tool_selector"] for row in registry["routes"]}
        declarations = sorted(set(registry["registered_tools"]) | set(registry["unregistered_tools"]))
        require(len(declarations) == 136 and len(registered) == 35, "retained declaration inventory differs")
        names = [name.encode() for name in declarations]
        names += [b"", b"HOST_PROCESSES", b"host_processes\0", b" host_processes", b"host_processes ",
                  "host_进程".encode(), b"host_process", b"host_processess", b"\0" * 14]
        for at in range(len(b"host_processes")):
            for byte in (0, 255, ord("X")):
                damaged = bytearray(b"host_processes")
                damaged[at] = byte
                names.append(bytes(damaged))
        for index, name in enumerate(names):
            results = []
            for label in ("prior-selector", "current-selector"):
                code, result, _ = modules[label].invoke_raw(name, output_capacity=16, workspace_capacity=8192)
                require(code == 16, (label, name, code))
                results.append(result[:16])
            prior_expected = registered.get(name.decode("utf-8", "replace"), 0)
            require(U(results[0]) == prior_expected, (name, U(results[0]), prior_expected))
            if name == b"host_processes":
                require(results[1] == Q(44, int.from_bytes(b"HPCGQ002", "little")), "new selector or call magic differs")
            else:
                require(results[1] == results[0], ("retained selector changed", name))
            record("native-selector-" + str(index), name_hex=name.hex(), before_hex=results[0].hex(), after_hex=results[1].hex())
        for index, value in enumerate((
                {"host": "rog"}, {"host": "雪"}, {"host": "line\nquote\""},
                {"host": "rog", "after_pid": None, "limit": None},
                {"host": "rog", "after_pid": 4294967295, "limit": 0},
                {"host": "rog", "after_pid": 1, "limit": 1},
                {"host": "rog", "after_pid": 7, "limit": 65535})):
            _, result = params(value)
            limit = value.get("limit")
            expected_limit = 64 if limit is None else max(1, min(limit, 128))
            require(U(result, 8) == 0 and U(result, 16) == 1
                    and U(result, 24) == (value.get("after_pid") or 0)
                    and U(result, 32) == expected_limit and result[256:] == value["host"].encode(),
                    ("typed projection differs", value, result[:128].hex()))
            record("typed-valid-" + str(index), input=value, output_hex=result.hex())
            code, completed, events = gateway(value)
            require(code < FIRST_ERROR and completed == message(b"native-result-fixture"), "complete gateway reply differs")
            require([event["role"] for event in events if not event["redelivery"]] == [0, 1, 2, 3, 4], "native child ordering differs")
            record("gateway-complete-" + str(index), events=events)
        for index, value in enumerate(({}, {"host": None}, {"host": 1}, {"host": "rog", "extra": 1},
                {"host": "rog", "after_pid": -1}, {"host": "rog", "after_pid": 4294967296},
                {"host": "rog", "limit": -1}, {"host": "rog", "limit": 65536},
                {"host": "rog", "limit": 1.5}, {"host": "rog", "after_pid": True})):
            _, typed = params(value)
            require(U(typed, 8) == 1 and typed[256:], "invalid typed value was accepted")
            code, completed, events = gateway(value)
            require(code < FIRST_ERROR and U(completed, 8) == 2 and completed[32:] == typed[256:], "typed error not retained")
            require([event["role"] for event in events if not event["redelivery"]] == [0], "invalid typed value reached installed configuration")
            record("typed-refusal-" + str(index), input=value, events=events, error=typed[256:].decode())
        for index, error in enumerate((b"runtime tools are disabled; start with --runtime-config <file>", b"original-installed-error")):
            code, completed, events = gateway({"host": "rog"}, configuration_error=error)
            require(code < FIRST_ERROR and completed == message(error, 1), "actual native config error changed")
            require([event["role"] for event in events if not event["redelivery"]] == [0, 1, 2], "configuration error reached capture")
            record("actual-config-error-" + str(index), events=events)
        for index, error in enumerate((b"operator process inspection is disabled", b"host is isolated")):
            code, completed, events = gateway({"host": "rog"}, policy_error=error)
            require(code < FIRST_ERROR and completed == message(error, 1), "policy refusal changed")
            require([event["role"] for event in events if not event["redelivery"]] == [0, 1, 2], "policy refusal reached capture")
            record("policy-reply-fixture-" + str(index), events=events)
        code, completed, events = gateway({"host": "rog"}, cancel=True)
        require(code == DROPPED and not completed and events[-1]["role"] == 3, "cancelled capture was retried or published")
        record("capture-cancellation", events=events)
        for offset in (0, 16, 24, 40, 48, 56):
            code, _, events = gateway({"host": "rog"}, malformed_capture=offset)
            require(code == 0xFFFFFFFF and events[-1]["role"] == 3, ("malformed capture accepted", offset, code))
            record("capture-refusal-" + str(offset), events=events)
        code, _, events = gateway({"host": "rog"}, forged_sequence=True)
        require(code == 0xFFFFFFFF, "forged completion sequence accepted")
        record("completion-sequence-refusal", events=events)
        code, completed, events = gateway({"host": "rog"}, large=True)
        require(code < FIRST_ERROR and completed == message(b"x" * 1500), "large retained result differs")
        require(any(event["redelivery"] for event in events), "oversized completion did not exercise delivery")
        record("retained-result-delivery", events=events)
        builder._recheck()
        observed = {name: PIN(path) for name, path in sources.items()}
        observed.update({str(path): PIN(path) for path in paths})
        require(inputs == observed, "qualification input changed")
        report["status"] = "NATIVE_POLICY_PASS"
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        for module in modules.values():
            module.close()
        save(out / "report.json", report)
    print(json.dumps({"status": report["status"], "cases": len(report["cases"]), "output": str(out)}))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
