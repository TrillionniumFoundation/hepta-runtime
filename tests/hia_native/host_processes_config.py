#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual native config projection versus original Rust lookup/permission code.

Snapshots are produced by the unchanged native typed JSON module. This is a
component fixture, not a replacement for installed-owner lifecycle admission.
"""
from __future__ import annotations

import argparse
import copy
import ctypes
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

INVALID = 0xFFFFFFFF
CAPACITY = 0xFFFFFFFE
GROW = 0xFFFFFFD0
DISABLED = b"runtime tools are disabled; start with --runtime-config <file>"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pack(*words):
    return struct.pack("<" + "Q" * len(words), *words)


def word(raw, offset):
    return struct.unpack_from("<Q", raw, offset)[0]


def response(status, payload):
    return b"HRCFGM01" + pack(status, 0, len(payload)) + payload


def request(host, owner):
    if isinstance(host, str):
        host = host.encode()
    return b"HPCFQ001" + pack(len(host), len(owner), 0) + host + owner


def invoke(native, wire, output=1048576, workspace=32768):
    source = ctypes.create_string_buffer(wire)
    out = ctypes.create_string_buffer(output + 16)
    work = ctypes.create_string_buffer(workspace + 16)
    ctypes.memset(out, 0xA5, output + 16)
    ctypes.memset(work, 0, workspace)
    ctypes.memset(ctypes.addressof(work) + workspace, 0x5A, 16)
    code = native.entry(source, len(wire), out, output, work, workspace)
    assert source.raw == wire + b"\0"
    assert out.raw[output:] == b"\xA5" * 16
    assert work.raw[workspace:] == b"\x5A" * 16
    if code <= output:
        return code, out.raw[:code]
    assert code in (INVALID, CAPACITY, GROW), hex(code)
    return code, out.raw[:output]


def arena(native, config):
    raw = json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode()
    wire = b"HRCFGJ01" + pack(2, 100, 6, len(raw)) + b"/state" + raw
    code, output = invoke(native, wire, output=2 << 20, workspace=4 << 20)
    assert code == len(output) and output[:8] == b"HRCFGA01", (hex(code), output[:32])
    assert word(output, 8) == len(output)
    return output


def owner_response(raw):
    return response(0, b"HRCFGI01" + pack(3, len(raw)) + raw)


def original(oracle, config, names, installed=True):
    raw = json.dumps(dict(config=config, names=names, installed=installed), ensure_ascii=False).encode()
    result = subprocess.run([str(oracle)], input=raw, capture_output=True, timeout=10)
    assert result.returncode == 0 and not result.stderr, (result.returncode, result.stderr)
    return json.loads(result.stdout)["results"]


def expected(row):
    if not row["ok"]:
        return response(1, row["error"].encode())
    value = row["value"]
    target = value["target"].encode()
    return response(0, b"HPCFI001" + pack(value["platform"], len(target)) + target)


def host(mode="operator", execute=True, platform="linux", target="configured-target", **extra):
    return dict(ssh_target=target, remote_state_dir="/remote", execution_mode=mode,
        allow_execute=execute, platform=platform, allow_job_network=True, **extra)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "composition", "oracle", "oracle-receipt", "helper-test", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    helper_bytes = args.helper_test.read_bytes()
    spec = importlib.util.spec_from_file_location("host_processes_config_native_fixture", args.helper_test)
    helper = importlib.util.module_from_spec(spec)
    exec(compile(helper_bytes, str(args.helper_test), "exec"), helper.__dict__)
    build_bytes, composition_bytes = (args.build / "build.json").read_bytes(), args.composition.read_bytes()
    build, composition = json.loads(build_bytes), json.loads(composition_bytes)
    assert build["composition_sha256"] == sha(composition_bytes)
    assert build["members"]["host-processes-config"]["source_sha256"] == composition["source"]["sha256"]
    oracle_bytes = args.oracle.read_bytes()
    oracle_receipt_bytes = args.oracle_receipt.read_bytes()
    oracle_receipt = json.loads(oracle_receipt_bytes)
    assert oracle_receipt["binary_sha256"] == sha(oracle_bytes)
    for key in ("config", "operator"):
        assert oracle_receipt["source"]["original_" + key + "_sha256"] == composition["input_pins"]["original_" + key]["sha256"]
    modules = {}
    for name, member in build["members"].items():
        path = Path(member["manifest"])
        raw = path.read_bytes()
        assert sha(raw) == member["manifest_sha256"]
        manifest = json.loads(raw)
        modules[name] = helper.Native(path.parent / manifest["image"], member["image_sha256"])
    native, producer, identity = (modules[name] for name in (
        "host-processes-config", "config-json-control", "config-identity-control"))
    args.output.mkdir(parents=True, exist_ok=False)
    cases, capacities, refusals, arena_refusals, captures = [], [], [], [], []
    fixtures = [("empty", {"hosts": {}}, ["", "a", "snow-雪\0"])]
    for mode in ("isolated", "operator"):
        for execute in (False, True):
            for platform in ("linux", "macos"):
                label = f"{mode}-{execute}-{platform}"
                fixtures.append((label, {"hosts": {"a": host(mode, execute, platform)}},
                    ["a", "configured-target", "missing", "", "a\0", "a\n"]))
    fixtures += [
        ("defaults", {"hosts": {"a": dict(ssh_target="default-target", remote_state_dir="/remote")}}, ["a", "default-target"]),
        ("exact-name-before-alias", {"hosts": {
            "a": host(target="b"), "b": host(target="actual-b"),
            "snow-雪": host(target="utf8-雪"), "emoji-🙂": host(target="emoji-target")}},
            ["a", "b", "actual-b", "snow-雪", "emoji-🙂", "snow-雪\0"]),
        ("other-permissions-not-authority", {"hosts": {
            "a": host(execute=False, allow_pty=True, allow_write=True,
                      allowed_read_path_prefixes=["/"], allowed_write_path_prefixes=["/"])}}, ["a"]),
        ("operator-without-path-roots", {"hosts": {"a": host(allowed_read_path_prefixes=[],
                          allowed_cwd_prefixes=[], protected_path_prefixes=["/"])}}, ["a"]),
        ("wide-target", {"hosts": {"long": host(target="x" * 12000)}}, ["long", "z" * 16000]),
        ("wide-key", {"hosts": {"k" * 9000: host(target="wide-key-target")}}, ["k" * 9000, "k" * 8999]),
    ]
    try:
        for label, config, names in fixtures:
            snapshot = arena(producer, config)
            receipt = owner_response(snapshot)
            outcomes = original(args.oracle, config, names)
            captures.append(dict(label=label, input=dict(config=config, names=names, installed=True),
                                 output=outcomes))
            for name, wanted in zip(names, outcomes, strict=True):
                wire = request(name, receipt)
                code, got = invoke(native, wire)
                want = expected(wanted)
                assert (code, got) == (len(want), want), (label, name[:100], hex(code), got[:200], want[:200])
                cases.append(dict(label=label, name_sha256=sha(name.encode()), bytes=code,
                    output_sha256=sha(got), original_equal=True))
                if label in ("wide-target", "operator-without-path-roots"):
                    for capacity in sorted({0, 31, 32, len(want) - 1, len(want), len(want) + 1}):
                        result, value = invoke(native, wire, output=capacity)
                        if capacity < 32:
                            assert result == CAPACITY and value == b"\xA5" * capacity
                        elif capacity < len(want):
                            assert result == GROW and value[:32] == b"HGRWS002" + pack(2, len(want), 0)
                        else:
                            assert (result, value) == (len(want), want)
                        capacities.append(dict(kind="output", capacity=capacity, result=result))
                    for capacity in (0, 32767, 32768):
                        result, value = invoke(native, wire, workspace=capacity)
                        if capacity < 32768:
                            assert result == GROW and value[:32] == b"HGRWS002" + pack(1, 32768, 0)
                        else:
                            assert (result, value) == (len(want), want)
                        capacities.append(dict(kind="workspace", capacity=capacity, result=result))
        disabled_names = ["a", "", "unknown-雪\0"]
        disabled_expected = original(args.oracle, {"hosts": {}}, disabled_names, False)
        captures.append(dict(label="disabled-runtime", input=dict(config={"hosts": {}},
            names=disabled_names, installed=False), output=disabled_expected))
        for name, wanted in zip(disabled_names, disabled_expected, strict=True):
            wire = request(name, response(1, DISABLED))
            code, value = invoke(native, wire, workspace=0)
            assert (code, value) == (len(expected(wanted)), expected(wanted))
            cases.append(dict(label="disabled-runtime", name_sha256=sha(name.encode()),
                              output_sha256=sha(value), original_equal=True))
        for payload in (b"", b"upstream owner error", "owner-雪\0".encode()):
            upstream = response(1, payload)
            assert invoke(native, request("a", upstream), workspace=0) == (len(upstream), upstream)
        simple = {"hosts": {"a": host()}}
        snapshot = arena(producer, simple)
        valid = request("a", owner_response(snapshot))
        bad = [b"", valid[:-1], valid + b"x", request(b"\xff", owner_response(snapshot))]
        for at in (0, 8, 16, 24, 33, 41, 49, 57, 65, 73, 81):
            changed = bytearray(valid)
            struct.pack_into("<Q", changed, at, (1 << 64) - 1)
            bad.append(bytes(changed))
        bad.append(request("a", response(2, b"unowned status")))
        bad.append(request("a", response(1, b"\xff")))
        for wire in bad:
            code, output = invoke(native, wire)
            assert code == INVALID and output == b"\xA5" * len(output)
            refusals.append(dict(input_sha256=sha(wire), result=code))
        # Compare admission against the unchanged original native validator,
        # including corruption outside the requested host's fields.
        mutations = []
        def mutation(label, offset, value):
            changed = bytearray(snapshot)
            struct.pack_into("<Q", changed, offset, value)
            mutations.append((label, bytes(changed)))
        for offset in (0, 8, 16, 24, *range(32, 128, 8)):
            mutation("arena-header-" + str(offset), offset, (1 << 64) - 1)
        root = word(snapshot, 16)
        fields = word(snapshot, root + 16)
        hosts = fields + 128
        node = word(snapshot, hosts + 16)
        host_fields = word(snapshot, node + 16)
        for label, offset, value in [
            ("root-tag", root, 1), ("root-fields", root + 16, len(snapshot) + 8),
            ("root-count", root + 24, 99), ("hosts-count", hosts + 24, 2),
            ("host-cycle", node + 8, node), ("host-key", node + 48, len(snapshot) + 8),
            ("bad-mode", host_fields + 152, 2), ("bad-bool", host_fields + 408, 2),
            ("bad-platform", host_fields + 280, 2),
            ("other-field-type", host_fields + 17 * 64, 999),
        ]:
            mutation(label, offset, value)
        for label, changed in mutations:
            old_code, _ = invoke(identity, b"HRCFGI01" + pack(2, len(changed)) + changed,
                                  output=2 << 20, workspace=(2 << 20) + 32768)
            code, output = invoke(native, request("missing", owner_response(changed)))
            assert old_code == INVALID and code == INVALID, (label, hex(old_code), hex(code))
            assert output == b"\xA5" * len(output)
            arena_refusals.append(dict(label=label, source_sha256=sha(changed), original_admission_equal=True))
        # This is an observed upstream schema blocker, not an accepted policy
        # test: the old producer loses a field understood by current Rust.
        native_jobs = copy.deepcopy(simple)
        native_jobs["hosts"]["a"]["native_jobs"] = {
            key: dict(executable="/installed/" + role, sha256="0" * 64)
            for key, role in [("entry", "hia-job-entry"), ("submit", "hia-job-submit"),
                ("observation", "hia-job-observation"), ("cancel", "hia-job-cancel"),
                ("launcher", "hia-job-launch")]}
        jobs_original = original(args.oracle, native_jobs, ["a"])
        assert jobs_original[0]["ok"]
        captures.append(dict(label="schema-blocker-only", input=dict(config=native_jobs,
            names=["a"], installed=True), output=jobs_original))
        dropped = arena(producer, native_jobs)
        assert dropped == snapshot
        schema_blocker = dict(field="HostConfig.native_jobs", current_rust_typed_accepts=True,
            existing_native_producer_drops_field=True, arenas_byte_equal=True,
            native_jobs_public_integration_qualified=False)
        assert args.oracle.read_bytes() == oracle_bytes and args.helper_test.read_bytes() == helper_bytes
        capture_bytes = ("\n".join(json.dumps(row, ensure_ascii=False, sort_keys=True)
                                    for row in captures) + "\n").encode()
        (args.output / "original-observations.jsonl.gz").write_bytes(gzip.compress(capture_bytes, mtime=0))
        report = dict(schema="hepta.runtime.host-processes-config.qualification.v1",
            status="PASS_CONFIG_PROJECTION_COMPONENT_WITH_UPSTREAM_SCHEMA_BLOCKER",
            source_sha256=composition["source"]["sha256"], build_sha256=sha(build_bytes),
            oracle_sha256=sha(oracle_bytes), fixture_source_sha256=sha(Path(__file__).read_bytes()),
            oracle_receipt_sha256=sha(oracle_receipt_bytes),
            original_observations_sha256=sha(capture_bytes),
            native_fixture_source_sha256=sha(helper_bytes), original_policy_cases=cases,
            capacity_cases=capacities, malformed_frames=refusals,
            original_arena_admission_refusals=arena_refusals,
            native_jobs_schema_blocker=schema_blocker, installed_owner_modified=False,
            actual_installed_owner_lifecycle_exercised=False, public_registered=False,
            runtime_python_required=False, runtime_rust_required=False)
        (args.output / "RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        print(json.dumps(dict(status=report["status"], original_cases=len(cases),
            capacity_cases=len(capacities), malformed_frames=len(refusals),
            arena_refusals=len(arena_refusals), native_jobs_schema_blocker=True)))
    finally:
        for module in modules.values():
            module.close()


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
