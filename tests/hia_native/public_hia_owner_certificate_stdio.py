#!/usr/bin/env python3
"""Compare actual public certificate calls with the complete original SDK owner.

This observer drives the ordinary source-bound executable through JSON-RPC.
It reuses the unchanged complete component corpus and its original SDK oracle.
The independent Value/Object exclusions remain explicit. Worker calculation,
public envelopes, native process lifetime and EOF run in the actual product.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback

PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
ENCODE = lambda value: (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()

def need(value, message):
    if not value:
        raise AssertionError(message)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("runtime", "public-manifest", "controller", "configuration",
                "oracle-manifest", "output"):
        p.add_argument("--" + key, type=Path, required=True)
    p.add_argument("--oracle-manifest-sha256", required=True)
    args = p.parse_args()
    root = args.runtime.resolve(strict=True)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    sys.path[:0] = [str(root / "scripts"), str(root / "tests/hia_native")]
    import public_hia_owner_build as build
    import public_hia_owner_stdio as public
    import public_hia_owner_hub_process as hub
    import continuation_certificate_public_native as component
    import continuation_certificate_params_native as fixture
    import continuation_certificate_public_params_native as typed

    manifest_raw = args.public_manifest.read_bytes()
    manifest = json.loads(manifest_raw)
    need(manifest.get("status") == "PASS" and
         manifest.get("schema") == "hepta.runtime.public-hia-owner-build.v1",
         "The complete public product was not built.")
    binding = build.source_check(root)
    need(manifest["source_binding"] == binding, "The public source closure differs.")
    binary = args.public_manifest.parent / manifest["elf"]
    binary_pin = PIN(binary.read_bytes())
    need(binary_pin == {"bytes": manifest["elf_bytes"], "sha256": manifest["elf_sha256"]},
         "The complete native product differs.")
    certificate = manifest["certificate"]
    certificate_folder = Path(certificate["manifest"]).parent
    checked = build.checked_certificate(root, certificate_folder, certificate["sha256"])
    need(checked[3] == certificate, "The complete certificate construction differs.")
    worker_raw = (certificate_folder / "worker/component.json").read_bytes()
    worker = json.loads(worker_raw)

    oracle_raw = args.oracle_manifest.read_bytes()
    need(PIN(oracle_raw)["sha256"] == args.oracle_manifest_sha256,
         "The complete original SDK reconstruction evidence differs.")
    oracle_record = json.loads(oracle_raw)
    need(oracle_record["status"] == "WHOLE_ORIGINAL_BUILD_AND_TEST_PASS",
         "The whole original provider was not reconstructed.")
    for name, digest in oracle_record["original_sources"].items():
        need(PIN((root / "src/mcp" / name).read_bytes())["sha256"] == digest,
             "An original complete Rust source differs.")
    oracle_row = oracle_record["binaries"]["hia-certificate-original-provider"]
    oracle = Path(oracle_row["path"]).resolve(strict=True)
    oracle_pin = PIN(oracle.read_bytes())
    need(oracle_pin["sha256"] == oracle_row["sha256"], "The actual original SDK executable differs.")
    rows = [(name + "/" + label, raw, modern)
            for name, raw in typed.cases(fixture)
            for label, modern in (("legacy", False), ("modern", True))]
    need(len(rows) == 746, "The complete original public corpus changed.")
    oracle_input = b"".join(json.dumps({"mode": "public_handler", "text": raw, "modern": modern},
                ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
                for _, raw, modern in rows)
    (output / "original-inputs.jsonl").write_bytes(oracle_input)
    original = subprocess.run([str(oracle)], input=oracle_input, capture_output=True, timeout=180)
    (output / "original-results.jsonl").write_bytes(original.stdout)
    (output / "original.stderr").write_bytes(original.stderr)
    need(original.returncode == 0 and original.stderr == b"", "The original SDK corpus did not finish.")
    wants = [json.loads(line) for line in original.stdout.splitlines()]
    need(len(wants) == len(rows), "The whole original result count differs.")

    controller = args.controller.resolve(strict=True)
    controller_raw = controller.read_bytes()
    controller_sha = PIN(controller_raw)["sha256"]
    configuration = json.loads(args.configuration.read_bytes())
    inputs = {str(Path(__file__).resolve().relative_to(root)): PIN(Path(__file__).read_bytes())}
    for module in (public, hub, component, fixture, typed):
        path = Path(module.__file__).resolve()
        inputs[str(path.relative_to(root))] = PIN(path.read_bytes())
    report = {
        "schema": "hepta.runtime.public-certificate-stdio.v1", "status": "STARTED",
        "source_inputs": inputs, "public_build": PIN(manifest_raw), "elf": binary_pin,
        "oracle_manifest": PIN(oracle_raw), "oracle": oracle_pin,
        "certificate_worker_component": PIN(worker_raw), "controller": PIN(controller_raw),
        "cases": [], "all_136_handlers_qualified": False, "actual_hia_worker_qualified": False}
    sessions = []
    def cfg(label):
        value = dict(configuration)
        value["state_dir"] = str(output / (label + "-state"))
        return value
    def send_raw(session, identifier, raw, modern):
        prefix = json.dumps({"jsonrpc": "2.0", "id": identifier, "method": "tools/call"},
                            ensure_ascii=False, separators=(",", ":"))[:-1]
        meta = json.dumps({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28" if modern else "2025-11-25",
            "io.modelcontextprotocol/clientCapabilities": hub.CAPABILITIES},
            ensure_ascii=False, separators=(",", ":"))
        wire = (prefix + ',"params":{"name":"weight_continuation_certificate","arguments":'
                + raw + ',"_meta":' + meta + "}}\n").encode()
        session.stdin.write(wire)
        session.stdin.flush()
        session.process.stdin.write(wire)
        session.process.stdin.flush()
        return PIN(wire)
    try:
        normal = public.Session(binary, controller, controller_sha, cfg("normal"), output / "normal")
        sessions.append(normal)
        normal.initialize(hub.CAPABILITIES)
        hub.assert_held(normal.state)
        for index, ((name, raw, modern), want) in enumerate(zip(rows, wants, strict=True)):
            if "value_error" in want or "upstream_object_domain" in want:
                report["cases"].append({"name": name, "status": "PRESERVED_UPSTREAM_VALUE_OBJECT",
                                        "original": want})
                continue
            identifier = "证书:" + str(index)
            wire_pin = send_raw(normal, identifier, raw, modern)
            got = normal.receive(timeout=40)
            need(got.get("id") == identifier and set(got) in
                 ({"jsonrpc", "id", "result"}, {"jsonrpc", "id", "error"}),
                 ("Actual public certificate envelope differs", index, got))
            kind = 0 if "result" in got else 1
            payload = got["result" if kind == 0 else "error"]
            component.compare_result((kind, payload), want, worker)
            report["cases"].append({"name": name, "status": "PASS", "kind": kind,
                    "is_error": payload.get("isError") if kind == 0 else None,
                    "request": wire_pin, "complete_response": PIN(public.encoded(got))})
            if index % 25 == 0:
                print(json.dumps({"completed": len(report["cases"]), "name": name}), flush=True)
        need(len(report["cases"]) == 746 and
             sum(row["status"] == "PASS" for row in report["cases"]) == 708 and
             sum(row["status"] == "PRESERVED_UPSTREAM_VALUE_OBJECT" for row in report["cases"]) == 38,
             "A complete original public case was omitted.")
        live_normal = public.descendants(normal.process.pid)
        normal.finish(timeout=75)
        public.locks_released(normal.state)
        need(all(not Path("/proc", str(pid)).exists() for pid in live_normal),
             "A normal public certificate descendant outlived owner exit.")
        report["normal_execution"] = public.trace_evidence(normal.folder, binary)
        report["normal_eof_reaped_and_locks_released"] = True

        pending = public.Session(binary, controller, controller_sha, cfg("pending"), output / "pending")
        sessions.append(pending)
        pending.initialize(hub.CAPABILITIES)
        heavy = fixture.fixture()
        heavy["rows"] = [copy.deepcopy(heavy["rows"][0]) for _ in range(4000)]
        for index, row in enumerate(heavy["rows"]):
            row["source_row"] = index
        fixture.bind(heavy)
        raw = fixture.compact(heavy)
        need(len(raw.encode()) < 8 * 1024 * 1024, "Pending fixture exceeds the original business budget.")
        send_raw(pending, "actual-certificate-pending", raw, False)
        pending.send({"jsonrpc": "2.0", "id": "pending-ping", "method": "ping"})
        ping = pending.receive(timeout=40)
        need(ping == {"jsonrpc": "2.0", "id": "pending-ping", "result": {}},
             ("The worker did not remain asynchronous before EOF", ping))
        live_pending = public.descendants(pending.process.pid)
        need(live_pending, "No actual public process was observed.")
        started = time.monotonic()
        values = pending.finish(timeout=75)
        public.locks_released(pending.state)
        need(all(not Path("/proc", str(pid)).exists() for pid in live_pending),
             "A pending certificate descendant outlived owner exit.")
        need(not any(row.get("id") == "actual-certificate-pending" for row in values),
             "EOF published an abandoned certificate result.")
        report["pending_execution"] = public.trace_evidence(pending.folder, binary)
        report["pending_eof"] = {"reaped_and_locks_released": True,
                                 "seconds": time.monotonic() - started,
                                 "witness_rows": 4000, "arguments": PIN(raw.encode())}
        need(build.source_check(root) == binding and args.public_manifest.read_bytes() == manifest_raw,
             "The complete public source changed during execution.")
        need(build.checked_certificate(root, certificate_folder, certificate["sha256"])[3] == certificate,
             "A complete certificate construction input changed.")
        for name, identity in inputs.items():
            need(PIN((root / name).read_bytes()) == identity, "A bound observer input changed.")
        need(PIN(oracle.read_bytes()) == oracle_pin and args.oracle_manifest.read_bytes() == oracle_raw,
             "The original SDK oracle changed.")
        report.update(status="PASS", actual_public_calls=708, preserved_upstream_cases=38,
                      complete_sdk_objects_compared=True, runtime_python_required=False,
                      runtime_rust_required=False, all_bound_sources_terminal_stable=True)
        (output / "report.json").write_bytes(ENCODE(report))
        print(json.dumps({"status": "PASS", "actual_public_calls": 708,
                          "preserved_upstream_cases": 38, "pending_eof": True}), flush=True)
    except BaseException as error:
        report.update(status="FAILED", error=repr(error))
        (output / "failure.json").write_bytes(ENCODE(report))
        raise
    finally:
        for session in sessions:
            if session.process.poll() is None:
                session.abort()

if __name__ == "__main__":
    main()
