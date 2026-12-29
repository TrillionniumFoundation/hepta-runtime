#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run a direct local Worker object check without SSH, deployment, or device access."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import time


HEPTA = "a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b"
TREE = "94f0364731daa5b2f8c44abc585a78e6b085df3f"
RUNTIME = "48532f57f92e9ea1b30174df2f2efdd168a1ee92"
EXPORT = "tests/hia_arm64_subject_export.py"
ORIGINAL = "f936e0bc44923791198e1dbb8dc8466dcd4378046986a412c9b96f4064e96029"
SOURCE_MAP = "cde668b2e67c4c87305b2eb721f25fc82c785b3d22cf58a1014ab03d6be63fbc"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def save(path, data):
    with path.open("xb") as stream:
        stream.write(data)


def validate_producer(receipt, selection, pins, source_pins, preparation, roles, canonical, obj, text):
    proof = receipt["native_build"]["producer_receipt"]
    need(receipt["installation"] == pins and proof["target"] == selection["target"]
         and proof["format"] == selection["format"] and proof["native_owner_count"] == len(roles) == 6
         and proof["source_snapshot_sha256"] == source_pins["source_snapshot_sha256"]
         and proof["compiler_sha256"] == preparation["compiler_sha256"]
         and all(proof[k] == preparation[k] for k in roles), "producer or selected owner changed")
    need(proof["core_sha256"] == digest(canonical) and proof["artifact_sha256"] == digest(obj)
         and receipt["object_artifact"]["sha256"] == digest(obj) and proof["text_sha256"] == digest(text),
         "producer bytes changed")
    need(all(proof[k] is False for k in ("fallback_used", "external_assembler_used", "external_linker_used",
             "llvm_ir_used", "target_execution_established", "backend_refinement_proved")),
         "unexpected fallback, execution or proof scope")


def verify_object(hepta, folder, canonical, obj, target):
    source, artifact, proof = folder / "source.core", folder / "object.o", folder / "proof"
    save(source, canonical)
    save(artifact, obj)
    p = subprocess.run([sys.executable, "-IB", hepta / "tools/check_hia_arm64_scalar_object.py",
                        "--source", source, "--source-sha256", digest(canonical),
                        "--object", artifact, "--object-sha256", digest(obj), "--target", target,
                        "--output", proof], cwd=hepta, capture_output=True, timeout=27)
    need(p.returncode == 0 and not p.stderr, "supplied-object checker did not pass")
    row, raw = json.loads(p.stdout), (proof / "attempt.json").read_bytes()
    need(row["ok"] is True and row["receipt_sha256"] == digest(raw), "check receipt differs")
    result = json.loads(raw)["validation"]
    need(result["ok"] is True and result["status"] == "smt_validated_not_executed"
         and result["target"] == target and result["object_sha256"] == digest(obj)
         and result["input_sha256"] == digest(canonical)
         and not result["scope"]["native_execution_observed"] and not result["scope"]["re_emission_used"],
         "wrong proof scope or input")
    obligations = result["obligations"]
    need([x["result"] for x in obligations] == ["sat"] + ["unsat"] * 4, "incomplete SMT check")
    for x in obligations:
        retained, = proof.rglob(x["query_file"])
        need(x["result"] == x["expected"] and digest(retained.read_bytes()) == x["smt2_sha256"]
             == digest(x["smt2"].encode()), "changed query or result")
    return digest(raw)


def target_run(area, hepta, export, support, source_pins, selection, preparation):
    from hepta.hia_agent_store import wire
    from hepta.hia_arm64_object_format import bind_arm64_scalar_object
    from tools.hia_agent_native_qualification import Session, ToolClient
    from tools.hia_arm64_scalar_subjects import OWNER_SOURCES
    from tools.qualify_hia_macos_arm64_scalar import fixtures, fixture_files

    area.mkdir(mode=0o700)
    state, samples, rows, calls = area / "state", fixture_files(), [], []
    args = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
            "--hosted-scalar-object-profile", selection["profile"],
            *support.native_json_core_arm64_owner_worker_argv(preparation)]

    def installation():
        p = subprocess.run([*args, "--installation-manifest"], cwd=hepta, input=b"", timeout=30,
                           capture_output=True)
        need(p.returncode == 0 and not p.stderr, "installation query failed")
        result = export["document"](p.stdout)
        need(set(result) == export["PIN_FIELDS"] and all(
            result[k] == source_pins[k] for k in ("worker_sha256", "catalog_sha256")), "installation changed")
        return result

    pins = installation()
    command = [*args, "--request-json-stdin", "--state-root", str(state)]
    for key in ("worker", "catalog", "backend"):
        command += ["--expected-" + key + "-sha256", pins[key + "_sha256"]]
    profile = digest(wire(dict(schema="private-arm64-local.v1", installation=pins,
                             state_root=str(state), profile=selection["profile"])))

    def call(tool, arguments):
        request = dict(schema="hia-agent-worker-request-v1", tool=tool, arguments=arguments,
                       profile_sha256=profile, catalog_sha256=pins["catalog_sha256"])
        request["request_sha256"] = digest(wire(request))
        sequence = f"{len(calls)+1:03}-{tool}"
        save(area / (sequence + ".in"), wire(request))
        proc = subprocess.run(command, cwd=hepta, input=wire(request), capture_output=True, timeout=120)
        save(area / (sequence + ".out"), proc.stdout)
        need(proc.returncode == 0 and not proc.stderr, "Worker command failed")
        reply = export["document"](proc.stdout)
        need(reply["complete"] is True and reply["schema"] == "hia-agent-worker-report-v1"
             and all(reply[k] == v for k, v in pins.items())
             and all(reply[k] == request[k] for k in ("request_sha256", "profile_sha256", "tool")),
             "Worker report binding differs")
        calls.append(dict(tool=tool, response_sha256=digest(proc.stdout), request_sha256=request["request_sha256"]))
        return reply["response"]

    client = ToolClient(call, catalog_path=hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
    session = Session(client, prefix="arm64-private/" + selection["label"])
    export["validate_discovery"](session, pins, selection)
    for sample in fixtures():
        name = sample["name"]
        folder = area / name
        folder.mkdir(mode=0o700)
        raw = samples[name + ".core.json"]
        objective = dict(schema="hepta.hia.agent.objective.v1", metric="artifact_bytes",
                         required_claims=["core_admission"], allow_unchanged=True, min_improvement_ratio=0.0)
        _, budget = support.freeze_observed_context(session, export["fixture_workload"](sample),
            state_root=state, label=name, objective=objective, budget={"max_total_wall_ms": 60000})
        source = session.artifact(raw.decode("utf-8"))
        imported = session.client.result("hia_candidate", session.arguments(change={
            "kind": "import", "format": "core-json", "source": source}))
        candidate = imported["candidate"]
        admitted = session.verify(candidate)
        need(admitted["hosted_scalar_object_owner_profile"] == export["PROFILE"]
             and admitted["target_triple"] == selection["target"] and admitted["object_format"] == selection["format"]
             and "hosted_scalar_object_proof_profile" not in admitted and len(admitted["checks"]) == 1
             and admitted["checks"][0]["claim"] == "core_admission"
             and admitted["checks"][0]["status"] == "proved", "unexpected Core admission")
        emitted = session.emit(candidate, receipts=[admitted["verification_receipt"]], kind="object")
        elapsed = (time.time_ns() - int(budget["context_created_unix_ns"])) / 1e6
        need(0 <= elapsed <= 60000 and session.read(source) == raw, "context elapsed or source changed")
        canonical = session.read(candidate)
        session.read(imported["diagnostics"])
        receipt = session.read_json(emitted["build_receipt"])
        obj = session.read(emitted["native_artifact"])
        session.read_json(admitted["verification_receipt"])
        need(emitted["codegen_backend"] == "hia-native-arm64"
             and all(emitted[k] is False for k in ("llvm_codegen_used", "external_assembler_used",
                "linker_used", "native_execution_observed", "adopted")), "unexpected backend")
        need(session.read(receipt["object_artifact"]) == obj, "build and artifact readbacks differ")
        text = bind_arm64_scalar_object(obj, name, selection["target"]).text
        validate_producer(receipt, selection, pins, source_pins, preparation, OWNER_SOURCES, canonical, obj, text)
        proof = verify_object(hepta, folder, canonical, obj, selection["target"])
        rows.append(dict(name=name, cases=len(sample["cases"]), object_sha256=digest(obj), text_sha256=digest(text),
                         canonical_sha256=digest(canonical), proof_sha256=proof, context_to_emission_ms=elapsed))
        print(selection["label"], name, digest(obj), flush=True)
    need(installation() == pins and len(rows) == 11 and sum(r["cases"] for r in rows) == 868,
         "changed installation or incomplete workload")
    return dict(selection=selection, pins=pins, objects=rows, calls=len(calls),
                counts=dict(Counter(c["tool"] for c in calls)), request_pairs_sha256=digest(wire(calls)))


def run(args):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    need(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64 required")
    runtime, hepta, cold, out = args.runtime, args.hepta, args.cold, args.output
    need(all(p.is_absolute() and p.resolve() == p for p in (runtime, hepta, cold, out))
         and all(out != p and p not in out.parents for p in (runtime, hepta, cold, cold.with_suffix(".cold")))
         and not out.exists(), "use new disjoint private output")
    need(digest(cold.read_bytes()) == args.cold_sha256, "supply the original cold receipt")
    gate = runtime / EXPORT
    need(digest(gate.read_bytes()) == ORIGINAL, "use the original Runtime test code")
    os.umask(0o077)
    export = runpy.run_path(str(gate))
    support, common, drivers = export["load_reviewed_support"](runtime, RUNTIME)
    environment = common.preserved_environment(os.environ)
    source = support.source_identity(hepta, HEPTA)
    need(source["tree"] == TREE, "source tree changed")
    start = time.monotonic()
    identity, records = export["full_source_manifest"](hepta, HEPTA)
    need(export["digest"](export["wire"](records)) == SOURCE_MAP, "source manifest changed")
    sys.path.insert(0, str(hepta))
    from tools.hia_arm64_scalar_subjects import _source_pins, _tree
    need(_tree(records) == TREE, "source tree round trip failed")
    source_pins = _source_pins(records)
    need(source_pins["catalog_sha256"] == digest((runtime / "src/mcp/hia_tool_catalog.json").read_bytes()),
         "catalog mismatch")
    compiler, raw, binding = support.admit_cold_compiler(hepta, cold)
    need(digest(raw) == args.cold_sha256, "cold receipt changed")
    out.mkdir(mode=0o700)
    base, two = support.prepare_native_arm64_owner_components(hepta, out, compiler, cold, environment)
    core, three = support.prepare_native_core_arm64_owner_components(
        hepta, out, compiler, cold, environment, base_directory=base, base_preparation=two)
    owners, six = support.prepare_native_json_core_arm64_owner_components(
        hepta, out, compiler, cold, environment, base_directory=base, core_directory=core, core_preparation=three)
    path = owners / "preparation.json"
    pin = digest(path.read_bytes())
    need(export["inspect_preparation"](support, path, pin) == six, "six-owner preparation changed")

    def check(selection):
        return target_run(out / selection["label"], hepta, export, support, source_pins, selection, six)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(check, support.HOSTED_ARM64_OBJECTS))
    need(len(results) == 2 and len({v["pins"]["backend_sha256"] for v in results}) == 2,
         "two distinct targets required")
    need(export["inspect_preparation"](support, path, pin) == six
         and export["full_source_manifest"](hepta, HEPTA) == (identity, records)
         and support.admit_cold_compiler(hepta, cold) == (compiler, raw, binding), "inputs changed")
    report = dict(schema="hepta.audit.local-arm64-worker-objects.v1", hepta=identity, runtime_source=RUNTIME,
                  driver_sha256=digest(Path(__file__).read_bytes()), support=drivers, sources=source_pins,
                  cold_sha256=digest(raw), binding=binding, preparation_sha256=pin, targets=results,
                  elapsed_seconds=time.monotonic() - start, direct_worker=True, runtime_ssh=False,
                  mcp_export=False, target_executed=False, selected_release=False)
    save(out / "summary.json", export["wire"](report))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("hepta", "runtime", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--cold-sha256", required=True)
    run(parser.parse_args())
