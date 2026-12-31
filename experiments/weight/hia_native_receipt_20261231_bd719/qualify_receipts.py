# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise retained owner/selector boundaries with explicit transport faults.

The numerical backend is an identified Python reference fixture. Counts in this
file are host contract checks, not HIA executions or model-quality experiments.
The original classes are loaded from their pinned repository source unchanged.
"""
from __future__ import annotations

import argparse
import copy
from hashlib import sha256
import importlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import time

from strict_receipt_backend import StrictReceiptBackend, NativeReceiptError


PINNED = {
    "owner_metadata_v2.py": "a3e2b78fdcef090039de60c96b6a7e4b0005f871be2adb7b1f7b66139f0f0962",
    "paged_owner.py": "a1b9365e8e17bc9af6145a043555275b0fc7d843986015c567f78dee691a4c88",
    "selector_owner.py": "76fd6663b3aea4fc792b01455a4d6bbd5b116b92842e52cee6e6e417f1be56c4",
    "selector_reference.py": "76b3e285beba6e2c520f74d52c63de9a7bc983cb35bf0b2dc63cb270236d450d",
    "selector_codegen.py": "61306876d3827a3297e5dd06a3c8cdd92089c20a1a87427abcdf547571b0d680",
    "f32_page.py": "cc45110412e06358388fd82c5de55dc6fdd1481043bc22ca7d08398571c9e69f",
    "word_patch.py": "6e08bb380f9a80b3be473ba3c8069eb3b270394e5c1afef182f5de45cc82d62a",
}


def need(condition, message):
    if not condition:
        raise AssertionError(message)


class ReferenceBackend:
    """Correct bytes with a controlled malformed host receipt, never native code."""

    def __init__(self, modules, mutation=None):
        self.modules = modules
        self.mutation = mutation
        self.objects = {}
        self.invokes = 0
        self.candidate_puts = 0
        self.last_original = None

    def put(self, data, kind, metadata):
        digest = sha256(data).hexdigest()
        self.objects[digest] = data
        self.candidate_puts += int(kind == "wsp-f32-paged-candidate")
        return {"id": "fixture-" + digest, "sha256": digest,
                "uri": "fixture://sha256/" + digest}

    def read(self, reference):
        return self.objects[reference["sha256"]]

    def invoke(self, lease, function, arguments):
        self.invokes += 1
        raw = bytes.fromhex(arguments[0]["bytes_hex"])
        extent = arguments[1]["byte_length"]
        if function == self.modules["f32_page"].TARGET:
            code, output = self.modules["f32_page"].reference(raw, extent)
        elif function == self.modules["word_patch"].TARGET:
            code, output = self.modules["word_patch"].reference(raw, extent)
        else:
            code, output, _ = self.modules["selector_reference"].reference(raw, extent)
        result = {"status": "returned", "values": [code], "termination_confirmed": True,
                  "generation": lease["generation"], "artifact": copy.deepcopy(lease["artifact"]),
                  "buffers": [
                      {"argument": 0, "kind": "readbuf", "artifact": self.put(raw, "input", {})},
                      {"argument": 1, "kind": "mutbuf", "artifact": self.put(output, "output", {})},
                  ]}
        return self._finish(result)

    def scalar_batch(self, lease, arguments):
        self.invokes += 1
        values = [self.modules["f32_page"].scalar_reference(*row) for row in arguments]
        return self._finish({"values": values, "generation": lease["generation"],
                             "artifact": copy.deepcopy(lease["artifact"]),
                             "termination_confirmed": True})

    def _finish(self, result):
        self.last_original = copy.deepcopy(result)
        if self.mutation:
            self.mutation(result)
        return result


def lease():
    return {"artifact": {"id": "native-fixture", "sha256": "c" * 64,
                          "uri": "fixture://native"},
            "generation": "1", "lease_id": "fixture-lease"}


def make_owner(modules, database, backend, route, parent, quality):
    if route == "f64-buffer":
        owner = modules["owner_metadata_v2"].SnapshotOwner(database, backend,
                                                           quality_validator=quality)
        head = owner.initialize(backend.put(parent, "parent", {}))
    else:
        owner = modules["paged_owner"].PagedF32Owner(database, backend,
                                                     quality_validator=quality)
        artifact = backend.put(parent, "parent", {})
        head = owner.initialize(artifact, {
            "dtype": "f32le", "shape": [len(parent) // 4], "tensor_name": "synthetic.fixture",
            "initial_sha256": artifact["sha256"], "inference_representation": "raw_tensor",
            "inference_equivalence_attested": False})
    return owner, head


def stage_case(modules, route, mutation, strict, *, stale_word=False):
    fixture = ReferenceBackend(modules, mutation)
    backend = StrictReceiptBackend(fixture) if strict else fixture
    is64 = route == "f64-buffer"
    fmt, one = ("<2Q", 0x3ff0000000000000) if is64 else ("<2I", 0x3f800000)
    parent, candidate = struct.pack(fmt, one, one), struct.pack(fmt, 0, one)
    callbacks = []
    with tempfile.TemporaryDirectory(prefix="wsp-receipt-") as root:
        owner, head = make_owner(modules, Path(root) / "owner.sqlite3", backend,
                                 route, parent, lambda data: callbacks.append(data))
        kwargs = {} if is64 else {"mode": "scalar" if route == "f32-scalar" else "buffer"}
        result = None
        error = None
        try:
            result = owner.stage("fixture-stage", head, lease(), [[0, 0 if stale_word else one, 0]],
                                 candidate_sha256=sha256(candidate).hexdigest(), **kwargs)
        except Exception as exc:
            error = type(exc).__name__
        observed = owner.inspect()
        operation = owner.db.execute("SELECT phase FROM operations WHERE request_key='fixture-stage'").fetchone()
        record = {
            "accepted_staging": bool(result and result.get("status") == "staged"),
            "result_status": result.get("status") if result else None,
            "error": error, "phase": operation[0] if operation else None,
            "parent_artifact_unchanged": observed["artifact"] == head["artifact"],
            "parameter_generation_unchanged": observed["generation"] == head["generation"],
            "reservation_retained": observed["reservation"] == "fixture-stage",
            "candidate_puts": fixture.candidate_puts, "quality_callbacks": len(callbacks),
            "backend_calls": fixture.invokes,
        }
        if record["accepted_staging"] and mutation is None:
            invocation = result["invocation"] if is64 else result["pages"][0]["invocation"]
            need(json.dumps(invocation, sort_keys=True) == json.dumps(fixture.last_original, sort_keys=True),
                 "canonical native receipt changed")
            record["canonical_receipt_unchanged"] = True
        owner.close()
        return record


def selector_case(modules, mutation, strict):
    fixture = ReferenceBackend(modules, mutation)
    backend = StrictReceiptBackend(fixture) if strict else fixture
    module = modules["selector_reference"]
    raw, extent = module.pack([module.candidate(2)])
    error = None
    report = None
    try:
        report, _ = modules["selector_owner"].NativeSelector(backend, lease()).select(raw, extent)
    except Exception as exc:
        error = type(exc).__name__
    return {"accepted_selection": report is not None, "error": error,
            "backend_calls": fixture.invokes}


def all_mutations(buffer_mode):
    cases = []
    for name, value in [("bool", False), ("float", 0.0), ("nan", float("nan")),
                        ("pinf", float("inf")), ("ninf", -float("inf")),
                        ("string", "0"), ("negative", -1), ("overflow", 1 << 64)]:
        cases.append(("value-" + name, lambda r, v=value: r.__setitem__("values", [v])))
    for name, value in [("empty", []), ("extra", [0, 0]), ("mapping", {"0": 0}),
                        ("tuple", (0,)), ("null", None)]:
        cases.append(("values-" + name, lambda r, v=value: r.__setitem__("values", v)))
    for name, value in [("bool", True), ("float", 1.0), ("nan", float("nan")),
                        ("inf", float("inf")), ("leading-zero", "01"),
                        ("other", "2"), ("null", None), ("overflow", str(1 << 64))]:
        cases.append(("generation-" + name, lambda r, v=value: r.__setitem__("generation", v)))
    for name, value in [("integer", 1), ("float", 1.0), ("string", "true"),
                        ("false", False), ("null", None)]:
        cases.append(("termination-" + name, lambda r, v=value: r.__setitem__("termination_confirmed", v)))
    for name, value in [("boolean", True), ("number", 0), ("trapped", "trapped"),
                        ("null", None), ("mapping", {})]:
        cases.append(("status-" + name, lambda r, v=value: r.__setitem__("status", v)))
    cases.append(("artifact-sha-type", lambda r: r["artifact"].__setitem__("sha256", 0)))
    cases.append(("artifact-identity", lambda r: r["artifact"].__setitem__("id", "foreign")))
    cases.append(("nonfinite-extra-field", lambda r: r.__setitem__("wall_ns", float("nan"))))
    if buffer_mode:
        for index in (0, 1):
            for name, value in [("boolean", bool(index)), ("float", float(index)),
                                ("string", str(index)), ("nan", float("nan"))]:
                cases.append((f"buffer-{index}-{name}", lambda r, i=index, v=value:
                              r["buffers"][i].__setitem__("argument", v)))
        cases += [
            ("buffer-kind", lambda r: r["buffers"][0].__setitem__("kind", "mutbuf")),
            ("buffer-count", lambda r: r["buffers"].pop()),
            ("buffer-tuple", lambda r: r.__setitem__("buffers", tuple(r["buffers"]))),
            ("buffer-item-shape", lambda r: r["buffers"].__setitem__(0, [])),
            ("buffer-artifact-shape", lambda r: r["buffers"][0].__setitem__("artifact", [])),
        ]
    return cases


def rollback_case(modules, route, mutation):
    fixture = ReferenceBackend(modules)
    backend = StrictReceiptBackend(fixture)
    parent, candidate = struct.pack("<2I", 0, 0x3f800000), struct.pack("<2I", 0x3f800000, 0x3f800000)
    decision = {"accepted": False, "evaluation_complete": True,
                "parent_sha256": sha256(parent).hexdigest(),
                "candidate_sha256": sha256(candidate).hexdigest()}
    with tempfile.TemporaryDirectory(prefix="wsp-rollback-") as root:
        owner, head = make_owner(modules, Path(root) / "owner.sqlite3", backend,
                                 route, parent, lambda raw: json.loads(raw))
        staged = owner.stage("forward", head, lease(), [[0, 0, 0x3f800000]],
                             candidate_sha256=sha256(candidate).hexdigest(),
                             mode="scalar" if route == "f32-scalar" else "buffer")
        fixture.mutation = mutation
        decision_ref = fixture.put(json.dumps(decision).encode(), "quality-reject-fixture", {})
        observed_error = None
        try:
            result = owner.decide("inverse", staged["head"], decision_ref)
        except Exception as exc:
            observed_error = type(exc).__name__
            result = None
        end = owner.inspect()
        phase = owner.db.execute("SELECT phase FROM operations WHERE request_key='inverse'").fetchone()[0]
        if mutation:
            need(observed_error == "NativeReceiptError" and phase == "unknown", "invalid inverse return was not retained unknown")
            need(end["reservation"] == "inverse" and end["state"] == "quality_pending", "invalid inverse released pending candidate")
            need(result is None, "invalid inverse acquired a completed recovery receipt")
        else:
            need(result["status"] == "quality_rejected_rolled_back", "valid inverse did not complete")
            need(owner.read(end["artifact"]) == parent and end["state"] == "ready", "valid inverse changed parent bytes")
        need(end["artifact"] == head["artifact"], "F32 staging unexpectedly changed the active parent")
        owner.close()
        return {"error": observed_error, "phase": phase, "parent_bytes_equal": True,
                "rollback_completed": result is not None, "backend_calls": fixture.invokes}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    started = time.monotonic()
    source = args.repo / "experiments/weight/hia_bounded_selector_20261222_a467"
    for name, expected in PINNED.items():
        need(sha256((source / name).read_bytes()).hexdigest() == expected, "original source pin changed: " + name)
    sys.path.insert(0, str(source))
    modules = {name[:-3]: importlib.import_module(name[:-3]) for name in PINNED}
    records = []
    legacy_accepts = []
    for route in ("f32-buffer", "f32-scalar", "f64-buffer"):
        for name, mutation in all_mutations(route != "f32-scalar"):
            old = stage_case(modules, route, mutation, False)
            strict = stage_case(modules, route, mutation, True)
            need(not strict["accepted_staging"] and strict["error"] == "NativeReceiptError", route + ": " + name)
            need(strict["phase"] == "unknown" and strict["reservation_retained"], "missing unknown reservation")
            need(strict["parent_artifact_unchanged"] and strict["parameter_generation_unchanged"], "malformed receipt changed active owner")
            need(strict["candidate_puts"] == strict["quality_callbacks"] == 0, "malformed receipt reached publication or quality")
            records.append({"route": route, "case": name, "old": old, "strict": strict})
            if old["accepted_staging"]:
                legacy_accepts.append({"route": route, "case": name})
        normal = stage_case(modules, route, None, True)
        need(normal["accepted_staging"] and normal["phase"] == "complete", "valid stage changed")
        records.append({"route": route, "case": "canonical-success", "strict": normal})
        refused = stage_case(modules, route, None, True, stale_word=True)
        need(refused["result_status"] == "rejected" and refused["phase"] == "complete",
             "canonical native refusal was reclassified as unknown")
        need(refused["parent_artifact_unchanged"] and refused["candidate_puts"] == 0
             and not refused["reservation_retained"], "canonical refusal changed owner effects")
        records.append({"route": route, "case": "canonical-stale-word-refusal", "strict": refused})
    for name, mutation in all_mutations(True):
        old = selector_case(modules, mutation, False)
        strict = selector_case(modules, mutation, True)
        need(not strict["accepted_selection"] and strict["error"] == "NativeReceiptError", "selector: " + name)
        records.append({"route": "selector", "case": name, "old": old, "strict": strict})
        if old["accepted_selection"]:
            legacy_accepts.append({"route": "selector", "case": name})
    # The entire pre-existing independent byte-fixture family remains valid,
    # including native returned refusal statuses; no ranking is changed here.
    fixture = ReferenceBackend(modules)
    selector = modules["selector_owner"].NativeSelector(StrictReceiptBackend(fixture), lease())
    for case in modules["selector_reference"].fixtures():
        report, actual = selector.select(case["raw"], case["extent"])
        need(actual == case["expected"] and report["status"] == case["expected_status"], "canonical selector case changed")
        need(json.dumps(report["invocation"], sort_keys=True) == json.dumps(fixture.last_original, sort_keys=True),
             "canonical selector receipt changed")
        records.append({"route": "selector", "case": case["name"], "canonical_status": report["status"]})
    for route in ("f32-buffer", "f32-scalar"):
        for name, mutation in [("valid", None), ("bool", lambda r: r.__setitem__("values", [False])),
                                ("float", lambda r: r.__setitem__("values", [0.0]))]:
            records.append({"route": route, "case": "inverse-" + name,
                            "strict": rollback_case(modules, route, mutation)})
    for route in ("f32-buffer", "f64-buffer"):
        need({"route": route, "case": "value-bool"} in legacy_accepts, "original bool status failure not reproduced")
        need({"route": route, "case": "value-float"} in legacy_accepts, "original float status failure not reproduced")
    need({"route": "selector", "case": "buffer-0-boolean"} in legacy_accepts, "original selector buffer ownership failure not reproduced")
    result = {
        "schema": "hepta.wsp.strict-native-receipt-host-qualification.v1",
        "passed": True, "source_sha256": PINNED,
        "qualification_source_sha256": {
            name: sha256((Path(__file__).resolve().parent / name).read_bytes()).hexdigest()
            for name in ("qualify_receipts.py", "strict_receipt_backend.py")},
        "host_contract_checks": len(records), "legacy_noncanonical_accepts": legacy_accepts,
        "legacy_noncanonical_accept_count": len(legacy_accepts),
        "records": records, "wall_seconds": time.monotonic() - started,
        "transport_backend": "explicit Python numerical reference and receipt-fault fixture",
        "native_calls": 0, "model_forward_calls": 0, "training_steps": 0,
        "production_changed": False, "existing_frozen_sources_changed": False,
        "generation_contract": "canonical u64 decimal string; no bool/int generation bypass claim",
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x") as stream:
        json.dump(result, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")
    print(json.dumps({key: result[key] for key in ("passed", "host_contract_checks", "legacy_noncanonical_accept_count", "wall_seconds")}))


if __name__ == "__main__":
    main()
