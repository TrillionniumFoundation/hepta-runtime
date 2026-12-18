#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the HIA result owner and repeat the original slot transactions.

This explicit development gate retains the already qualified journal, ledger,
caller and complete output schema. It replaces only the business result method
in this diagnostic process. SQL snapshot/object transport and the enclosing
request/response adapter remain hosted; ordinary selectors are untouched.
"""
from __future__ import annotations
import ast, contextvars, copy, hashlib, importlib.util, json, struct, sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

BASE_SHA = "1d1b67e331835b40f679b549c2dff676a07dc1376a63b59390f73d67915ee8c0"
SOURCE_SHA = "8dd62b3183a210c4c46738ffb4ca24945a730bfb657807da150b9a2e8899758b"
SOURCE_BYTES = 349307
AUTHOR_SHA = "fc6fe192a5eceb99270af0e05113612da65267b377c4150da3a761bb0693260f"
CATALOG_SHA = "96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
ERRORS = {
    4294967240: ("E_HIA_FIELDS", "slot observation has missing or unknown fields"),
    4294967241: ("E_HIA_SLOT_STATUS", "slot observation binding or authority marker differs"),
    4294967242: ("E_HIA_SLOT_STATUS", "an existing slot lacks its active version or context"),
    4294967243: ("E_HIA_FIELDS", "observed slot version has missing or unknown fields"),
    4294967244: ("E_HIA_RANGE", "observed generation must be a canonical u64 decimal string"),
    4294967245: ("E_HIA_RANGE", "observed epoch must be a canonical u64 decimal string"),
    4294967246: ("E_HIA_RANGE", "observed lease count must be a u64 integer"),
    4294967247: ("E_HIA_RANGE", "observed lease count must be a canonical u64 decimal string"),
    4294967248: ("E_HIA_SLOT_NATIVE_CUSTODY", "slot result does not match its actual native receipt"),
    4294967249: ("E_HIA_SLOT_RESULT_INPUT", "slot result input or native identity is invalid"),
}
CAPTURE = contextvars.ContextVar("slot_result_actual_receipt", default=None)
MAIN_PROOF = None

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def imported(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def admit_result_image(loader, inputs, paths):
    from tools.build_hia_json_preflight import current_sources
    source_root, compiled_root = paths["result_source"], paths["result_compiled"]
    raw = inputs.read(source_root / "slot_status_result.hepta")
    require(pin(raw) == {"bytes": SOURCE_BYTES, "sha256": SOURCE_SHA}, "complete result HIA source differs")
    source_report_raw = inputs.read(source_root / "REPORT.json")
    source_report = json.loads(source_report_raw)
    require(source_report["status"] == "SOURCE_VERIFIED"
        and source_report["source"] == pin(raw)
        and source_report["author"]["sha256"] == AUTHOR_SHA
        and source_report["catalog_sha256"] == CATALOG_SHA
        and source_report["functions"] == 90 and source_report["blocks"] == 1198
        and source_report["operations"] == 5829 and source_report["maximum_block_parameters"] == 15
        and source_report["source_manifest"] == current_sources(), "complete result source proof differs")
    author = inputs.read(paths["runtime"] / "authoring/public_hia_slot_status_v1/author_slot_result.py")
    require(pin(author)["sha256"] == AUTHOR_SHA, "result author changed")
    compile_raw = inputs.read(compiled_root / "REPORT.json")
    compiled = json.loads(compile_raw)
    require(compiled["status"] == "DEVELOPMENT_COMPILED_UNEXECUTED"
        and compiled["error"] is None and compiled["source"] == pin(raw)
        and compiled["source_report_sha256"] == pin(source_report_raw)["sha256"]
        and compiled["original_native_20_10_3_limits_unchanged"] is True
        and compiled["target_executed"] is False and compiled["cold_qualified"] is False,
        "result compiler qualification scope differs")
    row = compiled["image"]
    require(row["source_sha256"] == SOURCE_SHA and inputs.read(Path(row["source"])) == raw,
            "result compiled input changed")
    image = loader.Image(row, inputs)
    return image, {"source": pin(raw), "author": pin(author), "source_report": pin(source_report_raw),
        "compile_report": pin(compile_raw), "image": row,
        "module_capacities_unchanged": True, "result_checks_and_JSON_native": True,
        "receipt_digest_native": True, "SQL_snapshot_and_object_transport_hosted": True,
        "full_response_envelope_and_journal_adapter_hosted": True, "cold_qualified": False}

class ResultCaller:
    def __init__(self, run, output):
        self.run, self.output, self.records, self.probes = run, output, [], []

    def call(self, payload, *, expected=None, label=None, raw=None, out_size=None, work_size=None, unchanged=False):
        from hepta.hia_agent_store import wire
        from hepta.hia_agent_journal_native import buffer_sizes
        raw = wire(payload) if raw is None else raw
        natural_out, natural_work = buffer_sizes(len(raw))
        out_size = natural_out if out_size is None else out_size
        work_size = natural_work if work_size is None else work_size
        name = "slot-result-" + str(len(self.records)) + ("-" + label if label else "")
        code, out, work = self.run.call(name, raw, expected, image="slot_result",
            out_size=out_size, work_size=work_size, unchanged=unchanged)
        record = {"case": name, "input": pin(raw), "return_word": code,
                  "output_extent": None, "successful_result_JSON": False}
        self.records.append(record)
        if 0 < code < 4294967000:
            require(code <= len(out), "result extent exceeds capacity")
            result = json.loads(out[:code])
            require(wire(result) == out[:code], "HIA result is not complete canonical JSON")
            record.update(output_extent=pin(out[:code]), successful_result_JSON=True)
            return code, result
        return code, None

    def invoke(self, payload):
        from hepta.hia_agent_store import AgentRejected
        code, result = self.call(payload)
        if code in ERRORS:
            name, message = ERRORS[code]
            if code == 4294967248:
                raise AgentRejected(name, message, "adoption", retry_action="stop")
            raise AgentRejected(name, message)
        require(result is not None, "HIA result image refused its diagnostic input: " + str(code))
        return result

def foreign_oracle(method, payload, ledger_schema):
    from hepta.hia_agent_store import AgentRejected
    receipt = bytes.fromhex(payload["ledger_receipt"])
    provenance = {"schema": ledger_schema, **payload["ledger_identity"], "opcode": 2,
                  "receipt_sha256": hashlib.sha256(receipt).hexdigest()}
    snapshot = copy.deepcopy(payload["snapshot"])
    proxy = SimpleNamespace(catalog_sha256=payload["catalog_sha256"], _slot_status_snapshot=None,
        _observe_slot=lambda target, reader: (snapshot, payload["present"], provenance))
    try:
        return {"result": method(proxy, copy.deepcopy(payload["arguments"])), "error": None}
    except AgentRejected as error:
        return {"result": None, "error": {"code": error.code, "message": str(error)}}

def check_against_original(caller, method, payload, schema, *, label):
    expected = foreign_oracle(method, payload, schema)
    code, result = caller.call(payload, label=label)
    if expected["error"] is not None:
        require(code in ERRORS and ERRORS[code][0] == expected["error"]["code"],
                "native result refusal differs from original business method: " + label)
    else:
        require(result == expected["result"], "native business result differs from original method: " + label)
    caller.probes.append({"case": label, "kind": "original_business_method_differential",
                          "expected_error": expected["error"], "native_return": code})
    return code, result

def controlled_probes(caller, ledger, original_method):
    from hepta.hia_agent_store import wire
    from hepta.hia_slot_ledger_native import request_packet, SCHEMA
    identity = ledger._observation_identity()
    args = {"catalog_sha256": CATALOG_SHA, "request_key": "controlled-result", "target_slot": "live"}
    artifact = {"id": "artifact-before", "sha256": "0" * 64, "uri": "hia://artifact/before"}
    def payload(*, present=True, generation="0", epoch="0", count=0, context="ctx", value=artifact):
        fields = (b"S" + generation.encode(), b"S" + epoch.encode(), b"S" + context.encode(), wire(value)) if present else ()
        receipt = ledger.transition(request_packet(2, fields, flags=int(present), a=count))
        return {"arguments": copy.deepcopy(args), "snapshot": {
            "target_slot": "live", "current": {"generation": generation, "epoch": epoch},
            "active_artifact": value if present else None, "context": context if present else None,
            "in_flight_leases": count, "snapshot_is_adoption_authority": False},
            "present": present, "ledger_receipt": receipt.raw.hex(),
            "ledger_identity": identity, "catalog_sha256": CATALOG_SHA}
    base = payload()
    valid = [("present-zero", base), ("absent", payload(present=False)),
        ("maximum-u64", payload(generation=str((1 << 64) - 1), epoch=str((1 << 64) - 1), count=(1 << 64) - 1)),
        ("utf8-and-escapes", payload(context="控制\n\"\\\u0000", value={"nested": [1.25, -0.0, 1e-6, True, None, "é\n"]})),
        ("recursive-artifact", payload(value={"outer": [{"a": {"b": [1, 2, 3]}}], "v": 1.7976931348623157e308})),
        ("large-integer-artifact", payload(value={"v": 10 ** 100, "n": -(10 ** 100)}))]
    for name, item in valid:
        check_against_original(caller, original_method, item, SCHEMA, label=name)
    changes = [
        ("snapshot-missing", lambda p: p["snapshot"].pop("context")),
        ("snapshot-extra", lambda p: p["snapshot"].update(authority=True)),
        ("target-mismatch", lambda p: p["snapshot"].update(target_slot="elsewhere")),
        ("authority", lambda p: p["snapshot"].update(snapshot_is_adoption_authority=True)),
        ("present-not-bool", lambda p: p.update(present=1)),
        ("artifact-null", lambda p: p["snapshot"].update(active_artifact=None)),
        ("context-null", lambda p: p["snapshot"].update(context=None)),
        ("current-missing", lambda p: p["snapshot"]["current"].pop("epoch")),
        ("current-extra", lambda p: p["snapshot"]["current"].update(extra="0")),
    ]
    for field in ("generation", "epoch"):
        for value in ("", "00", "-1", "18446744073709551616", "1.0", "１", 1, True):
            changes.append((field + "-invalid-" + str(len(changes)),
                            lambda p, f=field, v=value: p["snapshot"]["current"].update({f: v})))
    for value in (-1, 1 << 64, True, "1", 1.5):
        changes.append(("count-invalid-" + str(len(changes)), lambda p, v=value: p["snapshot"].update(in_flight_leases=v)))
    for name, change in changes:
        candidate = copy.deepcopy(base); change(candidate)
        check_against_original(caller, original_method, candidate, SCHEMA, label=name)
    # These malformed receipts are explicitly controlled negatives. They are
    # not reported as output produced by the ledger image.
    raw = bytes.fromhex(base["ledger_receipt"])
    mutations = []
    for offset, value in ((0, 0), (8, 1), (16, 2), (24, 3), (32, 1), (40, 1),
                          (48, (1 << 64) - 1), (56, 3), (64, (1 << 64) - 1),
                          (72, (1 << 64) - 1), (80, (1 << 64) - 1), (88, (1 << 64) - 1)):
        altered = bytearray(raw); struct.pack_into("<Q", altered, offset, value)
        mutations.append(("header-" + str(offset), bytes(altered)))
    mutations += [("truncated-header", raw[:63]), ("truncated-field", raw[:-1]),
                  ("appended-byte", raw + b"x"), ("changed-artifact", raw[:-1] + b"x")]
    for name, altered in mutations:
        candidate = copy.deepcopy(base); candidate["ledger_receipt"] = altered.hex()
        caller.call(candidate, expected=4294967248, label="receipt-" + name)
        caller.probes.append({"case": name, "kind": "controlled_receipt_corruption", "not_native_ledger_output": True})
    for field, value in (("context", "other"), ("active_artifact", {"other": "artifact"})):
        candidate = copy.deepcopy(base); candidate["snapshot"][field] = value
        caller.call(candidate, expected=4294967248, label="receipt-value-" + field.replace("_", "-"))
    for field in ("manifest_sha256", "source_sha256", "image_sha256"):
        candidate = copy.deepcopy(base); candidate["ledger_identity"][field] = "G" * 64
        caller.call(candidate, expected=4294967249, label="bad-identity-" + field.replace("_", "-"))
    candidate = copy.deepcopy(base); candidate["arguments"]["catalog_sha256"] = "0" * 64
    caller.call(candidate, expected=4294967249, label="bad-catalog")
    from hepta.hia_agent_journal_native import buffer_sizes
    wire_bytes = wire(base); out_size, work_size = buffer_sizes(len(wire_bytes))
    for size in (0, 64, out_size - 1):
        caller.call(base, expected=4294967293, label="short-output-" + str(size), out_size=size, unchanged=True)
    minimum = 64 + min(((len(wire_bytes) + 1) >> 1) + 1, 262144) * 56 + len(wire_bytes) + 32768
    for size in (0, 64, minimum - 1):
        caller.call(base, expected=4294967293, label="short-work-" + str(size), work_size=size, unchanged=True)

def transaction_suite(fixture, entry, journal, ledger, output, schema_runner):
    from hepta import hia_slot_ledger_native as ledger_module
    from hepta.hia_agent_service import HIAAgentService
    from hepta.hia_agent_store import AgentRejected
    original_method = HIAAgentService._hia_slot_status
    original_store = ledger_module.NativeSlotLedgerStore
    caller = ResultCaller(journal.run, output)
    controlled_probes(caller, ledger, original_method)
    live_records = []
    class CapturingLedgerStore(original_store):
        def _call(self, opcode, *args, **kwargs):
            receipt = super()._call(opcode, *args, **kwargs)
            capture = CAPTURE.get()
            if opcode == 2 and capture is not None:
                require(capture[0] is self, "receipt captured from another store or connection")
                capture[1].append(receipt.raw)
            return receipt
    def native_business(service, args):
        receipts = []
        token = CAPTURE.set((service._slot_ledger, receipts))
        try:
            snapshot, present, provenance = service._observe_slot(args["target_slot"], service._slot_status_snapshot)
        finally:
            CAPTURE.reset(token)
        require(len(receipts) <= 1, "one slot read produced multiple native receipts")
        payload = {"arguments": args, "snapshot": snapshot, "present": present,
            "ledger_receipt": receipts[0].hex() if receipts else "",
            "ledger_identity": ledger._observation_identity(), "catalog_sha256": service.catalog_sha256}
        expected = foreign_oracle(original_method, payload, ledger_module.SCHEMA)
        before = len(caller.records)
        try:
            result = caller.invoke(payload)
        except AgentRejected as error:
            require(expected["error"] is not None and error.code == expected["error"]["code"],
                    "actual transaction native rejection differs from original result checks")
            live_records.append({"result_call": before, "native_receipts": len(receipts),
                "original_business_method_match": True, "error": error.code,
                "controlled_foreign_snapshot": not bool(receipts)})
            raise
        require(expected["error"] is None and result == expected["result"],
                "actual transaction HIA result differs from original business result")
        require(len(receipts) == 1 and provenance == result["native_observation"]["slot_ledger"],
                "native receipt provenance changed between SQL snapshot and result owner")
        live_records.append({"result_call": before, "native_receipts": 1,
            "original_business_method_match": True, "receipt": pin(receipts[0]),
            "controlled_foreign_snapshot": False})
        return result
    with patch.object(ledger_module, "NativeSlotLedgerStore", CapturingLedgerStore), \
         patch.object(HIAAgentService, "_hia_slot_status", native_business):
        result = ORIGINAL_SUITE(fixture, entry, journal, ledger, output, schema_runner)
    result["result_owner"] = {"calls": len(caller.records), "observations": caller.records,
        "direct_probes": caller.probes, "actual_transaction_results": live_records,
        "original_business_method_executed_as_oracle_only": True,
        "snapshot_decision_fallback": False, "receipt_capture_context_local": True}
    return result

def main():
    global ORIGINAL_SUITE, MAIN_PROOF
    source_path = Path(__file__).resolve().with_name("qualify_slot_transactions.py")
    raw = source_path.read_bytes()
    require(pin(raw)["sha256"] == BASE_SHA, "qualified transaction harness differs")
    base = imported("slot_result_retained_transactions", source_path)
    ORIGINAL_SUITE = base.transaction_suite
    source = raw.decode()
    node = next(n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef) and n.name == "main")
    original = "\n".join(source.splitlines()[node.lineno - 1:node.end_lineno]) + "\n"
    edits = (
        ('"output-consumer","output-bridge","output"):', '"output-consumer","output-bridge","output","result-source","result-compiled"):'),
        ('"output_consumer","output_bridge")}', '"output_consumer","output_bridge","result_source","result_compiled")}'),
        ('"hepta.runtime.development-slot-journal-transactions.v1"', '"hepta.runtime.development-slot-result-transactions.v1"'),
        ('"hosted_business_result_assembly":True,', '"hosted_business_result_assembly":False,"hosted_snapshot_object_transport":True,"hosted_full_response_envelope":True,'),
        ('        run=Runner(images,output/"native-cases",support)',
         '        images["slot_result"],result_proof=admit_result_image(loader,inputs,paths)\n        run=Runner(images,output/"native-cases",support)'),
        ('        report["development_selections"]=selections',
         '        report["development_selections"]=selections\n        report["result_owner_source_and_compilation"]=result_proof\n        report["transaction_harness_derivation"]=MAIN_PROOF'),
    )
    candidate = original
    for before, after in edits:
        require(candidate.count(before) == 1, "qualified main derivation site differs: " + before)
        candidate = candidate.replace(before, after, 1)
    inverse = candidate
    for before, after in reversed(edits):
        inverse = inverse.replace(after, before, 1)
    require(inverse == original, "complete qualified main inverse differs")
    MAIN_PROOF = {"qualified_harness": pin(raw), "original_main": pin(original.encode()),
        "derived_main": pin(candidate.encode()), "whole_original_main_inverse_exact": True,
        "native_memory_execution_custody_guards_unchanged": True,
        "original_transaction_suite_unchanged": True, "additional_result_owner_explicit": True}
    namespace = dict(vars(base))
    namespace.update(__file__=str(Path(__file__).resolve()), transaction_suite=transaction_suite,
                     admit_result_image=admit_result_image, MAIN_PROOF=MAIN_PROOF)
    exec(compile(candidate, str(Path(__file__).resolve()) + ":derived-transaction-main", "exec"), namespace)
    namespace["main"]()

if __name__ == "__main__":
    main()
