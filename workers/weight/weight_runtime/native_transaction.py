# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One isolated P321 edit, ACT2 quality gate and exact inverse transaction.

The administrator binds all inputs. No caller bytes, model publication, learned
quality flag or replacement owner is accepted. An unfinished effect is retained
as UNKNOWN and never resumed under either its original key or a replacement.
"""
import struct

from .errors import canonical, checksum, digest, identifier, loads, need
from .native_lifecycle import TRANSACTION_SCHEMA
from .native_quality import (
    ANALYSIS_KIND as QUALITY_KIND, NativeQualityAdapter, PROFILES, ROWS,
    _adapter, _descriptor, _fields, _finite_words, _identity, pin, read_bound,
)

CONTRACT_SCHEMA = "hepta.weight.act2-b-cache-transaction-contract.v1"
ANALYSIS_KIND = "act2_b_cache_patch_transaction.v1"
RESULT_SCHEMA = "hepta.weight.act2-b-cache-transaction-result.v1"
PATCH_FUNCTION = "patch_f32"
SNAPSHOT_KIND = "runtime-act2-transaction-snapshot"
REQUIRED_CALLS = 3 * ROWS + 2


def _patch(before, after):
    records = [(i, a[0], b[0]) for i, (a, b) in enumerate(zip(
        struct.iter_unpack("<I", before), struct.iter_unpack("<I", after))) if a != b]
    need(records and all(i in (64, 65) for i, _, _ in records),
         "NATIVE_TRANSACTION_SUPPORT", "The fixed transaction may change only the two ACT2 B words")
    return b"P321" + struct.pack("<II", len(records), 2379) + b"".join(
        struct.pack("<III", *record) for record in records)


class NativeEditTransaction:
    """A single transaction on immutable copies under one original lifecycle lock."""

    def __init__(self, native, policy, contract_descriptor, quality_descriptor):
        need(native.schema == TRANSACTION_SCHEMA, "NATIVE_TRANSACTION_PROFILE",
             "The explicit patch/quality lifecycle schema is required")
        self.native, self.policy = native, policy
        self.descriptor = loads(canonical(contract_descriptor))
        _descriptor(self.descriptor)
        need(self.descriptor["sha256"] == native.profile["transaction_contract_sha256"],
             "NATIVE_TRANSACTION_PROFILE", "Transaction is not the original administrator contract")
        self.quality = NativeQualityAdapter(native, policy, quality_descriptor)

    def _snapshot(self, selected):
        raw = read_bound(self.policy, self.descriptor)
        contract = loads(raw)
        _fields(contract, ("schema", "quality_contract_sha256", "candidates", "patch_kernel",
                           "kernel_source", "allowed_words"), "transaction contract")
        need(contract["schema"] == CONTRACT_SCHEMA
             and contract["quality_contract_sha256"] == self.quality.descriptor["sha256"]
             and canonical(contract["allowed_words"]) == canonical([64, 65]),
             "NATIVE_TRANSACTION_PROFILE", "Transaction quality or coordinate contract differs")
        _fields(contract["candidates"], PROFILES, "transaction candidates")
        for key in contract["candidates"].values():
            checksum(key, "candidate key")
        need(selected == contract["candidates"]["stage_actual"], "UNQUALIFIED_CANDIDATE",
             "Only the predeclared staged candidate belongs to this transaction")
        snapshots = {name: self.quality._snapshot(key) for name, key in contract["candidates"].items()}
        need(all(snapshots[name]["name"] == name for name in PROFILES)
             and all(snapshots[name]["contract_raw"] == snapshots["original_actual"]["contract_raw"]
                     for name in PROFILES), "NATIVE_TRANSACTION_SOURCE", "Quality snapshots do not share one contract")
        parent, stage, inverse = [snapshots[name]["candidate_bytes"] for name in PROFILES]
        head, payload = _adapter(parent)
        stage_head, stage_payload = _adapter(stage)
        need(head == stage_head and inverse == parent, "NATIVE_TRANSACTION_SOURCE",
             "The inverse must restore every original adapter byte")
        _finite_words(payload)
        _finite_words(stage_payload)
        forward, backward = _patch(payload, stage_payload), _patch(stage_payload, payload)
        kernel = contract["patch_kernel"]
        _fields(kernel, ("function", "source_sha256", "native_image", "signature", "abi_sha256",
                        "metadata_sha256"), "transaction patch kernel")
        _identity(kernel["native_image"])
        for key in ("source_sha256", "abi_sha256", "metadata_sha256"):
            checksum(kernel[key], key)
        source = read_bound(self.policy, contract["kernel_source"])
        role = self.native.profile["roles"]["patch"]
        service = self.native._service(role["service"])
        image, metadata = service.store.get(role["expected_artifact"], kind="native")
        need(role["functions"] == [PATCH_FUNCTION] and kernel["function"] == PATCH_FUNCTION
             and pin(source)["sha256"] == kernel["source_sha256"]
             and pin(image) == kernel["native_image"]
             and metadata["output_kind"] == "shared"
             and canonical(metadata["signatures"].get(PATCH_FUNCTION)) == canonical(kernel["signature"])
             and digest(metadata["signatures"]) == kernel["abi_sha256"]
             and digest(metadata) == kernel["metadata_sha256"],
             "NATIVE_TRANSACTION_KERNEL", "Patch image, source or complete metadata differs")
        acquisition = self.native._read("role-patch.intent.json")
        received = self.native._read("role-patch.done.json")
        lease = received["lease"]
        need(received["request_sha256"] == digest(acquisition)
             and lease["slot"] == role["target_slot"]
             and lease["generation"] == role["expected_generation"]
             and lease["artifact"] == role["expected_artifact"],
             "NATIVE_TRANSACTION_PROFILE", "Patch lease differs from the original role plan")
        return {"contract_raw": raw, "contract": contract, "snapshots": snapshots,
                "parent": parent, "stage": stage, "header": head,
                "forward": forward, "inverse": backward, "service": service,
                "lease": lease, "image": pin(image), "metadata": loads(canonical(metadata)),
                "source": source}

    def _after(self, snapshot):
        need(read_bound(self.policy, self.descriptor) == snapshot["contract_raw"],
             "NATIVE_TRANSACTION_IDENTITY", "Transaction contract changed")
        need(read_bound(self.policy, snapshot["contract"]["kernel_source"]) == snapshot["source"],
             "NATIVE_TRANSACTION_KERNEL", "Patch source changed")
        role = self.native.profile["roles"]["patch"]
        image, metadata = snapshot["service"].store.get(role["expected_artifact"], kind="native")
        need(pin(image) == snapshot["image"] and canonical(metadata) == canonical(snapshot["metadata"]),
             "NATIVE_TRANSACTION_KERNEL", "Patch image or complete metadata changed")
        for item in snapshot["snapshots"].values():
            self.quality._after(item)

    def _transform(self, snapshot, request, phase, incoming, expected):
        self._after(snapshot)
        patch = snapshot["forward" if phase == "stage" else "inverse"]
        row_id = "transaction." + digest(request) + "." + phase
        response = self.native._invoke_locked({"role": "patch", "function": PATCH_FUNCTION,
            "arguments": [{"bytes_hex": patch.hex()}, {"bytes_hex": incoming[472:].hex()}]},
            request_id=row_id)
        lease, service = snapshot["lease"], snapshot["service"]
        need(type(response) is dict and response.get("termination_confirmed") is True
             and response.get("artifact") == lease["artifact"]
             and response.get("generation") == lease["generation"],
             "UNKNOWN_OPERATION_STATE", "Patch termination or lease is unconfirmed")
        need(response.get("status") == "returned" and canonical(response.get("values")) == b"[0]",
             "NATIVE_TRANSACTION_KERNEL", "Patch did not return successful status")
        buffers = response.get("buffers")
        need(type(buffers) is list and len(buffers) == 2, "NATIVE_TRANSACTION_OUTPUT",
             "Patch must return both complete buffers")
        actual = {}
        for item in buffers:
            _fields(item, ("argument", "kind", "byte_length", "sha256", "artifact"), "patch output buffer")
            index = item["argument"]
            need(type(index) is int and index in (0, 1) and index not in actual,
                 "NATIVE_TRANSACTION_OUTPUT", "Patch buffer argument differs")
            data, metadata = service.store.get(item["artifact"], kind="invocation-buffer")
            need(item["kind"] == ("readbuf" if index == 0 else "mutbuf")
                 and type(item["byte_length"]) is int
                 and len(data) == item["byte_length"] == (len(patch) if index == 0 else 9516)
                 and item["sha256"] == pin(data)["sha256"] == item["artifact"]["sha256"]
                 and canonical(metadata) == canonical({"lease": lease["id"],
                     "generation": lease["generation"], "artifact": lease["artifact"],
                     "function": PATCH_FUNCTION, "argument": index, "termination_confirmed": True}),
                 "NATIVE_TRANSACTION_OUTPUT", "Patch buffer provenance differs")
            actual[index] = data
        complete = snapshot["header"] + actual[1]
        need(actual[0] == patch and complete == expected, "NATIVE_TRANSACTION_OUTPUT",
             "Actual patch output does not match every registered adapter byte")
        metadata = {"schema": SNAPSHOT_KIND + ".v1", "session_id": self.native.session_id,
                    "request_sha256": digest(request), "phase": phase, "source": pin(incoming),
                    "adapter": pin(complete), "native_response_sha256": digest(response)}
        reference = service.store.put(complete, SNAPSHOT_KIND, metadata)
        return {"artifact": reference, "metadata": metadata, "native_request_id": row_id,
                "native_response_sha256": digest(response)}

    def _returned_bytes(self, snapshot, item):
        actual, metadata = snapshot["service"].store.get(item["artifact"], kind=SNAPSHOT_KIND)
        need(canonical(metadata) == canonical(item["metadata"])
             and pin(actual) == item["metadata"]["adapter"], "NATIVE_TRANSACTION_OUTPUT",
             "Retained actual output changed")
        return actual

    def _quality(self, snapshot, request, phase, actual, source):
        name = {"original": "original_actual", "stage": "stage_actual", "inverse": "inverse_actual"}[phase]
        return self.quality._analyze_locked({"analysis_kind": QUALITY_KIND,
            "expected_contract_sha256": self.quality.descriptor["sha256"],
            "candidate_ref": {"key": snapshot["contract"]["candidates"][name]}},
            request_id="transaction." + digest(request) + "." + phase + ".quality",
            actual_candidate={"bytes": actual, "source": {"transaction_sha256": digest(request),
                                                         "phase": phase, **source}})

    def _result(self, request, status, *, reason=None):
        return {"schema": RESULT_SCHEMA, "session_id": self.native.session_id,
                "request_sha256": digest(request), "contract_sha256": self.descriptor["sha256"],
                "candidate_key": request["candidate_key"], "status": status, "reason": reason,
                "decision": None, "rollback_bytes_verified": False, "rollback_quality_verified": False,
                "model_publication": False, "production_eligible": False, "automatic_retry": False,
                "full_native_model": False, "new_holdout": False, "training_steps": 0,
                "source_checkpoint_written": False}

    def analyze(self, params, *, request_id):
        params = loads(canonical(params))
        _fields(params, ("analysis_kind", "expected_contract_sha256", "candidate_ref"), "transaction request")
        _fields(params["candidate_ref"], ("key",), "transaction candidate selector")
        need(params["analysis_kind"] == ANALYSIS_KIND, "UNSUPPORTED_OPERATION", "Unsupported transaction")
        checksum(params["expected_contract_sha256"])
        checksum(params["candidate_ref"]["key"])
        identifier(request_id, "request_id")
        need(params["expected_contract_sha256"] == self.descriptor["sha256"],
             "NATIVE_TRANSACTION_IDENTITY", "Caller contract differs from the administrator contract")
        request = {"session_id": self.native.session_id, "request_id": request_id,
                   "contract_sha256": params["expected_contract_sha256"],
                   "candidate_key": params["candidate_ref"]["key"]}
        native, stem = self.native, "transaction-" + digest(request_id)
        with native._locked():
            plan = native._execution_plan_locked()
            intent = native._read(stem + ".intent.json", optional=True)
            done = native._read(stem + ".done.json", optional=True)
            refusal = native._read(stem + ".not-evaluated.json", optional=True)
            if intent is not None:
                need(intent["request"] == request, "IDEMPOTENCY_CONFLICT", "Transaction key changed content")
                if done is not None:
                    need(done["request_sha256"] == digest(request), "NATIVE_RECORD", "Transaction receipt differs")
                    return done["result"]
                unknown = native._read(stem + ".unknown.json", optional=True)
                if unknown is not None:
                    need(unknown["request_sha256"] == digest(request), "NATIVE_RECORD", "Unknown transaction differs")
                return unknown["result"] if unknown is not None else self._result(
                    request, "UNKNOWN", reason="ORIGINAL_TRANSACTION_UNFINISHED")
            need(done is None, "NATIVE_RECORD", "Transaction completion has no original intent")
            if refusal is not None:
                need(refusal["request"] == request, "IDEMPOTENCY_CONFLICT", "Refused transaction key changed content")
                return refusal["result"]
            # One admitted experiment per session. New request keys cannot turn
            # any unfinished transaction into a fresh execution opportunity.
            admitted = list(native.root.glob("transaction-*.intent.json"))
            if admitted:
                unfinished = any(native._read(path.name.replace(".intent.json", ".done.json"),
                                              optional=True) is None for path in admitted)
                return self._result(request, "UNKNOWN" if unfinished else "NOT_EVALUATED",
                    reason="ORIGINAL_TRANSACTION_UNFINISHED" if unfinished else "TRANSACTION_SESSION_USED")
            try:
                need(native._available_calls_locked() >= REQUIRED_CALLS, "NATIVE_BUDGET",
                     "Reserve all 218 possible calls before any transaction effect")
                snapshot = self._snapshot(request["candidate_key"])
                self._after(snapshot)
            except Exception as error:
                reason = getattr(error, "code", "EVIDENCE_UNAVAILABLE")
                result = self._result(request, "UNKNOWN" if reason == "UNKNOWN_OPERATION_STATE" else
                                      "NOT_EVALUATED", reason=reason)
                native._write(stem + ".not-evaluated.json", {"request": request, "result": result})
                return result
            intent = {"schema": CONTRACT_SCHEMA + "/intent", "request": request,
                      "plan_sha256": digest(plan), "budget_reserved_before_first_call": REQUIRED_CALLS,
                      "parent": pin(snapshot["parent"]), "stage": pin(snapshot["stage"]),
                      "patch_forward": pin(snapshot["forward"]), "patch_inverse": pin(snapshot["inverse"]),
                      "patch_lease": snapshot["lease"]}
            native._write(stem + ".intent.json", intent)
            result = self._result(request, "UNKNOWN")
            try:
                original = snapshot["snapshots"]["original_actual"]["candidate"]
                result["baseline_quality"] = self._quality(snapshot, request, "original", snapshot["parent"],
                    {"registered_parent": original["artifact"]})
                baseline = result["baseline_quality"]
                need(baseline["status"] == "EVALUATED", "UNKNOWN_OPERATION_STATE", "Baseline was not fully evaluated")
                if baseline["decision"] == "REJECT":
                    result.update(status="BASELINE_REJECTED", reason="BASELINE_QUALITY_REJECTED")
                else:
                    need(baseline["decision"] == "ACCEPT", "UNKNOWN_OPERATION_STATE", "Baseline decision is unavailable")
                    result["stage_transform"] = self._transform(snapshot, request, "stage", snapshot["parent"], snapshot["stage"])
                    actual_stage = self._returned_bytes(snapshot, result["stage_transform"])
                    result["stage_quality"] = self._quality(snapshot, request, "stage", actual_stage,
                        {"native_snapshot": result["stage_transform"]["artifact"],
                         "native_response_sha256": result["stage_transform"]["native_response_sha256"]})
                    quality = result["stage_quality"]
                    need(quality["status"] == "EVALUATED", "UNKNOWN_OPERATION_STATE", "Stage quality is unconfirmed")
                    need(quality["decision"] in ("ACCEPT", "REJECT"), "UNKNOWN_OPERATION_STATE", "Stage has no decision")
                    result["decision"] = quality["decision"]
                    if quality["decision"] == "ACCEPT":
                        result.update(status="STAGED_ACCEPTED", reason=None)
                    else:
                        # The inverse consumes the actual retained stage payload;
                        # the expected registry is only a comparator, never its input.
                        actual_stage = self._returned_bytes(snapshot, result["stage_transform"])
                        result["inverse_transform"] = self._transform(snapshot, request, "inverse", actual_stage, snapshot["parent"])
                        restored = self._returned_bytes(snapshot, result["inverse_transform"])
                        need(restored == snapshot["parent"], "NATIVE_TRANSACTION_OUTPUT", "Full parent bytes were not restored")
                        result["rollback_bytes_verified"] = True
                        result["inverse_quality"] = self._quality(snapshot, request, "inverse", restored,
                            {"native_snapshot": result["inverse_transform"]["artifact"],
                             "native_response_sha256": result["inverse_transform"]["native_response_sha256"]})
                        inverse = result["inverse_quality"]
                        need(inverse["status"] == "EVALUATED", "UNKNOWN_OPERATION_STATE", "Restored quality is unconfirmed")
                        need(inverse["decision"] == "ACCEPT", "NATIVE_TRANSACTION_ROLLBACK_QUALITY",
                             "Restored bytes did not pass the original quality contract")
                        result.update(status="ROLLED_BACK", reason="STAGE_QUALITY_REJECTED", rollback_quality_verified=True)
                self._after(snapshot)
                native._write(stem + ".done.json", {"request_sha256": digest(request), "result": result})
                return result
            except Exception as error:
                result.update(status="UNKNOWN", reason=getattr(error, "code", "INCOMPLETE_TRANSACTION"),
                              error_type=type(error).__name__)
                native._write(stem + ".unknown.json", {"request_sha256": digest(request), "result": result})
                return result

    def observe(self):
        """Return historical transaction state without acquiring execution authority."""
        with self.native._locked(readonly=True):
            rows = []
            for path in sorted(self.native.root.glob("transaction-*.intent.json")):
                intent = self.native._read(path.name)
                done = self.native._read(path.name.replace(".intent.json", ".done.json"), optional=True)
                unknown = self.native._read(path.name.replace(".intent.json", ".unknown.json"), optional=True)
                need(done is None or done["request_sha256"] == digest(intent["request"]),
                     "NATIVE_RECORD", "Observed transaction completion differs")
                need(unknown is None or unknown["request_sha256"] == digest(intent["request"]),
                     "NATIVE_RECORD", "Observed transaction uncertainty differs")
                rows.append({"request_sha256": digest(intent["request"]),
                             "status": done["result"]["status"] if done else "UNKNOWN",
                             "completed": done is not None})
                need(len(rows) <= 1, "NATIVE_RECORD", "One transaction per session is required")
            return {"transactions": rows, "read_only": True, "native_execution_performed": False,
                    "production_eligible": False}
