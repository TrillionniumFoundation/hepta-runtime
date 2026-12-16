# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Formal Router's fresh32-only original-custody gate, before release.

No provider call, scientific import, mutable scientific record or alternate
release path. The original Router still checks source/envelope, terminal
receipt, account/profile identity, ownership and release intent.
"""
from pathlib import Path
import fresh32_output_contract as policy
import fresh32_raw_custody as raw
import colab_input_router as inputs
from colab_input_stage import remote_root

REQUEST_MEMBER = "control/PHASE_REQUEST.json"
WORKFLOW_MEMBER = "control/WORKFLOW_RESULT.json"
OWNER_MEMBER = "attempt/OWNER_RESULT.json"
INTENT_MEMBER = "attempt/OWNER_INTENT.json"
CHILD_MEMBER = "attempt/CHILD_STARTED.json"
COMPLETE_MEMBER = "attempt/evidence/COMPLETE.json"
SCIENCE_MANIFEST_MEMBER = "attempt/evidence/MANIFEST.json"
EVIDENCE_PREFIX = "attempt/evidence/"
RESULT_MEMBER = "attempt/evidence/RESULTS.json"
SOURCE_PREFIX = "inputs/extracted/source/"
SOURCE_MEMBER = SOURCE_PREFIX + "SOURCE_SEAL.json"
CAPTURE_NAMES = (REQUEST_MEMBER, WORKFLOW_MEMBER, OWNER_MEMBER, INTENT_MEMBER,
                 CHILD_MEMBER, COMPLETE_MEMBER, SCIENCE_MANIFEST_MEMBER, SOURCE_MEMBER)


def expected_context(record):
    receipt = record.get("receipts", {}).get("input_stage", {})
    raw.need(record.get("effects", {}).get("input_stage", {}).get("status") == "confirmed"
             and inputs.ready(record, receipt), "original private-input owner is verified")
    return receipt["context"]


def input_attestation(record, directory):
    body = raw.metadata(Path(directory) / policy.ATTESTATION, 131072)
    value = raw.parse(body)
    job = record["receipts"]["submit_local"]
    expected = {"schema": "hepta-colab-input-attestation-v1",
        "request_id": record["request_id"], "intent_sha256": record["digest"],
        "manifest_sha256": record["intent"]["private_input_manifest_sha256"],
        "remote_root": remote_root(record["request_id"],
                                   record["intent"]["private_input_manifest_sha256"]),
        "files": record["intent"]["private_input_files"],
        "all_file_bytes_verified": True, "before_task_execution": True,
        "exclusive_namespace_required": True,
        **{k: job[k] for k in ("job_id", "payload_sha256", "endpoint",
                               "kernel_id", "session_id")}}
    # Check even on failed science; the original helper skips failed compute.
    raw.need(value == expected, "original mounted-byte attestation exact")
    return raw.identity(body)


def scientific_manifest_chain(state, members, captured):
    """Verify every declared original relation, including failed-phase manifests.

    A failed writer can leave incomplete JSON. Those exact partial bytes are
    retained, not promoted to a successful scientific completion. A parsable
    original declaration must be internally complete and all its targets exist.
    """
    success = state == "REAPED_SUCCEEDED"
    def maybe(name):
        body = captured.get(name)
        if body is None:
            return None, "absent"
        try:
            value = raw.parse(body)
        except ValueError:
            raw.need(not success, "successful metadata cannot be partial JSON")
            return None, "partial_original_retained"
        raw.need(isinstance(value, dict), "parsable scientific metadata must be an object")
        return value, "parsed"
    manifest, ms = maybe(SCIENCE_MANIFEST_MEMBER)
    complete, cs = maybe(COMPLETE_MEMBER)
    if manifest is not None:
        raw.need(set(manifest) == {"files", "stored_bytes"}
                 and isinstance(manifest["files"], dict)
                 and type(manifest["stored_bytes"]) is int,
                 "original scientific manifest schema")
        declared = manifest["files"]
        raw.need(len(declared) <= 887 and
                 not ({"MANIFEST.json", "COMPLETE.json"} & set(declared)),
                 "original manifest precedes its own and COMPLETE writes")
        total = 0
        for name, pin in declared.items():
            raw.name_ok(name)
            raw.need(isinstance(pin, dict) and set(pin) == {"bytes", "sha256"}
                     and type(pin["bytes"]) is int and 0 <= pin["bytes"] <= raw.MAX_FILE
                     and isinstance(pin["sha256"], str) and raw.HEX.fullmatch(pin["sha256"]),
                     "original declared scientific member identity")
            member = EVIDENCE_PREFIX + name
            raw.need(member in members and
                     {k: members[member][k] for k in ("bytes", "sha256")} == pin,
                     "every declared scientific original retained exactly")
            total += pin["bytes"]
        raw.need(total == manifest["stored_bytes"], "original manifest stored-byte accounting")
    if complete is not None:
        raw.need("manifest" in complete and "results" in complete
                 and SCIENCE_MANIFEST_MEMBER in captured and manifest is not None
                 and RESULT_MEMBER in members,
                 "parsable COMPLETE requires its declared originals")
        raw.need(complete["manifest"] == raw.identity(captured[SCIENCE_MANIFEST_MEMBER])
                 and complete["results"] ==
                     {k: members[RESULT_MEMBER][k] for k in ("bytes", "sha256")},
                 "original COMPLETE binds original manifest and result bytes")
        raw.need("RESULTS.json" in manifest["files"]
                 and manifest["files"]["RESULTS.json"] == complete["results"],
                 "one original RESULTS identity throughout chain")
    if success:
        raw.need(manifest is not None and complete is not None,
                 "successful original phase requires complete manifest chain")
        actual = {n[len(EVIDENCE_PREFIX):] for n in members if n.startswith(EVIDENCE_PREFIX)}
        expected = set(manifest["files"]) | {"MANIFEST.json", "COMPLETE.json"}
        raw.need(actual == expected, "successful scientific evidence exact complete namespace")
    return {"manifest_state": ms, "COMPLETE_state": cs,
            "all_declared_original_relationships_verified": True,
            "successful_evidence_namespace_exact": success,
            "unregistered_failed_partials_preserved_by_full_scope_scan": not success}


def verify_owner(binding, members, captured):
    workflow_raw = captured[WORKFLOW_MEMBER]
    workflow = raw.parse(workflow_raw)
    raw.need(workflow.get("schema") == "fresh32-evaluate-workflow-terminal-v1"
             and workflow.get("source_seal_sha256") == policy.SCIENCE_SEAL
             and workflow.get("protocol_sha256") == policy.SCIENCE_PROTOCOL
             and workflow.get("request_id") == policy.REQUEST_ID
             and workflow.get("new_attempt_allowed") is False
             and type(workflow.get("owner_call_attempted")) is bool
             and type(workflow.get("owner_call_returned")) is bool,
             "original workflow terminal control")
    if workflow.get("owner_call_attempted") is True:
        seal_raw = captured.get(SOURCE_MEMBER)
        raw.need(seal_raw is not None and raw.identity(seal_raw) == {
            "bytes": 4291, "sha256": policy.SCIENCE_SEAL}, "original31 source seal bytes")
        seal = raw.parse(seal_raw)
        expected_source = set(seal["files"]) | {"SOURCE_SEAL.json"}
        raw.need(len(expected_source) == 31 and
                 {n[len(SOURCE_PREFIX):] for n in members if n.startswith(SOURCE_PREFIX)} == expected_source,
                 "exact31 complete source namespace")
        for name, pin in seal["files"].items():
            raw.need({k: members[SOURCE_PREFIX + name][k] for k in ("bytes", "sha256")} == pin,
                     "all original31 scientific source hashes")
    # A confirmed pre-owner failure may preserve incomplete/invalid extracted
    # source/request bytes. Retention of those originals is not permission to run.
    raw.need(binding.get("workflow_result") == raw.identity(workflow_raw),
             "exact workflow result binding")
    state = binding["original_owner_state"]
    scientific_chain = scientific_manifest_chain(state, members, captured)
    request_raw = captured.get(REQUEST_MEMBER)
    request = (raw.parse(request_raw) if request_raw is not None
               and workflow.get("owner_call_attempted") is True else None)
    raw.need(binding.get("original_request") ==
             (None if request_raw is None else raw.identity(request_raw)),
             "exact scientific request byte binding")
    if request is not None:
        raw.need(request.get("schema") == "fresh-holdout-single-phase-request-v1"
                 and request.get("phase") == "EVALUATE"
                 and request.get("source_seal", {}).get("sha256") == policy.SCIENCE_SEAL
                 and request.get("protocol", {}).get("sha256") == policy.SCIENCE_PROTOCOL
                 and request["execution_context"].get("kind") == "heptacompute-colab"
                 and request["execution_context"].get("production_adoption") is False,
                 "original scientific request phase/source/context")
    owner_raw = captured.get(OWNER_MEMBER)
    raw.need(binding.get("original_owner_result") ==
             (None if owner_raw is None else raw.identity(owner_raw)),
             "exact scientific owner result byte binding")
    if owner_raw is None:
        raw.need(state == "NOT_DISPATCHED" and workflow.get("owner_call_attempted") is False
                 and workflow.get("owner_returncode") is None
                 and workflow.get("owner_call_returned") is False
                 and not ({INTENT_MEMBER, CHILD_MEMBER, COMPLETE_MEMBER, RESULT_MEMBER} & set(members)),
                 "only explicit pre-owner failure can have no owner result")
        return {"state": state, "original_child_started": False,
                "scientific_manifest_chain": scientific_chain}
    raw.need(request is not None and INTENT_MEMBER in captured
             and workflow.get("owner_call_attempted") is True
             and workflow.get("owner_call_returned") is True
             and type(workflow.get("owner_returncode")) is int,
             "original owner function was invoked once and returned control")
    intent = raw.parse(captured[INTENT_MEMBER])
    owner = raw.parse(owner_raw)
    pin = raw.identity(request_raw)
    raw.need(intent.get("request") == owner.get("request") == pin
             and intent.get("stage") == owner.get("stage") == "EVALUATE"
             and intent.get("child_evidence_directory") == owner.get("child_evidence_directory")
                 == request["evidence_directory"]
             and intent.get("maximum_children") == 1 and intent.get("no_retry") is True
             and owner.get("new_key_retry") is False
             and owner.get("partial_files_retained") is True,
             "complete original request/owner chain")
    if owner.get("child_started") is False:
        raw.need(state == "NOT_DISPATCHED" and owner.get("child_pid") is None
                 and owner.get("exit_code") is None and owner.get("reaped") is False
                 and owner.get("status") == "CHILD_FAILED_OR_INDETERMINATE"
                 and CHILD_MEMBER not in captured and COMPLETE_MEMBER not in members
                 and RESULT_MEMBER not in members,
                 "original owner confirms no scientific child")
        return {"state": state, "original_child_started": False}
    raw.need(owner.get("child_started") is True and owner.get("reaped") is True
             and type(owner.get("child_pid")) is int and owner["child_pid"] > 0
             and type(owner.get("exit_code")) is int and CHILD_MEMBER in captured,
             "scientific child actual reap required")
    started = raw.parse(captured[CHILD_MEMBER])
    raw.need(started.get("stage") == "EVALUATE"
             and started.get("identity", {}).get("pid") == owner["child_pid"],
             "original CHILD_STARTED joins owner PID")
    succeeded = (owner.get("status") == "CHILD_SUCCEEDED"
                 and owner["exit_code"] == 0 and owner.get("error") is None)
    raw.need(state == ("REAPED_SUCCEEDED" if succeeded else "REAPED_FAILED"),
             "custody owner state derives from original owner fields")
    if succeeded:
        raw.need(workflow["owner_returncode"] == 0 and COMPLETE_MEMBER in captured
                 and RESULT_MEMBER in members, "successful original owner completion chain")
        complete = raw.parse(captured[COMPLETE_MEMBER])
        raw.need(complete.get("results") ==
                 {k: members[RESULT_MEMBER][k] for k in ("bytes", "sha256")},
                 "original COMPLETE binds whole RESULTS")
    return {"state": state, "original_child_started": True,
            "original_child_reaped": True, "original_child_exit_code": owner["exit_code"],
            "custody_is_scientific_quality_pass": False,
            "scientific_manifest_chain": scientific_chain}


def verify_collection(record, directory):
    if not policy.selected(record.get("intent", {})):
        return None
    policy.record_limit(record)
    outputs = record.get("outputs", {})
    files = outputs.get("files", [])
    raw.need([r.get("name") for r in files] == list(policy.ARTIFACTS)
             and outputs.get("missing_expected_artifacts") == [],
             "all64 original formal artifacts retained before release")
    artifact_dir = Path(directory) / "artifacts"
    rows = {r["name"]: r for r in files}
    raw.need(len(rows) == 64 and sum(r["bytes"] for r in files) <= policy.COLLECTION_BYTES,
             "exact64 total collector budget")
    for name, row in rows.items():
        raw.need(row["path"] == str(artifact_dir / name), "original formal artifact destination")
    manifest_raw = raw.metadata(artifact_dir / policy.MANIFEST, raw.MANIFEST_CAP)
    manifest = raw.parse(manifest_raw)
    binding = manifest["binding"]
    raw.need(binding.get("managed_context") == expected_context(record),
             "original allocation/input/profile/job context exact")
    members = {r["name"]: r for r in manifest["members"]}
    raw.need(WORKFLOW_MEMBER in members, "required exact original workflow result")
    capture = tuple(name for name in CAPTURE_NAMES if name in members)
    verification, captured = raw.verify(artifact_dir, expected_binding=binding, capture=capture)
    owner = verify_owner(binding, members, captured)
    receipt_raw = raw.metadata(artifact_dir / policy.RECEIPT, raw.RECEIPT_CAP)
    receipt = raw.parse(receipt_raw)
    expected = {"schema": "fresh32-evaluate-raw-custody-complete-v1",
        "manifest": raw.identity(manifest_raw), "tar": verification["tar"],
        "binding": binding, "original_member_count": verification["members"],
        "all64_static_artifacts_declared": True, "custody_complete": True,
        "scientific_success": owner["state"] == "REAPED_SUCCEEDED",
        "science_failure_originals_preserved": True, "reseed_allowed": False}
    raw.need(receipt == expected, "exact original custody receipt")
    attestation = input_attestation(record, artifact_dir)
    raw.need(rows[policy.MANIFEST]["bytes"] == len(manifest_raw)
             and rows[policy.MANIFEST]["sha256"] == raw.identity(manifest_raw)["sha256"]
             and {k: rows[policy.RECEIPT][k] for k in ("bytes", "sha256")} == raw.identity(receipt_raw)
             and {k: rows[policy.ATTESTATION][k] for k in ("bytes", "sha256")} == attestation,
             "formal files bind all metadata originals")
    for part in manifest["tar"]["parts"]:
        raw.need({k: rows[part["name"]][k] for k in ("bytes", "sha256")} ==
                 {k: part[k] for k in ("bytes", "sha256")}, "formal manifest binds each raw part")
    return {"schema": "fresh32-formal-collection-gate-v1",
            "verification": verification, "original_owner": owner,
            "input_attestation": attestation, "custody_receipt": raw.identity(receipt_raw),
            "release_performed_here": False, "numerical_calls": 0,
            "same_owner_only": True, "new_attempt_or_seed_authorized": False}
