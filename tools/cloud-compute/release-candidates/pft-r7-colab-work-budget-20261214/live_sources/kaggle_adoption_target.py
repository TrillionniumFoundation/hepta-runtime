"""A distinct, signed adoption protocol for the one reviewed CPU08 target.

This module never constructs a CreationObservation or BoundTarget. Historical
completion, a current exact-target observation and a Mac-signed frozen request
are different evidence from a fresh UI bootstrap. Production registration is
the hash-pinned CPU08 record shipped with this reviewed package.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re

from adoption_security import (canonical, sha, failure, read_private, json_private,
                               verify_signed_grant, is_authority, valid_id, strict_json)
from kaggle_bound_target import account_fingerprint, positive_id, attr

REGISTRATION_SHA256 = "7ffa1a9190f961b50e7ad95c3c70981eb7298e16a8c490f95ba1c34d044451ea"
_ADOPTION_SEAL = object()
_PLAN_SEAL = object()
_REGISTRATION_SEAL = object()


@dataclass(frozen=True)
class Registration:
    raw: bytes
    _seal: object = field(default=None, repr=False, compare=False)

    @property
    def data(self):
        return strict_json(self.raw)

    @property
    def digest(self):
        return sha(self.raw)

    @property
    def notebook_id(self):
        return self.data["notebook_id"]


def registered_cpu08():
    path = Path(__file__).with_name("cpu08_registered_target.json")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(65537)
    finally:
        os.close(fd)
    if len(raw) > 65536 or sha(raw) != REGISTRATION_SHA256:
        failure("ADOPTION_REGISTRATION_CHANGED")
    return Registration(raw, _REGISTRATION_SEAL)


def registration_data(registration):
    if not isinstance(registration, Registration) or registration._seal is not _REGISTRATION_SEAL:
        failure("ADOPTION_REGISTERED_TARGET_REQUIRED")
    data = registration.data
    if (data.get("schema") != "hepta-kaggle-registered-completed-target-v1" or
            not valid_id(data.get("target_id")) or not valid_id(data.get("original_request_id"))):
        failure("ADOPTION_REGISTRATION_INVALID")
    return data


def exact_ref(value, expected):
    return value == expected or value == "/code/" + expected


def verify_history(registration, state_root):
    """Rehash actual private originals, including source and collected outputs.

    Public summaries and supplied 'complete' booleans are not inputs. No
    historical file is written, reinterpreted as a new request, or returned.
    """
    p = registration_data(registration)
    original = Path(state_root) / "requests" / p["original_request_id"]
    snapshots, objects = {}, {}
    for relative, expected_sha in p["history_files"].items():
        if (relative.startswith("/") or ".." in Path(relative).parts or
                not re.fullmatch(r"[0-9a-f]{64}", expected_sha)):
            failure("ADOPTION_REGISTRATION_INVALID")
        body = read_private(original / relative, limit=16 * 1024 * 1024)
        if sha(body) != expected_sha:
            failure("ADOPTION_HISTORICAL_EVIDENCE_CHANGED")
        snapshots[relative] = sha(body)
        objects[relative] = strict_json(body)
    record = objects["request.json"]
    if (record.get("request_id") != p["original_request_id"] or
            record.get("kernel_id") != p["notebook_id"] or
            record.get("notebook_ref") != p["notebook_ref"] or
            record.get("notebook_version") != p["baseline_version"] or
            record.get("input_digest") != p["original_request_input_digest"] or
            record.get("submission_state") != "ACCEPTED" or
            record.get("remote_submission_state") != "ACKNOWLEDGED" or
            record.get("remote_effect_unknown") is not False or
            record.get("identity_verified") is not True or record.get("remote_state") != "COMPLETE"):
        failure("ADOPTION_HISTORY_NOT_COMPLETED")
    account = record.get("account", {})
    if (account.get("authenticated") is not True or account.get("username") != p["username"] or
            positive_id(account.get("user_id")) != p["user_id"]):
        failure("ADOPTION_HISTORY_ACCOUNT_MISMATCH")
    source = read_private(original / "source.txt", limit=2 * 1024 * 1024)
    if (sha(source) != p["baseline_source_sha256"] or
            record.get("intent", {}).get("source_sha256") != p["baseline_source_sha256"]):
        failure("ADOPTION_HISTORY_SOURCE_MISMATCH")
    snapshots["source.txt"] = sha(source)
    events = {}
    for index in record.get("events", []):
        sequence = index.get("sequence")
        if type(sequence) is not int or sequence < 1:
            failure("ADOPTION_HISTORY_EVENT_INVALID")
        event = objects.get("events/%06d.json" % sequence)
        if (not isinstance(event, dict) or sha(canonical(event)) != index.get("sha256") or
                event.get("sequence") != sequence or event.get("kind") != index.get("kind")):
            failure("ADOPTION_HISTORY_EVENT_INVALID")
        events[sequence] = event
    ack_event = events.get(p["ack_sequence"], {})
    ack = ack_event.get("payload", {})
    if (ack_event.get("kind") != "remote_submit_response" or ack.get("error") or
            positive_id(ack.get("kernelId")) != p["notebook_id"] or
            positive_id(ack.get("versionNumber")) != p["baseline_version"] or
            not exact_ref(ack.get("ref"), p["notebook_ref"])):
        failure("ADOPTION_ORIGINAL_ACK_INVALID")
    reconciliation = events.get(p["reconciliation_sequence"], {})
    recovered = reconciliation.get("payload", {})
    if (reconciliation.get("kind") != "original_submission_reconciled" or
            recovered.get("submit_receipt_sequence") != p["ack_sequence"] or
            recovered.get("submit_response_sha256") != sha(canonical(ack)) or
            not re.fullmatch(r"[0-9a-f]{64}", recovered.get("pinned_response_sha256", ""))):
        failure("ADOPTION_ORIGINAL_RECONCILIATION_INVALID")
    if (not any(e.get("kind") == "remote_status_observed" and e.get("payload", {}).get("status") == "COMPLETE" for e in events.values()) or
            not any(e.get("kind") == "artifact_source_verified" and re.fullmatch(r"[0-9a-f]{64}", e.get("payload", {}).get("response_sha256", "")) for e in events.values())):
        failure("ADOPTION_ORIGINAL_COMPLETION_PROOF_MISSING")
    receipt = objects["artifacts/v1/.hepta-download-receipt.json"]
    verified_event = events.get(p["artifacts_sequence"], {})
    if (verified_event.get("kind") != "artifacts_verified" or receipt != verified_event.get("payload") or
            receipt != record.get("artifacts") or receipt.get("request_id") != p["original_request_id"] or
            receipt.get("notebook_version") != p["baseline_version"] or
            receipt.get("notebook_ref") != p["notebook_ref"] or
            receipt.get("input_digest") != p["original_request_input_digest"] or
            receipt.get("verification_policy") != "manifest-and-http-v1" or
            receipt.get("remote_manifest_verified") is not True):
        failure("ADOPTION_ORIGINAL_COLLECTION_PROOF_INVALID")
    files = receipt.get("files")
    if not isinstance(files, list) or {x.get("path") for x in files} != {"artifact-manifest.json", "result.json"}:
        failure("ADOPTION_ORIGINAL_COLLECTION_PROOF_INVALID")
    total = 0
    for item in files:
        body = read_private(original / "artifacts/v1" / item["path"], limit=65536)
        total += len(body)
        if (item.get("bytes") != len(body) or item.get("sha256") != sha(body) or
                item.get("http_content_length") != len(body) or item.get("http_content_length_verified") is not True):
            failure("ADOPTION_ORIGINAL_ARTIFACT_MISMATCH")
    if total != receipt.get("total_bytes") or total > 65536:
        failure("ADOPTION_ORIGINAL_ARTIFACT_BUDGET")
    manifest = objects["artifacts/v1/artifact-manifest.json"]
    result = objects["artifacts/v1/result.json"]
    entry = next(x for x in files if x["path"] == "result.json")
    if (manifest.get("schema") != "hepta-artifact-manifest-v1" or
            manifest.get("request_id") != p["original_request_id"] or
            manifest.get("files") != [{"path":"result.json", "bytes":entry["bytes"], "sha256":entry["sha256"]}] or
            result.get("request_id") != p["original_request_id"] or result.get("passed") is not True):
        failure("ADOPTION_ORIGINAL_TEST_NOT_PASSED")
    return {"original_request_id":p["original_request_id"], "original_state_root":str(state_root),
            "original_ack_sequence":p["ack_sequence"], "original_ack_sha256":sha(canonical(ack)),
            "private_original_files_sha256":snapshots,
            "history_proof_sha256":sha(canonical(snapshots)),
            "original_controller_identity_recorded":False,
            "history_preserved":True, "provider_size_conflict_preserved":receipt.get("provider_sizes_all_match") is False}


def verify_active_account(registration, account):
    p = registration_data(registration)
    fingerprint = account_fingerprint(account)
    if (account.get("username") != p["username"] or positive_id(account.get("user_id")) != p["user_id"] or
            account.get("verification") != "official_token_introspection"):
        failure("ADOPTION_CURRENT_ACCOUNT_MISMATCH")
    return fingerprint


def verify_metadata(registration, account, response, *, title=None):
    p = registration_data(registration)
    fingerprint = verify_active_account(registration, account)
    if not isinstance(response, dict):
        failure("ADOPTION_CURRENT_METADATA_MISSING")
    metadata, blob = response.get("metadata"), response.get("blob")
    if not isinstance(metadata, dict) or not isinstance(blob, dict):
        failure("ADOPTION_CURRENT_METADATA_MISSING")
    if (positive_id(metadata.get("id")) != p["notebook_id"] or metadata.get("ref") != p["notebook_ref"] or
            metadata.get("ref", "").split("/", 1)[0] != account["username"]):
        failure("ADOPTION_CURRENT_TARGET_MISMATCH")
    if attr(metadata, "isPrivate", "is_private") is not True:
        failure("ADOPTION_CURRENT_PRIVACY_MISMATCH")
    if (metadata.get("language") != "python" or blob.get("language") != "python" or
            attr(metadata, "kernelType", "kernel_type") != "script" or attr(blob, "kernelType", "kernel_type") != "script"):
        failure("ADOPTION_CURRENT_KIND_MISMATCH")
    source, observed_title = blob.get("source"), metadata.get("title")
    if (positive_id(attr(metadata, "currentVersionNumber", "current_version_number")) != p["baseline_version"] or
            not isinstance(source, str) or sha(source.encode()) != p["baseline_source_sha256"]):
        failure("ADOPTION_BASELINE_CHANGED")
    if not isinstance(observed_title, str) or not observed_title or (title is not None and title != observed_title):
        failure("ADOPTION_TITLE_CHANGED")
    return {"account_fingerprint":fingerprint, "title":observed_title,
            "metadata_response_sha256":sha(canonical(response)),
            "numeric_owner_basis":"official_introspection_numeric_id_and_exact_ref_owner_namespace",
            "direct_numeric_owner_field_required":False}


def observe_current(registration, transport):
    p = registration_data(registration)
    account = transport.account()
    verify_active_account(registration, account)
    owner, slug = p["notebook_ref"].split("/", 1)
    query = {"user_name":owner, "kernel_slug":slug}
    response = transport.call("get", query)
    observation = verify_metadata(registration, account, response)
    status = transport.call("status", dict(query, version_label="v" + str(p["baseline_version"])))
    if not isinstance(status, dict) or status.get("status") not in ("COMPLETE", 2):
        failure("ADOPTION_BASELINE_NOT_COMPLETED")
    observation.update(status_response_sha256=sha(canonical(status)), pinned_status="COMPLETE",
                       account={k:account.get(k) for k in ("authenticated", "username", "user_id", "method", "verification")})
    return observation


def validate_intent(intent, registration):
    p = registration_data(registration)
    keys = {"source_sha256", "timeout_seconds", "accelerator", "internet", "kernel_type", "language",
            "is_private", "dataset_sources", "kernel_sources", "model_sources", "competition_sources",
            "max_artifact_bytes", "artifact_manifest_name"}
    if not isinstance(intent, dict) or set(intent) != keys:
        failure("ADOPTION_FROZEN_INTENT_INVALID")
    if (not isinstance(intent["source_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", intent["source_sha256"]) or
            type(intent["timeout_seconds"]) is not int or not 1 <= intent["timeout_seconds"] <= p["max_timeout_seconds"] or
            intent["accelerator"] not in p["allowed_accelerators"] or intent["internet"] is not False or
            intent["is_private"] is not True or intent["kernel_type"] != "script" or intent["language"] != "python" or
            any(intent[k] != [] for k in ("dataset_sources", "kernel_sources", "model_sources", "competition_sources")) or
            type(intent["max_artifact_bytes"]) is not int or not 1 <= intent["max_artifact_bytes"] <= p["max_artifact_bytes"] or
            intent["artifact_manifest_name"] != "artifact-manifest.json"):
        failure("ADOPTION_INTENT_OUTSIDE_REGISTERED_BUDGET")
    if intent["source_sha256"] == p["baseline_source_sha256"]:
        failure("ADOPTION_ORIGINAL_SOURCE_REPLAY_DENIED")
    return intent


def validate_grant_scope(grant, registration):
    p = registration_data(registration)
    expected = {"target_id":p["target_id"], "registration_sha256":registration.digest,
                "account_alias":p["account_alias"], "username":p["username"], "user_id":p["user_id"],
                "notebook_id":p["notebook_id"], "notebook_ref":p["notebook_ref"],
                "baseline_version":p["baseline_version"], "baseline_source_sha256":p["baseline_source_sha256"],
                "original_request_id":p["original_request_id"]}
    if canonical(grant.get("target")) != canonical(expected) or grant.get("request_id") == p["original_request_id"]:
        failure("ADOPTION_AUTHORIZATION_TARGET_MISMATCH")
    validate_intent(grant.get("intent"), registration)
    binding = grant.get("router_binding")
    if binding is not None and (not isinstance(binding, dict) or set(binding) != {"request_id", "intent_sha256"} or
                               not valid_id(binding["request_id"], 64) or not re.fullmatch(r"[0-9a-f]{64}", binding["intent_sha256"])):
        failure("ADOPTION_ROUTER_BINDING_INVALID")
    return grant


@dataclass(frozen=True)
class AdoptedTarget:
    registration: Registration = field(repr=False, compare=False)
    authority: object = field(repr=False, compare=False)
    grant_envelope: bytes = field(repr=False, compare=False)
    history_proof: bytes = field(repr=False, compare=False)
    current_proof: bytes = field(repr=False, compare=False)
    title: str
    _verification: object = field(default=None, repr=False, compare=False)
    _plan_path: str | None = field(default=None, repr=False, compare=False)
    _plan_sha256: str | None = field(default=None, repr=False, compare=False)
    _plan_verification: object = field(default=None, repr=False, compare=False)

    @property
    def notebook_id(self): return self.registration.data["notebook_id"]
    @property
    def notebook_ref(self): return self.registration.data["notebook_ref"]
    @property
    def kernel_type(self): return "script"
    @property
    def account_fingerprint(self): return json.loads(self.current_proof)["account_fingerprint"]
    @property
    def grant(self): return json.loads(self.grant_envelope)["payload"]

    def identity(self):
        if not is_adopted_target(self): failure("ADOPTION_PROOF_REQUIRED")
        p, g = self.registration.data, self.grant
        return {"schema":"hepta-kaggle-adopted-target-proof-v1", "target_id":p["target_id"],
                "controller_id":self.authority.controller_id, "authority_sha256":self.authority.record_sha256,
                "authority_public_key_sha256":self.authority.public_key_sha256,
                "account_alias":p["account_alias"], "account_fingerprint":self.account_fingerprint,
                "notebook_id":p["notebook_id"], "notebook_ref":p["notebook_ref"], "title":self.title,
                "kernel_type":"script", "baseline_version":p["baseline_version"],
                "baseline_source_sha256":p["baseline_source_sha256"], "original_request_id":p["original_request_id"],
                "registration_sha256":self.registration.digest, "grant_id":g["grant_id"],
                "authorization_sha256":sha(self.grant_envelope), "request_id":g["request_id"],
                "history_proof_sha256":json.loads(self.history_proof)["history_proof_sha256"],
                "max_artifact_bytes":g["intent"]["max_artifact_bytes"],
                "artifact_manifest_name":g["intent"]["artifact_manifest_name"]}

    def evidence_receipt(self):
        return {"identity":self.identity(), "history":json.loads(self.history_proof),
                "current":json.loads(self.current_proof), "durable_plan_path":self._plan_path,
                "durable_plan_sha256":self._plan_sha256,
                "original_controller_identity_required_for_new_operation":False,
                "uses_fresh_bootstrap_proof":False, "uses_full_account_listing":False,
                "atomic_remote_compare_and_swap":False}


def is_adopted_target(value):
    return isinstance(value, AdoptedTarget) and value._verification is _ADOPTION_SEAL


def verify_adoption(registration, authority, envelope, state_root, transport, *, now=None):
    grant = validate_grant_scope(verify_signed_grant(envelope, authority, now=now), registration)
    history = verify_history(registration, state_root)
    current = observe_current(registration, transport)
    return AdoptedTarget(registration, authority, canonical(envelope), canonical(history),
                         canonical(current), current["title"], _ADOPTION_SEAL)


def bind_durable_plan(target, path, expected_sha256):
    if not is_adopted_target(target) or sha(read_private(path, limit=1024 * 1024)) != expected_sha256:
        failure("ADOPTION_DURABLE_PLAN_REQUIRED")
    from dataclasses import replace
    return replace(target, _plan_path=str(path), _plan_sha256=expected_sha256, _plan_verification=_PLAN_SEAL)


def verify_submit_intent(target, authority, request_id, intent, state_root):
    if (not is_adopted_target(target) or not is_authority(authority) or
            target.authority.record_sha256 != authority.record_sha256 or
            target._plan_verification is not _PLAN_SEAL):
        failure("ADOPTION_DURABLE_AUTHORIZATION_REQUIRED")
    expected_plan = Path(state_root) / "adoption-plans" / request_id / "plan.json"
    if target._plan_path != str(expected_plan) or sha(read_private(expected_plan)) != target._plan_sha256:
        failure("ADOPTION_DURABLE_PLAN_CHANGED")
    grant = validate_grant_scope(verify_signed_grant(json.loads(target.grant_envelope), authority), target.registration)
    if grant["request_id"] != request_id:
        failure("ADOPTION_REQUEST_ID_MISMATCH")
    signed = {k:v for k,v in grant["intent"].items() if k not in {"max_artifact_bytes", "artifact_manifest_name"}}
    if signed != intent:
        failure("ADOPTION_FROZEN_INTENT_MISMATCH")


def verify_adoption_preflight(target, account, response, transport):
    if not is_adopted_target(target): failure("ADOPTION_PROOF_REQUIRED")
    current = verify_metadata(target.registration, account, response, title=target.title)
    owner, slug = target.notebook_ref.split("/", 1)
    status = transport.call("status", {"user_name":owner, "kernel_slug":slug,
                                      "version_label":"v" + str(target.registration.data["baseline_version"])})
    if status.get("status") not in ("COMPLETE", 2): failure("ADOPTION_BASELINE_NOT_COMPLETED")
    current["status_response_sha256"] = sha(canonical(status))
    current["authorization_sha256"] = sha(target.grant_envelope)
    return current


def adoption_save_payload(target, payload):
    if not is_adopted_target(target) or payload.get("kernel_type") != "script":
        failure("ADOPTION_PROOF_REQUIRED")
    output = dict(payload)
    output.pop("slug", None)
    output.pop("new_title", None)
    output["id"] = target.notebook_id
    return output
