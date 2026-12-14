"""Positive identity for a newly created, task-owned Kaggle target.

Offline protocol core: no creation, network calls, or production CLI. The
reviewed controller must supply a verifier of its original UI creation receipt.
Untrusted JSON saying fresh=true is never sufficient.
"""
from __future__ import annotations
import ast
from dataclasses import dataclass, field
import hashlib
import json
import re
import secrets

from kaggle_transport import AdapterError

_VERIFIED_TARGET = object()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def sha(value):
    return hashlib.sha256(value).hexdigest()


def positive_id(value):
    if isinstance(value, str) and value.isdigit(): value = int(value)
    return value if type(value) is int and value > 0 else None


def attr(value, camel, snake):
    return value.get(camel, value.get(snake))


def account_fingerprint(account):
    username = account.get("username")
    user_id = positive_id(attr(account, "userId", "user_id"))
    if account.get("authenticated") is not True or not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", username) or user_id is None:
        raise AdapterError("BOUND_ACCOUNT_UNVERIFIED", "Verified username and numeric account ID are required.")
    return sha(canonical({"username": username, "user_id": user_id}))


def prepare_bootstrap(*, binding_id, controller_id, account_alias, account):
    for value in (binding_id, controller_id, account_alias):
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value):
            raise AdapterError("INVALID_BINDING_IDENTITY", "Binding, controller and account alias must be fixed identifiers.")
    fields = {"schema": "hepta-kaggle-bound-target-v1", "binding_id": binding_id,
              "controller_id": controller_id, "account_alias": account_alias,
              "account_fingerprint": account_fingerprint(account),
              "bootstrap_nonce": secrets.token_hex(32), "purpose": "exclusive-hepta-compute"}
    script = "# Hepta task-owned bootstrap: Quick Save without execution.\nHEPTA_BOOTSTRAP = " + canonical(fields).decode() + "\n"
    return {"fields": fields, "script": script, "script_sha256": sha(script.encode())}


@dataclass(frozen=True)
class CreationObservation:
    """Result from a trusted original-operation verifier, not receipt fields.

    The verifier must authenticate the recorder and inspect the actual New
    Notebook operation, selected account, newly assigned target and first
    Quick Save. Merely parsing these fields from JSON is not a verifier.
    """
    authority: str
    operation_id: str
    raw_evidence_sha256: str
    controller_id: str
    account_fingerprint: str
    notebook_id: int
    notebook_ref: str
    first_saved_version: int
    created_new_notebook: bool
    quick_save_without_execution: bool


@dataclass(frozen=True)
class BoundTarget:
    binding_id: str
    controller_id: str
    account_alias: str
    account_fingerprint: str
    notebook_id: int
    notebook_ref: str
    title: str
    kernel_type: str
    baseline_version: int
    baseline_source_sha256: str
    creation_operation_id: str
    creation_authority: str
    creation_evidence_sha256: str
    bootstrap_fields_sha256: str
    _verification: object = field(default=None, repr=False, compare=False)

    def identity(self):
        if not is_verified_target(self):
            raise AdapterError("BOUND_TARGET_PROOF_REQUIRED", "Only an independently verified target may be serialized.")
        return {"schema": "hepta-kaggle-bound-target-proof-v1", **{k: v for k, v in self.__dict__.items() if not k.startswith("_")}}


def is_verified_target(value):
    return isinstance(value, BoundTarget) and value._verification is _VERIFIED_TARGET


def metadata_parts(response):
    if not isinstance(response, dict) or not isinstance(response.get("metadata"), dict) or not isinstance(response.get("blob"), dict):
        raise AdapterError("BOUND_METADATA_INCOMPLETE", "Exact notebook metadata and source are required.")
    return response["metadata"], response["blob"]


def bootstrap_matches(source, kind, fields):
    """Check the one constant assignment without executing notebook contents."""
    try:
        if kind == "notebook":
            notebook = json.loads(source)
            cells = notebook["cells"]
            if notebook.get("nbformat") != 4 or not isinstance(cells, list): return False
            if any(not isinstance(c, dict) or c.get("cell_type") not in {"code", "markdown"} for c in cells): return False
            code = [c for c in cells if c.get("cell_type") == "code"]
            if len(code) != 1 or code[0].get("outputs") or code[0].get("execution_count") is not None: return False
            source = code[0].get("source")
            if isinstance(source, list) and all(isinstance(x, str) for x in source): source = "".join(source)
        tree = ast.parse(source)
        if len(tree.body) != 1 or not isinstance(tree.body[0], ast.Assign): return False
        assignment = tree.body[0]
        if len(assignment.targets) != 1 or not isinstance(assignment.targets[0], ast.Name) or assignment.targets[0].id != "HEPTA_BOOTSTRAP": return False
        return ast.literal_eval(assignment.value) == fields
    except (ValueError, KeyError, TypeError, SyntaxError, RecursionError):
        return False


def verify_new_binding(*, bootstrap, account, response, raw_creation_receipt,
                       expected_controller_id, expected_account_alias, creation_verifier=None):
    if creation_verifier is None:
        raise AdapterError("CREATION_PROOF_VERIFIER_REQUIRED", "No trusted original-creation receipt verifier is installed.")
    if not isinstance(raw_creation_receipt, bytes) or not 1 <= len(raw_creation_receipt) <= 4 * 1024 * 1024:
        raise AdapterError("CREATION_PROOF_INVALID", "Preserved original receipt bytes are required within the evidence budget.")
    observation = creation_verifier(raw_creation_receipt)
    if not isinstance(observation, CreationObservation):
        raise AdapterError("CREATION_PROOF_INVALID", "Verifier did not produce an authenticated creation observation.")
    if not isinstance(bootstrap, dict) or not isinstance(bootstrap.get("fields"), dict):
        raise AdapterError("BOOTSTRAP_INVALID", "The prepared bootstrap object is required.")
    fields, script = bootstrap["fields"], bootstrap.get("script")
    required = {"schema", "binding_id", "controller_id", "account_alias", "account_fingerprint", "bootstrap_nonce", "purpose"}
    if (set(fields) != required or fields.get("purpose") != "exclusive-hepta-compute" or
        any(not isinstance(fields.get(k), str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", fields[k])
            for k in ("binding_id", "controller_id", "account_alias")) or
        any(not isinstance(fields.get(k), str) or not re.fullmatch(r"[0-9a-f]{64}", fields[k])
            for k in ("account_fingerprint", "bootstrap_nonce"))):
        raise AdapterError("BOOTSTRAP_INVALID", "Prepared bootstrap identity fields are incomplete or invalid.")
    if fields.get("controller_id") != expected_controller_id or fields.get("account_alias") != expected_account_alias:
        raise AdapterError("BOUND_CONTROLLER_MISMATCH", "Bootstrap must match the active trusted controller and selected alias.")
    if fields.get("schema") != "hepta-kaggle-bound-target-v1" or not isinstance(script, str) or bootstrap.get("script_sha256") != sha(script.encode()) or not bootstrap_matches(script, "script", fields):
        raise AdapterError("BOOTSTRAP_INVALID", "The original prepared bootstrap must be preserved.")
    fingerprint = account_fingerprint(account)
    if fields.get("account_fingerprint") != fingerprint or observation.account_fingerprint != fingerprint or observation.controller_id != fields.get("controller_id"):
        raise AdapterError("BOUND_ACCOUNT_MISMATCH", "Creation, bootstrap and active controller/account must agree.")
    if observation.created_new_notebook is not True or observation.quick_save_without_execution is not True or positive_id(observation.first_saved_version) != 1:
        raise AdapterError("FIRST_CREATION_UNPROVEN", "A real new-notebook operation and its first non-executing save are required.")
    if (not isinstance(observation.authority, str) or not 1 <= len(observation.authority) <= 128 or
        not isinstance(observation.operation_id, str) or not 1 <= len(observation.operation_id) <= 512 or
        observation.raw_evidence_sha256 != sha(raw_creation_receipt)):
        raise AdapterError("CREATION_PROOF_INVALID", "The original operation identity and raw evidence hash are required.")
    metadata, blob = metadata_parts(response)
    ref = metadata.get("ref")
    if not isinstance(ref, str) or not re.fullmatch(re.escape(account["username"]) + r"/[a-z0-9-]+", ref) or ref != observation.notebook_ref:
        raise AdapterError("BOUND_OWNER_MISMATCH", "The exact created reference must belong to the active account.")
    notebook_id = positive_id(metadata.get("id"))
    if notebook_id is None or notebook_id != positive_id(observation.notebook_id):
        raise AdapterError("BOUND_ID_MISMATCH", "Provider numeric ID differs from the original creation receipt.")
    if attr(metadata, "isPrivate", "is_private") is not True:
        raise AdapterError("BOUND_PRIVACY_MISMATCH", "The provider must confirm that this target is private.")
    version = positive_id(attr(metadata, "currentVersionNumber", "current_version_number"))
    if version != 1: raise AdapterError("BOOTSTRAP_VERSION_CHANGED", "Only the observed first saved version may be bound.")
    kind = attr(metadata, "kernelType", "kernel_type")
    if kind not in {"script", "notebook"} or attr(blob, "kernelType", "kernel_type") != kind or metadata.get("language") != "python" or blob.get("language") != "python":
        raise AdapterError("BOUND_KIND_UNSUPPORTED", "Metadata and blob must confirm the same supported Python kind.")
    title, source = metadata.get("title"), blob.get("source")
    if not isinstance(title, str) or not title or not isinstance(source, str) or not bootstrap_matches(source, kind, fields):
        raise AdapterError("BOOTSTRAP_SOURCE_MISMATCH", "The saved target must contain only the prepared bootstrap code.")
    return BoundTarget(fields["binding_id"], fields["controller_id"], fields["account_alias"], fingerprint,
                       notebook_id, ref, title, kind, version, sha(source.encode()), observation.operation_id,
                       observation.authority, observation.raw_evidence_sha256, sha(canonical(fields)), _VERIFIED_TARGET)


def verify_bound_preflight(target, account, response):
    if not is_verified_target(target):
        raise AdapterError("BOUND_TARGET_PROOF_REQUIRED", "A verified bound target is required.")
    if account_fingerprint(account) != target.account_fingerprint:
        raise AdapterError("BOUND_ACCOUNT_MISMATCH", "Active account differs from the bound account.")
    metadata, blob = metadata_parts(response)
    if metadata.get("ref") != target.notebook_ref or positive_id(metadata.get("id")) != target.notebook_id:
        raise AdapterError("BOUND_ID_MISMATCH", "The exact provider target changed.")
    if attr(metadata, "isPrivate", "is_private") is not True:
        raise AdapterError("BOUND_PRIVACY_MISMATCH", "The bound target must remain private.")
    if attr(metadata, "kernelType", "kernel_type") != target.kernel_type or attr(blob, "kernelType", "kernel_type") != target.kernel_type or metadata.get("language") != "python" or blob.get("language") != "python" or metadata.get("title") != target.title:
        raise AdapterError("BOUND_METADATA_CHANGED", "Target title, language or immutable notebook kind changed.")
    version, source = positive_id(attr(metadata, "currentVersionNumber", "current_version_number")), blob.get("source")
    if version != target.baseline_version or not isinstance(source, str) or sha(source.encode()) != target.baseline_source_sha256:
        raise AdapterError("BOUND_BASELINE_CHANGED", "Target version or source changed since the observed bootstrap.")
    return {"method": "GetKernel.exact_created_target", "notebook_id": target.notebook_id,
            "notebook_ref": target.notebook_ref, "baseline_version": version,
            "response_sha256": sha(canonical(response)), "creation_operation_id": target.creation_operation_id,
            "creation_evidence_sha256": target.creation_evidence_sha256,
            "uses_full_account_listing": False, "atomic_remote_compare_and_swap": False}


def task_source_for_target(target, python_source):
    if target.kernel_type == "script": return python_source
    return canonical({"cells": [{"cell_type": "code", "execution_count": None, "metadata": {},
                                   "outputs": [], "source": python_source}],
                      "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"}},
                      "nbformat": 4, "nbformat_minor": 4}).decode()


def bind_save_payload(target, payload):
    if not is_verified_target(target) or payload.get("kernel_type") != target.kernel_type:
        raise AdapterError("BOUND_KIND_MISMATCH", "The created notebook kind cannot be changed.")
    result = dict(payload)
    result.pop("slug", None)
    result.pop("new_title", None)
    result["id"] = target.notebook_id
    return result


def bound_ack_matches(identity, *, kernel_id, ref, version):
    if not identity: return True
    return (positive_id(kernel_id) == identity["notebook_id"] and ref == identity["notebook_ref"] and
            positive_id(version) == identity["baseline_version"] + 1)
