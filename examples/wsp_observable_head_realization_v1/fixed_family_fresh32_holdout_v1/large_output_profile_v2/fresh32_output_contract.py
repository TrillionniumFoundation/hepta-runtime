# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One explicit fresh32 transport profile; no credentials or provider calls.

This is a resource/custody policy, not scientific validation. Original Router
source/envelope, account authorization, job/profile and ownership checks remain
authoritative. Default releases retain 32 artifacts and 1 GiB collection.
"""
import hashlib

LABEL = "wsp-fresh32-originals64-20261215-5177-v2"
REQUEST_ID = "wsp-fresh32-colab-evaluate-20261215-5177-v2"
PROVIDER_KEY = "hc-" + hashlib.sha256(REQUEST_ID.encode()).hexdigest()[:40]
ACCOUNT_ID = "ad812df8ce0e1564a43d5ce91cb722553bf080b4934e844cecbb7d5a0adfef01"
SCIENCE_SEAL = "924a11da410b183bed5f2469725df76e6740a4156ee9466165dda81e1c7c0085"
SCIENCE_PROTOCOL = "1c6b12a9954d3e06741bde4f2825c1108a6a160ca0fde840dd1ece87b07a8da9"
MIB = 1024 * 1024
PART_BYTES = 31 * MIB
PART_COUNT = 61
PARTS = tuple("FRESH_EVAL_ORIGINALS.part%02d" % i for i in range(PART_COUNT))
MANIFEST = "FRESH_EVAL_MANIFEST.json"
RECEIPT = "FRESH_EVAL_RECEIPT.json"
ATTESTATION = "hepta-input-attestation.json"
ARTIFACTS = tuple(sorted((*PARTS, MANIFEST, RECEIPT, ATTESTATION)))
COLLECTION_BYTES = 2 * 1024**3
DEFAULT_COLLECTION_BYTES = 1024**3
INPUT_NAME = "FRESH_EVALUATE_INPUTS.tar"
INPUT_BYTES = 8 * MIB


class ContractError(ValueError):
    pass


def require(ok, code):
    if not ok:
        raise ContractError(code)


def selected(intent):
    return isinstance(intent, dict) and intent.get("colab_job_release") == LABEL


def check_intent(provider, intent):
    require(provider == "colab" and intent.get("requested_provider") == "colab"
            and intent.get("requested_account") == "qiqian"
            and intent.get("accelerator") == "cpu"
            and type(intent.get("timeout")) is int and intent["timeout"] == 600,
            "FRESH32_LARGE_ACCOUNT_RESOURCE_SCOPE")
    require(intent.get("artifacts") == list(ARTIFACTS),
            "FRESH32_LARGE_EXACT64_ARTIFACTS")
    rows = intent.get("private_input_files")
    require(isinstance(rows, list) and len(rows) == 1
            and set(rows[0]) == {"name", "bytes", "sha256"}
            and rows[0]["name"] == INPUT_NAME
            and type(rows[0]["bytes"]) is int and 0 < rows[0]["bytes"] <= INPUT_BYTES
            and type(intent.get("private_input_total_bytes")) is int
            and intent["private_input_total_bytes"] == rows[0]["bytes"]
            and isinstance(rows[0]["sha256"], str) and len(rows[0]["sha256"]) == 64
            and all(c in "0123456789abcdef" for c in rows[0]["sha256"])
            and isinstance(intent.get("private_input_manifest_sha256"), str)
            and len(intent["private_input_manifest_sha256"]) == 64
            and all(c in "0123456789abcdef" for c in intent["private_input_manifest_sha256"]),
            "FRESH32_LARGE_PRIVATE_INPUT_SCOPE")


def artifact_limit(provider, intent):
    if not selected(intent):
        return 32
    check_intent(provider, intent)
    return len(ARTIFACTS)


def check_plan(request_id, provider, intent):
    if selected(intent):
        require(request_id == REQUEST_ID, "FRESH32_LARGE_FIXED_REQUEST")
        check_intent(provider, intent)


def record_limit(record):
    intent = record.get("intent", {})
    if not selected(intent):
        return DEFAULT_COLLECTION_BYTES
    check_plan(record.get("request_id"), record.get("provider"), intent)
    require(record.get("account") == "qiqian"
            and record.get("account_identity_sha256") == ACCOUNT_ID
            and record.get("provider_request_id") == PROVIDER_KEY
            and record.get("provision_key") == PROVIDER_KEY,
            "FRESH32_LARGE_RECORD_OWNER_SCOPE")
    return COLLECTION_BYTES


def identity_from_email(email):
    require(isinstance(email, str) and bool(email.strip()),
            "FRESH32_LARGE_EXPECTED_ACCOUNT_MISSING")
    return hashlib.sha256(("colab:" + email.strip().casefold()).encode()).hexdigest()


def adapter_scope(account_id, key, names, wall, file_bytes, output_bytes):
    """Pure control predicate. The adapter derives account_id from bound Profile."""
    return (account_id == ACCOUNT_ID and key == PROVIDER_KEY
            and names == list(ARTIFACTS) and type(wall) is int and wall == 600
            and type(file_bytes) is int and file_bytes == 32 * MIB
            and type(output_bytes) is int and output_bytes == 8 * MIB)


def bounded_profile_fields(root, endpoint, kernel, session):
    return (root == "/content/hepta_jobs" and all(
        isinstance(x, str) and x.isascii() and 0 < len(x) <= 512
        for x in (endpoint, kernel, session)))


def adapter_limit(profile, key, names, wall):
    if len(names) <= 32 or key != PROVIDER_KEY:
        return 32
    account_id = identity_from_email(profile.expected_account_email)
    require(adapter_scope(account_id, key, names, wall,
                          profile.max_artifact_bytes, profile.max_output_bytes)
            and bounded_profile_fields(profile.remote_root, profile.endpoint,
                                       profile.kernel_id, profile.session_id),
            "FRESH32_LARGE_ADAPTER_PROFILE_SCOPE")
    return len(ARTIFACTS)


def large_job(job):
    """False for every legacy job; never changes the old ledger identity."""
    profile = job.get("profile", {})
    try:
        account_id = identity_from_email(profile.get("expected_account_email"))
    except ContractError:
        return False
    return adapter_scope(account_id, job.get("idempotency_key"),
                         job.get("artifacts"), job.get("wall_seconds"),
                         profile.get("max_artifact_bytes"), profile.get("max_output_bytes")) and bounded_profile_fields(
                             profile.get("remote_root"), profile.get("endpoint"),
                             profile.get("kernel_id"), profile.get("session_id"))
