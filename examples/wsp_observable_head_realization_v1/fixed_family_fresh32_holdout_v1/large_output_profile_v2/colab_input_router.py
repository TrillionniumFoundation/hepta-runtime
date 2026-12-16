# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Small hooks for the existing durable Router; no alternate allocation path."""
import base64
import os
from pathlib import Path
from colab_input_stage import (need, digest, canonical, read_regular, write_new,
                              parse, remote_root, MAX_TOTAL, HEX, ID, StageError)

HEADER = "# HEPTA_COLAB_PRIVATE_INPUT_V1 "

def is_input_args(args):
    return (len(args) >= 6 and args[0] == "--provision-key"
            and args[2] == "run" and args[3] in ("input-stage", "input-inspect")
            and args[4] == "--job-id")

def enabled(record):
    return record["provider"] == "colab" and bool(
        record["intent"].get("private_input_manifest_sha256"))

def validate_intent(intent):
    rows = intent.get("private_input_files")
    need(isinstance(rows, list) and 1 <= len(rows) <= 32, "COLAB_INPUT_FILE_COUNT")
    need(type(intent.get("private_input_total_bytes")) is int
         and 0 < intent["private_input_total_bytes"] <= MAX_TOTAL,
         "COLAB_INPUT_TOTAL_BYTES")
    need(all(type(r.get("bytes")) is int and 0 < r["bytes"] <= MAX_TOTAL
             for r in rows), "COLAB_INPUT_FILE_BYTES")

def declaration(record):
    intent = record["intent"]
    validate_intent(intent)
    return {"schema": "hepta-colab-input-declaration-v1",
            "task_id": record["request_id"], "intent_sha256": record["digest"],
            "manifest_sha256": intent["private_input_manifest_sha256"],
            "original_source_sha256": intent["source_sha256"],
            "remote_root": remote_root(record["request_id"],
                                       intent["private_input_manifest_sha256"]),
            "files": intent["private_input_files"]}

def source_bytes(record, payload):
    # Store canonical JSON reorders nested object keys; make envelope bytes stable.
    d = parse(canonical(declaration(record)))
    guard_path = Path(__file__).resolve().parent / "colab_input_guard.py"
    need(not guard_path.is_symlink(), "COLAB_INPUT_GUARD_SYMLINK")
    guard = guard_path.read_bytes()
    need(len(guard) == 6812 and digest(guard) ==
         "1284e3bcd2645099d41fdc2ff2fdcdfe304eeed675b2ef0af3021845ee971b2c", "COLAB_INPUT_GUARD_CHANGED")
    # Public declaration only: no local input paths or private payload bytes.
    header = HEADER + base64.b64encode(canonical(d)).decode() + "\n"
    suffix = ("\n_hepta_colab_input_main(" + repr(d) + ", "
              + repr(base64.b64encode(payload).decode()) + ")\n")
    result = header.encode() + guard + suffix.encode()
    need(len(result) <= 262144, "COLAB_PRIVATE_WRAPPER_SOURCE_LIMIT")
    return result

def add_envelope(record, directory):
    if not enabled(record):
        return
    payload = read_regular(record["source"], 262144)
    need(digest(payload) == record["intent"]["source_sha256"], "SOURCE_CHANGED")
    body = source_bytes(record, payload)
    target = Path(directory) / "execution-colab-inputs.py"
    if target.exists() or target.is_symlink():
        need(read_regular(target, 262144) == body, "COLAB_INPUT_WRAPPER_CHANGED")
    else:
        write_new(target, body)
    record["execution_source"] = {
        "path": str(target), "sha256": digest(body),
        "original_sha256": digest(payload),
        "protocol": "colab-private-input-envelope-v1",
        "manifest_sha256": record["intent"]["private_input_manifest_sha256"]}

def execution_path(record, payload):
    body = source_bytes(record, payload)
    target = Path(record["source"]).parent / "execution-colab-inputs.py"
    expected = {"path": str(target), "sha256": digest(body),
        "original_sha256": digest(payload), "protocol": "colab-private-input-envelope-v1",
        "manifest_sha256": record["intent"]["private_input_manifest_sha256"]}
    need(record.get("execution_source") == expected
         and read_regular(target, 262144) == body, "COLAB_INPUT_WRAPPER_CHANGED")
    return str(target)

def context_for(router, record, lookup_fd):
    need(enabled(record) and "run" not in record["effects"],
         "COLAB_INPUT_CONTEXT_SCOPE")
    job = record["receipts"]["submit_local"]
    bind = record["receipts"]["bind"]
    need(job["job_id"] == record["adapter_job_id"] and job["submit_attempts"] == 0
         and job["state"] == "queued"
         and job["code_sha256"] == record["execution_source"]["sha256"],
         "COLAB_INPUT_ORIGINAL_JOB")
    for k in ("endpoint", "kernel_id"):
        need(job[k] == bind[k], "COLAB_INPUT_BOUND_JOB_IDENTITY")
    need(isinstance(job.get("session_id"), str) and job["session_id"],
         "COLAB_INPUT_JOB_SESSION")
    lockpath = router.store.locks / (
        "account-" + digest(("colab:" + record["account"]).encode()) + ".lock")
    fd = lookup_fd(lockpath)
    st = os.fstat(fd)
    c = {"schema": "hepta-colab-private-input-context-v1",
         "task_id": record["request_id"],
         "provider_request_id": record["provider_request_id"],
         "provision_key": record["provision_key"],
         "account_identity_sha256": record["account_identity_sha256"],
         "task_intent_sha256": record["digest"],
         "manifest_sha256": record["intent"]["private_input_manifest_sha256"],
         "job_id": job["job_id"], "code_sha256": job["code_sha256"],
         "payload_sha256": job["payload_sha256"], "profile_hash": bind["profile_hash"],
         "endpoint": job["endpoint"], "kernel_id": job["kernel_id"],
         "session_id": job["session_id"],
         "router_account_lock": {"path": str(lockpath),
                                "device": st.st_dev, "inode": st.st_ino}}
    raw = canonical(c) + b"\n"
    path = router.store.job_dir(record["request_id"]) / "colab-input-context.json"
    if path.exists() or path.is_symlink():
        need(read_regular(path, 131072) == raw, "COLAB_INPUT_CONTEXT_CHANGED")
    else:
        write_new(path, raw)
    return path, digest(raw), fd

def receipt_safe(data):
    expected = {"schema", "status", "context", "remote_root", "manifest_sha256",
                "files", "total_bytes", "effects", "remote_effect_unknown",
                "no_kernel_execution", "no_remote_delete", "namespace_precondition",
                "atomic_conditional_PUT_claimed"}
    need(isinstance(data, dict) and set(data) == expected
         and data["schema"] == "hepta-colab-private-input-receipt-v1",
         "COLAB_INPUT_RECEIPT_SCHEMA")
    # No SDK response, URL, token, HTTP exception text, or private file contents.
    need(len(canonical(data)) <= 65536 and isinstance(data["context"], dict),
         "COLAB_INPUT_RECEIPT_LIMIT")
    return data

def ready(record, receipt):
    try:
        receipt_safe(receipt)
        c = receipt["context"]
        job, bind = record["receipts"]["submit_local"], record["receipts"]["bind"]
        expected = {
            "task_id": record["request_id"],
            "provider_request_id": record["provider_request_id"],
            "provision_key": record["provision_key"],
            "account_identity_sha256": record["account_identity_sha256"],
            "task_intent_sha256": record["digest"],
            "manifest_sha256": record["intent"]["private_input_manifest_sha256"],
            "job_id": job["job_id"], "code_sha256": job["code_sha256"],
            "payload_sha256": job["payload_sha256"], "profile_hash": bind["profile_hash"],
            "endpoint": job["endpoint"], "kernel_id": job["kernel_id"],
            "session_id": job["session_id"]}
        effects = receipt["effects"]
        names = {"__directory__", "OWNER.json"} | {
            r["name"] for r in record["intent"]["private_input_files"]}
        return (all(c.get(k) == v for k, v in expected.items())
            and receipt["status"] == "READY_FOR_EXECUTION"
            and receipt["manifest_sha256"] == expected["manifest_sha256"]
            and receipt["files"] == record["intent"]["private_input_files"]
            and receipt["total_bytes"] == record["intent"]["private_input_total_bytes"]
            and receipt["remote_root"] == remote_root(expected["task_id"],
                                                       expected["manifest_sha256"])
            and receipt["remote_effect_unknown"] is False
            and receipt["no_kernel_execution"] is True
            and receipt["no_remote_delete"] is True
            and isinstance(effects, dict) and set(effects) == names
            and all(e.get("status") == "confirmed" and e.get("write_attempts") == 1
                    for e in effects.values()))
    except (KeyError, TypeError, ValueError, StageError):
        return False

def attest(record, directory):
    path = Path(directory) / "artifacts" / "hepta-input-attestation.json"
    if record.get("outcome", {}).get("compute_succeeded") is not True:
        return {"state": "not_confirmed", "compute_succeeded": False}
    raw = read_regular(path, 131072)
    a = parse(raw)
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
    need(a == expected, "COLAB_INPUT_ATTESTATION_MISMATCH")
    return {"state": "all_original_bytes_verified_before_task",
            "sha256": digest(raw), "namespace_precondition": "exclusive owner"}

