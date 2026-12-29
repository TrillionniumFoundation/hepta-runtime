"""Read-only diagnosis of a completed job whose fixed Colab runtime is absent.

This module never authorizes release, frees a reservation, or writes a ledger.
A verified cache and one absent-runtime snapshot are not an exclusive completion
fence. Current records cannot close that evidence gap, even on the happy path.
"""
from dataclasses import asdict
import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import stat
import uuid

import manage_colab
from authorize_colab import AuthFailure, _open_status_parent
from hepta_colab import (ACTIVE, TERMINAL, HEX, AdapterError, Profile, artifact_name,
                         canonical, check_identity, read_only_ledger)

MAX_JOBS = 64
MAX_CACHE_BYTES = 1024 * 1024 * 1024
MISSING_CLOSURE_EVIDENCE = [
    "durable_exclusive_completion_fence_in_original_job_owner",
    "independent_separated_absence_observations_bound_to_the_same_identity",
    "distinct_absence_disposition_preserving_the_original_release_effect",
]


class EvidenceFailure(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(condition, code):
    if not condition:
        raise EvidenceFailure(code)


def verify_cache_file(path, size, expected_hash):
    """Read the pre-existing private cache through validated parent descriptors."""
    parent, name = _open_status_parent(str(path))
    try:
        source = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        with os.fdopen(source, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid()
                    and metadata.st_nlink == 1 and not metadata.st_mode & 0o077,
                    "COMPLETED_ABSENCE_CACHE_NOT_PRIVATE")
            require(metadata.st_size == size, "COMPLETED_ABSENCE_CACHE_INTEGRITY_MISMATCH")
            digest, count = hashlib.sha256(), 0
            while True:
                chunk = stream.read(min(65536, size + 1 - count))
                if not chunk:
                    break
                count += len(chunk)
                digest.update(chunk)
                require(count <= size, "COMPLETED_ABSENCE_CACHE_INTEGRITY_MISMATCH")
            require(count == size and digest.hexdigest() == expected_hash,
                    "COMPLETED_ABSENCE_CACHE_INTEGRITY_MISMATCH")
            after = os.fstat(stream.fileno())
            bound = os.stat(name, dir_fd=parent, follow_symlinks=False)
            fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns",
                      "st_uid", "st_mode", "st_nlink")
            before_identity = tuple(getattr(metadata, key) for key in fields)
            require(before_identity == tuple(getattr(after, key) for key in fields)
                    == tuple(getattr(bound, key) for key in fields),
                    "COMPLETED_ABSENCE_CACHE_CHANGED_DURING_READ")
    finally:
        os.close(parent)


def verify_job(row, profile, jobs_root, remaining_bytes):
    job = dict(row)
    require(job["state"] in TERMINAL and type(job["submit_attempts"]) is int
            and job["submit_attempts"] == 1,
            "COMPLETED_ABSENCE_TERMINAL_DISPATCH_EVIDENCE_REQUIRED")
    require(str(uuid.UUID(job["job_id"])) == job["job_id"], "COMPLETED_ABSENCE_JOB_ID_INVALID")
    require(job["profile_hash"] == profile.fingerprint
            and json.loads(job["profile_json"]) == asdict(profile)
            and all(job[k] == getattr(profile, k) for k in ("endpoint", "kernel_id", "session_id")),
            "COMPLETED_ABSENCE_JOB_IDENTITY_MISMATCH")
    names = json.loads(job["artifacts_json"])
    require(isinstance(names, list) and len(names) <= 32 and len(names) == len(set(names))
            and all(artifact_name(x) == x for x in names) and not set(names) & {"stdout", "stderr"},
            "COMPLETED_ABSENCE_ARTIFACT_CONTRACT_INVALID")
    require(all(isinstance(job[k], str) and HEX.fullmatch(job[k])
                for k in ("payload_sha256", "code_sha256", "runner_sha256"))
            and hashlib.sha256(job["code"].encode()).hexdigest() == job["code_sha256"],
            "COMPLETED_ABSENCE_PAYLOAD_IDENTITY_MISMATCH")
    intent = {"profile_hash": profile.fingerprint, "code": job["code"], "artifacts": sorted(names),
              "wall_seconds": job["wall_seconds"], "runner_sha256": job["runner_sha256"], "adapter_schema": 1}
    require(hashlib.sha256(canonical(intent)).hexdigest() == job["payload_sha256"],
            "COMPLETED_ABSENCE_PAYLOAD_IDENTITY_MISMATCH")
    require(job["receipt_json"] is not None and job["manifest_json"] is not None,
            "COMPLETED_ABSENCE_TERMINAL_RECEIPT_REQUIRED")
    receipt, manifest = json.loads(job["receipt_json"]), json.loads(job["manifest_json"])
    check_identity(job, receipt)
    check_identity(job, manifest)
    require(receipt.get("state") == job["state"] and receipt.get("cloud_execution_stopped") is True
            and receipt.get("cloud_process_group_alive") is False,
            "COMPLETED_ABSENCE_CLOUD_STOP_PROOF_REQUIRED")
    require(job["state"] != "succeeded" or type(receipt.get("exit_code")) is int
            and receipt["exit_code"] == 0, "COMPLETED_ABSENCE_SUCCESS_EXIT_CODE_INVALID")
    finished = receipt.get("finished_at")
    require(type(finished) in (int, float) and math.isfinite(finished)
            and type(job["dispatched_at"]) in (int, float)
            and math.isfinite(job["dispatched_at"]) and finished >= job["dispatched_at"],
            "COMPLETED_ABSENCE_TERMINAL_TIME_INVALID")
    raw = canonical(manifest)
    require(len(raw) == receipt.get("artifact_manifest_size")
            and hashlib.sha256(raw).hexdigest() == receipt.get("artifact_manifest_sha256"),
            "COMPLETED_ABSENCE_MANIFEST_INTEGRITY_MISMATCH")
    entries = manifest.get("entries")
    require(isinstance(entries, dict) and set(entries) == {"stdout", "stderr", *names}
            and manifest.get("errors") == [], "COMPLETED_ABSENCE_COMPLETE_COLLECTION_REQUIRED")
    require(job["remote_dir"] == profile.remote_root + "/" + job["job_id"],
            "COMPLETED_ABSENCE_REMOTE_PATH_MISMATCH")
    total = 0
    for name, entry in entries.items():
        require(isinstance(entry, dict), "COMPLETED_ABSENCE_ARTIFACT_ENTRY_INVALID")
        size, digest = entry.get("size"), entry.get("sha256")
        require(type(size) is int and 0 <= size <= profile.max_artifact_bytes
                and isinstance(digest, str) and HEX.fullmatch(digest),
                "COMPLETED_ABSENCE_ARTIFACT_ENTRY_INVALID")
        suffix = {"stdout": "/stdout.bin", "stderr": "/stderr.bin"}.get(name, "/work/" + name)
        require(entry.get("remote_path") == job["remote_dir"] + suffix,
                "COMPLETED_ABSENCE_REMOTE_PATH_MISMATCH")
        total += size
        require(total <= remaining_bytes, "COMPLETED_ABSENCE_CACHE_READ_LIMIT")
        verify_cache_file(jobs_root / "artifacts" / job["job_id"] / digest, size, digest)
    return {"terminal_state": job["state"], "artifacts": len(entries), "cache_bytes": total}


def completed_absence_diagnostic(record, account, journal_root, observed_endpoints):
    """Classify a missing assignment; every return remains blocked and read-only.

    observed_endpoints is the original backend's already-read inventory. This is
    one point-in-time observation, not proof of continuous absence or exclusion
    of a process that previously loaded the fixed profile.
    """
    result = {"schema": "hepta.colab.completed-absence-diagnostic.v1", "status": "blocked",
              "scope": "original_endpoint_and_profile_read_only_ledger_snapshot",
              "release_confirmed": False, "resource_bookkeeping_closed": False,
              "eligible_for_close": False, "remote_mutations": 0,
              "verified_completed_jobs": 0, "verified_artifacts": 0, "verified_cache_bytes": 0}
    try:
        require(isinstance(record, dict) and isinstance(account, dict)
                and isinstance(record.get("account_email"), str)
                and isinstance(account.get("account_email"), str)
                and record["account_email"].casefold() == account["account_email"].casefold(),
                "COMPLETED_ABSENCE_ACCOUNT_MISMATCH")
        require(record.get("phase") == "bound" and record.get("owned_runtime") is True
                and record.get("owned_kernel") is True
                and type(record.get("runtime_submit_attempts")) is int
                and record["runtime_submit_attempts"] == 1
                and type(record.get("kernel_submit_attempts")) is int
                and record["kernel_submit_attempts"] == 1,
                "COMPLETED_ABSENCE_OWNED_BOUND_IDENTITY_REQUIRED")
        require(isinstance(observed_endpoints, (tuple, list))
                and all(isinstance(x, str) and x for x in observed_endpoints)
                and record.get("endpoint") not in observed_endpoints,
                "COMPLETED_ABSENCE_ORIGINAL_ENDPOINT_NOT_ABSENT")
        root = Path(journal_root)
        require(root.is_absolute() and root.name == "bootstrap",
                "COMPLETED_ABSENCE_ORIGINAL_SCOPE_REQUIRED")
        jobs_root = root.parent / "jobs"
        require(record.get("jobs_state_dir") == str(jobs_root),
                "COMPLETED_ABSENCE_ORIGINAL_SCOPE_REQUIRED")
        expected_profile = root.parent / "profiles" / (hashlib.sha256(record["key"].encode()).hexdigest() + ".json")
        require(record.get("profile_path") == str(expected_profile),
                "COMPLETED_ABSENCE_PROFILE_BINDING_MISMATCH")
        profile = Profile(**manage_colab.private_read(expected_profile))
        require(profile.fingerprint == record.get("profile_hash")
                and isinstance(profile.expected_account_email, str)
                and profile.expected_account_email.casefold() == record["account_email"].casefold()
                and profile.state_file == str(root / "credentials" / "sessions.json")
                and all(getattr(profile, key) == record.get(other) for key, other in (
                    ("endpoint", "endpoint"), ("kernel_id", "kernel_id"),
                    ("session_id", "client_session_id"), ("session_name", "session_name"))),
                "COMPLETED_ABSENCE_PROFILE_BINDING_MISMATCH")
        with read_only_ledger(jobs_root) as db:
            require(db is not None, "COMPLETED_ABSENCE_ORIGINAL_LEDGER_REQUIRED")
            rows = db.execute("""SELECT * FROM jobs WHERE endpoint=? OR profile_hash=?
                OR kernel_id=? OR session_id=? ORDER BY job_id LIMIT ?""",
                (profile.endpoint, profile.fingerprint, profile.kernel_id,
                 profile.session_id, MAX_JOBS + 1)).fetchall()
            require(0 < len(rows) <= MAX_JOBS, "COMPLETED_ABSENCE_COMPLETED_JOB_SCOPE_REQUIRED")
            require(not any(row["state"] in ACTIVE for row in rows),
                    "COMPLETED_ABSENCE_ACTIVE_OR_UNKNOWN_JOB")
            for row in rows:
                checked = verify_job(row, profile, jobs_root,
                                     MAX_CACHE_BYTES - result["verified_cache_bytes"])
                result["verified_completed_jobs"] += 1
                result["verified_artifacts"] += checked["artifacts"]
                result["verified_cache_bytes"] += checked["cache_bytes"]
        result.update(error_code="COMPLETED_ABSENCE_REQUIRES_FENCED_EVIDENCE",
                      missing_evidence=list(MISSING_CLOSURE_EVIDENCE), snapshot_checks_complete=True)
    except EvidenceFailure as exc:
        result.update(error_code=exc.code, snapshot_checks_complete=False)
    except FileNotFoundError:
        result.update(error_code="COMPLETED_ABSENCE_RETAINED_EVIDENCE_MISSING", snapshot_checks_complete=False)
    except (AdapterError, AuthFailure, manage_colab.BootstrapError, OSError, sqlite3.Error, ValueError, TypeError, KeyError):
        result.update(error_code="COMPLETED_ABSENCE_EVIDENCE_INVALID", snapshot_checks_complete=False)
    return result
