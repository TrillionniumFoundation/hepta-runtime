"""Whole private job inputs over the pinned SDK Contents data plane.

No code embedding, control-message enlargement, allocation or replay. Input bytes
are cached locally, bound into the ordinary immutable job payload, uploaded only
after its original dispatch claim, and rechecked inside the original remote job.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import time

MAX_FILE = 32 << 20
MAX_TOTAL = 128 << 20
MAX_FILES = 8
RECEIPT = "INPUT_RECEIPT.json"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")


class InputError(ValueError):
    """A fixed code only; source paths and provider exceptions are never formatted."""


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def validate(items, profile, *, source_paths=False):
    if not isinstance(items, (list, tuple)) or len(items) > MAX_FILES:
        raise InputError("input_count_invalid")
    if items and PurePosixPath(profile.remote_root).parent != PurePosixPath("/content"):
        raise InputError("input_profile_root_requires_content_child")
    expected = {"name", "bytes", "sha256"} | ({"path"} if source_paths else set())
    result, names, total = [], set(), 0
    for item in items:
        if not isinstance(item, dict) or set(item) != expected:
            raise InputError("input_manifest_fields_invalid")
        name, size, digest = item["name"], item["bytes"], item["sha256"]
        if not isinstance(name, str) or not NAME.fullmatch(name) or name in names:
            raise InputError("input_name_invalid_or_duplicate")
        if type(size) is not int or not 0 <= size <= min(MAX_FILE, profile.max_artifact_bytes):
            raise InputError("input_file_cap")
        if not isinstance(digest, str) or not HEX.fullmatch(digest):
            raise InputError("input_sha_invalid")
        if source_paths and (not isinstance(item["path"], str) or not Path(item["path"]).is_absolute()):
            raise InputError("input_source_requires_absolute_path")
        names.add(name); total += size
        result.append(dict(item))
    if total > MAX_TOTAL:
        raise InputError("input_total_cap")
    return sorted(result, key=lambda x: x["name"])


def read_file(path, expected):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size != expected["bytes"]:
            raise InputError("input_not_regular_or_size_changed")
        raw = stream.read(expected["bytes"] + 1)
        after = os.fstat(stream.fileno())
    current = os.stat(path, follow_symlinks=False)
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if identity(before) != identity(after) or identity(after) != identity(current):
        raise InputError("input_changed_during_read")
    if pin(raw) != {k: expected[k] for k in ("bytes", "sha256")}:
        raise InputError("input_complete_hash_mismatch")
    return raw


def cache_root(ledger):
    path = ledger.root / "input_objects"
    if path.is_symlink():
        raise InputError("input_cache_symlink")
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise InputError("input_cache_not_private")
    return path


def prepare(ledger, profile, items, publish):
    started, cpu = time.monotonic(), time.process_time()
    items = validate(items, profile, source_paths=True)
    if not items:
        return [], {}
    root, result, size = cache_root(ledger), [], 0
    for item in items:
        raw = read_file(item["path"], item)
        target = root / (item["sha256"] + ".bin")
        publish(target, raw)
        read_file(target, item)
        result.append({k: item[k] for k in ("name", "bytes", "sha256")})
        size += len(raw)
    return result, dict(source_bytes_read=size, snapshot_bytes_published=size,
        snapshot_bytes_verified=size, cpu_seconds=time.process_time()-cpu,
        wall_seconds=time.monotonic()-started, cloud_uploads=0)


def remote_path(job, name):
    return str(PurePosixPath(job["remote_dir"]).parent.parent /
               (".hepta-input-" + job["job_id"] + "-" + name))


def event(ledger, job, label, details):
    with ledger.connection() as db:
        ledger.event(db, job["job_id"], label, details)


def stage(ledger, profile, job, provider):
    items = validate(job.get("inputs", []), profile)
    if not items:
        return
    current = ledger.get(job["job_id"])
    request = {k: job[k] for k in ("profile_hash", "code", "artifacts", "wall_seconds", "runner_sha256", "inputs")}
    request["adapter_schema"] = 2
    encoded = json.dumps(request, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    if hashlib.sha256(encoded).hexdigest() != job["payload_sha256"]:
        raise InputError("input_original_payload_binding_mismatch")
    if (current["submit_attempts"] != 1 or current["state"] not in ("dispatched", "cancel_requested")
            or any(current[k] != job[k] for k in ("payload_sha256", "profile_hash", "inputs"))):
        raise InputError("input_original_dispatch_claim_required")
    started, cpu = time.monotonic(), time.process_time()
    work = dict(files_attempted=0, files_verified=0, snapshot_bytes_verified=0,
                remote_bytes_verified=0, sdk_source_bytes_completed=0, user_code_submissions=0)
    def budget():
        if time.monotonic() - started > 180:
            raise InputError("input_stage_observed_wall_limit")
    try:
        root = cache_root(ledger)
        # Qualify every complete local object before sending the first one.
        for item in items:
            read_file(root / (item["sha256"] + ".bin"), item)
            work["snapshot_bytes_verified"] += item["bytes"]; budget()
        for item in items:
            budget()
            target = root / (item["sha256"] + ".bin")
            remote = remote_path(job, item["name"])
            work["files_attempted"] += 1
            event(ledger, job, "input_upload_started", {k:item[k] for k in ("name","bytes","sha256")})
            transfer = provider.upload_input(job, item, str(target))
            if transfer != dict(local_bytes_verified=item["bytes"], upload_file_bytes=item["bytes"]):
                raise InputError("input_upload_receipt_mismatch")
            work["snapshot_bytes_verified"] += transfer["local_bytes_verified"]
            work["sdk_source_bytes_completed"] += transfer["upload_file_bytes"]
            raw = provider.read_bytes(remote)
            if pin(raw) != {k:item[k] for k in ("bytes","sha256")}:
                raise InputError("input_upload_readback_mismatch")
            read_file(target, item)
            work["snapshot_bytes_verified"] += item["bytes"]
            work["remote_bytes_verified"] += len(raw)
            work["files_verified"] += 1
            event(ledger, job, "input_upload_verified", {k:item[k] for k in ("name","bytes","sha256")})
            budget()
        work["complete"] = True
    except BaseException as exc:
        work.update(complete=False, error_class=type(exc).__name__,
                    error_code=str(exc) if isinstance(exc, InputError) else None)
        raise
    finally:
        work.update(cpu_seconds=time.process_time()-cpu, wall_seconds=time.monotonic()-started,
                    scope="Host data-plane stage only; independent outer owner/cost and remote input receipt still required.")
        event(ledger, job, "input_stage_finished", work)


def load_manifest(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise InputError("input_manifest_duplicate_key")
            result[key] = value
        return result
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise InputError("input_manifest_not_regular")
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise InputError("input_manifest_too_large")
    return json.loads(raw, object_pairs_hook=unique)
