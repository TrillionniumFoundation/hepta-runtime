# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fence a compatible operator launcher without inventing a terminal outcome.

This source is embedded after PRIVATE_DIRECTORY_CODE. A fence records only the
observed directory incarnation. It cannot recover the past effect history of an
old request whose directory or controller-side launch nonce was never retained.
"""

import fcntl
import hashlib
import json
import os
import stat
import sys

_FENCE_SCHEMA = "hepta.runtime.operator-launch-fence.v1"
_FENCE_WITNESS = "hepta.runtime.operator-launch-fence-witness.v1"
_FENCE_NAME = "owner-intent.json"
_FENCE_PROOF = "launch-fence.witness.json"
_FENCE_LIMIT = 16384


def _fence_hex(value, width):
    return isinstance(value, str) and len(value) == width and all(
        character in "0123456789abcdef" for character in value
    )


def _fence_query(query):
    if not isinstance(query, dict):
        raise ValueError("invalid launch fence query")
    job_id, path, unit = (query.get(key) for key in ("job_id", "job_dir", "unit"))
    if (
        not isinstance(job_id, str)
        or not 1 <= len(job_id) <= 200
        or any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_." for character in job_id)
        or not isinstance(path, str)
        or not 1 <= len(path) <= 4096
        or path.rsplit("/", 1)[-1] != job_id
        or not isinstance(unit, str)
        or not 1 <= len(unit) <= 256
        or "\0" in unit
        or not _fence_hex(query.get("request_digest"), 64)
    ):
        raise ValueError("launch fence requires the complete original request binding")
    return {key: query[key] for key in ("job_id", "job_dir", "unit", "request_digest")}


def _fence_stamp(info):
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
        info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def _fence_regular(info, name, mode=None):
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_nlink != 1
        or stat.S_IMODE(info.st_mode) & 0o077
        or (mode is not None and stat.S_IMODE(info.st_mode) != mode)
    ):
        raise ValueError("unsafe launch fence file " + name)


def _fence_read(directory, name, maximum=_FENCE_LIMIT):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        _fence_regular(before, name, 0o600)
        if before.st_size > maximum:
            raise ValueError("oversized launch fence file " + name)
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if len(raw) > maximum or len(raw) != before.st_size or not (
        _fence_stamp(before) == _fence_stamp(after) == _fence_stamp(current)
    ):
        raise ValueError("launch fence file changed while reading")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("launch fence metadata is not an object")
    return value, raw, _fence_stamp(after)


def _fence_chain(path):
    """Reopen from the absolute path; a held old directory is not readback."""
    parts = [part for part in path.split("/") if part]
    shared = getattr(os, "O_PATH", os.O_RDONLY) if sys.platform == "linux" else os.O_RDONLY
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open("/", shared | flags)
    descriptors = [descriptor]
    stamps = [_fence_stamp(os.fstat(descriptor))]
    try:
        for index, name in enumerate(parts):
            private = index >= len(parts) - 3
            descriptor = os.open(name, (os.O_RDONLY if private else shared) | flags,
                                 dir_fd=descriptor)
            descriptors.append(descriptor)
            info = os.fstat(descriptor)
            if private and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
                raise ValueError("launch fence directory is no longer private")
            stamps.append(_fence_stamp(info))
        return stamps
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _fence_inventory(directory):
    names = sorted(os.listdir(directory))
    if len(names) > 64:
        raise ValueError("launch fence directory exceeds the bounded owner inventory")
    result = {}
    for name in names:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        _fence_regular(info, name)
        result[name] = _fence_stamp(info)
    return result


def _fence_create(directory, name, value):
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(raw) > _FENCE_LIMIT:
        raise ValueError("launch fence metadata exceeds its bound")
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(directory)
    return raw


def _fence_result(binding, marker, witness, marker_raw):
    return {
        "job_id": binding["job_id"],
        "request_digest": binding["request_digest"],
        "result": "launch_fenced",
        "state": "effect_unknown",
        "outcome": "unknown",
        "status_authoritative": False,
        "termination_confirmed": False,
        "automatic_retry": False,
        "current_directory_fenced": True,
        "past_effect_outcome": "unknown",
        "original_launch_nonce": marker["original_launch_nonce"],
        "fence_directory": marker["directory"],
        "fence_sha256": witness["fence_sha256"],
        "fence_schema": _FENCE_SCHEMA,
        "fence_bytes": marker_raw.decode("utf-8"),
        "reconcile_via": "process_status",
    }


def inspect_operator_launch_fence(query, *, create=False):
    """Return a bound fence/absence observation, or None for original handling."""
    binding = _fence_query(query)
    saved_pins = len(_hepta_directory_pins)
    access = getattr(os, "O_PATH", os.O_RDONLY) if sys.platform == "linux" else os.O_RDONLY
    original_cwd = os.open(".", access | os.O_DIRECTORY | os.O_CLOEXEC)
    locks = []
    try:
        try:
            private_job_directory(binding["job_dir"], create=create)
        except FileNotFoundError:
            if create:
                raise
            return {
                "job_id": binding["job_id"], "state": "launch_unknown",
                "outcome": "unknown", "status_authoritative": False,
                "termination_confirmed": False, "automatic_retry": False,
                "current_directory_fenced": False,
                "reason": "remote_job_directory_absent",
                "reconcile_via": "process_status",
            }
        directory = _hepta_directory_pins[-1]
        try:
            existing_marker = private_read_json(_FENCE_NAME)
        except SystemExit as error:
            # Original status owns stable torn owner tombstones. Unsafe files
            # still fail in its original no-follow/owner/link guard.
            if str(error) == "corrupt remote job file " + _FENCE_NAME:
                return None
            raise
        if existing_marker is not None and existing_marker.get("schema") != _FENCE_SCHEMA:
            return None
        if not create and existing_marker is None:
            if _fence_read(directory, "request.json", 4 * 1024 * 1024) is None:
                return {
                    "job_id": binding["job_id"], "state": "launch_unknown",
                    "outcome": "unknown", "status_authoritative": False,
                    "termination_confirmed": False, "automatic_retry": False,
                    "current_directory_fenced": False,
                    "reason": "remote_request_unpublished",
                    "reconcile_via": "process_status",
                }
            return None
        for name in ("launch.lock", "owner.lock"):
            flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
            if create:
                flags |= os.O_CREAT
            fd = os.open(name, flags, 0o600, dir_fd=directory)
            locks.append(fd)
            _fence_regular(os.fstat(fd), name, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return None
        chain = _fence_chain(binding["job_dir"])
        current = os.fstat(directory)
        if chain[-1][:5] != _fence_stamp(current)[:5]:
            raise ValueError("launch fence directory incarnation changed")
        before = _fence_inventory(directory)
        for name, fd in zip(("launch.lock", "owner.lock"), locks):
            if before[name] != _fence_stamp(os.fstat(fd)):
                raise ValueError("launch fence lock incarnation changed")
        request = _fence_read(directory, "request.json", 4 * 1024 * 1024)
        nonce = None
        if request is not None:
            stored = request[0]
            if any(stored.get(key) != value for key, value in binding.items()):
                raise ValueError("launch fence request binding differs")
            nonce = stored.get("launch_nonce")
            if not _fence_hex(nonce, 32):
                raise ValueError("launch fence original nonce is unavailable")
            if any(key.startswith("hia_") and value for key, value in stored.items()):
                # Native owners retain their own cancellation and no-fallback contract.
                return None
        marker = _fence_read(directory, _FENCE_NAME)
        witness = _fence_read(directory, _FENCE_PROOF)
        expected = {
            "schema": _FENCE_SCHEMA, **binding,
            "directory": {"device": current.st_dev, "inode": current.st_ino,
                          "uid": current.st_uid, "mode": stat.S_IMODE(current.st_mode)},
            "original_launch_nonce": nonce,
            "request_sha256": hashlib.sha256(request[1]).hexdigest() if request else None,
            "scope": "current_directory_incarnation",
            "past_effect_outcome": "unknown",
            "terminal_publication": False,
        }
        allowed = {"launch.lock", "owner.lock"}
        if request is not None:
            allowed.update(("request.json", "runner.py", "stdin.bin", "launch.json"))
        if marker is not None:
            allowed.add(_FENCE_NAME)
        if witness is not None:
            allowed.add(_FENCE_PROOF)
        if not set(before) <= allowed:
            return None
        if marker is None:
            if witness is not None:
                raise ValueError("orphaned launch fence witness")
            if not create:
                return None
            _fence_create(directory, _FENCE_NAME, expected)
            marker = _fence_read(directory, _FENCE_NAME)
        if marker is None or marker[0] != expected:
            raise ValueError("launch fence marker differs from its original binding")
        proof = {
            "schema": _FENCE_WITNESS, **binding, "directory": expected["directory"],
            "fence_sha256": hashlib.sha256(marker[1]).hexdigest(),
        }
        if witness is None:
            if not create:
                return {
                    "job_id": binding["job_id"], "state": "effect_unknown",
                    "outcome": "unknown", "status_authoritative": False,
                    "termination_confirmed": False, "automatic_retry": False,
                    "current_directory_fenced": False,
                    "reason": "launch_fence_publication_unconfirmed",
                    "reconcile_via": "process_status",
                }
            # A retry continues this immutable marker. It never overwrites an old
            # owner, request, launch, terminal receipt, or terminal witness.
            fd = os.open(_FENCE_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=directory)
            try:
                if _fence_stamp(os.fstat(fd)) != marker[2]:
                    raise ValueError("launch fence marker changed before its barrier")
                os.fsync(fd)
            finally:
                os.close(fd)
            os.fsync(directory)
            _fence_create(directory, _FENCE_PROOF, proof)
            witness = _fence_read(directory, _FENCE_PROOF)
        if witness is None or witness[0] != proof:
            raise ValueError("launch fence witness differs from the full marker bytes")
        after = _fence_inventory(directory)
        expected_inventory = {**before, _FENCE_NAME: marker[2], _FENCE_PROOF: witness[2]}
        if after != expected_inventory:
            raise ValueError("launch fence owner inventory changed")
        for name, fd in zip(("launch.lock", "owner.lock"), locks):
            if after[name] != _fence_stamp(os.fstat(fd)):
                raise ValueError("launch fence lock changed during publication")
        if _fence_read(directory, "request.json", 4 * 1024 * 1024) != request:
            raise ValueError("launch fence request changed before readback")
        if _fence_read(directory, _FENCE_NAME) != marker or _fence_read(directory, _FENCE_PROOF) != witness:
            raise ValueError("launch fence publication changed before readback")
        terminal = _fence_chain(binding["job_dir"])
        # Shared ancestors may serve independent work. Private state/jobs
        # ancestors must retain their complete stamp; only this job directory's
        # own file publications may change its timestamps and byte size.
        if len(terminal) != len(chain) or any(
            left[:5] != right[:5] for left, right in zip(chain, terminal)
        ) or chain[-3:-1] != terminal[-3:-1]:
            raise ValueError("launch fence absolute namespace changed")
        return _fence_result(binding, marker[0], witness[0], marker[1])
    finally:
        for fd in reversed(locks):
            os.close(fd)
        os.fchdir(original_cwd)
        os.close(original_cwd)
        while len(_hepta_directory_pins) > saved_pins:
            os.close(_hepta_directory_pins.pop())
