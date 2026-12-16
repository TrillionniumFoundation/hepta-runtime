#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Restore one byte-pinned CPython ELF. No model, array, solver or child execution."""
from __future__ import annotations
import hashlib
import json
import os
import resource
import signal
import stat
import sys
import tarfile
import time
import traceback
import urllib.parse
import urllib.request

TASK = "/home/qian-qi/wsp_python312_single_elf_resume_20261215_5177_v1"
KEY = "wsp-python312-single-elf-resume-20261215-5177-v1"
ORIGINAL_TASK = "/home/qian-qi/wsp_python312_single_elf_restore_20261215_5177_v1"
ORIGINAL_JOB = "1a27d610e69-10ced-1fa52"
ORIGINAL_FAILURE_N = 4938
ORIGINAL_FAILURE_SHA = "55184f541e16539d19e91271dc9b2ea250e2d90065207bdab9a0c670cb50ac18"
ORIGINAL_SOURCE_SHA = "390eca7b5a1fd07c2d20d625235754be28009a475cce739a9fb9d51976b80cd9"
PARTIAL_N = 12582912
PARTIAL_SHA = "9a7e79e5f88d7297f72e4c12cf345592580c7ce3c8aff574813f2ae43f940ef7"
PARTIAL_VERSION = "66306:27141891:12582912:1797399952577336787:1797399952577336787"
BASE = "/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1"
TARGET = BASE + "/python_install/python/bin/python3.12"
ASSET = "cpython-3.12.16+20261211-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"
OLD_ARCHIVE = BASE + "/" + ASSET
PARTIAL_PATH = ORIGINAL_TASK + "/" + ASSET
URL = "https://github.com/astral-sh/python-build-standalone/releases/download/20261211/" + ASSET
ARCHIVE_N = 31012386
ARCHIVE_SHA = "cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56"
ELF_N = 21233840
ELF_SHA = "869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"
MEMBER = "python/bin/python3.12"
MIB = 1 << 20
MIN_FREE = 640 * MIB
CHUNK = MIB
PINNED = [
    ("PROFILE", "/home/qian-qi/wsp_global_root12_rog_20261215_5177_v1/stage_b_metadata_v2/PROFILE.json", 875, "ded4946ec72dfdae121cbe6077d64b840a20f6b660b4844819a412a5f6b2b22f"),
    ("RECEIPT", "/home/qian-qi/wsp_global_root12_rog_20261215_5177_v1/stage_b_metadata_v2/RECEIPT.json", 1807, "73fb7005cfa3b27573198cf76097d39fe8ef67601df5171b66bfcc390afac128"),
    ("NUMPY_CORE", BASE + "/deps/numpy/_core/_multiarray_umath.cpython-312-x86_64-linux-gnu.so", 10808937, "ba96467ae494babaf7c3458b09cc03c4200c2e10010860d80e452ffb8b01c8cd"),
    ("NUMPY_BLAS", BASE + "/deps/numpy.libs/libscipy_openblas64_-fdde5778.so", 25034001, "ee2039cf13a45e1e89f04d0cea9585657d93ffaa425594e1935161013fdf4e12"),
]
state = {
    "schema": "wsp.python312.single_elf_resume.v1",
    "original_job": ORIGINAL_JOB,
    "original_failure_preserved": True,
    "idempotency_key": KEY,
    "status": "STARTING",
    "target": TARGET,
    "task_root": TASK,
    "target_absent_before": None,
    "target_publication_attempted": False,
    "target_published": False,
    "asset_download_attempts": 0,
    "redirects": [],
    "new_model_calls": 0,
    "new_array_decodes": 0,
    "new_solver_calls": 0,
    "new_native_calls": 0,
    "child_processes": 0,
    "target_python_executions": 0,
    "numeric_environment_revalidated": False,
}
start = time.monotonic()
root_fd = None
parent_fd = None
archive_fd = None
sealed_source = globals().get("__sealed_source__", b"")

class RestoreError(RuntimeError):
    pass

def require(ok, message):
    if not ok:
        raise RestoreError(message)

def ident(s):
    # Large filesystem integers remain decimal strings, not JSON floating numbers.
    return {
        "device": str(s.st_dev), "inode": str(s.st_ino),
        "bytes": s.st_size, "mode": oct(stat.S_IMODE(s.st_mode)),
        "mtime_ns": str(s.st_mtime_ns), "ctime_ns": str(s.st_ctime_ns),
        "uid": str(s.st_uid), "gid": str(s.st_gid), "nlink": s.st_nlink,
    }

def stable_tuple(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_mode)

def open_dir(path):
    require(path.startswith("/") and all(p not in (".", "..") for p in path.split("/")), "bad absolute directory")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in filter(None, path.split("/")):
            nxt = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise

def open_regular(path):
    directory, name = os.path.split(path)
    fd = open_dir(directory)
    try:
        result = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    finally:
        os.close(fd)
    try:
        require(stat.S_ISREG(os.fstat(result).st_mode), "not regular: " + path)
        return result
    except BaseException:
        os.close(result)
        raise

def hash_fd(fd, expected_n, expected_sha):
    before = os.fstat(fd)
    require(stat.S_ISREG(before.st_mode) and before.st_size == expected_n, "file size/type mismatch")
    os.lseek(fd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    n = 0
    while True:
        block = os.read(fd, CHUNK)
        if not block:
            break
        n += len(block)
        require(n <= expected_n, "file grew")
        h.update(block)
    after = os.fstat(fd)
    require(stable_tuple(before) == stable_tuple(after), "file changed while hashing")
    require(n == expected_n and h.hexdigest() == expected_sha, "file SHA mismatch")
    return {"bytes": n, "sha256": h.hexdigest(), "metadata": ident(after)}

def hash_path(path, n, digest):
    fd = open_regular(path)
    try:
        out = hash_fd(fd, n, digest)
        out["path"] = path
        return out
    finally:
        os.close(fd)

def absence(fd, name):
    try:
        value = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return {"absent": True}
    return {"absent": False, "metadata": ident(value)}

def persist(name, raw, mode=0o600):
    require(root_fd is not None, "no task root")
    require("/" not in name and name not in ("", ".", ".."), "bad receipt name")
    require(len(raw) <= 256 * 1024, "receipt exceeds cap")
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=root_fd)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(root_fd)

def write_json(name, obj):
    persist(name, (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8"))

def free_bytes(fd):
    fs = os.fstatvfs(fd)
    return fs.f_bavail * fs.f_frsize

def unchanged_parent():
    check = open_dir(os.path.dirname(TARGET))
    try:
        a, b = os.fstat(parent_fd), os.fstat(check)
        require((a.st_dev, a.st_ino) == (b.st_dev, b.st_ino), "target parent identity changed")
    finally:
        os.close(check)

def deadline(signum, frame):
    raise TimeoutError("360-second byte-resume acceptance deadline")

def set_limit(which, soft, hard):
    old = resource.getrlimit(which)
    require(old[1] == resource.RLIM_INFINITY or old[1] >= hard, "inherited hard resource limit too small")
    resource.setrlimit(which, (soft, hard))

class OfficialRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 4
    max_repeats = 2
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        require(parsed.scheme == "https" and parsed.hostname in {
            "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"
        }, "unexpected official download redirect")
        require(parsed.username is None and parsed.password is None, "userinfo redirect forbidden")
        require(len(state["redirects"]) < 4, "too many redirects")
        state["redirects"].append({"status": code, "host": parsed.hostname, "path": parsed.path})
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        require(redirected is not None and redirected.get_header("Range") == "bytes=12582912-31012385"
                and redirected.get_header("Accept-encoding") == "identity", "redirect dropped fixed range/encoding")
        return redirected

def resume_once():
    prefix_fd = open_regular(PARTIAL_PATH)
    prefix_before = os.fstat(prefix_fd)
    observed_version = ":".join(str(v) for v in (
        prefix_before.st_dev, prefix_before.st_ino, prefix_before.st_size,
        prefix_before.st_mtime_ns, prefix_before.st_ctime_ns))
    require(observed_version == PARTIAL_VERSION, "original partial version mismatch")
    require(prefix_before.st_size == PARTIAL_N and stat.S_IMODE(prefix_before.st_mode) == 0o600
            and prefix_before.st_nlink == 1, "original partial size/mode/linkcount mismatch")
    require(0 < PARTIAL_N < ARCHIVE_N, "range prefix must be shorter than archive")
    fd = os.open(ASSET, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root_fd)
    h = hashlib.sha256()
    count = 0
    try:
        with os.fdopen(fd, "wb", closefd=False) as out:
            while True:
                block = os.read(prefix_fd, CHUNK)
                if not block:
                    break
                count += len(block)
                require(count <= PARTIAL_N, "original partial grew")
                h.update(block)
                out.write(block)
            require(count == PARTIAL_N and h.hexdigest() == PARTIAL_SHA, "original partial bytes/SHA mismatch")
            require(stable_tuple(prefix_before) == stable_tuple(os.fstat(prefix_fd)), "original partial changed")
            out.flush()
            os.fsync(fd)
            state["prefix_copied"] = {"bytes": count, "sha256": h.hexdigest(), "source_path": PARTIAL_PATH,
                                      "source_version": observed_version, "source_metadata": ident(prefix_before)}
            write_json("PREFIX_COPIED.json", state["prefix_copied"])
            state["asset_download_attempts"] = 1
            state["range_start"] = count
            state["range_end_inclusive"] = ARCHIVE_N - 1
            expected_range = "bytes 12582912-31012385/31012386"
            expected_length = 18429474
            range_header = "bytes=12582912-31012385"
            require(ARCHIVE_N - count == expected_length, "fixed range arithmetic mismatch")
            request = urllib.request.Request(URL, headers={
                "User-Agent": "wsp-single-elf-byte-resume/1",
                "Accept-Encoding": "identity",
                "Range": range_header,
            })
            opener = urllib.request.build_opener(OfficialRedirect())
            with opener.open(request, timeout=60) as response:
                require(response.status == 206, "range requires 206; no full-response fallback")
                require(response.headers.get("Content-Range") == expected_range, "exact Content-Range mismatch")
                require(response.headers.get("Content-Encoding", "identity").lower() == "identity",
                        "range content encoding is not identity")
                length = response.headers.get("Content-Length")
                if length is not None:
                    require(int(length) == expected_length, "range Content-Length mismatch")
                state["range_response"] = {"http_status": response.status, "content_range": expected_range,
                                           "content_length": length, "requested_range": range_header}
                got = 0
                while True:
                    block = response.read(CHUNK)
                    if not block:
                        break
                    got += len(block)
                    require(got <= expected_length, "range response exceeds exact remaining bytes")
                    h.update(block)
                    out.write(block)
                    state["range_bytes_received"] = got
                out.flush()
                os.fsync(fd)
                require(got == expected_length and count + got == ARCHIVE_N and h.hexdigest() == ARCHIVE_SHA,
                        "completed archive bytes/SHA mismatch")
                final = urllib.parse.urlsplit(response.geturl())
                state["download"] = {"bytes": got, "assembled_archive_bytes": count + got,
                                     "assembled_archive_sha256": h.hexdigest(), "final_host": final.hostname,
                                     "final_path": final.path, "http_status": response.status}
            require(stable_tuple(prefix_before) == stable_tuple(os.fstat(prefix_fd)),
                    "original partial changed during range acquisition")
    finally:
        os.close(prefix_fd)
        os.close(fd)
        os.fsync(root_fd)
    return TASK + "/" + ASSET

def run():
    global root_fd, parent_fd, archive_fd
    require(sys.flags.isolated and sys.dont_write_bytecode, "must run -I -B")
    require(sys.version_info[:3] == (3, 14, 4), "metadata control interpreter differs from observed ROG 3.14.4")
    require(sealed_source and len(sealed_source) < MIB, "sealed stdin source required")
    os.umask(0o077)
    affinity_before = sorted(os.sched_getaffinity(0))
    require(0 in affinity_before, "CPU 0 unavailable")
    os.sched_setaffinity(0, {0})
    set_limit(resource.RLIMIT_AS, 512 * MIB, 512 * MIB)
    set_limit(resource.RLIMIT_CPU, 20, 21)
    set_limit(resource.RLIMIT_FSIZE, 32 * MIB, 32 * MIB)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGALRM, deadline)
    signal.alarm(360)
    home_fd = open_dir(os.path.dirname(TASK))
    try:
        require(free_bytes(home_fd) >= MIN_FREE, "less than 640 MiB available before byte restoration")
        os.mkdir(os.path.basename(TASK), 0o700, dir_fd=home_fd)
        os.fsync(home_fd)
        root_fd = os.open(os.path.basename(TASK), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=home_fd)
    finally:
        os.close(home_fd)
    state["source_sha256"] = hashlib.sha256(sealed_source).hexdigest()
    state["source_bytes"] = len(sealed_source)
    state["control_interpreter"] = {"path": sys.executable, "version": sys.version,
                                    "affinity_before": affinity_before, "affinity_active": sorted(os.sched_getaffinity(0))}
    state["free_bytes_before"] = free_bytes(root_fd)
    persist("RESTORE_SINGLE_ELF.py", sealed_source)
    parent_fd = open_dir(os.path.dirname(TARGET))
    state["target_parent_before"] = ident(os.fstat(parent_fd))
    state["target_before"] = absence(parent_fd, "python3.12")
    state["target_absent_before"] = state["target_before"]["absent"]
    write_json("STARTED.json", state)
    require(state["target_absent_before"], "target already exists, including dangling symlink; refuse overwrite")
    state["dependencies_before"] = {label: hash_path(path, n, digest) for label, path, n, digest in PINNED}
    failure_path = ORIGINAL_TASK + "/FAILURE.json"
    state["original_failure"] = hash_path(failure_path, ORIGINAL_FAILURE_N, ORIGINAL_FAILURE_SHA)
    failure_fd = open_regular(failure_path)
    try:
        original_failure = json.loads(os.read(failure_fd, ORIGINAL_FAILURE_N + 1))
    finally:
        os.close(failure_fd)
    require(original_failure["idempotency_key"] == "wsp-python312-single-elf-restore-20261215-5177-v1"
            and original_failure["source_sha256"] == ORIGINAL_SOURCE_SHA
            and original_failure["status"] == "FAILED_OR_PARTIAL"
            and original_failure["target"] == TARGET
            and original_failure["target_absent_before"] is True
            and original_failure["target_publication_attempted"] is False
            and original_failure["target_published"] is False
            and original_failure["asset_download_attempts"] == 1, "original failed attempt binding")

    old_parent = open_dir(BASE)
    try:
        old_observation = absence(old_parent, ASSET)
    finally:
        os.close(old_parent)
    state["original_archive_observation"] = old_observation
    require(old_observation["absent"], "original archive pathname unexpectedly appeared")
    archive_path = resume_once()
    state["archive_origin"] = "copied_pinned_prefix_plus_one_exact_official_range"
    require(hash_path(failure_path, ORIGINAL_FAILURE_N, ORIGINAL_FAILURE_SHA) == state["original_failure"],
            "original failure receipt changed")
    archive_fd = open_regular(archive_path)
    state["archive"] = hash_fd(archive_fd, ARCHIVE_N, ARCHIVE_SHA)
    state["archive"]["path"] = archive_path
    archive_stat = stable_tuple(os.fstat(archive_fd))
    os.lseek(archive_fd, 0, os.SEEK_SET)
    member_name = "VERIFIED_python3.12"
    found = 0
    members_seen = 0
    total_declared = 0
    executable_mode = None
    # Never extractall. Only the single named member is written, into the owned task directory.
    with os.fdopen(os.dup(archive_fd), "rb") as archive_stream:
        with tarfile.open(fileobj=archive_stream, mode="r|gz") as tar:
            for item in tar:
                members_seen += 1
                total_declared += item.size
                require(members_seen <= 20000 and 0 <= item.size and total_declared <= 512 * MIB,
                        "fixed archive exceeds scan envelope")
                if item.name != MEMBER:
                    continue
                found += 1
                require(found == 1 and item.isfile() and item.size == ELF_N, "target member identity/type/size")
                require(not (item.mode & 0o7000) and bool(item.mode & 0o111), "unsafe/nonexecutable member mode")
                executable_mode = item.mode & 0o777
                require(not (executable_mode & 0o022), "archive executable is writable by group/other")
                source = tar.extractfile(item)
                require(source is not None, "missing tar member stream")
                out_fd = os.open(member_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root_fd)
                try:
                    count = 0
                    digest = hashlib.sha256()
                    with source, os.fdopen(out_fd, "wb", closefd=False) as out:
                        while True:
                            block = source.read(CHUNK)
                            if not block:
                                break
                            count += len(block)
                            require(count <= ELF_N, "member exceeds frozen size")
                            digest.update(block)
                            out.write(block)
                        out.flush()
                        os.fsync(out_fd)
                    require(count == ELF_N and digest.hexdigest() == ELF_SHA, "member bytes/SHA mismatch")
                    os.fchmod(out_fd, executable_mode)
                    os.fsync(out_fd)
                finally:
                    os.close(out_fd)
                os.fsync(root_fd)
    require(found == 1, "exact member not found")
    require(stable_tuple(os.fstat(archive_fd)) == archive_stat, "archive changed during streaming")
    state["archive_scan"] = {"members_seen": members_seen, "total_declared_bytes": total_declared,
                             "extracted_members": [MEMBER]}
    state["verified_member"] = hash_path(TASK + "/" + member_name, ELF_N, ELF_SHA)
    require(os.fstat(root_fd).st_dev == os.fstat(parent_fd).st_dev, "atomic hardlink requires same filesystem")
    unchanged_parent()
    require(absence(parent_fd, "python3.12")["absent"], "target appeared before publication")
    state["target_publication_attempted"] = True
    write_json("PRE_PUBLICATION.json", state)
    # link() has atomic no-replace semantics. A racing creator causes EEXIST, never overwrite.
    os.link(member_name, "python3.12", src_dir_fd=root_fd, dst_dir_fd=parent_fd, follow_symlinks=False)
    state["target_published"] = True
    os.fsync(parent_fd)
    unchanged_parent()
    state["target_after"] = hash_path(TARGET, ELF_N, ELF_SHA)
    state["dependencies_after"] = {label: hash_path(path, n, digest) for label, path, n, digest in PINNED}
    require(state["dependencies_after"] == state["dependencies_before"], "protected dependency identity changed")
    state["free_bytes_after"] = free_bytes(root_fd)
    state["readiness_free_at_least_640_mib"] = state["free_bytes_after"] >= MIN_FREE
    state["retained_member_hardlink"] = TASK + "/" + member_name
    state["target_link_count"] = state["target_after"]["metadata"]["nlink"]
    state["status"] = "RESTORED_EXACT_ELF" if state["readiness_free_at_least_640_mib"] else "RESTORED_EXACT_ELF_READINESS_BLOCKED_DISK"
    state["elapsed_seconds"] = time.monotonic() - start
    state["numeric_environment_revalidated"] = False
    # No claim that hashes alone prove the original numerical closure.
    write_json("RESULTS.json", state)
    result_path = TASK + "/RESULTS.json"
    result_fd = open_regular(result_path)
    try:
        n = os.fstat(result_fd).st_size
        raw = os.read(result_fd, n + 1)
        require(len(raw) == n, "result readback")
    finally:
        os.close(result_fd)
    completion = {"schema": "wsp.python312.single_elf_resume.complete.v1", "status": state["status"],
                  "result_path": result_path, "result_bytes": len(raw), "result_sha256": hashlib.sha256(raw).hexdigest(),
                  "target_bytes": ELF_N, "target_sha256": ELF_SHA, "target_python_executions": 0,
                  "all_scientific_calls": 0, "readiness_free_at_least_640_mib": state["readiness_free_at_least_640_mib"]}
    write_json("COMPLETE.json", completion)
    print(json.dumps(completion, sort_keys=True), flush=True)
    return 0 if state["readiness_free_at_least_640_mib"] else 3

exit_code = 1
try:
    exit_code = run()
except BaseException as exc:
    state["status"] = "FAILED_OR_PARTIAL"
    state["elapsed_seconds"] = time.monotonic() - start
    # Exception messages are deliberately omitted: HTTP redirect errors may contain signed URL queries.
    state["failure"] = {"type": type(exc).__name__, "reason": str(exc) if isinstance(exc, RestoreError) else None, "frames": [
        {"file": os.path.basename(f.filename), "line": f.lineno, "function": f.name}
        for f in traceback.extract_tb(exc.__traceback__)[-12:]
    ]}
    try:
        if root_fd is not None:
            write_json("FAILURE.json", state)
    except BaseException as receipt_exc:
        state["failure_receipt_error_type"] = type(receipt_exc).__name__
    print(json.dumps(state, sort_keys=True, allow_nan=False), flush=True)
finally:
    signal.alarm(0)
    for descriptor in (archive_fd, parent_fd, root_fd):
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
sys.exit(exit_code)
