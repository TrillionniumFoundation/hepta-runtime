"""Read one fixed CI71 capture artifact; never redownload its original ZIP.

The earlier original-archive reader and CI71 log transport states are retained.
This reader inspects bytes only. It neither imports nor executes product code.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib

PREFIX = "HIA_EVIDENCE_LOG_V1"
BLOCK_CHARS = 4096
RAW_UNIQUE_CAP = 512 << 10
MANIFEST_CAP = 64 << 10
PROTOCOL_CAP = 1 << 20
ARCHIVE_BYTES = 85303302
ARCHIVE_SHA = "4ab31ffec964e9556cefc852bb4e5611523127191e6d18d31184b948301861d5"
INNER_BYTES = 68087122
INNER_SHA = "1f7123919d5b2ba327fc74045a97bc3d8e7f8689c40d73525a1724aae3962b5f"
INNER_MEMBER = "archive/original.zip"
REPOSITORY = "TrillionniumFoundation/hepta-runtime"
API_URL = "https://api.github.com/repos/" + REPOSITORY + "/actions/artifacts/16816118762/zip"
BRANCH = "refs/heads/audit/hia-ci71-capture-read-a6095"
OUTER_NAMES = (
    "outer-terminal.json",
    "reader.stderr",
    "archive/failure.json",
    "archive/result.json",
    "archive/read-result.json",
    "archive/download-complete.json",
    "archive/api-requested.json",
    "archive/api-redirect-received.json",
    "archive/download-requested.json",
    "archive/start.json",
    "source-controls.stderr",
    "source-controls.stdout",
    "controller-commit.txt",
    "controller-ref.txt",
    "controller-run.txt",
    "controller-attempt.txt",
    "inputs-after.stderr",
    "inputs-after.stdout",
)
INNER_NAMES = (
    "source-controls/stderr",
    "source-controls/stdout",
    "controller.stderr",
    "controller.stdout",
    "evidence/transport-failure.json",
    "evidence/transport-result.json",
    "evidence/product-task/compile-failure.json",
    "evidence/product-task/owned-failure.json",
    "evidence/product-task/owned-result.json",
    "evidence/product-task/owned-start.json",
    "evidence/compile-gate.json",
    "evidence/product-task/compile-result.json",
    "evidence/product-task/build-child-result.json",
    "evidence/product-task/build.owner.json",
    "evidence/product-task/build.owner.json.request.json",
    "evidence/product-task/build.owner-return.json",
    "evidence/product-task/build.stderr",
    "evidence/product-task/build.stdout",
    "evidence/product-task/cold.json",
    "evidence/product-task/cold.cold/process-owner.json",
    "evidence/product-task/cold.cold/process-owner.json.request.json",
    "evidence/product-task/cold.cold/process-owner.json.stderr.log",
    "evidence/product-task/cold.cold/process-owner.json.stdout.log",
    "evidence/transport/compile/compile.stderr",
    "evidence/transport/compile/compile.stdout",
    "evidence/transport/compile/compile.owner.json",
    "evidence/transport/compile/compile.owner.json.request.json",
    "evidence/transport/compile/compile.owner.json.stderr.log",
    "evidence/transport/compile/compile.owner.json.stdout.log",
    "evidence/transport/compile/owner-return.json",
    "evidence/transport/owned/owned.stderr",
    "evidence/transport/owned/owned.stdout",
    "evidence/transport/owned/owned.owner.json",
    "evidence/transport/owned/owned.owner.json.request.json",
    "evidence/transport/owned/owned.owner.json.stderr.log",
    "evidence/transport/owned/owned.owner.json.stdout.log",
    "evidence/transport/owned/owner-return.json",
    "evidence/product-task/public-f0/small-bytesum.owner.json",
    "evidence/product-task/public-f0/small-bytesum.owner.json.request.json",
    "evidence/product-task/public-f0/small-bytesum.owner-return.json",
    "evidence/product-task/public-f0/small-bytesum.parent.json",
    "evidence/product-task/public-f0/small-bytesum.stderr",
    "evidence/product-task/public-f0/small-bytesum.stdout",
    "evidence/product-task/public-f0/small-bytesum.owner.json.stderr.log",
    "evidence/product-task/public-f0/small-bytesum.owner.json.stdout.log",
    "evidence/product-task/public-f0/owned-small-bytesum.request.json",
    "evidence/product-task/public-f0/full-selfhost.owner.json",
    "evidence/product-task/public-f0/full-selfhost.owner.json.request.json",
    "evidence/product-task/public-f0/full-selfhost.owner-return.json",
    "evidence/product-task/public-f0/full-selfhost.parent.json",
    "evidence/product-task/public-f0/full-selfhost.stderr",
    "evidence/product-task/public-f0/full-selfhost.stdout",
    "evidence/product-task/public-f0/full-selfhost.owner.json.stderr.log",
    "evidence/product-task/public-f0/full-selfhost.owner.json.stdout.log",
    "evidence/product-task/public-f0/owned-full-selfhost.request.json",
)
CONTRACT = json.loads("{\n  \"schema\": \"hia.audit.ci71-capture-reader-plan.v1\",\n  \"enabled\": false,\n  \"controller_parent\": \"afa46b43a4c305079911666f87dbf8f8729a525f\",\n  \"repository\": \"TrillionniumFoundation/hepta-runtime\",\n  \"branch\": \"refs/heads/audit/hia-ci71-capture-read-a6095\",\n  \"capture_run_id\": 49410969730,\n  \"capture_artifact_id\": 16816118762,\n  \"capture_artifact\": {\n    \"bytes\": 85303302,\n    \"sha256\": \"4ab31ffec964e9556cefc852bb4e5611523127191e6d18d31184b948301861d5\"\n  },\n  \"inner_original\": {\n    \"member\": \"archive/original.zip\",\n    \"artifact_id\": 16813495133,\n    \"run_id\": 49398994799,\n    \"bytes\": 68087122,\n    \"sha256\": \"1f7123919d5b2ba327fc74045a97bc3d8e7f8689c40d73525a1724aae3962b5f\",\n    \"zip_entries\": 2221\n  },\n  \"transfer\": {\n    \"capture_artifact_read_ordinal\": 1,\n    \"capture_artifact_zip_api_requests\": 1,\n    \"location_requests\": 1,\n    \"redirects_after_location\": 0,\n    \"retries\": 0,\n    \"original_artifact_downloads_this_method\": 0,\n    \"original_archive_h_reader_status\": \"UNKNOWN_REUSED_STATUS_UNAVAILABLE\",\n    \"prior_original_archive_cross_host_read_ordinal\": 2,\n    \"ci71_job_log_endpoint_attempts_already_exhausted\": 2,\n    \"job_log_endpoint_requests_this_method\": 0,\n    \"qualification_replayed\": false\n  },\n  \"limits\": {\n    \"reader_seconds\": 180,\n    \"http_call_seconds\": 20,\n    \"workflow_outer_seconds\": 210,\n    \"outer_cleanup_seconds\": 3,\n    \"job_minutes\": 10,\n    \"source_controls_seconds\": 30,\n    \"zip_chunk_bytes\": 1048576,\n    \"outer_zip_entries\": 4096,\n    \"outer_uncompressed_bytes\": 134217728,\n    \"inner_declared_uncompressed_bytes\": 2147483648,\n    \"text_file_bytes\": 524288,\n    \"unique_text_bytes\": 524288,\n    \"manifest_bytes\": 65536,\n    \"protocol_bytes\": 1048576,\n    \"selected_paths\": 96,\n    \"name_utf8_bytes\": 1024,\n    \"block_chars\": 4096\n  },\n  \"effects\": {\n    \"zip_extract\": false,\n    \"product_import\": false,\n    \"product_execution\": false,\n    \"native_execution\": false,\n    \"subprocess_from_reader\": false,\n    \"ref_write\": false,\n    \"qualification\": false\n  },\n  \"capture\": {\n    \"keep_complete_capture_zip\": true,\n    \"keep_partial_transport_on_failure\": true,\n    \"emit_full_directory\": false,\n    \"outer_crc_coverage\": \"All capture members streamed completely after full capture SHA verification\",\n    \"inner_crc_coverage\": \"The original.zip outer member is fully CRC/SHA verified; inner selected text members are read completely with CRC. Other inner member bodies are not inflated.\",\n    \"record_missing_exact_names\": true,\n    \"oversized_or_budget_skipped_members_explicit\": true,\n    \"text_representation\": \"Complete original UTF-8 member bytes in SHA256-keyed base64 blocks. Compact manifest is a generated selection projection, not an original report. No body truncation.\"\n  }\n}\n")


class ReadFailure(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def require(condition, code):
    if not condition:
        raise ReadFailure(code)


def check_deadline(deadline):
    require(time.monotonic() < deadline, "READER_DEADLINE_EXHAUSTED")


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii")
                                    + b"\0" + raw).hexdigest()}


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii") + b"\n"


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def write_new(path, raw, cap):
    require(len(raw) <= cap, "OUTPUT_SIZE_LIMIT")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return pin(raw)


def read_control(path, expected_sha, cap):
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "CONTROL_PATH_NOT_CANONICAL")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and not before.st_mode & 0o022 and 0 <= before.st_size <= cap,
                "CONTROL_FILE_CONDITIONS")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(cap + 1)
        require(len(raw) == before.st_size
                and identity(os.fstat(fd)) == identity(before)
                and identity(path.stat(follow_symlinks=False)) == identity(before),
                "CONTROL_CHANGED_DURING_READ")
        require(pin(raw)["sha256"] == expected_sha, "CONTROL_SHA_MISMATCH")
        return raw
    finally:
        os.close(fd)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fresh_opener():
    # No ambient proxy or automatic redirect may carry authorization elsewhere.
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect())


def api_request(token):
    return urllib.request.Request(API_URL, headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "hia-ci71-capture-read-a6095",
        "Authorization": "Bearer " + token,
    }, method="GET")


def location_request(location):
    parsed = urllib.parse.urlsplit(location)
    require(parsed.scheme == "https" and parsed.hostname
            and parsed.username is None and parsed.password is None
            and parsed.port in (None, 443) and not parsed.fragment,
            "REDIRECT_LOCATION_MUST_BE_HTTPS_WITHOUT_USERINFO")
    # A distinct Request/opener has no Authorization or cookies from the API.
    return urllib.request.Request(location, headers={
        "Accept": "application/octet-stream",
        "User-Agent": "hia-ci71-capture-read-a6095",
    }, method="GET")


def call_timeout(deadline):
    check_deadline(deadline)
    return max(0.01, min(20.0, deadline - time.monotonic()))


def download(root, token, deadline, state):
    write_new(root / "api-requested.json", wire({
        "artifact_id": 16816118762, "run_id_from_fixed_plan": 49410969730,
        "repository": REPOSITORY, "attempt": 1,
        "request_kind": "FIXED_ARTIFACT_ZIP_ONLY", "authorization_to_api_only": True,
        "job_log_endpoint_requested": False}), 16384)
    state["api_request_attempts"] = 1
    try:
        response = fresh_opener().open(api_request(token), timeout=call_timeout(deadline))
    except urllib.error.HTTPError as response_error:
        if response_error.code != 302:
            response_error.close()
            raise ReadFailure("ARTIFACT_API_DID_NOT_RETURN_302") from None
        response = response_error
    with response:
        require(response.status == 302, "ARTIFACT_API_DID_NOT_RETURN_302")
        location = response.headers.get("Location")
    require(isinstance(location, str) and 0 < len(location) <= 16384,
            "ARTIFACT_API_LOCATION_MISSING_OR_OVERSIZED")
    request = location_request(location)
    require(not request.has_header("Authorization"), "LOCATION_AUTHORIZATION_FORBIDDEN")
    write_new(root / "api-redirect-received.json", wire({
        "status": 302, "location_https_checked": True, "location_retained": False,
        "authorization_forwarded": False}), 16384)
    write_new(root / "download-requested.json", wire({
        "attempt": 1, "authorization_present": False, "automatic_redirects": False,
        "automatic_retries": 0, "expected_bytes": ARCHIVE_BYTES}), 16384)
    state["location_request_attempts"] = 1
    partial = root / "capture.zip.partial"
    fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    digest = hashlib.sha256()
    total = 0
    with os.fdopen(fd, "wb") as output:
        # Further redirects are refused. The Location value is never serialized.
        with fresh_opener().open(request, timeout=call_timeout(deadline)) as response:
            require(response.status == 200, "LOCATION_RESPONSE_NOT_200")
            declared = response.headers.get("Content-Length")
            if declared is not None:
                require(declared.isdecimal() and int(declared) == ARCHIVE_BYTES,
                        "ARCHIVE_CONTENT_LENGTH_MISMATCH")
            while True:
                check_deadline(deadline)
                block = response.read(1 << 20)
                if not block:
                    break
                total += len(block)
                require(total <= ARCHIVE_BYTES, "ARCHIVE_EXCEEDS_FIXED_SIZE")
                output.write(block)
                digest.update(block)
                state["downloaded_bytes"] = total
            output.flush()
            os.fsync(output.fileno())
    check_deadline(deadline)
    require(total == ARCHIVE_BYTES and digest.hexdigest() == ARCHIVE_SHA,
            "ARCHIVE_SIZE_OR_SHA_MISMATCH")
    final = root / "capture.zip"
    require(not final.exists(), "CAPTURE_DESTINATION_ALREADY_EXISTS")
    partial.rename(final)
    state["capture_download_verified"] = True
    state["capture"] = {"bytes": total, "sha256": digest.hexdigest()}
    write_new(root / "download-complete.json", wire({
        "bytes": total, "sha256": digest.hexdigest(), "complete": True,
        "capture_artifact_read_ordinal": 1, "original_artifact_downloads_this_method": 0,
        "original_qualification_replayed": False}), 16384)
    return final, location



def add_body(bodies, raw, used, cap):
    observed = pin(raw)
    previous = bodies.get(observed["sha256"])
    require(previous is None or previous == raw, "SHA_IDENTICAL_BUT_BYTES_DIFFER")
    if previous is None and used + len(raw) > cap:
        return False, observed, used
    if previous is None:
        bodies[observed["sha256"]] = raw
        used += len(raw)
    return True, observed, used


def checked_infos(archive, *, exact_count=None, count_cap=4096, total_cap=128 << 20):
    infos = archive.infolist()
    require(len(infos) <= count_cap
            and (exact_count is None or len(infos) == exact_count),
            "ZIP_ENTRY_COUNT_BOUND_OR_MISMATCH")
    names, total = set(), 0
    for info in infos:
        name = info.filename
        require(info.orig_filename == name and 0 < len(name.encode("utf-8")) <= 1024
                and "\0" not in name and "\\" not in name and not name.startswith("/"),
                "ZIP_MEMBER_NAME_OUTSIDE_BOUNDARY")
        clean = name[:-1] if info.is_dir() else name
        require(clean and all(part not in ("", ".", "..") for part in clean.split("/"))
                and name not in names, "ZIP_MEMBER_NAME_NOT_UNIQUE_CANONICAL")
        names.add(name)
        require(info.file_size >= 0 and info.compress_size >= 0,
                "ZIP_MEMBER_SIZE_INVALID")
        total += info.file_size
        require(total <= total_cap, "ZIP_DECLARED_TOTAL_BOUND")
    return infos


def member_readable(info):
    mode = (info.external_attr >> 16) & 0xffff
    return (not info.flag_bits & 1
            and stat.S_IFMT(mode) in (0, stat.S_IFREG, stat.S_IFDIR)
            and info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED))


def scan_outer_crc(archive, infos, deadline, *, inner_expected=(INNER_BYTES, INNER_SHA)):
    """Stream every outer member; retain only the fixed nested ZIP in memory."""
    observed, nested, total, verified = {}, None, 0, 0
    inner_state = {"status": "ABSENT", "member": INNER_MEMBER}
    for info in infos:
        check_deadline(deadline)
        require(member_readable(info), "CAPTURE_MEMBER_TYPE_OR_COMPRESSION_UNSUPPORTED")
        require(not info.is_dir() or info.file_size == 0, "DIRECTORY_HAS_CONTENT")
        want_pin = info.filename in OUTER_NAMES or info.filename == INNER_MEMBER
        sha = hashlib.sha256() if want_pin else None
        git = (hashlib.sha1(b"blob " + str(info.file_size).encode("ascii") + b"\0")
               if want_pin else None)
        retain_inner = info.filename == INNER_MEMBER and info.file_size == inner_expected[0]
        buffer = io.BytesIO() if retain_inner else None
        size, crc = 0, 0
        with archive.open(info, "r") as member:
            while True:
                check_deadline(deadline)
                block = member.read(1 << 20)
                if not block:
                    break
                size += len(block)
                total += len(block)
                require(size <= info.file_size and total <= 128 << 20,
                        "CAPTURE_INFLATED_SIZE_BOUND")
                crc = zlib.crc32(block, crc)
                if want_pin:
                    sha.update(block)
                    git.update(block)
                if buffer is not None:
                    buffer.write(block)
        require(size == info.file_size and (crc & 0xffffffff) == info.CRC,
                "CAPTURE_MEMBER_CRC_OR_LENGTH_MISMATCH")
        verified += 1
        if want_pin:
            item_pin = {"bytes": size, "sha256": sha.hexdigest(), "git_blob": git.hexdigest()}
            observed[info.filename] = item_pin
        if info.filename == INNER_MEMBER:
            inner_state = {"status": "FIXED_IDENTITY_MISMATCH", "member": INNER_MEMBER,
                           "observed": item_pin, "outer_member_crc_verified": True,
                           "expected_bytes": inner_expected[0], "expected_sha256": inner_expected[1]}
            if size == inner_expected[0] and sha.hexdigest() == inner_expected[1]:
                require(buffer is not None, "INNER_COMPLETE_BYTES_NOT_RETAINED")
                nested = buffer.getvalue()
                require(len(nested) == size, "INNER_MEMORY_LENGTH_MISMATCH")
                inner_state["status"] = "FIXED_BYTES_CRC_AND_SHA_VERIFIED"
            if buffer is not None:
                buffer.close()
    check_deadline(deadline)
    return nested, observed, {
        "all_members_complete_crc_verified": True,
        "verified_entries": verified, "uncompressed_bytes": total,
    }, inner_state


def select_texts(archive, infos, names, origin, deadline, protected_values,
                 records, bodies, used, observed=None):
    by_name = {info.filename: info for info in infos}
    for name in names:
        check_deadline(deadline)
        item = {"name": origin + "/" + name, "origin": origin,
                "read_complete": False, "body_emitted": False}
        records.append(item)
        info = by_name.get(name)
        if info is None:
            item["status"] = "ABSENT_EXACT_MEMBER"
            continue
        item["declared_bytes"] = info.file_size
        if observed is not None and name in observed:
            item["outer_crc_pass_pin"] = observed[name]
        if info.is_dir() or not member_readable(info):
            item["status"] = "NOT_READ_NON_TEXT_MEMBER_TYPE"
            continue
        if info.file_size > RAW_UNIQUE_CAP:
            item["status"] = "NOT_EMITTED_SINGLE_TEXT_BOUND_COMPLETE_NOT_TRUNCATED"
            continue
        try:
            raw = archive.read(info)
            require(len(raw) == info.file_size, "SELECTED_MEMBER_LENGTH_MISMATCH")
            item["read_complete"] = True
            item.update(pin(raw))
            if observed is not None and name in observed:
                require(pin(raw) == observed[name], "SELECTED_MEMBER_DIFFERS_FROM_CRC_PASS")
            raw.decode("utf-8", errors="strict")
        except (zipfile.BadZipFile, RuntimeError, UnicodeError, OSError) as error:
            item["status"] = "SELECTED_TEXT_READ_OR_UTF8_FAILED"
            item["error_type"] = type(error).__name__
            continue
        check_deadline(deadline)
        if any(secret and secret in raw for secret in protected_values):
            item["status"] = "NOT_EMITTED_CURRENT_TRANSPORT_SECRET"
            continue
        accepted, observed_pin, used = add_body(bodies, raw, used, RAW_UNIQUE_CAP)
        if not accepted:
            item["status"] = "NOT_EMITTED_UNIQUE_TEXT_BOUND_COMPLETE_NOT_TRUNCATED"
            continue
        item.update(observed_pin)
        item["status"] = "ORIGINAL_MEMBER_COMPLETE"
        item["body_emitted"] = True
    return used


def inspect_capture(path, deadline, protected_values, state):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    records, bodies, used = [], {}, 0
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and not before.st_mode & 0o022 and before.st_size == ARCHIVE_BYTES,
                "CAPTURE_FILE_CONDITIONS")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            digest, total = hashlib.sha256(), 0
            while True:
                check_deadline(deadline)
                block = stream.read(1 << 20)
                if not block:
                    break
                total += len(block)
                require(total <= ARCHIVE_BYTES, "ON_DISK_CAPTURE_SIZE_BOUND")
                digest.update(block)
            require(total == ARCHIVE_BYTES and digest.hexdigest() == ARCHIVE_SHA,
                    "ON_DISK_CAPTURE_SHA_MISMATCH")
            state["on_disk_capture_verified_before_zip_read"] = True
            stream.seek(0)
            with zipfile.ZipFile(stream, "r") as archive:
                infos = checked_infos(archive)
                nested, observed, crc_state, inner_state = scan_outer_crc(archive, infos, deadline)
                state["capture_crc"] = crc_state
                state["inner_original"] = inner_state
                used = select_texts(archive, infos, OUTER_NAMES, "capture", deadline,
                                    protected_values, records, bodies, used, observed)
                if nested is not None:
                    with zipfile.ZipFile(io.BytesIO(nested), "r") as original:
                        inner_infos = checked_infos(original, exact_count=2221,
                                                    count_cap=2221, total_cap=2 << 30)
                        inner_state["directory_entry_count"] = len(inner_infos)
                        inner_state["all_inner_member_crc_claimed"] = False
                        used = select_texts(original, inner_infos, INNER_NAMES, "inner-original",
                                            deadline, protected_values, records, bodies, used)
                    nested = None
                else:
                    for name in INNER_NAMES:
                        records.append({"name": "inner-original/" + name,
                                        "origin": "inner-original", "read_complete": False,
                                        "body_emitted": False,
                                        "status": "INNER_ARCHIVE_UNAVAILABLE_NO_ORIGINAL_DOWNLOAD"})
        require(identity(os.fstat(fd)) == identity(before)
                and identity(path.stat(follow_symlinks=False)) == identity(before),
                "CAPTURE_CHANGED_DURING_READ")
        check_deadline(deadline)
    finally:
        os.close(fd)
    require(len(records) <= 96 and used <= RAW_UNIQUE_CAP, "TEXT_SELECTION_TOTAL_BOUND")
    required_missing = [name for name in ("capture/outer-terminal.json", "capture/reader.stderr")
                        if not any(row["name"] == name and row["body_emitted"] for row in records)]
    present_limited = [row["name"] for row in records
                       if not row["body_emitted"]
                       and row["status"] not in ("ABSENT_EXACT_MEMBER",
                                               "INNER_ARCHIVE_UNAVAILABLE_NO_ORIGINAL_DOWNLOAD")]
    status = "CAPTURE_VERIFIED_SMALL_SELECTION_COMPLETE"
    if inner_state["status"] == "FIXED_IDENTITY_MISMATCH":
        status = "HOLD_INNER_FIXED_IDENTITY_MISMATCH"
    elif present_limited or required_missing:
        status = "CAPTURE_VERIFIED_SMALL_SELECTION_LIMITED"
    elif inner_state["status"] == "ABSENT":
        status = "CAPTURE_VERIFIED_INNER_ABSENT_OUTER_RECORDS_ONLY"
    manifest = {
        "schema": "hia.audit.ci71-capture-log-manifest.v1", "status": status,
        "representation": "GENERATED_COMPACT_SELECTION_MANIFEST",
        "repository": REPOSITORY, "capture_run_id": 49410969730,
        "capture_artifact_id": 16816118762,
        "capture": {"bytes": ARCHIVE_BYTES, "sha256": ARCHIVE_SHA},
        "capture_crc": crc_state, "inner_original": inner_state,
        "files": records, "required_capture_records_unavailable": required_missing,
        "present_records_not_emitted": present_limited,
        "unique_body_count": len(bodies), "unique_raw_bytes": used,
        "unique_raw_cap": RAW_UNIQUE_CAP, "manifest_cap": MANIFEST_CAP,
        "protocol_cap": PROTOCOL_CAP, "block_chars": BLOCK_CHARS,
        "reader_python_version": sys.version,
        "capture_artifact_read_ordinal": 1,
        "original_artifact_downloads_this_method": 0,
        "prior_original_archive_cross_host_read_ordinal": 2,
        "earlier_h_reader_status": "UNKNOWN_REUSED_STATUS_UNAVAILABLE",
        "ci71_job_log_endpoint_requests_this_method": 0,
        "original_qualification_replayed": False, "qualification_result": None,
        "directory": "Counts only; no full directory or broad phase-report dump",
        "other_inner_member_bodies": "NOT_READ; exact inner ZIP bytes remain inside the saved capture",
        "effects": {"extract": False, "product_import": False, "product_execution": False,
                    "native_execution": False, "subprocess": False, "ref_write": False},
    }
    raw_manifest = wire(manifest)
    require(len(raw_manifest) <= MANIFEST_CAP, "COMPACT_MANIFEST_SIZE_BOUND")
    require(not any(secret and secret in raw_manifest for secret in protected_values),
            "MANIFEST_CONTAINS_CURRENT_TRANSPORT_SECRET")
    state["selected_member_records"] = len(records)
    state["unique_raw_bytes"] = used
    state["unique_body_count"] = len(bodies)
    state["text_selection_status"] = status
    return manifest, raw_manifest, bodies


def emit_blocks(kind, raw, deadline, digest=None):
    info = pin(raw)
    encoded = base64.b64encode(raw).decode("ascii")
    count = (len(encoded) + BLOCK_CHARS - 1) // BLOCK_CHARS
    check_deadline(deadline)
    if kind == "MANIFEST":
        print(f"{PREFIX} MANIFEST_BEGIN {info['bytes']} {info['sha256']} {info['git_blob']} {count}")
    else:
        if digest != info["sha256"]:
            raise ValueError("deduplicated body identity differs")
        print(f"{PREFIX} BODY_BEGIN {digest} {info['bytes']} {info['git_blob']} {count}")
    for index in range(count):
        check_deadline(deadline)
        block = encoded[index * BLOCK_CHARS:(index + 1) * BLOCK_CHARS]
        if kind == "MANIFEST":
            print(f"{PREFIX} MANIFEST_CHUNK {index} {count} {block}")
        else:
            print(f"{PREFIX} BODY_CHUNK {digest} {index} {count} {block}")
    check_deadline(deadline)
    if kind == "MANIFEST":
        print(f"{PREFIX} MANIFEST_END {info['sha256']} {count}")
    else:
        print(f"{PREFIX} BODY_END {digest} {count}")
    return info


def compose_log(manifest_raw, bodies, status, deadline):
    # Collect the small complete protocol before publishing any body lines.
    with io.StringIO() as captured:
        with contextlib.redirect_stdout(captured):
            manifest_pin = emit_blocks("MANIFEST", manifest_raw, deadline)
            for digest in sorted(bodies):
                emit_blocks("BODY", bodies[digest], deadline, digest)
            print(f"{PREFIX} END {manifest_pin['sha256']} {len(bodies)} "
                  f"{sum(len(raw) for raw in bodies.values())} {status}")
        raw = captured.getvalue().encode("ascii")
    require(len(raw) <= PROTOCOL_CAP, "COMPLETE_PROTOCOL_SIZE_BOUND")
    return raw


def validate_plan(plan):
    expected = dict(CONTRACT)
    expected["enabled"] = True
    require(wire(plan) == wire(expected), "CLOSED_PLAN_NOT_EXPLICITLY_ENABLED")


def source_controls():
    import unittest

    class CaptureSourceControls(unittest.TestCase):
        def test_closed_plan_selects_only_capture_and_requires_explicit_enable(self):
            self.assertIs(CONTRACT["enabled"], False)
            with self.assertRaises(ReadFailure):
                validate_plan(CONTRACT)
            active = dict(CONTRACT)
            active["enabled"] = True
            validate_plan(active)
            changed = dict(active)
            changed["capture_artifact_id"] = 16813495133
            with self.assertRaises(ReadFailure):
                validate_plan(changed)
            self.assertEqual(CONTRACT["transfer"]["original_artifact_downloads_this_method"], 0)

        def test_ordinary_nested_zip_full_outer_crc_and_inner_identity(self):
            inner_stream = io.BytesIO()
            with zipfile.ZipFile(inner_stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("source-controls/stderr", b"ordinary source evidence\n")
            inner_raw = inner_stream.getvalue()
            outer_stream = io.BytesIO()
            with zipfile.ZipFile(outer_stream, "w", compression=zipfile.ZIP_STORED) as archive:
                archive.writestr(INNER_MEMBER, inner_raw)
                archive.writestr("reader.stderr", b"")
                archive.writestr("unselected-note.txt", b"ordinary capture note\n")
            with zipfile.ZipFile(io.BytesIO(outer_stream.getvalue()), "r") as archive:
                infos = checked_infos(archive, exact_count=3)
                nested, observed, crc, inner = scan_outer_crc(
                    archive, infos, time.monotonic() + 5.0,
                    inner_expected=(len(inner_raw), hashlib.sha256(inner_raw).hexdigest()))
            self.assertEqual(nested, inner_raw)
            self.assertEqual(crc["verified_entries"], 3)
            self.assertTrue(crc["all_members_complete_crc_verified"])
            self.assertEqual(observed["reader.stderr"], pin(b""))
            self.assertEqual(inner["status"], "FIXED_BYTES_CRC_AND_SHA_VERIFIED")

        def test_deduplicated_complete_bodies_never_truncate_to_fit(self):
            bodies, original = {}, b"ordinary record\n"
            accepted, original_pin, used = add_body(bodies, original, 0, len(original))
            self.assertTrue(accepted)
            again, same_pin, same_used = add_body(bodies, original, used, len(original))
            self.assertTrue(again)
            self.assertEqual((original_pin, used), (same_pin, same_used))
            accepted_next, next_pin, next_used = add_body(bodies, b"whole next record", used, used)
            self.assertFalse(accepted_next)
            self.assertEqual(next_used, used)
            self.assertEqual(next_pin, pin(b"whole next record"))
            self.assertEqual(list(bodies.values()), [original])

        def test_fixed_capture_request_does_not_forward_authorization(self):
            api = api_request("source-control-token")
            destination = location_request("https://example.invalid/capture.zip?ordinary=1")
            self.assertEqual(api.full_url,
                             "https://api.github.com/repos/TrillionniumFoundation/"
                             "hepta-runtime/actions/artifacts/16816118762/zip")
            self.assertEqual(api.get_header("Authorization"), "Bearer source-control-token")
            self.assertFalse(destination.has_header("Authorization"))
            self.assertFalse(destination.has_header("Cookie"))
            self.assertIsNone(NoRedirect().redirect_request(None, None, 302, None, {}, None))

        def test_small_exact_selection_omits_broad_phase_and_full_directory(self):
            self.assertEqual(len(OUTER_NAMES), len(set(OUTER_NAMES)))
            self.assertEqual(len(INNER_NAMES), len(set(INNER_NAMES)))
            self.assertLessEqual(len(OUTER_NAMES) + len(INNER_NAMES), 96)
            self.assertIn("evidence/product-task/owned-failure.json", INNER_NAMES)
            self.assertNotIn("archive/directory-manifest.json", OUTER_NAMES)
            self.assertNotIn("reader.stdout", OUTER_NAMES)
            self.assertNotIn("evidence/product-task/cold.cold/qualification.json", INNER_NAMES)
            self.assertNotIn("evidence/product-task/cold.cold/phase-index.json", INNER_NAMES)
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("reader.stderr", b"small original\n")
                archive.writestr("outer-terminal.json", b"x" * (RAW_UNIQUE_CAP + 1))
            records, bodies = [], {}
            with zipfile.ZipFile(io.BytesIO(stream.getvalue()), "r") as archive:
                used = select_texts(archive, checked_infos(archive),
                                    ("reader.stderr", "outer-terminal.json", "archive/failure.json"),
                                    "capture", time.monotonic() + 5.0, (), records, bodies, 0)
            self.assertEqual(used, len(b"small original\n"))
            self.assertEqual(records[0]["status"], "ORIGINAL_MEMBER_COMPLETE")
            self.assertFalse(records[1]["read_complete"])
            self.assertFalse(records[1]["body_emitted"])
            self.assertEqual(records[2]["status"], "ABSENT_EXACT_MEMBER")

        def test_complete_small_protocol_roundtrips_empty_and_multiblock_originals(self):
            raw_bodies = (b"", b"ordinary\n", b"r" * 7000)
            bodies = {pin(raw)["sha256"]: raw for raw in raw_bodies}
            raw_manifest = wire({"schema": "source-control-only", "status": "CONTROL"})
            protocol = compose_log(raw_manifest, bodies, "CONTROL", time.monotonic() + 5.0)
            self.assertLessEqual(len(protocol), PROTOCOL_CAP)
            lines = protocol.decode("ascii").splitlines()
            for digest, raw in bodies.items():
                chunks = [line.split(" ")[5] for line in lines
                          if line.startswith(PREFIX + " BODY_CHUNK " + digest + " ")]
                rebuilt = base64.b64decode("".join(chunks), validate=True)
                self.assertEqual(rebuilt, raw)
            self.assertEqual(lines[-1], f"{PREFIX} END {pin(raw_manifest)['sha256']} "
                             f"{len(bodies)} {sum(map(len, raw_bodies))} CONTROL")

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CaptureSourceControls)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    passed = (expected == 6 and result.testsRun == expected
              and not result.errors and not result.failures and not result.skipped
              and not result.expectedFailures and not result.unexpectedSuccesses
              and result.wasSuccessful())
    print(json.dumps({
        "schema": "hia.audit.ci71-capture-source-controls.v1",
        "tests": result.testsRun, "expected": expected, "success": passed,
        "python_version": sys.version, "network_requests": 0,
        "original_artifact_reads": 0, "capture_artifact_reads": 0,
        "product_execution": False, "Native_execution": False,
    }, sort_keys=True), flush=True)
    return 0 if passed else 1


def main():
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode,
            "ISOLATED_BYTECODE_FREE_READER_REQUIRED")
    if sys.argv[1:] == ["--source-controls"]:
        return source_controls()
    parser = argparse.ArgumentParser()
    for option in ("plan", "plan-sha256", "reader-sha256", "evidence",
                   "controller-commit", "run-id", "run-attempt", "ref"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args()
    began = time.monotonic()
    deadline = began + 180.0
    method_path = Path(__file__).resolve(strict=True)
    method_raw = read_control(method_path, args.reader_sha256, 128 << 10)
    plan_path = Path(args.plan)
    plan_raw = read_control(plan_path, args.plan_sha256, 64 << 10)
    validate_plan(json.loads(plan_raw))
    require(args.ref == BRANCH and args.run_attempt == "1" and args.run_id.isdecimal()
            and int(args.run_id) > 0 and len(args.controller_commit) == 40
            and all(char in "0123456789abcdef" for char in args.controller_commit),
            "FIXED_CONTROLLER_CONTEXT_REQUIRED")
    root = Path(args.evidence)
    require(root.is_absolute() and root.parent.resolve(strict=True) == root.parent
            and not os.path.lexists(root), "NEW_PRIVATE_EVIDENCE_DIRECTORY_REQUIRED")
    root.mkdir(mode=0o700)
    require(stat.S_IMODE(root.stat().st_mode) == 0o700, "EVIDENCE_MODE_REQUIRED")
    state = {
        "schema": "hia.audit.ci71-capture-reader-result.v1", "status": "READ_NOT_COMPLETED",
        "controller_commit": args.controller_commit, "run_id": args.run_id,
        "run_attempt": 1, "ref": BRANCH, "method": pin(method_raw), "plan": pin(plan_raw),
        "capture_run_id": 49410969730, "capture_artifact_id": 16816118762,
        "capture_artifact_read_ordinal": 1, "original_artifact_downloads_this_method": 0,
        "prior_original_archive_cross_host_read_ordinal": 2,
        "earlier_h_reader_status": "UNKNOWN_REUSED_STATUS_UNAVAILABLE",
        "ci71_job_log_endpoint_requests_this_method": 0,
        "original_qualification_replayed": False, "qualification_result": None,
        "api_request_attempts": 0, "location_request_attempts": 0, "downloaded_bytes": 0,
        "capture_download_verified": False, "body_log_complete": False,
        "python_version": sys.version,
    }
    write_new(root / "start.json", wire(state), 65536)
    token = os.environ.pop("ARCHIVE_API_TOKEN", None)
    location = None
    try:
        require(isinstance(token, str) and 20 <= len(token) <= 8192
                and "\r" not in token and "\n" not in token, "API_TOKEN_NOT_AVAILABLE")
        capture_path, location = download(root, token, deadline, state)
        manifest, manifest_raw, bodies = inspect_capture(
            capture_path, deadline, (token.encode("utf-8"), location.encode("utf-8")), state)
        write_new(root / "compact-selection-manifest.json", manifest_raw, MANIFEST_CAP)
        body_folder = root / "text-bodies"
        body_folder.mkdir(mode=0o700)
        for digest, raw in sorted(bodies.items()):
            check_deadline(deadline)
            write_new(body_folder / (digest + ".utf8"), raw, RAW_UNIQUE_CAP)
        read_control(method_path, args.reader_sha256, 128 << 10)
        read_control(plan_path, args.plan_sha256, 64 << 10)
        state["status"] = manifest["status"]
        state["selected_text_manifest"] = pin(manifest_raw)
        protocol = compose_log(manifest_raw, bodies, manifest["status"], deadline)
        state["protocol_bytes"] = len(protocol)
        write_new(root / "read-result.json", wire(state), 65536)
        check_deadline(deadline)
        sys.stdout.write(protocol.decode("ascii"))
        sys.stdout.flush()
        check_deadline(deadline)
        state["body_log_complete"] = True
        state["seconds"] = time.monotonic() - began
        write_new(root / "result.json", wire(state), 65536)
        check_deadline(deadline)
        return 0 if manifest["status"] in (
            "CAPTURE_VERIFIED_SMALL_SELECTION_COMPLETE",
            "CAPTURE_VERIFIED_INNER_ABSENT_OUTER_RECORDS_ONLY") else 2
    except Exception as error:
        # Never stringify HTTP exceptions, requests, tokens or signed Locations.
        state["status"] = "HOLD_CAPTURE_READ_INCOMPLETE"
        state["failure"] = {
            "type": type(error).__name__,
            "code": error.code if isinstance(error, ReadFailure) else "READER_OPERATION_FAILED",
        }
        state["seconds"] = time.monotonic() - began
        write_new(root / "failure.json", wire(state), 65536)
        print(f"{PREFIX} HOLD_CAPTURE_READ_INCOMPLETE {state['failure']['code']}",
              file=sys.stderr, flush=True)
        return 1
    finally:
        token = None
        location = None


if __name__ == "__main__":
    try:
        exit_code = main()
    except Exception as error:
        print(f"{PREFIX} READER_PREPARATION_FAILED {type(error).__name__}",
              file=sys.stderr, flush=True)
        exit_code = 1
    raise SystemExit(exit_code)
