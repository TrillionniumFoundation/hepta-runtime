"""One independent CI68 artifact-byte read; no product import or execution.

This is the second cross-host retrieval of the fixed original archive.  The
earlier h reader remains UNKNOWN.  Neither attempt repeats qualification.
"""
from __future__ import annotations

import argparse
import base64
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

PREFIX = "HIA_EVIDENCE_LOG_V1"
BLOCK_CHARS = 4096
RAW_UNIQUE_CAP = 6 << 20
ARCHIVE_BYTES = 68087122
ARCHIVE_SHA = "1f7123919d5b2ba327fc74045a97bc3d8e7f8689c40d73525a1724aae3962b5f"
ENTRY_COUNT = 2221
REPOSITORY = "TrillionniumFoundation/hepta-runtime"
API_URL = "https://api.github.com/repos/" + REPOSITORY + "/actions/artifacts/16813495133/zip"
BRANCH = "refs/heads/audit/hia-ci68-artifact-read-a6095"

EXACT_NAMES = (
    "source-controls/stdout", "source-controls/stderr",
    "controller.stdout", "controller.stderr",
    "evidence/transport-failure.json", "evidence/transport-result.json",
    "evidence/compile-gate.json",
    "evidence/product-task/compile-failure.json",
    "evidence/product-task/compile-result.json",
    "evidence/product-task/owned-failure.json",
    "evidence/product-task/owned-result.json",
    "evidence/product-task/owned-start.json",
    "evidence/product-task/build-child-result.json",
    "evidence/product-task/build.owner.json",
    "evidence/product-task/build.owner.json.request.json",
    "evidence/product-task/build.owner-return.json",
    "evidence/product-task/build.stdout", "evidence/product-task/build.stderr",
    "evidence/product-task/cold.json",
    "evidence/product-task/cold.cold/process-owner.json",
    "evidence/product-task/cold.cold/process-owner.json.request.json",
    "evidence/product-task/cold.cold/process-owner.json.stdout.log",
    "evidence/product-task/cold.cold/process-owner.json.stderr.log",
    "source-head.before", "source-tree.before", "source-status.before",
    "source-head.after", "source-tree.after", "source-status.after",
    "python.version",
)
PHASE_SUFFIXES = (
    ".stdout", ".stderr", ".owner.json", ".owner.json.request.json",
    ".owner.json.stdout.log", ".owner.json.stderr.log",
)
for _phase in ("compile", "owned"):
    EXACT_NAMES += tuple("evidence/transport/" + _phase + "/" + _phase + _suffix
                         for _suffix in PHASE_SUFFIXES)
    EXACT_NAMES += ("evidence/transport/" + _phase + "/owner-return.json",)
for _case in ("small-bytesum", "full-selfhost"):
    _base = "evidence/product-task/public-f0/"
    EXACT_NAMES += tuple(_base + _case + _suffix for _suffix in (
        ".stdout", ".stderr", ".owner.json", ".owner.json.request.json",
        ".owner.json.stdout.log", ".owner.json.stderr.log",
        ".owner-return.json", ".parent.json"))
    EXACT_NAMES += (_base + "owned-" + _case + ".request.json",)

CONTRACT = json.loads("{\n  \"schema\": \"hia.audit.ci68-archive-reader-plan.v1\",\n  \"enabled\": false,\n  \"controller_parent\": \"afa46b43a4c305079911666f87dbf8f8729a525f\",\n  \"repository\": \"TrillionniumFoundation/hepta-runtime\",\n  \"branch\": \"refs/heads/audit/hia-ci68-artifact-read-a6095\",\n  \"original_run_id\": 49398994799,\n  \"original_artifact_id\": 16813495133,\n  \"original_job_log_requested_again\": false,\n  \"original_artifact\": {\n    \"bytes\": 68087122,\n    \"sha256\": \"1f7123919d5b2ba327fc74045a97bc3d8e7f8689c40d73525a1724aae3962b5f\",\n    \"zip_entries\": 2221\n  },\n  \"transfer\": {\n    \"cross_host_archive_read_ordinal\": 2,\n    \"earlier_h_reader_status\": \"UNKNOWN_REUSED_STATUS_UNAVAILABLE\",\n    \"new_independent_reader\": true,\n    \"original_qualification_replayed\": false,\n    \"artifact_zip_api_requests\": 1,\n    \"location_requests\": 1,\n    \"redirects_after_location\": 0,\n    \"retries\": 0\n  },\n  \"limits\": {\n    \"reader_seconds\": 180,\n    \"http_call_seconds\": 20,\n    \"workflow_outer_seconds\": 210,\n    \"outer_cleanup_seconds\": 3,\n    \"job_minutes\": 10,\n    \"self_checks_seconds\": 30,\n    \"zip_chunk_bytes\": 1048576,\n    \"text_file_bytes\": 6291456,\n    \"unique_text_bytes\": 6291456,\n    \"manifest_bytes\": 2097152,\n    \"block_chars\": 4096,\n    \"selected_paths\": 512,\n    \"name_utf8_bytes\": 1024\n  },\n  \"effects\": {\n    \"zip_extract\": false,\n    \"product_import\": false,\n    \"product_execution\": false,\n    \"native_execution\": false,\n    \"subprocess_from_reader\": false,\n    \"ref_write\": false,\n    \"qualification\": false\n  },\n  \"capture\": {\n    \"keep_complete_original_zip\": true,\n    \"keep_partial_transport_on_failure\": true,\n    \"keep_all_directory_entries\": true,\n    \"record_missing_exact_names\": true,\n    \"oversized_or_budget_skipped_members_explicit\": true,\n    \"text_representation\": \"Exact UTF-8 member bytes in SHA256-keyed base64 blocks; directory and selection manifests are separately labelled generated projections; outputs are private review evidence.\"\n  }\n}\n")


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
        "User-Agent": "hia-ci68-artifact-read-a6095",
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
        "User-Agent": "hia-ci68-artifact-read-a6095",
    }, method="GET")


def call_timeout(deadline):
    check_deadline(deadline)
    return max(0.01, min(20.0, deadline - time.monotonic()))


def download(root, token, deadline, state):
    write_new(root / "api-requested.json", wire({
        "artifact_id": 16813495133, "run_id_from_fixed_plan": 49398994799,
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
    partial = root / "original.zip.partial"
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
    final = root / "original.zip"
    require(not final.exists(), "ORIGINAL_DESTINATION_ALREADY_EXISTS")
    partial.rename(final)
    state["archive_download_verified"] = True
    state["archive"] = {"bytes": total, "sha256": digest.hexdigest()}
    write_new(root / "download-complete.json", wire({
        "bytes": total, "sha256": digest.hexdigest(), "complete": True,
        "cross_host_archive_read_ordinal": 2,
        "original_qualification_replayed": False}), 16384)
    return final, location


def member_category(name):
    if name in EXACT_NAMES:
        return "EXACT_PRIORITY_TEXT"
    if name == "evidence/product-task/cold.cold/qualification.json":
        return "ORIGINAL_NESTED_QUALIFICATION_IF_WITHIN_TEXT_CAP"
    if name.startswith("evidence/product-task/cold.cold/"):
        base = name.rsplit("/", 1)[-1]
        if (base in ("phase-index.json", "phase-receipt.json", "process-owner.json",
                     "process-owner.json.request.json", "process-owner.json.stdout.log",
                     "process-owner.json.stderr.log")
                or (base.startswith("phase-") and base.endswith(".json"))):
            return "COLD_PHASE_OR_OWNER_TEXT"
    if name.startswith("evidence/product-task/owners/"):
        base = name.rsplit("/", 1)[-1]
        if (base in ("manifest.json", "build.json", "process-owner.json")
                or base.endswith((".receipt.json", ".request.json", ".owner.json",
                                  ".stdout.log", ".stderr.log"))):
            return "FOUR_OWNER_BUILD_RECEIPT_TEXT"
    if name.startswith("evidence/product-task/oracles/"):
        if name.endswith((".receipt.json", ".request.json", ".stdout.log", ".stderr.log")):
            return "ORACLE_RECEIPT_TEXT"
    if name.startswith("evidence/product-task/public-f0/owned-compiler-resource-"):
        if name.endswith(".before.json"):
            return "STORAGE_BEFORE_IDENTITY_TEXT"
    return None


def directory_rows(infos, expected_count):
    require(len(infos) == expected_count, "ZIP_ENTRY_COUNT_MISMATCH")
    names = set()
    rows = []
    for info in infos:
        name = info.filename
        require(info.orig_filename == name and 0 < len(name.encode("utf-8")) <= 1024
                and "\0" not in name and "\\" not in name and not name.startswith("/"),
                "ZIP_MEMBER_NAME_OUTSIDE_FIXED_BOUNDARY")
        clean = name[:-1] if info.is_dir() else name
        require(clean and all(piece not in ("", ".", "..") for piece in clean.split("/")),
                "ZIP_MEMBER_NAME_NOT_CANONICAL")
        require(name not in names, "ZIP_DUPLICATE_MEMBER_NAME")
        names.add(name)
        require(info.file_size >= 0 and info.compress_size >= 0,
                "ZIP_MEMBER_SIZE_INVALID")
        rows.append({
            "name": name, "directory": info.is_dir(), "bytes": info.file_size,
            "compressed_bytes": info.compress_size, "crc32": f"{info.CRC:08x}",
            "compression_method": info.compress_type, "flags": info.flag_bits,
            "unix_mode": (info.external_attr >> 16) & 0xffff,
            "header_offset": info.header_offset,
            "selection_category": None if info.is_dir() else member_category(name),
        })
    return rows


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


def inspect_archive(path, deadline, protected_values, state):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and not before.st_mode & 0o022 and before.st_size == ARCHIVE_BYTES,
                "ARCHIVE_FILE_CONDITIONS")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            digest = hashlib.sha256()
            total = 0
            while True:
                check_deadline(deadline)
                block = stream.read(1 << 20)
                if not block:
                    break
                total += len(block)
                digest.update(block)
            require(total == ARCHIVE_BYTES and digest.hexdigest() == ARCHIVE_SHA,
                    "ON_DISK_ARCHIVE_SHA_MISMATCH")
            state["on_disk_archive_verified_before_member_read"] = True
            stream.seek(0)
            with zipfile.ZipFile(stream, "r") as archive:
                infos = archive.infolist()
                rows = directory_rows(infos, ENTRY_COUNT)
                directory_raw = wire({
                    "schema": "hia.audit.ci68-directory-manifest.v1",
                    "representation": "GENERATED_CENTRAL_DIRECTORY_PROJECTION",
                    "archive": {"bytes": ARCHIVE_BYTES, "sha256": ARCHIVE_SHA},
                    "entry_count": len(rows), "entries": rows})
                require(len(directory_raw) <= 2 << 20, "DIRECTORY_MANIFEST_SIZE_BOUND")
                require(not any(secret and secret in directory_raw for secret in protected_values),
                        "DIRECTORY_MANIFEST_CONTAINS_TRANSPORT_SECRET_VALUE")
                state["directory_manifest"] = write_new(
                    path.parent / "directory-manifest.json", directory_raw, 2 << 20)
                by_name = {info.filename: info for info in infos}
                exact_order = {name: number for number, name in enumerate(EXACT_NAMES)}
                selected = sorted((info for info in infos if not info.is_dir()
                                   and member_category(info.filename) is not None),
                                  key=lambda info: (exact_order.get(info.filename, len(EXACT_NAMES)),
                                                    info.filename))
                records, bodies, used = [], {}, 0
                for number, info in enumerate(selected):
                    check_deadline(deadline)
                    item = {"name": info.filename, "declared_bytes": info.file_size,
                            "selection_category": member_category(info.filename),
                            "retained_in_complete_original_zip": True,
                            "read_complete": False, "body_emitted": False}
                    records.append(item)
                    if number >= 512:
                        item["status"] = "NOT_READ_SELECTION_COUNT_BOUND"
                        continue
                    if info.file_size > RAW_UNIQUE_CAP:
                        item["status"] = "NOT_READ_SINGLE_TEXT_SIZE_BOUND"
                        continue
                    mode = (info.external_attr >> 16) & 0xffff
                    if info.flag_bits & 1 or stat.S_ISLNK(mode):
                        item["status"] = "NOT_READ_ENCRYPTED_OR_LINK_MEMBER"
                        continue
                    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                        item["status"] = "NOT_READ_UNSUPPORTED_COMPRESSION"
                        continue
                    try:
                        # Complete read validates this member's CRC. No extract,
                        # testzip, program import, compile or child execution.
                        raw = archive.read(info)
                        require(len(raw) == info.file_size, "MEMBER_FULL_LENGTH_MISMATCH")
                        raw.decode("utf-8", errors="strict")
                    except (zipfile.BadZipFile, RuntimeError, UnicodeError, OSError) as error:
                        item["status"] = "MEMBER_TEXT_READ_FAILED"
                        item["error_type"] = type(error).__name__
                        continue
                    check_deadline(deadline)
                    item["read_complete"] = True
                    item.update(pin(raw))
                    if any(secret and secret in raw for secret in protected_values):
                        item["status"] = "NOT_EMITTED_TRANSPORT_SECRET_VALUE"
                        continue
                    accepted, observed, used = add_body(bodies, raw, used, RAW_UNIQUE_CAP)
                    if not accepted:
                        item["status"] = "NOT_EMITTED_UNIQUE_TEXT_BUDGET"
                        continue
                    item["status"] = "ORIGINAL_MEMBER_COMPLETE"
                    item["body_emitted"] = True
                missing = [name for name in EXACT_NAMES if name not in by_name]
        require(identity(os.fstat(fd)) == identity(before)
                and identity(path.stat(follow_symlinks=False)) == identity(before),
                "ARCHIVE_CHANGED_DURING_READ")
        check_deadline(deadline)
    finally:
        os.close(fd)
    limited = any(not item["body_emitted"] for item in records)
    manifest = {
        "schema": "hia.audit.ci68-archive-log-manifest.v1",
        "status": ("ARCHIVE_VERIFIED_TEXT_SELECTION_LIMITED" if limited
                   else "ARCHIVE_VERIFIED_SELECTED_TEXTS_COMPLETE"),
        "repository": REPOSITORY, "original_run_id": 49398994799,
        "original_artifact_id": 16813495133,
        "archive": {"bytes": ARCHIVE_BYTES, "sha256": ARCHIVE_SHA},
        "cross_host_archive_read_ordinal": 2,
        "earlier_h_reader_status": "UNKNOWN_REUSED_STATUS_UNAVAILABLE",
        "new_reader": "INDEPENDENT_ARCHIVE_BYTES_ONLY",
        "original_qualification_replayed": False, "qualification_result": None,
        "reader_python_version": sys.version,
        "directory_manifest_representation": "GENERATED_CENTRAL_DIRECTORY_PROJECTION",
        "directory_entry_count": len(rows), "directory": rows,
        "files": records, "missing_exact_names": missing,
        "unique_body_count": len(bodies), "unique_raw_bytes": used,
        "unique_raw_cap": RAW_UNIQUE_CAP, "manifest_cap": 2 << 20,
        "block_chars": BLOCK_CHARS, "selection_count_cap": 512,
        "all_other_member_bodies": "NOT_READ; directory entries are retained and the complete original ZIP is saved",
        "member_crc_coverage": "Only completely read selected members; no all-member inflation is claimed",
        "effects": {"extract": False, "product_import": False, "product_execution": False,
                    "native_execution": False, "subprocess": False, "ref_write": False,
                    "job_log_endpoint": False},
    }
    raw_manifest = wire(manifest)
    require(len(raw_manifest) <= 2 << 20, "MANIFEST_SIZE_BOUND")
    require(not any(secret and secret in raw_manifest for secret in protected_values),
            "MANIFEST_CONTAINS_TRANSPORT_SECRET_VALUE")
    state["directory_entries"] = len(rows)
    state["selected_member_records"] = len(records)
    state["unique_raw_bytes"] = used
    state["unique_body_count"] = len(bodies)
    state["text_selection_status"] = manifest["status"]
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



def source_controls():
    import unittest

    class ReaderSourceControls(unittest.TestCase):
        def test_fixed_disabled_plan_has_one_archive_and_second_transport_identity(self):
            self.assertIs(CONTRACT["enabled"], False)
            self.assertEqual(CONTRACT["original_artifact"]["bytes"], ARCHIVE_BYTES)
            self.assertEqual(CONTRACT["original_artifact"]["sha256"], ARCHIVE_SHA)
            self.assertEqual(CONTRACT["transfer"]["cross_host_archive_read_ordinal"], 2)
            self.assertEqual(CONTRACT["transfer"]["artifact_zip_api_requests"], 1)
            self.assertEqual(CONTRACT["transfer"]["location_requests"], 1)
            self.assertFalse(CONTRACT["effects"]["qualification"])

        def test_normal_zip_directory_retains_all_entries_and_exact_text(self):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("source-controls/stdout", b'{"ok":true}\n')
                archive.writestr("evidence/product-task/data.bin", b"\x00\x01")
            with zipfile.ZipFile(io.BytesIO(buffer.getvalue()), "r") as archive:
                rows = directory_rows(archive.infolist(), 2)
                self.assertEqual([row["name"] for row in rows],
                                 ["source-controls/stdout", "evidence/product-task/data.bin"])
                self.assertEqual(rows[0]["selection_category"], "EXACT_PRIORITY_TEXT")
                self.assertIsNone(rows[1]["selection_category"])
                raw = archive.read("source-controls/stdout")
                self.assertEqual(raw, b'{"ok":true}\n')
                self.assertEqual(pin(raw)["bytes"], 12)

        def test_deduplicated_complete_bodies_use_one_byte_budget(self):
            bodies = {}
            first = b"ordinary evidence\n"
            accepted, observed, used = add_body(bodies, first, 0, len(first))
            self.assertTrue(accepted)
            accepted2, same, used2 = add_body(bodies, first, used, len(first))
            self.assertTrue(accepted2)
            self.assertEqual((observed, used), (same, used2))
            self.assertEqual(len(bodies), 1)
            accepted3, other, used3 = add_body(bodies, b"next", used2, len(first))
            self.assertFalse(accepted3)
            self.assertEqual(used3, used2)
            self.assertEqual(other["bytes"], 4)

        def test_api_and_location_requests_have_separate_headers(self):
            api = api_request("source-control-token")
            download_request = location_request("https://example.invalid/archive.zip?example=1")
            self.assertEqual(api.full_url, API_URL)
            self.assertEqual(api.get_header("Authorization"), "Bearer source-control-token")
            self.assertFalse(download_request.has_header("Authorization"))
            self.assertFalse(download_request.has_header("Cookie"))
            self.assertIsNone(NoRedirect().redirect_request(None, None, 302, None, {}, None))

        def test_selected_text_names_exclude_source_and_machine_images(self):
            self.assertEqual(member_category("evidence/product-task/owned-failure.json"),
                             "EXACT_PRIORITY_TEXT")
            self.assertEqual(member_category("evidence/product-task/cold.cold/phase-index.json"),
                             "COLD_PHASE_OR_OWNER_TEXT")
            self.assertIsNone(member_category("evidence/product-task/oracles/full-selfhost.image.bin"))
            self.assertIsNone(member_category("hepta-source/hepta/hia_program.py"))
            self.assertEqual(len(EXACT_NAMES), len(set(EXACT_NAMES)))

        def test_protocol_chunks_reconstruct_complete_bytes_including_empty_body(self):
            for raw in (b"", b"plain record\n", b"r" * 7000):
                encoded = base64.b64encode(raw).decode("ascii")
                blocks = [encoded[index:index + BLOCK_CHARS]
                          for index in range(0, len(encoded), BLOCK_CHARS)]
                self.assertTrue(all(len(block) <= BLOCK_CHARS for block in blocks))
                rebuilt = base64.b64decode("".join(blocks), validate=True)
                self.assertEqual(rebuilt, raw)
                self.assertEqual(pin(rebuilt), pin(raw))

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ReaderSourceControls)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    passed = (expected == 6 and result.testsRun == expected
              and not result.errors and not result.failures and not result.skipped
              and not result.expectedFailures and not result.unexpectedSuccesses
              and result.wasSuccessful())
    print(json.dumps({
        "schema": "hia.audit.ci68-reader-source-controls.v1",
        "tests": result.testsRun, "expected": expected, "success": passed,
        "python_version": sys.version, "network_requests": 0,
        "artifact_reads": 0, "product_execution": False, "Native_execution": False,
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
    deadline = time.monotonic() + 180.0
    method_path = Path(__file__).resolve(strict=True)
    method_raw = read_control(method_path, args.reader_sha256, 128 << 10)
    plan_path = Path(args.plan)
    plan_raw = read_control(plan_path, args.plan_sha256, 64 << 10)
    plan = json.loads(plan_raw)
    expected = dict(CONTRACT)
    expected["enabled"] = True
    require(wire(plan) == wire(expected), "CLOSED_PLAN_NOT_EXPLICITLY_ENABLED")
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
        "schema": "hia.audit.ci68-archive-reader-result.v1", "status": "READ_NOT_COMPLETED",
        "controller_commit": args.controller_commit, "run_id": args.run_id,
        "run_attempt": 1, "ref": BRANCH, "method": pin(method_raw), "plan": pin(plan_raw),
        "original_run_id": 49398994799, "original_artifact_id": 16813495133,
        "cross_host_archive_read_ordinal": 2,
        "earlier_h_reader_status": "UNKNOWN_REUSED_STATUS_UNAVAILABLE",
        "original_qualification_replayed": False, "qualification_result": None,
        "api_request_attempts": 0, "location_request_attempts": 0, "downloaded_bytes": 0,
        "archive_download_verified": False, "body_log_complete": False,
        "python_version": sys.version,
    }
    write_new(root / "start.json", wire(state), 65536)
    token = os.environ.pop("ARCHIVE_API_TOKEN", None)
    location = None
    try:
        require(isinstance(token, str) and 20 <= len(token) <= 8192
                and "\r" not in token and "\n" not in token, "API_TOKEN_NOT_AVAILABLE")
        archive_path, location = download(root, token, deadline, state)
        manifest, manifest_raw, bodies = inspect_archive(
            archive_path, deadline, (token.encode("utf-8"), location.encode("utf-8")), state)
        write_new(root / "selected-text-manifest.json", manifest_raw, 2 << 20)
        body_folder = root / "text-bodies"
        body_folder.mkdir(mode=0o700)
        for digest, raw in sorted(bodies.items()):
            check_deadline(deadline)
            write_new(body_folder / (digest + ".utf8"), raw, RAW_UNIQUE_CAP)
        read_control(method_path, args.reader_sha256, 128 << 10)
        read_control(plan_path, args.plan_sha256, 64 << 10)
        state["status"] = manifest["status"]
        state["selected_text_manifest"] = pin(manifest_raw)
        write_new(root / "read-result.json", wire(state), 65536)
        manifest_pin = emit_blocks("MANIFEST", manifest_raw, deadline)
        for digest in sorted(bodies):
            emit_blocks("BODY", bodies[digest], deadline, digest)
        sys.stdout.flush()
        check_deadline(deadline)
        print(f"{PREFIX} END {manifest_pin['sha256']} {len(bodies)} "
              f"{sum(len(raw) for raw in bodies.values())} {manifest['status']}", flush=True)
        check_deadline(deadline)
        state["body_log_complete"] = True
        state["seconds"] = 180.0 - max(0.0, deadline - time.monotonic())
        write_new(root / "result.json", wire(state), 65536)
        check_deadline(deadline)
        return 0 if manifest["status"] == "ARCHIVE_VERIFIED_SELECTED_TEXTS_COMPLETE" else 2
    except Exception as error:
        # Never stringify an HTTP exception/request: it can contain a signed URL.
        state["status"] = "HOLD_ARCHIVE_READ_INCOMPLETE"
        state["failure"] = {
            "type": type(error).__name__,
            "code": error.code if isinstance(error, ReadFailure) else "READER_OPERATION_FAILED",
        }
        state["seconds"] = 180.0 - max(0.0, deadline - time.monotonic())
        write_new(root / "failure.json", wire(state), 65536)
        print(f"{PREFIX} HOLD_ARCHIVE_READ_INCOMPLETE {state['failure']['code']}",
              file=sys.stderr, flush=True)
        return 1
    finally:
        token = None
        location = None


if __name__ == "__main__":
    try:
        exit_code = main()
    except Exception as error:
        # Preparation failures also avoid traceback/URL/credential formatting.
        print(f"{PREFIX} READER_PREPARATION_FAILED {type(error).__name__}",
              file=sys.stderr, flush=True)
        exit_code = 1
    raise SystemExit(exit_code)
