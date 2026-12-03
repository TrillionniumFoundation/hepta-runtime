"""Read the fixed COMPLETE failure archive without rerunning its failed gate.

Copyright (c) 2026 Muvon Un Limited.
The original artifact reader and its successful-profile predicate stay unchanged.
This profile admits one complete failure-evidence package, reads every Unix
member without extraction, and exports actual filesystem-control reports.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import tarfile
import time
import types
import zipfile

REPOSITORY = "TrillionniumFoundation/hepta-runtime"
REPOSITORY_ID = 1400900949
ORIGINAL_RUN = 47030073133
ORIGINAL_JOB = 144010113543
ORIGINAL_HEAD = "48324186091367f444ad9a88691bbe179b6ddee3"
ORIGINAL_TREE = "c8e13b321eba6c4c167e801a10381aeeb74fa83c"
ORIGINAL_WORKFLOW = ".github/workflows/hia-current-native-integration.yml"
ARTIFACT_ID = 15687181188
ARTIFACT_SIZE = 1193222764
ARTIFACT_SHA256 = "8d4247862957e7709dcc13e139532f21b2ec569dd1b106e408a68a08f652c831"
ARTIFACT_NAME = ("hia-original-diagnostics-" + ORIGINAL_HEAD
                 + "-47030073133-1-bytes-attempt-1")
ORIGINAL_READER = {
    "bytes": 28599,
    "sha256": "92507df915f6da06e689c2f2a9e35ab887fb58ef3f756a49ad047853d15c25ce",
    "git_blob": "d670afc6342f91af1d4a0fe4b7c55e8ee232c257",
}
ORIGINAL_TESTS = {
    "bytes": 19153,
    "sha256": "63a2ecc1d690bc5b8d655b21394dbedfef93498fb9964fdb78a396f395582b44",
    "git_blob": "2222073e26d550a8b95caed9918f1d3b45f75223",
}
PROFILE = "complete-r483-filesystem-failure-tar-readback.v1"
EXPECTED_REFUSAL = "original retention report is incomplete"
FAILED_CHECK = "test_filesystem_public_original_evidence.py"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
OBSERVER_SECONDS = 1200
DOWNLOAD_SECONDS = 900
TAR_METADATA_LIMIT = 1 << 20
TAR_MEMBER_LIMIT = 1000000
TAR_LOGICAL_LIMIT = 16 << 30
SELECTED_NAMES = frozenset({
    "REFUSAL.json", "REFUSALS.json", "PROCESS.json", "RESULT.json",
    "BASELINE.json", "NATIVE-BASELINE.json",
})
ZSTD = Path("/usr/bin/zstd")


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def remaining(deadline):
    seconds = deadline - time.monotonic()
    require(seconds > 0, "read-only observer deadline exhausted")
    return seconds


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def exact_source(path, expected):
    require(path.parent.resolve(strict=True) == path.parent,
            "source directory must be canonical")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "ordinary single-link original source required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        require(identity(os.fstat(stream.fileno())) == identity(before),
                "original source changed before reading")
        raw = stream.read(expected["bytes"] + 1)
        require(identity(os.fstat(stream.fileno())) == identity(before),
                "original source changed during reading")
    require(identity(path.lstat()) == identity(before), "original source changed after reading")
    require(len(raw) == expected["bytes"]
            and hashlib.sha256(raw).hexdigest() == expected["sha256"]
            and hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            == expected["git_blob"], "original source full bytes differ")
    return raw


def load_original():
    path = Path(__file__).absolute().with_name("read_hia_native_artifact.py")
    raw = exact_source(path, ORIGINAL_READER)
    reader = types.ModuleType("fixed_original_reader")
    reader.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True, optimize=0), reader.__dict__)
    require(reader.ijson.__version__ == reader.PARSER_VERSION == "3.6.0"
            and reader.PARSER_BACKEND == "python", "original exact streaming parser required")
    require(reader.REPORT_LIMIT == 64 << 20 and reader.BUNDLE_LIMIT == 128 << 20
            and reader.ZIP_LOGICAL_LIMIT == TAR_LOGICAL_LIMIT,
            "original byte limits differ")
    # Only the private module's download input identity is selected here.
    # read_archive, its successful predicate, and the original file are intact.
    reader.ARTIFACT_ID = ARTIFACT_ID
    reader.ARTIFACT_SIZE = ARTIFACT_SIZE
    reader.ARTIFACT_SHA256 = ARTIFACT_SHA256
    return reader


def durable_new(path, value):
    raw = (json.dumps(value, ensure_ascii=True, sort_keys=True,
                      indent=2, allow_nan=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def verify_api(artifact, run, job):
    require(type(artifact) is dict and type(artifact.get("id")) is int
            and artifact["id"] == ARTIFACT_ID and artifact.get("name") == ARTIFACT_NAME
            and type(artifact.get("size_in_bytes")) is int
            and artifact["size_in_bytes"] == ARTIFACT_SIZE
            and artifact.get("digest") == "sha256:" + ARTIFACT_SHA256
            and artifact.get("expired") is False, "original artifact API identity differs")
    binding = artifact.get("workflow_run", {})
    require(binding.get("id") == ORIGINAL_RUN and binding.get("head_sha") == ORIGINAL_HEAD
            and binding.get("repository_id") == binding.get("head_repository_id") == REPOSITORY_ID,
            "original artifact producer differs")
    require(type(run) is dict and run.get("id") == ORIGINAL_RUN
            and run.get("head_sha") == ORIGINAL_HEAD
            and run.get("head_commit", {}).get("tree_id") == ORIGINAL_TREE
            and run.get("repository", {}).get("id") == run.get("head_repository", {}).get("id")
            == REPOSITORY_ID and type(run.get("run_attempt")) is int and run["run_attempt"] == 1
            and run.get("status") == "completed" and run.get("conclusion") == "failure"
            and run.get("path") == ORIGINAL_WORKFLOW, "original failed run API identity differs")
    require(type(job) is dict and job.get("id") == ORIGINAL_JOB
            and job.get("run_id") == ORIGINAL_RUN and job.get("head_sha") == ORIGINAL_HEAD
            and type(job.get("run_attempt")) is int and job["run_attempt"] == 1
            and job.get("status") == "completed" and job.get("conclusion") == "failure",
            "original failed bytes job API identity differs")


def held_json(reader, path):
    pin = reader.pin_file(path)
    require(pin["bytes"] <= reader.REPORT_LIMIT, "binding JSON exceeds original parsing bound")
    with reader.pinned_file(path, pin, "binding JSON") as stream:
        value = reader.strict_json(stream.read(reader.REPORT_LIMIT + 1))
    require(type(value) is dict, "binding JSON must be an object")
    return value, pin


def pin_of(row):
    require(type(row) is dict and type(row.get("bytes")) is int and row["bytes"] >= 0
            and type(row.get("sha256")) is str and len(row["sha256"]) == 64
            and all(c in "0123456789abcdef" for c in row["sha256"]), "complete byte pin required")
    return {"bytes": row["bytes"], "sha256": row["sha256"]}


def validate_failure_check(check):
    require(type(check) is dict and check.get("name") == FAILED_CHECK
            and check.get("timed_out") is True
            and type(check.get("exit_code")) is int and check["exit_code"] == -9
            and type(check.get("timeout_seconds")) is int and check["timeout_seconds"] == 180
            and check.get("start_error") is None, "fixed original 180-second failure differs")
    for stream in ("stdout", "stderr"):
        require(type(check.get(stream + "_bytes")) is int and check[stream + "_bytes"] == 0
                and check.get(stream + "_sha256") == EMPTY_SHA256,
                "fixed original failed streams differ")


def result_failure(reader, path, encoded):
    # First validate every event, every duplicate key, and exact original JSON
    # using the unchanged Python backend. A later selective pass is not a
    # replacement for that complete validation.
    with reader.pinned_file(path, encoded, "result gzip") as admitted, \
            gzip.GzipFile(fileobj=admitted, mode="rb") as stream:
        summary = reader.result_summary(stream)
    keys = frozenset({"name", "timed_out", "exit_code", "timeout_seconds", "start_error",
                      "stdout_bytes", "stderr_bytes", "stdout_sha256", "stderr_sha256"})
    failures, item, checks = [], None, 0
    checks_open, checks_closed = False, False
    with reader.pinned_file(path, encoded, "result gzip") as admitted, \
            gzip.GzipFile(fileobj=admitted, mode="rb") as stream:
        for prefix, event, value in reader.ijson_python.parse(
                stream, use_float=False, multiple_values=False, allow_comments=False):
            if prefix == "checks" and event == "start_array":
                require(not checks_open and not checks_closed, "original checks array repeats")
                checks_open = True
            elif prefix == "checks" and event == "end_array":
                require(checks_open and item is None, "original checks array is incomplete")
                checks_open, checks_closed = False, True
            elif prefix == "checks" and event != "map_key":
                raise ValueError("original checks must be an array")
            elif prefix == "checks.item" and event == "start_map":
                require(checks_open and item is None, "overlapping original checks")
                item = {}
            elif prefix == "checks.item" and event == "end_map":
                require(item is not None, "original check context missing")
                checks += 1
                failed = (bool(item.get("start_error"))
                          or item.get("timed_out") is True
                          or (type(item.get("exit_code")) is int and item["exit_code"] != 0))
                if failed:
                    failures.append(item)
                    require(len(failures) <= 1, "original result has another failed check")
                item = None
            elif prefix == "checks.item" and event != "map_key":
                raise ValueError("every original check must be an object")
            elif item is not None and prefix.startswith("checks.item."):
                key = prefix.removeprefix("checks.item.")
                if key in keys and event not in ("map_key", "end_map", "end_array"):
                    require(event not in ("start_map", "start_array"),
                            "original check scalar has a container value")
                    require(not isinstance(value, str) or len(value) <= 8192,
                            "original check scalar exceeds observer bound")
                    item[key] = value
    require(checks_closed and not checks_open and item is None and checks > 0 and len(failures) == 1,
            "one complete original failed check is required")
    validate_failure_check(failures[0])
    return {"summary": summary, "checks": checks, "failed_check": failures[0],
            "complete_json_validated_before_selection": True,
            "numeric_backend": "exact Python integer / Decimal"}


def validate_complete_failure(manifest, diagnostics, members):
    require(type(manifest) is dict
            and manifest.get("schema") == "hepta.runtime.native-failure-evidence.v1"
            and manifest.get("status") == "COMPLETE"
            and manifest.get("diagnostics_complete") is True
            and manifest.get("diagnostic_scan_error") is None
            and manifest.get("source_snapshot_guaranteed") is False
            and manifest.get("source_links_dereferenced") is False
            and manifest.get("fixture_permissions_changed") is False
            and manifest.get("original_failure_reclassified_as_pass") is False,
            "fixed complete failure-evidence classification differs")
    archive = manifest.get("archive")
    require(type(archive) is dict and archive.get("complete") is True
            and archive.get("timed_out") is False and archive.get("error") is None
            and archive.get("interrupted_signal") is None
            and archive.get("source_links_dereferenced") is False
            and archive.get("fixture_permissions_changed") is False
            and archive.get("retained_archive_matches_decoded_stream") is True
            and "archive_read_error" not in archive,
            "complete original Unix archive receipt differs")
    for key in ("exit_code", "compressor_exit_code", "stream_copy_exit_code"):
        require(type(archive.get(key)) is int and archive[key] == 0,
                "original archive producer did not exit zero")
    readback = archive.get("readback")
    require(type(readback) is dict and readback.get("complete") is True
            and readback.get("timed_out") is False and readback.get("error") is None
            and type(readback.get("exit_code")) is int and readback["exit_code"] == 0
            and type(readback.get("reader_exit_code")) is int and readback["reader_exit_code"] == 0,
            "original complete archive decoder receipt differs")
    for key in ("stderr", "compressor_stderr", "stream_copy_stderr"):
        require(pin_of(archive.get(key)) == {"bytes": 0, "sha256": EMPTY_SHA256},
                "original archive producer emitted diagnostics")
    for key in ("stderr", "reader_stderr"):
        require(pin_of(readback.get(key)) == {"bytes": 0, "sha256": EMPTY_SHA256},
                "original archive decoder emitted diagnostics")
    for key in ("tool", "compressor_tool", "stream_copy_tool"):
        require(type(archive.get(key)) is dict and archive.get(key) == archive.get(key + "_after"),
                "original archive tool identity changed")
    require(diagnostics == {"files": manifest.get("diagnostics"), "scan_error": None}
            and type(manifest.get("diagnostics")) is dict,
            "original diagnostic manifests disagree")
    complete = {name: row for name, row in members.items() if row.get("directory") is False}
    for name, row in manifest["diagnostics"].items():
        member = "diagnostics/" + name
        require(type(row) is dict and row.get("complete") is True
                and row.get("error") is None and row.get("destination") == member
                and member in complete and row.get("copy") == pin_of(complete[member]),
                "original diagnostic full bytes are not bound")
    require({name for name in complete if name.startswith("diagnostics/")}
            == {"diagnostics/" + name for name in manifest["diagnostics"]},
            "unbound original diagnostic member")
    payload = complete.get("failure-evidence.tar.zst")
    require(payload is not None and pin_of(archive.get("archive")) == pin_of(payload)
            and archive["archive"].get("path") == "failure-evidence.tar.zst",
            "complete payload pin differs from all-member ZIP readback")
    copied = archive.get("stream_copy", {})
    record = copied.get("record", {})
    require(record.get("schema") == "hepta.runtime.archive-stream-copy.v1"
            and record.get("complete") is True and record.get("error") is None
            and record.get("archive") == "failure-evidence.tar.zst"
            and pin_of(record) == pin_of(payload)
            and type(record.get("pid")) is int and record["pid"] == archive.get("stream_copy_pid"),
            "original archive stream-copy identity differs")
    for key in ("tar_members", "symlink_members", "fifo_members", "hardlink_members",
                "regular_members", "regular_logical_bytes"):
        require(type(archive.get(key)) is int and archive[key] >= 0
                and archive[key] == readback.get(key),
                "original complete Unix member count is not an exact integer")
    return archive


def original_reports(reader, archive_path, output, expected):
    try:
        reader.read_archive(archive_path, output, expected)
    except ValueError as error:
        require(str(error) == EXPECTED_REFUSAL,
                "original reader refused before the precise profile mismatch")
    else:
        raise ValueError("independent failure profile cannot accept the historical success profile")
    inventory, inventory_pin = held_json(reader, output / "all-member-readback.json")
    require(inventory.get("schema") == "hepta.runtime.all-member-readback.v2"
            and inventory.get("zip") == expected
            and inventory.get("all_zip_members_read") is True
            and inventory.get("all_zip_member_crc_verified") is True
            and inventory.get("all_zip_member_sha256_recorded") is True
            and inventory.get("export_failures") == []
            and inventory.get("encoded_report_limit") == reader.REPORT_LIMIT
            and inventory.get("encoded_bundle_limit") == reader.BUNDLE_LIMIT,
            "original all-member ZIP reader did not complete")
    rows = inventory.get("entries")
    require(type(rows) is list and 0 < len(rows) <= 100000, "complete ZIP inventory missing")
    members = {row["member"]: row for row in rows}
    require(len(members) == len(rows), "duplicate original ZIP inventory name")
    selected = {name: row for name, row in members.items()
                if name in reader.EXPORTED_REPORTS and row.get("directory") is False}
    require(reader.REQUIRED_REPORTS <= set(selected), "required original reports missing")
    for name, row in selected.items():
        transport = row.get("transport", {})
        require(row.get("retained_complete") is True and transport.get("complete") is True
                and transport.get("encoding") == "gzip"
                and transport.get("path") == "files/" + name + ".gz",
                "original lossless report selection differs")
        require(reader.gzip_roundtrip(output / transport["path"], pin_of(row),
                                      transport["retained"])
                == transport["retained"] == transport["whole_encoded_output"],
                "original complete gzip report changed")
    def report(name):
        row = selected[name]
        return reader.small_gzip_json(output / row["transport"]["path"],
                                      row["transport"]["retained"])
    manifest, diagnostics = report("manifest.json"), report("diagnostics.json")
    original_archive = validate_complete_failure(manifest, diagnostics, members)
    result_row = selected["diagnostics/result.json"]
    failed = result_failure(reader, output / result_row["transport"]["path"],
                            result_row["transport"]["retained"])
    # Both independent copies of the failure must bind the same complete empty streams.
    expected_summaries = manifest.get("failed_checks")
    require(type(expected_summaries) is list and len(expected_summaries) == 1,
            "original failure summary cardinality differs")
    summary = expected_summaries[0]
    require(summary.get("source_report") == "result.json" and summary.get("check") == FAILED_CHECK
            and summary.get("timed_out") is True and type(summary.get("exit_code")) is int
            and summary["exit_code"] == -9 and summary.get("start_error") is None,
            "original copied failure summary differs")
    for stream in ("stdout", "stderr"):
        member = "diagnostics/" + FAILED_CHECK + "." + stream
        row = members.get(member)
        claimed = summary.get("streams", {}).get(stream, {})
        require(row is not None and pin_of(row) == {"bytes": 0, "sha256": EMPTY_SHA256}
                and claimed.get("complete") is True and claimed.get("retained_path") == member
                and claimed.get("recorded_hash_matches") is True
                and claimed.get("recorded_size_matches") is True
                and pin_of(claimed) == pin_of(row), "original failed stream binding differs")
    if "tar.process.json" in selected:
        require(report("tar.process.json") == original_archive,
                "manifest archive and full original process receipt differ")
    if "archive-stream-copy.json" in selected:
        require(report("archive-stream-copy.json") == original_archive["stream_copy"]["record"],
                "manifest stream-copy and full original receipt differ")
    source = report("diagnostics/historical-public-source.json")
    require(type(source) is dict, "original historical source binding missing")
    require(reader.pin_file(output / "all-member-readback.json") == inventory_pin,
            "original ZIP inventory changed")
    return {
        "profile": PROFILE, "zip": expected, "zip_members": len(rows),
        "zip_logical_bytes": inventory["logical_bytes"],
        "all_zip_member_crc_sha256_readback": True,
        "all_report_bytes_losslessly_roundtripped": True,
        "original_reader_refusal": EXPECTED_REFUSAL,
        "original_archive_status": "COMPLETE", "original_archive_complete": True,
        "original_failure": failed,
        "payload": pin_of(members[reader.PAYLOAD]),
        "archive_counts": {key: original_archive[key] for key in (
            "tar_members", "symlink_members", "fifo_members", "hardlink_members",
            "regular_members", "regular_logical_bytes")},
        "retained_encoded_bytes": inventory["retained_encoded_bytes"],
        "exported_report_paths": sorted(selected), "all_member_inventory": inventory_pin,
        "source_binding": pin_of(selected["diagnostics/historical-public-source.json"]),
    }


def copy_complete_payload(reader, archive_path, expected_zip, destination, expected_payload, deadline):
    digest, size = hashlib.sha256(), 0
    with reader.pinned_file(archive_path, expected_zip, "original ZIP") as admitted, \
            zipfile.ZipFile(admitted) as archive:
        matches = [x for x in archive.infolist() if reader.safe_member(x) == reader.PAYLOAD]
        require(len(matches) == 1 and not matches[0].is_dir()
                and matches[0].file_size == expected_payload["bytes"],
                "one pinned complete compressed payload required")
        with archive.open(matches[0]) as source, destination.open("xb") as target:
            for chunk in iter(lambda: source.read(reader.CHUNK), b""):
                remaining(deadline)
                size += len(chunk)
                require(size <= expected_payload["bytes"], "compressed payload exceeds fixed length")
                digest.update(chunk)
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
    actual = {"bytes": size, "sha256": digest.hexdigest()}
    require(actual == expected_payload, "complete Unix payload differs from admitted ZIP bytes")
    destination.chmod(0o400)
    remaining(deadline)
    return actual


class PipeInput:
    """Read one owned stdout without a blocking read past the same deadline."""
    def __init__(self, stream, deadline):
        self.fd = stream.fileno()
        self.deadline = deadline
        os.set_blocking(self.fd, False)

    def read(self, size):
        while True:
            ready, _, _ = select.select([self.fd], [], [], remaining(self.deadline))
            require(bool(ready), "owned decoder output deadline exhausted")
            try:
                return os.read(self.fd, size)
            except BlockingIOError:
                continue


class CountedInput:
    def __init__(self, source, deadline, maximum=TAR_LOGICAL_LIMIT):
        self.source, self.deadline, self.maximum = source, deadline, maximum
        self.size, self.sha256, self.eof = 0, hashlib.sha256(), False

    def read(self, size):
        remaining(self.deadline)
        chunk = self.source.read(size)
        require(isinstance(chunk, bytes) and len(chunk) <= size, "invalid decoder read extent")
        self.size += len(chunk)
        require(self.size <= self.maximum, "decoded Unix archive exceeds 16-GiB bound")
        self.sha256.update(chunk)
        self.eof = not chunk
        return chunk

    def exact(self, size):
        chunks, total = [], 0
        while total < size:
            chunk = self.read(size - total)
            require(bool(chunk), "truncated Unix archive member or header")
            total += len(chunk)
            chunks.append(chunk)
        return b"".join(chunks)

    def block(self):
        first = self.read(512)
        return first + self.exact(512 - len(first)) if first else b""


class JsonInventory:
    def __init__(self, reader, path, retained, report_limit, bundle_limit):
        self.reader, self.path = reader, path
        self.writer = reader.EncodedReport(path, retained, report_limit, bundle_limit)
        self.encoder = gzip.GzipFile(filename="", mode="wb", fileobj=self.writer,
                                     compresslevel=6, mtime=0)
        self.sha256, self.size, self.rows, self.closed = hashlib.sha256(), 0, 0, False

    def add(self, row):
        raw = (json.dumps(row, ensure_ascii=True, sort_keys=True,
                          separators=(",", ":"), allow_nan=False) + "\n").encode()
        self.sha256.update(raw)
        self.size += len(raw)
        self.rows += 1
        self.encoder.write(raw)

    def close(self):
        if not self.closed:
            try:
                self.encoder.close()
            finally:
                self.writer.close()
                self.closed = True

    def receipt(self):
        self.close()
        retained = self.reader.pin_file(self.path)
        whole = {"bytes": self.writer.bytes, "sha256": self.writer.sha256.hexdigest()}
        raw = {"bytes": self.size, "sha256": self.sha256.hexdigest()}
        if self.writer.failure is None:
            require(retained == whole, "complete inventory transport changed")
            self.reader.gzip_roundtrip(self.path, raw, retained)
        return {"path": self.path.name, "rows": self.rows, "raw": raw,
                "encoding": "gzip-json-lines", "retained": retained,
                "whole_encoded_output": whole, "complete": self.writer.failure is None,
                "failure": self.writer.failure}


def pax_fields(raw):
    position, values = 0, {}
    while position < len(raw):
        space = raw.find(b" ", position)
        require(space > position, "malformed PAX record length")
        digits = raw[position:space]
        require(digits.isdigit() and not digits.startswith(b"0"), "invalid PAX length")
        length = int(digits)
        end = position + length
        require(space + 1 < end <= len(raw) and raw[end - 1:end] == b"\n",
                "incomplete PAX record")
        key, sep, value = raw[space + 1:end - 1].partition(b"=")
        require(sep == b"=" and key and b"\0" not in key and b"\0" not in value,
                "malformed PAX field")
        key = key.decode("ascii", "strict")
        require(key not in values, "duplicate PAX field")
        require(not key.startswith("GNU.sparse.") and key != "SCHILY.realsize",
                "sparse tar layout is outside this complete literal-member reader")
        values[key] = value.decode("utf-8", "surrogateescape")
        position = end
    return values


def canonical_tar_name(name, directory):
    require(type(name) is str and "\0" not in name and not name.startswith("/"),
            "absolute or NUL Unix member path")
    if name.startswith("./"):
        name = name[2:]
    if directory:
        name = name.rstrip("/")
    if name in ("", "."):
        require(directory, "Unix archive root must be a directory")
        return "."
    require(all(part not in ("", ".", "..") for part in name.split("/")),
            "noncanonical Unix archive member")
    return name


def selected_report(name):
    return (name == "filesystem-public/original-controls-plan.json"
            or (name.startswith("filesystem-public/original-controls/")
                and name.rsplit("/", 1)[-1] in SELECTED_NAMES))


def scan_tar(reader, source, output, retained, deadline, *,
             report_limit=None, bundle_limit=None, logical_limit=TAR_LOGICAL_LIMIT):
    """Read every physical header and payload; never call extract/extractfile."""
    report_limit = reader.REPORT_LIMIT if report_limit is None else report_limit
    bundle_limit = reader.BUNDLE_LIMIT if bundle_limit is None else bundle_limit
    require(0 < report_limit <= reader.REPORT_LIMIT and 0 < bundle_limit <= reader.BUNDLE_LIMIT,
            "Unix report limits cannot exceed original limits")
    counted = CountedInput(source, deadline, logical_limit)
    member_log = JsonInventory(reader, output / "tar-members.jsonl.gz",
                               retained, report_limit, bundle_limit)
    header_log = JsonInventory(reader, output / "tar-physical-headers.jsonl.gz",
                               retained, report_limit, bundle_limit)
    selected_dir = output / "tar-selected"
    selected_dir.mkdir(mode=0o700, exist_ok=False)
    counts = {"tar_members": 0, "symlink_members": 0, "fifo_members": 0,
              "hardlink_members": 0, "regular_members": 0, "regular_logical_bytes": 0}
    names, selected, nonregular_selected, failures = set(), [], [], []
    global_pax, local_pax, long_name, long_link = {}, {}, None, None
    completed = False
    try:
        while True:
            offset = counted.size
            block = counted.block()
            require(bool(block), "Unix archive lacks complete end markers")
            if block == bytes(512):
                require(counted.exact(512) == bytes(512), "Unix archive end marker is incomplete")
                require(not local_pax and long_name is None and long_link is None,
                        "Unix archive ends with unused extended metadata")
                for chunk in iter(lambda: counted.read(reader.CHUNK), b""):
                    require(not chunk.strip(b"\0"), "nonzero bytes follow Unix archive end markers")
                require(counted.size % 512 == 0, "Unix archive has a partial final padding block")
                completed = True
                break
            try:
                info = tarfile.TarInfo.frombuf(block, "utf-8", "surrogateescape")
            except (tarfile.HeaderError, ValueError, UnicodeError) as error:
                raise ValueError("invalid complete Unix archive header") from error
            require(type(info.size) is int and 0 <= info.size <= logical_limit,
                    "invalid Unix archive member length")
            require(header_log.rows < TAR_MEMBER_LIMIT, "Unix archive header count exceeds bound")
            kind = info.type
            extension = kind in (tarfile.XHDTYPE, tarfile.XGLTYPE,
                                 tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)
            header = {"index": header_log.rows, "offset": offset,
                      "header_sha256": hashlib.sha256(block).hexdigest(),
                      "header_type_hex": kind.hex(), "name": info.name,
                      "mode": info.mode, "linkname": info.linkname,
                      "declared_size": info.size, "extension": extension}
            if extension:
                require(info.size <= TAR_METADATA_LIMIT, "Unix extended metadata exceeds bound")
                data = counted.exact(info.size)
                padding = counted.exact((-info.size) % 512)
                require(not padding.strip(b"\0"), "nonzero extended metadata padding")
                header["data"] = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                header_log.add(header)
                if kind in (tarfile.XHDTYPE, tarfile.XGLTYPE):
                    values = pax_fields(data)
                    if kind == tarfile.XGLTYPE:
                        for key, value in values.items():
                            if value == "":
                                global_pax.pop(key, None)
                            else:
                                global_pax[key] = value
                    else:
                        require(not set(values).intersection(local_pax),
                                "duplicate local PAX field across headers")
                        local_pax.update(values)
                    require(sum(len(key.encode('ascii')) + len(value.encode('utf-8', 'surrogateescape'))
                                for key, value in {**global_pax, **local_pax}.items()) <= TAR_METADATA_LIMIT,
                            "active Unix metadata exceeds bounded parsing state")
                else:
                    require(data.endswith(b"\0") and b"\0" not in data[:-1],
                            "invalid GNU long name")
                    value = data[:-1].decode("utf-8", "surrogateescape")
                    if kind == tarfile.GNUTYPE_LONGNAME:
                        require(long_name is None, "duplicate GNU long name")
                        long_name = value
                    else:
                        require(long_link is None, "duplicate GNU long link")
                        long_link = value
                continue

            require(kind in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE,
                             tarfile.LNKTYPE, tarfile.SYMTYPE, tarfile.CHRTYPE,
                             tarfile.BLKTYPE, tarfile.DIRTYPE, tarfile.FIFOTYPE),
                    "unsupported Unix archive type cannot be called fully decoded")
            attrs = {**global_pax, **local_pax}
            name = attrs.get("path", long_name if long_name is not None else info.name)
            linkname = attrs.get("linkpath", long_link if long_link is not None else info.linkname)
            require("\0" not in linkname, "NUL Unix archive link target")
            size = info.size
            if "size" in attrs:
                require(attrs["size"].isdigit(), "noninteger PAX payload length")
                size = int(attrs["size"])
                require(0 <= size <= logical_limit, "PAX payload exceeds logical bound")
            directory = kind == tarfile.DIRTYPE
            name = canonical_tar_name(name, directory)
            require(name not in names, "duplicate canonical Unix archive member")
            names.add(name)
            regular = kind in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE)
            require(regular or size == 0, "special Unix member cannot hide a data payload")
            counts["tar_members"] += 1
            require(counts["tar_members"] <= TAR_MEMBER_LIMIT, "Unix member count exceeds bound")
            counts["symlink_members"] += kind == tarfile.SYMTYPE
            counts["fifo_members"] += kind == tarfile.FIFOTYPE
            counts["hardlink_members"] += kind == tarfile.LNKTYPE
            counts["regular_members"] += regular
            counts["regular_logical_bytes"] += size if regular else 0
            require(counts["regular_logical_bytes"] <= logical_limit,
                    "Unix regular logical bytes exceed bound")
            keep = regular and selected_report(name)
            if selected_report(name) and not regular:
                nonregular_selected.append({"member": name, "type_hex": kind.hex(),
                                            "linkname": linkname, "followed": False})
            writer = encoder = destination = None
            digest, read_size = hashlib.sha256(), 0
            if keep:
                require(len(selected) < 10000, "selected-report count exceeds observer bound")
                destination = selected_dir / (format(len(selected), "05d") + ".json.gz")
                writer = reader.EncodedReport(destination, retained, report_limit, bundle_limit)
                encoder = gzip.GzipFile(filename="", mode="wb", fileobj=writer,
                                        compresslevel=6, mtime=0)
            try:
                while read_size < size:
                    data = counted.exact(min(reader.CHUNK, size - read_size))
                    read_size += len(data)
                    digest.update(data)
                    if encoder is not None:
                        encoder.write(data)
            finally:
                if writer is not None:
                    try:
                        encoder.close()
                    finally:
                        writer.close()
            padding = counted.exact((-size) % 512)
            require(not padding.strip(b"\0"), "nonzero Unix member padding")
            row = {"index": counts["tar_members"] - 1, "member": name,
                   "type_hex": kind.hex(), "mode": info.mode, "linkname": linkname,
                   "uid": info.uid, "gid": info.gid, "size": size,
                   "header_offset": offset, "header_sha256": header["header_sha256"],
                   "pax": attrs, "regular": regular, "directory": directory,
                   "link_followed": False, "extracted": False}
            if regular:
                row["sha256"] = digest.hexdigest()
                row["full_content_read"] = read_size == size
            header["actual_data"] = {"bytes": read_size, "sha256": digest.hexdigest()}
            header_log.add(header)
            member_log.add(row)
            if keep:
                item = {"member": name, "raw": {"bytes": size, "sha256": digest.hexdigest()},
                        "path": destination.relative_to(output).as_posix(),
                        "encoding": "gzip", "retained": reader.pin_file(destination),
                        "whole_encoded_output": {"bytes": writer.bytes,
                                                 "sha256": writer.sha256.hexdigest()},
                        "complete": writer.failure is None, "failure": writer.failure}
                selected.append(item)
                if writer.failure is not None:
                    failures.append({"member": name, "reason": writer.failure})
                else:
                    require(item["retained"] == item["whole_encoded_output"],
                            "selected complete Unix report changed")
                    reader.gzip_roundtrip(destination, item["raw"], item["retained"])
            local_pax, long_name, long_link = {}, None, None
    finally:
        member_log.close()
        header_log.close()
    inventory, physical = member_log.receipt(), header_log.receipt()
    result = {
        "all_tar_members_read": completed and counted.eof,
        "all_regular_member_sha256_recorded": completed and counted.eof,
        "all_physical_headers_and_payloads_read": completed and counted.eof,
        "decoded_tar": {"bytes": counted.size, "sha256": counted.sha256.hexdigest()},
        "counts": counts, "member_inventory": inventory,
        "physical_header_inventory": physical, "selected_reports": selected,
        "selected_nonregular_members": nonregular_selected,
        "retained_encoded_bytes": retained[0], "export_failures": failures,
        "links_followed": False, "filesystem_members_extracted": False,
    }
    durable_new(output / "tar-readback.json", result)
    require(completed and counted.eof, "complete Unix archive EOF missing")
    require(inventory["complete"] and physical["complete"] and not failures,
            "complete Unix report export exceeds original encoded bounds")
    return result


def reap_owned_decoder(process, receipt, cleanup):
    """All cleanup visits share the first absolute three-second deadline."""
    if process is None:
        return
    if cleanup["deadline"] is None:
        cleanup["deadline"] = time.monotonic() + 3
    try:
        if process.poll() is None and not receipt["owned_child_killed"]:
            try:
                process.kill()
                receipt["owned_child_killed"] = True
            except ProcessLookupError:
                pass
        try:
            process.wait(timeout=max(0, cleanup["deadline"] - time.monotonic()))
        except subprocess.TimeoutExpired:
            pass
    finally:
        # This also covers exceptions after Popen returns but before the
        # scanner's inner try is entered. No group or unrelated PID is signalled.
        if process.stdout is not None:
            process.stdout.close()
        receipt["exit_code"] = process.returncode
        receipt["owned_child_reaped"] = process.returncode is not None
        receipt["cleanup_absolute_deadline"] = cleanup["deadline"]


def decode_payload(reader, payload, expected, output, retained, expected_counts, deadline):
    started, process = time.monotonic(), None
    cleanup = {"deadline": None}
    receipt = {"status": "INCOMPLETE", "argv": [str(ZSTD), "--quiet", "--decompress", "--stdout"],
               "input": "same fully admitted payload descriptor",
               "payload": expected, "owned_pid": None, "exit_code": None,
               "owned_child_reaped": False, "owned_child_killed": False,
               "stderr": None, "readback": None, "error": None}
    stderr_path = output / "zstd.stderr"
    tool_before = reader.pin_file(ZSTD)
    receipt["tool"] = tool_before
    try:
        with reader.pinned_file(payload, expected, "complete Unix payload") as admitted, \
                stderr_path.open("xb") as stderr:
            process = subprocess.Popen(receipt["argv"], stdin=admitted, stdout=subprocess.PIPE,
                                       stderr=stderr, close_fds=True, start_new_session=True,
                                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"})
            receipt["owned_pid"] = process.pid
            try:
                receipt["readback"] = scan_tar(reader, PipeInput(process.stdout, deadline),
                                               output, retained, deadline)
                process.wait(timeout=remaining(deadline))
            finally:
                reap_owned_decoder(process, receipt, cleanup)
            receipt["exit_code"] = process.returncode
            stderr.flush()
            os.fsync(stderr.fileno())
        receipt["stderr"] = reader.pin_file(stderr_path)
        receipt["tool_after"] = reader.pin_file(ZSTD)
        require(process.returncode == 0 and not receipt["owned_child_killed"] and receipt["owned_child_reaped"],
                "owned complete zstd decoder did not exit zero")
        require(receipt["stderr"] == {"bytes": 0, "sha256": EMPTY_SHA256},
                "owned complete zstd decoder emitted diagnostics")
        require(receipt["tool_after"] == tool_before, "zstd decoder image changed")
        require(receipt["readback"]["counts"] == expected_counts,
                "full Unix inventory differs from original complete archive receipt")
        selected = receipt["readback"]["selected_reports"]
        require(any(row["member"] == "filesystem-public/original-controls-plan.json" for row in selected),
                "original controls plan was not retained as a complete regular member")
        for row in selected:
            with reader.pinned_file(output / row["path"], row["retained"], "Unix report gzip") as fd, \
                    gzip.GzipFile(fileobj=fd, mode="rb") as report:
                row["json_summary"] = reader.result_summary(report)
        remaining(deadline)
        receipt["status"] = "COMPLETE_UNIX_READBACK"
    except BaseException as error:
        receipt["error"] = {"type": type(error).__name__,
                            "reason": str(error) if isinstance(error, ValueError)
                            else "owned Unix readback operation failed"}
        raise
    finally:
        reap_owned_decoder(process, receipt, cleanup)
        if stderr_path.exists():
            receipt["stderr"] = reader.pin_file(stderr_path)
        receipt["elapsed_seconds"] = time.monotonic() - started
        saved = durable_new(output / "zstd-readback.json", receipt)
        if time.monotonic() >= deadline:
            receipt["status"] = "HOLD"
            receipt["error"] = {"type": "DeadlineExceeded", "reason": "same decoder deadline exhausted"}
            receipt["prior_durable_report"] = saved
            durable_new(output / "zstd-readback-late.json", receipt)
    remaining(deadline)
    return receipt


@contextmanager
def whole_observer_deadline(deadline):
    def expired(_signum, _frame):
        raise TimeoutError("complete read-only observer deadline exhausted")
    old = signal.getsignal(signal.SIGALRM)
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, remaining(deadline))
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and sys.flags.optimize == 0,
            "isolated unoptimized Python with no bytecode writes required")
    reader = load_original()
    exact_source(Path(__file__).absolute().with_name("test_read_hia_native_artifact.py"),
                 ORIGINAL_TESTS)
    reader.fresh_directory(args.output)
    reports = args.output / "reports"
    reports.mkdir(mode=0o700)
    started = time.monotonic()
    deadline = started + OBSERVER_SECONDS
    receipt = {
        "schema": "hepta.runtime.filesystem-failure-readback.v1", "status": "HOLD",
        "profile": PROFILE, "original_run": ORIGINAL_RUN, "original_job": ORIGINAL_JOB,
        "original_head": ORIGINAL_HEAD, "original_tree": ORIGINAL_TREE,
        "artifact_id": ARTIFACT_ID, "artifact": {"bytes": ARTIFACT_SIZE, "sha256": ARTIFACT_SHA256},
        "original_reader": ORIGINAL_READER, "original_reader_tests": ORIGINAL_TESTS,
        "encoded_report_limit": reader.REPORT_LIMIT, "encoded_bundle_limit": reader.BUNDLE_LIMIT,
        "logical_limit": reader.ZIP_LOGICAL_LIMIT, "download_seconds": DOWNLOAD_SECONDS,
        "observer_seconds": OBSERVER_SECONDS, "readback": None, "unix_readback": None,
        "original_failure_reclassified": False, "original_qualification_rerun": False,
        "current_native_tuple_qualified": False, "production_activated": False,
        "qualification_transferred_to_observer_source": False,
    }
    phase = "observer source"
    try:
        with whole_observer_deadline(deadline):
            root = Path(__file__).absolute().parents[2]
            command = ["git", "--no-replace-objects"]
            head = subprocess.check_output(command + ["rev-parse", "HEAD"], cwd=root,
                                           timeout=min(30, remaining(deadline))).decode().strip()
            tree = subprocess.check_output(command + ["rev-parse", "HEAD^{tree}"], cwd=root,
                                           timeout=min(30, remaining(deadline))).decode().strip()
            require(head == os.environ["GITHUB_SHA"] and os.environ["GITHUB_REPOSITORY"] == REPOSITORY,
                    "observer checkout identity differs")
            require(not subprocess.check_output(command + ["status", "--porcelain=v1",
                    "--untracked-files=no"], cwd=root, timeout=min(30, remaining(deadline))),
                    "observer tracked source differs")
            before = reader.pin_file(Path(__file__).absolute())
            receipt["observer_source"] = {"head": head, "tree": tree, "script": before,
                "run": os.environ["GITHUB_RUN_ID"], "attempt": os.environ["GITHUB_RUN_ATTEMPT"]}
            phase = "fixed original API binding"
            token = os.environ["GITHUB_TOKEN"]
            artifact = reader.api_json(f"/actions/artifacts/{ARTIFACT_ID}", token)
            run = reader.api_json(f"/actions/runs/{ORIGINAL_RUN}", token)
            job = reader.api_json(f"/actions/jobs/{ORIGINAL_JOB}", token)
            verify_api(artifact, run, job)
            for name, value in (("artifact", artifact), ("run", run), ("job", job)):
                durable_new(reports / ("original-" + name + "-api.json"), value)
            phase = "complete original ZIP transport"
            archive = args.output / "original.zip"
            download_start = time.monotonic()
            expected = reader.download_archive(archive, token)
            require(time.monotonic() < download_start + DOWNLOAD_SECONDS,
                    "original download returned after the unchanged 900-second budget")
            receipt["download"] = expected
            phase = "original complete ZIP and failure profile"
            receipt["readback"] = original_reports(reader, archive, reports, expected)
            phase = "full pinned Unix payload"
            payload = args.output / reader.PAYLOAD
            payload_pin = copy_complete_payload(reader, archive, expected, payload,
                                                receipt["readback"]["payload"], deadline)
            phase = "complete Unix members and selected controls"
            retained = [receipt["readback"]["retained_encoded_bytes"]]
            receipt["unix_readback"] = decode_payload(reader, payload, payload_pin, reports, retained,
                                        receipt["readback"]["archive_counts"], deadline)
            require(reader.pin_file(Path(__file__).absolute()) == before,
                    "observer source changed during full readback")
            exact_source(Path(reader.__file__), ORIGINAL_READER)
            exact_source(Path(__file__).absolute().with_name("test_read_hia_native_artifact.py"),
                         ORIGINAL_TESTS)
            remaining(deadline)
            receipt["status"] = "COMPLETE_FAILURE_CUSTODY"
    except BaseException as error:
        receipt["error"] = {"phase": phase, "type": type(error).__name__,
            "reason": str(error) if isinstance(error, ValueError) else "read-only observer operation failed"}
    receipt["elapsed_seconds"] = time.monotonic() - started
    result = durable_new(reports / "filesystem-failure-readback.json", receipt)
    # Final report fsync is part of the same deadline, never a new budget.
    if time.monotonic() >= deadline:
        receipt["status"] = "HOLD"
        receipt["error"] = {"phase": "durable final report",
                            "type": "DeadlineExceeded", "reason": "original observer deadline exhausted"}
        receipt["prior_durable_report"] = result
        result = durable_new(reports / "filesystem-failure-readback-late.json", receipt)
    print(json.dumps({"status": receipt["status"], "phase": phase, "report": result,
                      "original_failure_reclassified": False}, sort_keys=True))
    # Only the small actual observer outcome is packetized. Full original reports
    # and both inventories remain complete files in the uploaded artifact.
    packet = (json.dumps(receipt, ensure_ascii=True, sort_keys=True,
                         separators=(",", ":"), allow_nan=False) + "\n").encode()
    if len(packet) <= 65536:
        print("HIA_FILESYSTEM_FAILURE_READBACK_PACKET " + base64.b64encode(packet).decode("ascii"))
    return 0 if receipt["status"] == "COMPLETE_FAILURE_CUSTODY" else 1


if __name__ == "__main__":
    raise SystemExit(main())
