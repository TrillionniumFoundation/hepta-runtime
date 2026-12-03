# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read fixed R4 preparation ZIPs completely and selected original R3 archive receipts.

No product, original gate, original archive, existing ref, or source tree is executed
or changed. R3 uses bounded, exact HTTP 206 reads: its whole ZIP is not requalified.
"""
from pathlib import Path, PurePosixPath
import argparse
import base64
import collections
import hashlib
import io
import json
import os
import re
import stat
import sys
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zipfile

REPO = "TrillionniumFoundation/hepta-runtime"
R4 = "e0a7312fbab4aa29a1af39f446678579ebb0a139"
R3 = "3c3ec9c2b7e84bbf8fcc331704395ef9fb691186"
R4_RUN = 47133874765
R4_JOB = 144351289772
R3_RUN = 47102259954
R3_JOB = 144277854581
PARENT = "6487d1fa3a0c23b38fda4fb5404b883bd9860516"
DATA_REF = "evidence/hia-r4-prepare-r3-manifest-custody-20261203-a0c846c577cc-v1"
WORK_SECONDS = 900
MAX_MEMBER_RETAINED = 64 << 20
MAX_TOTAL_RETAINED = 128 << 20
MAX_LOGICAL = 16 << 30
MAX_RANGE_TRANSFER = 128 << 20
ARTIFACTS = [
    ("preparation", 15739288917, 3146095,
     "23cfa982821e11a179ccb346f44385a8a5609ae519819e290cc07ede481bfe8a",
     "hia-native-preparation-" + R4 + "-" + str(R4_RUN) + "-1"),
    ("build", 15738957660, 293540855,
     "3a6b57c2769d9b546cb3fbc55467c8456a501b5cda665d04793986d576d13e24",
     "hia-native-build-" + R4 + "-" + str(R4_RUN) + "-1"),
    ("source", 15739037645, 136869098,
     "b23276498ae9be8c03b79790be1879da6b3ea050bd1262c3698dca8ad188ed50",
     "hia-native-prepared-source-" + R4 + "-" + str(R4_RUN) + "-1"),
]
R3_ARTIFACT = ("archive-receipts", 15730691730, 4062022026,
    "029716fc287ea391da7dc9bcda6b6fd7918796007ce4e3f45dea10877ae2c242",
    "hia-runtime-native-" + R3 + "-1")
ARCHIVE_SOURCE = {"bytes": 14675,
    "sha256": "02ea777d499a1afc57880342051d870caf1bb4ab508245e9069fcd5038dbcd70"}
CANONICAL_SOURCE = {"bytes": 26144,
    "sha256": "fc61408a1faa21f223bec2037ef98082fe898aa94b19693e3dc87b8e40180c6a"}

def need(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()

def pairs(rows):
    result = {}
    for key, value in rows:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def decode(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

def safe_name(name):
    need(isinstance(name, str) and name and not name.startswith("/")
         and "\\" not in name and "\0" not in name
         and all(part not in ("", ".", "..") for part in name.rstrip("/").split("/")),
         "unsafe ZIP member name")

def identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
            value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)

class Clock:
    def __init__(self, seconds):
        self.started = time.monotonic()
        self.deadline = self.started + seconds

    def remaining(self):
        value = self.deadline - time.monotonic()
        if value <= 0:
            raise TimeoutError("fixed read-only observer deadline exhausted")
        return value

class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        result = super().redirect_request(req, fp, code, msg, headers, newurl)
        need(urllib.parse.urlsplit(newurl).scheme == "https", "non-HTTPS artifact redirect")
        if result is not None and urllib.parse.urlsplit(newurl).hostname != "api.github.com":
            result.remove_header("Authorization")
        return result

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

class GitHub:
    def __init__(self, clock):
        self.clock = clock
        self.token = os.environ["GH_TOKEN"]
        self.opener = urllib.request.build_opener(Redirect())
        self.direct = urllib.request.build_opener(NoRedirect())
        self.headers = {"Authorization": "Bearer " + self.token,
                        "Accept": "application/vnd.github+json",
                        "X-GitHub-Api-Version": "2022-11-28",
                        "User-Agent": "fixed-runtime-evidence-reader"}

    def api(self, endpoint, method="GET", value=None, missing=False):
        self.clock.remaining()
        data = None if value is None else encoded(value)
        request = urllib.request.Request("https://api.github.com/repos/" + REPO + endpoint,
                                          data=data, method=method, headers=self.headers)
        try:
            with self.opener.open(request, timeout=min(60, self.clock.remaining())) as response:
                raw = response.read((4 << 20) + 1)
                need(len(raw) <= 4 << 20, "API response bound")
        except urllib.error.HTTPError as error:
            if error.code == 404 and missing:
                return None
            raise RuntimeError("fixed GitHub endpoint returned HTTP " + str(error.code)) from None
        self.clock.remaining()
        return decode(raw)

    def archive_url(self, artifact_id):
        request = urllib.request.Request(
            "https://api.github.com/repos/" + REPO + "/actions/artifacts/" + str(artifact_id) + "/zip",
            headers=self.headers)
        try:
            self.direct.open(request, timeout=min(60, self.clock.remaining()))
        except urllib.error.HTTPError as error:
            need(error.code in (301, 302, 303, 307, 308), "artifact did not give a redirect")
            location = error.headers["Location"]
            need(urllib.parse.urlsplit(location).scheme == "https", "artifact URL is not HTTPS")
            return location
        raise ValueError("artifact redirect missing")

    def artifact(self, item, run_id, head):
        _, ident, size, digest, name = item
        row = self.api("/actions/artifacts/" + str(ident))
        need(row["id"] == ident and row["name"] == name and row["size_in_bytes"] == size
             and row["digest"] == "sha256:" + digest and row["expired"] is False,
             "fixed official artifact identity differs")
        need(row["workflow_run"]["id"] == run_id and row["workflow_run"]["head_sha"] == head,
             "artifact original run/head differs")
        return row

def download(github, item, output):
    name, ident, size, digest, _ = item
    path = output / (name + ".zip")
    url = github.archive_url(ident)
    request = urllib.request.Request(url, headers={"Accept-Encoding": "identity"})
    amount, value = 0, hashlib.sha256()
    with github.opener.open(request, timeout=min(60, github.clock.remaining())) as response:
        need(response.status == 200, "complete artifact HTTP status differs")
        with path.open("xb") as stream:
            while True:
                github.clock.remaining()
                block = response.read(1 << 20)
                if not block:
                    break
                amount += len(block)
                need(amount <= size, "complete artifact larger than official size")
                value.update(block)
                stream.write(block)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchmod(stream.fileno(), 0o400)
    github.clock.remaining()
    need(amount == size and value.hexdigest() == digest, "complete official ZIP pin differs")
    return path

def zip_row(member):
    safe_name(member.filename)
    return {"path": member.filename, "bytes": member.file_size,
            "compressed_bytes": member.compress_size, "crc32": member.CRC,
            "method": member.compress_type, "unix_mode": member.external_attr >> 16,
            "directory": member.is_dir(), "header_offset": member.header_offset,
            "flags": member.flag_bits}

def should_retain(label, name):
    if label == "preparation":
        return True
    base = PurePosixPath(name).name
    return (base.endswith((".json", ".json.gz")) and
            any(word in base.lower() for word in ("manifest", "source", "seal", "owner",
                                                   "cold", "prepare", "profile", "guard")))

def complete_zip(path, label, clock, retained):
    original = path.lstat()
    need(stat.S_ISREG(original.st_mode) and original.st_nlink == 1, "ordinary ZIP required")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    rows, total, selected = [], 0, {}
    with os.fdopen(descriptor, "rb") as stream:
        need(identity(os.fstat(stream.fileno())) == identity(original), "ZIP changed before read")
        before = hashlib.sha256()
        while True:
            clock.remaining()
            block = stream.read(1 << 20)
            if not block:
                break
            before.update(block)
        stream.seek(0)
        seen = set()
        with zipfile.ZipFile(stream) as archive:
            for member in archive.infolist():
                clock.remaining()
                row = zip_row(member)
                need(row["path"] not in seen and not member.flag_bits & 1, "duplicate/encrypted ZIP member")
                seen.add(row["path"])
                total += member.file_size
                need(total <= MAX_LOGICAL, "whole ZIP logical byte bound")
                value = hashlib.sha256()
                amount = 0
                keep = not member.is_dir() and should_retain(label, member.filename)
                if keep:
                    need(member.file_size <= MAX_MEMBER_RETAINED and
                         retained[0] + member.file_size <= MAX_TOTAL_RETAINED, "selected report retained bound")
                chunks = []
                with archive.open(member, "r") as part:
                    while True:
                        clock.remaining()
                        block = part.read(1 << 20)
                        if not block:
                            break
                        value.update(block)
                        amount += len(block)
                        need(amount <= member.file_size, "ZIP member grew")
                        if keep:
                            chunks.append(block)
                need(amount == member.file_size, "ZIP member incomplete")
                row["sha256"] = value.hexdigest()
                rows.append(row)
                if keep:
                    raw = b"".join(chunks)
                    retained[0] += len(raw)
                    selected[member.filename] = {**pin(raw), "base64": base64.b64encode(raw).decode()}
        stream.seek(0)
        after = hashlib.sha256()
        while True:
            clock.remaining()
            block = stream.read(1 << 20)
            if not block:
                break
            after.update(block)
        need(before.digest() == after.digest()
             and identity(os.fstat(stream.fileno())) == identity(original), "ZIP changed after full read")
    need(identity(path.lstat()) == identity(original), "ZIP path changed")
    return {"whole_zip_before_after_sha256": before.hexdigest(), "members": len(rows),
            "logical_bytes": total, "all_member_crc_and_sha256": True,
            "special_member_payloads_followed": False, "members_inventory": rows,
            "selected_full_members": selected, "nested_archives_decoded": False}

def verify_range(status, header, raw, start, end, size):
    need(status == 206 and header == "bytes " + str(start) + "-" + str(end) + "/" + str(size)
         and len(raw) == end - start + 1, "exact HTTP 206 range contract differs")
    return raw

class WindowedRange(io.RawIOBase):
    def __init__(self, size, read_window):
        super().__init__()
        self.size, self.position, self.read_window = size, 0, read_window
        self.cache = collections.OrderedDict()
        self.transferred = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        value = offset if whence == 0 else self.position + offset if whence == 1 else self.size + offset
        need(whence in (0, 1, 2) and value >= 0, "invalid ZIP range seek")
        self.position = value
        return value

    def read(self, amount=-1):
        if amount < 0:
            amount = self.size - self.position
        need(amount <= 16 << 20, "unbounded remote ZIP read refused")
        amount = min(amount, max(0, self.size - self.position))
        pieces = []
        while amount:
            page = self.position // (1 << 20)
            if page not in self.cache:
                start = page * (1 << 20)
                end = min(start + (1 << 20), self.size)
                raw = self.read_window(start, end - 1)
                need(len(raw) == end - start, "range page incomplete")
                self.transferred += len(raw)
                need(self.transferred <= MAX_RANGE_TRANSFER, "bounded range transfer exceeded")
                self.cache[page] = raw
                if len(self.cache) > 4:
                    self.cache.popitem(last=False)
            block = self.cache[page]
            begin = self.position % (1 << 20)
            n = min(amount, len(block) - begin)
            need(n > 0, "range reader failed to advance")
            pieces.append(block[begin:begin + n])
            self.position += n
            amount -= n
        return b"".join(pieces)

def archive_receipts(github, retained):
    _, ident, size, digest, _ = R3_ARTIFACT
    url = github.archive_url(ident)
    calls = []
    def read_window(start, end):
        github.clock.remaining()
        request = urllib.request.Request(url, headers={
            "Range": "bytes=" + str(start) + "-" + str(end), "Accept-Encoding": "identity"})
        with github.opener.open(request, timeout=min(60, github.clock.remaining())) as response:
            raw = response.read(end - start + 2)
            verify_range(response.status, response.headers.get("Content-Range"), raw, start, end, size)
        github.clock.remaining()
        calls.append({"start": start, "end": end, **pin(raw)})
        return raw
    selected = {}
    with WindowedRange(size, read_window) as stream:
        with zipfile.ZipFile(stream) as archive:
            entries = [zip_row(item) for item in archive.infolist()]
            names = [x["path"] for x in entries]
            need(len(names) == len(set(names)), "duplicate original archive ZIP member")
            required = ("manifest.json", "tar.process.json", "archive-owner.process.json",
                        "archive-owner.stdout", "archive-owner.stderr")
            need(all(x in names for x in required), "required original archive receipt missing")
            chosen = [item for item in archive.infolist() if "/" not in item.filename
                      and not item.is_dir() and item.filename != "failure-evidence.tar.zst"]
            for item in chosen:
                github.clock.remaining()
                need(item.file_size <= MAX_MEMBER_RETAINED and
                     retained[0] + item.file_size <= MAX_TOTAL_RETAINED, "range receipt retained bound")
                raw = archive.read(item)
                need(len(raw) == item.file_size, "range receipt incomplete")
                retained[0] += len(raw)
                selected[item.filename] = {**pin(raw), "base64": base64.b64encode(raw).decode()}
        total = stream.transferred
    raw = lambda name: base64.b64decode(selected[name]["base64"], validate=True)
    manifest = decode(raw("manifest.json"))
    physical = decode(raw("tar.process.json"))
    owner = decode(raw("archive-owner.process.json"))
    terminal = decode(raw("archive-owner.stdout"))
    body = manifest["archive"]
    need(manifest["schema"] == "hepta.runtime.native-evidence-zstd.v1"
         and manifest["status"] == "COMPLETE" and manifest["diagnostics_complete"] is True
         and manifest["original_failure_reclassified_as_pass"] is False
         and manifest["source_links_dereferenced"] is False
         and manifest["fixture_permissions_changed"] is False, "original archive success predicate differs")
    need(body["complete"] is True and body["within_shared_archive_deadline"] is True
         and body["shared_creation_and_readback_deadline_seconds"] == 120
         and 0 < body["duration_seconds"] <= 120
         and body["source_identity"] == body["terminal_source_identity"],
         "original shared 120-second bound/source identity differs")
    need(body["canonical_pipeline"] == physical and body["ownership"] == owner
         and physical["complete"] is True and physical["deadline_seconds"] == 120
         and physical["retained_archive_matches_decoded_stream"] is True
         and physical["readback"]["complete"] is True, "original complete pipeline/decoder receipt differs")
    need(owner["complete"] is True and owner["exit_code"] == 0 and owner["timed_out"] is False
         and owner["interrupted_signal"] is None and owner["error"] is None
         and 0 < owner["deadline_seconds"] <= 120 and owner["cleanup"]["complete"] is True
         and owner["quiescent_before_cleanup"] is True and owner["stderr"]["bytes"] == 0,
         "original owned archive process did not complete")
    need(terminal == {"status": "COMPLETE", "canonical_process": pin(raw("tar.process.json"))}
         and raw("archive-owner.stderr") == b"", "complete owner streams differ")
    for suffix, expected in (("/.github/scripts/hia_native_archive.py", ARCHIVE_SOURCE),
                              ("/runtime/scripts/hia_native_failure_evidence.py", CANONICAL_SOURCE)):
        matches = [v for k, v in body["source_identity"].items() if k.endswith(suffix)]
        need(len(matches) == 1 and matches[0] == expected, "original exact archive implementation differs")
    return {"status": "ORIGINAL_R3_SHARED_120_SECOND_ARCHIVE_RECEIPTS_ACCEPTED",
            "official_artifact_id": ident, "official_whole_zip_pin": {"bytes": size, "sha256": digest},
            "whole_zip_sha256_independently_read": False, "all_zip_member_crc_read": False,
            "complete_central_directory_members": len(entries), "zip_directory": entries,
            "actual_http_206_ranges": calls, "actual_range_bytes": total,
            "selected_full_members": selected, "selected_members_full_crc_sha256": True,
            "original_success_predicate_read": True,
            "original_input_scope": "regular historical-public58 Runtime output; compiler d3e2",
            "old_cc02_failure_preserved": True, "current_F299_D93_qualification": False,
            "manifest": manifest, "tar_process": physical, "archive_owner": owner}

def durable(path, raw):
    temporary = path.with_name(path.name + ".new")
    with temporary.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)

def custody(github, raw):
    need(github.api("/git/ref/heads/" + DATA_REF, missing=True) is None, "create-only data ref already exists")
    entries, chunks = [], []
    for index, offset in enumerate(range(0, len(raw), 512 << 10)):
        block = raw[offset:offset + (512 << 10)]
        ascii_raw = base64.b64encode(block) + b"\n"
        need(len(ascii_raw) <= 700 << 10, "Git custody blob bound")
        row = github.api("/git/blobs", "POST", {"encoding": "utf-8", "content": ascii_raw.decode()})
        path = "packet/" + format(index, "04") + ".base64"
        entries.append({"path": path, "mode": "100644", "type": "blob", "sha": row["sha"]})
        chunks.append({"index": index, "offset": offset, "path": path, "git_blob": row["sha"],
                       "ascii": pin(ascii_raw), "raw": pin(block)})
    index_raw = encoded({"schema": "hepta.runtime.r4-prepare-r3-archive-custody.v1",
                         "packet": pin(raw), "chunks": chunks, "original_gates_rerun": False,
                         "R4": R4, "R3": R3, "whole_current_native_qualified": False})
    row = github.api("/git/blobs", "POST", {"encoding": "utf-8", "content": index_raw.decode()})
    entries.append({"path": "index.json", "mode": "100644", "type": "blob", "sha": row["sha"]})
    tree = github.api("/git/trees", "POST", {"tree": entries})
    commit = github.api("/git/commits", "POST", {
        "tree": tree["sha"], "parents": [PARENT],
        "message": "evidence: retain fixed R4 whole ZIP reads and original R3 archive receipts"})
    github.api("/git/refs", "POST", {"ref": "refs/heads/" + DATA_REF, "sha": commit["sha"]})
    fresh = github.api("/git/ref/heads/" + DATA_REF)
    need(fresh["object"]["sha"] == commit["sha"], "new data ref differs")
    return {"branch": DATA_REF, "commit": commit["sha"], "tree": tree["sha"],
            "index_git": row["sha"], "index": pin(index_raw), "packet": pin(raw), "chunks": len(chunks)}

def main():
    os.umask(0o077)
    clock = Clock(WORK_SECONDS)
    github = GitHub(clock)
    output = Path("readonly-output").absolute()
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.r4-prepare-r3-archive-readback.v1", "status": "HOLD",
              "observer_budget_seconds": WORK_SECONDS, "product_executed": False,
              "original_gates_rerun": False, "production_activated": False,
              "whole_current_native_qualified": False, "full_zip_reads": {}}
    retained = [0]
    try:
        jobs = {}
        for label, job, run, head in (("R4_prepare", R4_JOB, R4_RUN, R4),
                                       ("R3_regular_aggregate", R3_JOB, R3_RUN, R3)):
            value = github.api("/actions/jobs/" + str(job))
            original = github.api("/actions/runs/" + str(run))
            need(value["id"] == job and value["run_id"] == run and value["conclusion"] == "success"
                 and value["status"] == "completed" and original["head_sha"] == head,
                 "fixed original completed job identity differs")
            jobs[label] = {"job": value, "run": original}
        report["actual_original_jobs"] = jobs
        for item in ARTIFACTS:
            name = item[0]
            metadata = github.artifact(item, R4_RUN, R4)
            path = download(github, item, output)
            value = complete_zip(path, name, clock, retained)
            need(value["whole_zip_before_after_sha256"] == item[3], "full ZIP changed from official pin")
            value["official_metadata"] = metadata
            value["downloaded_zip"] = {"bytes": item[2], "sha256": item[3]}
            report["full_zip_reads"][name] = value
            need(github.artifact(item, R4_RUN, R4) == metadata, "artifact metadata changed after full read")
        metadata = github.artifact(R3_ARTIFACT, R3_RUN, R3)
        report["r3_original_archive"] = archive_receipts(github, retained)
        report["r3_original_archive"]["official_metadata"] = metadata
        need(github.artifact(R3_ARTIFACT, R3_RUN, R3) == metadata, "R3 artifact metadata changed")
        report["retained_original_member_bytes"] = retained[0]
        report["status"] = "COMPLETE_FIXED_ZIP_AND_ORIGINAL_ARCHIVE_RECEIPT_READBACK"
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        report["seconds"] = time.monotonic() - clock.started
        raw = encoded(report)
        durable(output / "complete-readback.json", raw)
    clock.remaining()
    bound = custody(github, raw)
    clock.remaining()
    summary = {"status": report["status"], "seconds": time.monotonic() - clock.started, "custody": bound,
               "R4_full_ZIPs": {k: {"members": v["members"], "logical_bytes": v["logical_bytes"],
                                  "whole_zip_pin": v["downloaded_zip"],
                                  "selected_reports": len(v["selected_full_members"])}
                               for k, v in report["full_zip_reads"].items()},
               "R3_selected_receipts": len(report["r3_original_archive"]["selected_full_members"]),
               "R3_range_bytes": report["r3_original_archive"]["actual_range_bytes"],
               "R3_archive_duration_seconds": report["r3_original_archive"]["manifest"]["archive"]["duration_seconds"],
               "R3_whole_zip_requalified": False, "original_gates_rerun": False}
    durable(output / "summary.json", encoded(summary))
    clock.remaining()
    print("HIA_FIXED_ARCHIVE_READBACK " + json.dumps(summary, sort_keys=True), flush=True)
    clock.remaining()

class Controls(unittest.TestCase):
    def make_zip(self, entries):
        target = io.BytesIO()
        with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, raw in entries:
                archive.writestr(name, raw)
        return target.getvalue()

    def test_exact_http_range(self):
        self.assertEqual(verify_range(206, "bytes 1-3/5", b"abc", 1, 3, 5), b"abc")

    def test_full_200_is_refused(self):
        with self.assertRaises(ValueError):
            verify_range(200, "bytes 1-3/5", b"abc", 1, 3, 5)

    def test_wrong_range_or_length_is_refused(self):
        for header, raw in (("bytes 0-2/5", b"abc"), ("bytes 1-3/6", b"abc"), ("bytes 1-3/5", b"ab")):
            with self.assertRaises(ValueError):
                verify_range(206, header, raw, 1, 3, 5)

    def test_complete_small_zip_through_range_view(self):
        raw = self.make_zip([("a.json", b'{"n":9223372036854775807}\n'), ("b", b"x" * 2000000)])
        calls = []
        def get(a, z):
            calls.append((a, z))
            return raw[a:z + 1]
        with WindowedRange(len(raw), get) as stream, zipfile.ZipFile(stream) as archive:
            self.assertEqual(archive.read("a.json"), b'{"n":9223372036854775807}\n')
            self.assertEqual(archive.read("b"), b"x" * 2000000)
        self.assertTrue(calls)

    def test_partial_range_is_refused(self):
        with WindowedRange(2000000, lambda a, z: b"x") as stream:
            with self.assertRaises(ValueError):
                stream.read(10)

    def test_unbounded_read_is_refused(self):
        with WindowedRange(4000000000, lambda a, z: b"") as stream:
            with self.assertRaises(ValueError):
                stream.read()

    def test_unsafe_member_is_refused(self):
        for name in ("../escape", "/root", "a//b", "a/./b", "a\\b"):
            with self.assertRaises(ValueError):
                safe_name(name)

    def test_duplicate_json_and_exact_large_integer(self):
        self.assertEqual(decode(b'{"n":9223372036854775807}')["n"], 9223372036854775807)
        with self.assertRaises(ValueError):
            decode(b'{"n":1,"n":2}')

if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        unittest.main(argv=[sys.argv[0]], verbosity=2)
    else:
        main()
