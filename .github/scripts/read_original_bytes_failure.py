#!/usr/bin/env python3
"""Read every byte of two immutable original artifacts without running a gate."""
from __future__ import annotations
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

REPO = "TrillionniumFoundation/hepta-runtime"
RUN = 46937267945
HEAD = "969729af8672bdd772019347eaa839a414886884"
ARTIFACTS = (
    (15643403789, 1192080378, "29eaf719c91338df52eb0aa834e6b63e3cc73289dd4ceb7f2661308b9c7cdb83"),
    (15639657100, 136516589, "72cf8eaf7040105adfb4623b0a43b0f946a858f2f9eed66abbdea6ee7068a331"),
)


def require(value, message):
    if not value:
        raise ValueError(message)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        return None


def api(path):
    request = urllib.request.Request("https://api.github.com/repos/" + REPO + path,
        headers={"Authorization": "Bearer " + os.environ["GH_READBACK_TOKEN"],
                 "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    return urllib.request.build_opener(NoRedirect()).open(request, timeout=120)


def download(identifier, size, expected, path):
    with api("/actions/artifacts/" + str(identifier)) as response:
        metadata = json.load(response)
    require(metadata["id"] == identifier and metadata["size_in_bytes"] == size
            and metadata["digest"] == "sha256:" + expected and not metadata["expired"]
            and metadata["workflow_run"]["id"] == RUN
            and metadata["workflow_run"]["head_sha"] == HEAD, "original artifact authority differs")
    try:
        response = api("/actions/artifacts/" + str(identifier) + "/zip")
    except urllib.error.HTTPError as exc:
        require(exc.code == 302, "artifact API did not provide the expected redirect")
        target = exc.headers["Location"]
        require(urllib.parse.urlsplit(target).scheme == "https", "artifact download is not HTTPS")
        # The bearer token is never sent to the blob service.
        response = urllib.request.urlopen(target, timeout=120)
    digest, count = sha256(), 0
    with response, path.open("xb") as output:
        while raw := response.read(1 << 20):
            output.write(raw)
            digest.update(raw)
            count += len(raw)
    require((count, digest.hexdigest()) == (size, expected), "complete artifact ZIP bytes differ")
    return {"id": identifier, "name": metadata["name"], "bytes": count, "sha256": expected,
            "run_id": RUN, "head_sha": HEAD}


class Reader:
    def __init__(self, output, scratch):
        self.output, self.scratch = output, scratch
        self.entries, self.archives, self.selected = [], [], []
        self.kept_bytes = 0
        self.serial = 0

    def wanted(self, name, size):
        return (size <= 16 << 20 and self.kept_bytes + size <= 192 << 20
            and ("filesystem_public" in name or "/original-controls/" in name
                 or Path(name).name in {"result.json", "manifest.json", "plan.json", "report.json",
                                        "prepared-source.json", "prepared.json"})
            and name.endswith((".json", ".jsonl", ".py", ".stdout", ".stderr", ".txt", ".tsv")))

    @staticmethod
    def nested(name, head):
        if head.startswith(b"PK\x03\x04"):
            return "zip"
        if name.endswith((".tar", ".tar.gz", ".tgz", ".tar.zst", ".tar.zstd")):
            return "tar"
        if head[257:263] in (b"ustar\x00", b"ustar "):
            return "tar"
        return None

    def member(self, stream, size, key, metadata, depth):
        require(0 <= size <= 64 << 30 and len(self.entries) < 200000,
                "declared read-only member bound exceeded")
        digest, count = sha256(), 0
        first = stream.read(min(size, 65536))
        kind = self.nested(key, first)
        keep = self.wanted(key, size)
        capture = None
        if keep or kind:
            self.serial += 1
            capture = self.scratch / (str(self.serial) + ".payload")
        with capture.open("xb") if capture else open(os.devnull, "wb") as output:
            raw = first
            while raw:
                output.write(raw)
                digest.update(raw)
                count += len(raw)
                require(count <= size, "archive member exceeded declared extent")
                raw = stream.read(1 << 20)
        require(count == size, "archive member ended before declared extent")
        row = {"path": key, "bytes": count, "sha256": digest.hexdigest(), **metadata}
        self.entries.append(row)
        if keep:
            name = sha256(key.encode("utf-8", errors="surrogatepass")).hexdigest() + ".raw"
            shutil.copyfile(capture, self.output / "selected" / name)
            self.selected.append({"original_path": key, "retained_path": "selected/" + name,
                                  "bytes": count, "sha256": digest.hexdigest()})
            self.kept_bytes += count
        if kind:
            self.archive(capture, key, kind, depth + 1)
        if capture:
            capture.unlink()

    def archive(self, path, label, kind, depth=0):
        require(depth <= 8, "read-only archive nesting bound exceeded")
        begin = len(self.entries)
        if kind == "zip":
            with zipfile.ZipFile(path) as archive:
                for row in archive.infolist():
                    with archive.open(row) as stream:
                        self.member(stream, row.file_size, label + "!/" + row.filename,
                            {"container": "zip", "crc32": row.CRC, "compressed_bytes": row.compress_size,
                             "compression": row.compress_type, "external_attr": row.external_attr,
                             "flags": row.flag_bits, "directory": row.is_dir()}, depth)
            self.archives.append({"path": label, "kind": "zip", "entries_recursive": len(self.entries)-begin,
                                  "all_member_crc_and_bytes_read": True})
            return
        raw = path.open("rb")
        head = raw.read(4)
        raw.seek(0)
        process = None
        if head == b"\x28\xb5\x2f\xfd":
            process = subprocess.Popen(["zstd", "-d", "--stdout", "--", str(path)],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stream = process.stdout
        elif head[:2] == b"\x1f\x8b":
            stream = gzip.GzipFile(fileobj=raw)
        else:
            stream = raw
        measured = Measured(stream)
        try:
            with tarfile.open(fileobj=measured, mode="r|", encoding="utf-8", errors="surrogateescape") as archive:
                for row in archive:
                    metadata = {"container": "tar", "mode": row.mode, "uid": row.uid, "gid": row.gid,
                        "mtime": row.mtime, "type": row.type.decode("ascii", errors="backslashreplace"),
                        "linkname": row.linkname, "pax_headers": row.pax_headers,
                        "header_offset": row.offset, "data_offset": row.offset_data}
                    key = label + "!/" + row.name
                    if row.isfile():
                        with archive.extractfile(row) as payload:
                            self.member(payload, row.size, key, metadata, depth)
                    else:
                        self.entries.append({"path": key, "bytes": row.size, "sha256": None, **metadata})
            while measured.read(1 << 20):
                pass
            if process is not None:
                stderr = process.stderr.read()
                require(process.wait(timeout=30) == 0, "nested Zstandard decompression failed")
                require(not stderr, "nested Zstandard reader emitted diagnostics")
            self.archives.append({"path": label, "kind": "tar", "entries_recursive": len(self.entries)-begin,
                "decompressed_stream_bytes": measured.count, "decompressed_stream_sha256": measured.digest.hexdigest(),
                "all_member_bytes_read": True, "links_recorded_without_materialization": True})
        finally:
            if stream is not raw:
                stream.close()
            raw.close()
            if process is not None:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
                process.stderr.close()


class Measured:
    def __init__(self, stream):
        self.stream, self.digest, self.count = stream, sha256(), 0

    def read(self, size=-1):
        raw = self.stream.read(size)
        self.digest.update(raw)
        self.count += len(raw)
        require(self.count <= 128 << 30, "decompressed read-only stream bound exceeded")
        return raw


def main():
    output = Path(sys.argv[1]).absolute()
    output.mkdir(mode=0o700)
    (output / "selected").mkdir(mode=0o700)
    started = time.monotonic()
    report = {"schema": "hepta.runtime.original-bytes-failure-readback.v1", "status": "HOLD",
              "original_qualification_failed": True, "original_gate_rerun": False,
              "original_budgets_changed": False, "artifacts": []}
    with tempfile.TemporaryDirectory(prefix="hia-bytes-read-") as temporary:
        scratch = Path(temporary)
        reader = Reader(output, scratch)
        try:
            for identifier, size, expected in ARTIFACTS:
                path = scratch / (str(identifier) + ".zip")
                report["artifacts"].append(download(identifier, size, expected, path))
                reader.archive(path, "artifact-" + str(identifier), "zip")
                path.unlink()
            report["status"] = "COMPLETE"
        except BaseException as exc:
            report["error"] = {"type": type(exc).__name__, "message": str(exc)}
            raise
        finally:
            (output / "members.json").write_text(json.dumps(reader.entries, sort_keys=True, indent=2) + "\n")
            (output / "archives.json").write_text(json.dumps(reader.archives, sort_keys=True, indent=2) + "\n")
            (output / "selected.json").write_text(json.dumps(reader.selected, sort_keys=True, indent=2) + "\n")
            report.update(entries=len(reader.entries), archives=len(reader.archives),
                          selected_files=len(reader.selected), selected_bytes=reader.kept_bytes,
                          elapsed_seconds=time.monotonic()-started)
            (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
            print(json.dumps(report, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
