"""Read one immutable public GitHub artifact, retaining exact bounded ZIP parts.

This observer reads only the fixed earlier public input artifact. It never runs
its source, Python archive, wheel, ELF, product, native benchmark or model.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile

REPOSITORY = "TrillionniumFoundation/hepta-runtime"
ARTIFACT_ID = 15848378444
ORIGINAL_BYTES = 1120147705
ORIGINAL_SHA256 = "4a5e994e4a95c9e7172d2c7bc290cd1497e62b55d9a5c1e7b223183acdd2e3aa"
PART_BYTES = 256 << 20
EXPECTED_MEMBERS = {
    "REPORT.json", "SOURCE-MANIFEST.json", "PAYLOAD-INVENTORY.json",
    "public-common-inputs.tar.gz",
}
SOURCES = {
    "runtime": ("0a7727ea05da105dc13269b87c437d8f38c682f3", "73517c4b4313dad8d7eece4bd9d3463026717e01"),
    "hepta": ("c3796719e1a57028d33ae3de28a67a39c14466d1", "b12552eafd58fa5fe742761ad9228889cde56f2c"),
}


def require(value, message):
    if not value:
        raise ValueError(message)


def unique(raw):
    def pairs(rows):
        result = {}
        for name, value in rows:
            require(name not in result, "duplicate JSON field")
            result[name] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs)


def write(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    require(path.read_bytes() == raw, "new evidence bytes differ")


def sha_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stamp(path):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1, "ordinary unaliased input required")
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
            s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def inspect_original(path, *, expected_bytes, expected_sha256, expected_sources):
    before = stamp(path)
    require(before[6] == expected_bytes and sha_file(path) == expected_sha256,
            "original complete ZIP identity differs")
    members = {}
    metadata = {}
    with zipfile.ZipFile(path) as archive:
        rows = archive.infolist()
        require(len(rows) == len(EXPECTED_MEMBERS)
                and {row.filename for row in rows} == EXPECTED_MEMBERS,
                "original ZIP member inventory differs")
        for row in rows:
            require(not row.is_dir() and not stat.S_ISLNK(row.external_attr >> 16),
                    "ordinary original ZIP member required")
            size = 0
            digest = hashlib.sha256()
            with archive.open(row) as stream:
                while raw := stream.read(1 << 20):
                    digest.update(raw)
                    size += len(raw)
            require(size == row.file_size, "complete member length differs")
            members[row.filename] = {"bytes": size, "sha256": digest.hexdigest()}
            if row.filename.endswith(".json"):
                require(size < 128 << 20, "bounded metadata required")
                metadata[row.filename] = archive.read(row)
        require(archive.testzip() is None, "original ZIP CRC differs")
        report = unique(metadata["REPORT.json"])
        sources = unique(metadata["SOURCE-MANIFEST.json"])
        inventory = unique(metadata["PAYLOAD-INVENTORY.json"])
        require(report["passed"] is True
                and report["native_product_calls"] == report["model_calls"] == 0
                and all(report[k] is False for k in (
                    "common_qualified", "installed_worker_qualified", "owned_native_cleanup_qualified")),
                "original transport scope is not a successful data-only capture")
        for key, member in (("source_manifest", "SOURCE-MANIFEST.json"),
                            ("payload_inventory", "PAYLOAD-INVENTORY.json"),
                            ("transport", "public-common-inputs.tar.gz")):
            require(all(report[key][k] == members[member][k] for k in ("bytes", "sha256")),
                    "original report/member full bytes differ")
        require(set(sources) == set(expected_sources), "source labels differ")
        tracked = {}
        for label, (commit, tree) in expected_sources.items():
            require((sources[label]["commit"], sources[label]["tree"]) == (commit, tree),
                    "original source tuple differs")
            require(type(sources[label]["tracked"]) is dict and sources[label]["tracked"],
                    "complete tracked source required")
            for name, row in sources[label]["tracked"].items():
                target = label + "/" + name
                require(target in inventory["files"]
                        and all(row[k] == inventory["files"][target][k]
                                for k in ("bytes", "sha256", "mode")),
                        "tracked source and payload inventory differ")
                tracked[target] = row
        wanted = set(inventory["files"]) | (set(inventory["directories"]) - {"."})
        require(report["transported_files"] == len(inventory["files"])
                and report["transported_directories"] == len(inventory["directories"]) - 1,
                "transport counts differ")
        seen = set()
        byte_count = 0
        with archive.open("public-common-inputs.tar.gz") as compressed:
            with tarfile.open(fileobj=compressed, mode="r|gz") as tar:
                for member in tar:
                    name = member.name
                    require(name in wanted and name not in seen, "unexpected or duplicate tar member")
                    seen.add(name)
                    if name in inventory["directories"]:
                        require(member.isdir() and member.mode == inventory["directories"][name]["mode"],
                                "transported directory differs")
                        continue
                    row = inventory["files"][name]
                    require(member.isfile() and member.size == row["bytes"] and member.mode == row["mode"],
                            "transported file type, mode or length differs")
                    digest = hashlib.sha256()
                    blob = hashlib.sha1(b"blob " + str(member.size).encode() + b"\0")
                    size = 0
                    with tar.extractfile(member) as stream:
                        while raw := stream.read(1 << 20):
                            size += len(raw)
                            digest.update(raw)
                            blob.update(raw)
                    require(size == row["bytes"] and digest.hexdigest() == row["sha256"],
                            "complete transported bytes differ")
                    if name in tracked:
                        require(blob.hexdigest() == tracked[name]["git_blob"],
                                "complete transported Git blob differs")
                    byte_count += size
        require(seen == wanted, "transported member missing")
    require(stamp(path) == before and sha_file(path) == expected_sha256,
            "original ZIP changed at terminal readback")
    return {"original": {"bytes": expected_bytes, "sha256": expected_sha256},
            "zip_members": members, "tar_members": len(seen), "tar_file_bytes": byte_count,
            "tracked_source_files": len(tracked),
            "all_zip_crc_and_tar_full_bytes_modes_and_git_blobs_verified": True}, metadata


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


def download_original(path):
    # The short-lived workflow token is sent only to the fixed GitHub API.
    # The redirect request is separate and receives no Authorization header.
    token = os.environ["GH_TOKEN"]
    api = f"https://api.github.com/repos/{REPOSITORY}/actions/artifacts/{ARTIFACT_ID}/zip"
    request = urllib.request.Request(api, headers={
        "Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "hia-public-input-parts",
    })
    opener = urllib.request.build_opener(NoRedirect())
    try:
        response = opener.open(request, timeout=120)
    except urllib.error.HTTPError as error:
        require(error.code in (301, 302, 303, 307, 308), "artifact API did not redirect")
        location = error.headers.get("Location")
        error.close()
        parsed = urllib.parse.urlsplit(location)
        require(parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username
                and not parsed.password, "ordinary HTTPS artifact redirect required")
        response = urllib.request.urlopen(location, timeout=120)
    digest = hashlib.sha256()
    count = 0
    with response, path.open("xb") as stream:
        while raw := response.read(1 << 20):
            count += len(raw)
            require(count <= ORIGINAL_BYTES, "original ZIP grew beyond fixed identity")
            stream.write(raw)
            digest.update(raw)
    require(count == ORIGINAL_BYTES and digest.hexdigest() == ORIGINAL_SHA256,
            "downloaded original ZIP identity differs")


def main():
    output = Path(os.environ["RUNNER_TEMP"]) / "hia-public-input-parts"
    output.mkdir(mode=0o700, exist_ok=False)
    metadata_dir = output / "metadata"
    metadata_dir.mkdir(mode=0o700)
    result = {"schema": "hepta.runtime.public-input-original-zip-parts.v1",
              "passed": False, "native_product_calls": 0, "model_calls": 0,
              "common_qualified": False, "input_artifact_id": ARTIFACT_ID}
    try:
        original = output / "original.zip"
        download_original(original)
        readback, metadata = inspect_original(
            original, expected_bytes=ORIGINAL_BYTES, expected_sha256=ORIGINAL_SHA256,
            expected_sources=SOURCES)
        for name, raw in metadata.items():
            write(metadata_dir / ("ORIGINAL-" + name), raw)
        before = stamp(original)
        parts = []
        whole = hashlib.sha256()
        with original.open("rb") as stream:
            for number in range(5):
                folder = output / f"part-{number:02d}"
                folder.mkdir(mode=0o700)
                path = folder / f"original.zip.part-{number:02d}.bin"
                digest = hashlib.sha256()
                count = 0
                with path.open("xb") as target:
                    while count < PART_BYTES:
                        raw = stream.read(min(1 << 20, PART_BYTES - count))
                        if not raw:
                            break
                        target.write(raw)
                        count += len(raw)
                        digest.update(raw)
                        whole.update(raw)
                require(count > 0 and sha_file(path) == digest.hexdigest(), "part full readback differs")
                parts.append({"name": path.name, "bytes": count, "sha256": digest.hexdigest()})
            require(not stream.read(1), "fixed five-part inventory incomplete")
        require(sum(row["bytes"] for row in parts) == ORIGINAL_BYTES
                and whole.hexdigest() == ORIGINAL_SHA256 and stamp(original) == before,
                "original ZIP split changed bytes or identity")
        result.update(passed=True, readback=readback, parts=parts,
                      all_five_parts_complete_and_reassemble_to_original_sha256=True)
    except BaseException as error:
        # No token, signed download URL, request headers or credentials are retained.
        result["error_type"] = type(error).__name__
        if isinstance(error, ValueError):
            result["error"] = str(error)
    write(metadata_dir / "READBACK.json",
          json.dumps(result, sort_keys=True, indent=2, allow_nan=False).encode() + b"\n")
    print(json.dumps({"passed": result["passed"], "error_type": result.get("error_type"),
                      "input_artifact_id": ARTIFACT_ID, "native_product_calls": 0}, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
