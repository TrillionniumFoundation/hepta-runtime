"""Read one retained original artifact completely and export bounded reports.

This observer never runs qualification, edits original receipts, or transfers
their authority to the observer's source. All ZIP member bytes are read even
when the large Unix archive is omitted from the small report package.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib


REPOSITORY = "TrillionniumFoundation/hepta-runtime"
REPOSITORY_ID = 1400900949
ORIGINAL_RUN = 46836097406
ORIGINAL_HEAD = "20094a9de83904d7eed7e00ab7661f0885020c91"
ORIGINAL_TREE = "f32bc4d226b327637889164bf5bd03f74ac1cbd7"
ARTIFACT_ID = 15593790404
ARTIFACT_SIZE = 4062516141
ARTIFACT_SHA256 = "5a895738e037368f6f3d4c4dfd7268e8057a80bb8d398f0a0eb7c098a397d4cf"
ARTIFACT_NAME = "hia-runtime-native-" + ORIGINAL_HEAD + "-1"
PAYLOAD = "failure-evidence.tar.zst"
EXPORTED_REPORTS = frozenset({
    "manifest.json", "diagnostics.json", "diagnostics/result.json",
    "diagnostics/historical-public-source.json", "initial.json",
    "archive-owner.process.json", "archive-stream-copy.json", "tar.process.json",
})
REPORT_LIMIT = 64 << 20
BUNDLE_LIMIT = 128 << 20
ZIP_LOGICAL_LIMIT = 16 << 30
CHUNK = 1 << 20


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def strict_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result

    def nonfinite(_):
        raise ValueError("nonfinite JSON value")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite)


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def save(path, value):
    with path.open("xb") as stream:
        stream.write(encode(value))


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def pin_file(path):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "ordinary single-link input required")
    digest, size = hashlib.sha256(), 0
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        require(identity(os.fstat(stream.fileno())) == identity(before),
                "input changed before reading")
        for chunk in iter(lambda: stream.read(CHUNK), b""):
            size += len(chunk)
            digest.update(chunk)
        require(identity(os.fstat(stream.fileno())) == identity(before),
                "input changed during reading")
    require(identity(path.lstat()) == identity(before) and size == before.st_size,
            "input changed after reading")
    return {"bytes": size, "sha256": digest.hexdigest()}


def fresh_directory(path):
    require(path.is_absolute() and ".." not in path.parts,
            "absolute ordinary output required")
    require(path.parent.resolve(strict=True) == path.parent,
            "output parents must not contain links")
    path.mkdir(mode=0o700, exist_ok=False)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def api_request(path, token):
    return urllib.request.Request("https://api.github.com/repos/" + REPOSITORY + path,
                                  headers={"Authorization": "Bearer " + token,
                                           "Accept": "application/vnd.github+json",
                                           "X-GitHub-Api-Version": "2022-11-28"})


def api_json(path, token):
    # Metadata requests never redirect with an authorization header.
    with urllib.request.build_opener(NoRedirect).open(api_request(path, token), timeout=30) as response:
        raw = response.read((8 << 20) + 1)
    require(len(raw) <= 8 << 20, "metadata response exceeds bound")
    return strict_json(raw)


def verify_api_binding(artifact, run):
    require(artifact["id"] == ARTIFACT_ID and artifact["name"] == ARTIFACT_NAME
            and artifact["size_in_bytes"] == ARTIFACT_SIZE
            and artifact["digest"] == "sha256:" + ARTIFACT_SHA256
            and artifact["expired"] is False, "original artifact API identity differs")
    binding = artifact["workflow_run"]
    require(binding["id"] == ORIGINAL_RUN and binding["head_sha"] == ORIGINAL_HEAD
            and binding["repository_id"] == REPOSITORY_ID
            and binding["head_repository_id"] == REPOSITORY_ID,
            "artifact producer binding differs")
    require(run["id"] == ORIGINAL_RUN and run["head_sha"] == ORIGINAL_HEAD
            and run["head_commit"]["tree_id"] == ORIGINAL_TREE
            and run["repository"]["id"] == REPOSITORY_ID
            and run["head_repository"]["id"] == REPOSITORY_ID
            and run["run_attempt"] == 1 and run["status"] == "completed"
            and run["conclusion"] == "success"
            and run["path"] == ".github/workflows/hia-runtime-native.yml",
            "original workflow API identity differs")


def download_archive(path, token):
    # Follow the GitHub-provided temporary URL without forwarding its API token.
    opener = urllib.request.build_opener(NoRedirect)
    try:
        response = opener.open(api_request(f"/actions/artifacts/{ARTIFACT_ID}/zip", token), timeout=30)
    except urllib.error.HTTPError as error:
        require(error.code == 302, "archive endpoint did not return its expected redirect")
        target = error.headers.get("Location", "")
        error.close()
    else:
        response.close()
        raise ValueError("archive endpoint omitted its expected redirect")
    parsed = urllib.parse.urlsplit(target)
    require(parsed.scheme == "https" and parsed.hostname and not parsed.username
            and not parsed.password and parsed.port in (None, 443),
            "invalid signed archive transport")
    require(any(parsed.hostname.endswith(suffix) for suffix in
                (".blob.core.windows.net", ".actions.githubusercontent.com", ".amazonaws.com")),
            "unexpected archive transport host")
    digest, size, deadline = hashlib.sha256(), 0, time.monotonic() + 900
    with opener.open(urllib.request.Request(target), timeout=30) as response, path.open("xb") as output:
        for chunk in iter(lambda: response.read(CHUNK), b""):
            require(time.monotonic() < deadline, "archive download observer deadline exhausted")
            size += len(chunk)
            require(size <= ARTIFACT_SIZE, "download exceeded official artifact length")
            digest.update(chunk)
            output.write(chunk)
        output.flush()
        os.fsync(output.fileno())
    actual = {"bytes": size, "sha256": digest.hexdigest()}
    require(actual == {"bytes": ARTIFACT_SIZE, "sha256": ARTIFACT_SHA256},
            "download differs from complete official artifact")
    path.chmod(0o400)
    return actual


def safe_member(info):
    name = info.filename
    require(name and "\\" not in name and "\0" not in name and not name.startswith("/"),
            "unsafe ZIP member name")
    parts = name.rstrip("/").split("/")
    require(all(part not in ("", ".", "..") for part in parts), "unsafe ZIP member component")
    require(PurePosixPath(*parts).as_posix() == name.rstrip("/"), "noncanonical ZIP member")
    require(not info.flag_bits & 1, "encrypted ZIP member is not admissible")
    kind = stat.S_IFMT(info.external_attr >> 16)
    require(kind in (0, stat.S_IFREG, stat.S_IFDIR), "special ZIP member is not admissible")
    require(not info.is_dir() or (info.file_size == 0 and kind != stat.S_IFREG),
            "directory member has payload or conflicting type")
    require(info.is_dir() or kind != stat.S_IFDIR, "file member has conflicting directory type")
    return "/".join(parts)


def read_archive(archive_path, output, expected, *, report_limit=REPORT_LIMIT,
                 bundle_limit=BUNDLE_LIMIT):
    require(pin_file(archive_path) == expected, "whole ZIP identity differs before member reads")
    files = output / "files"
    files.mkdir(mode=0o700, exist_ok=False)
    before = identity(archive_path.lstat())
    entries, selected, names, logical, retained = [], {}, set(), 0, 0
    with zipfile.ZipFile(archive_path, "r") as archive:
        members = archive.infolist()
        require(0 < len(members) <= 100000, "ZIP member count outside observer bound")
        for info in members:
            name = safe_member(info)
            require(name not in names, "duplicate ZIP member")
            names.add(name)
            logical += info.file_size
            require(logical <= ZIP_LOGICAL_LIMIT, "ZIP logical size exceeds observer bound")
            # Retain the explicit complete report set. Raw stdout/stderr streams
            # are still fully read, CRC/SHA checked, and bound by the original
            # diagnostic manifest; their bytes remain in the original artifact.
            keep = not info.is_dir() and name in EXPORTED_REPORTS
            if keep:
                require(info.file_size <= report_limit, "complete report exceeds per-file export bound")
                retained += info.file_size
                require(retained <= bundle_limit, "complete reports exceed aggregate export bound")
                destination = files.joinpath(*name.split("/"))
                destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                writer = destination.open("xb")
            else:
                writer = None
            digest, size, crc = hashlib.sha256(), 0, 0
            try:
                with archive.open(info, "r") as stream:
                    for chunk in iter(lambda: stream.read(CHUNK), b""):
                        size += len(chunk)
                        require(size <= info.file_size, "ZIP member expanded beyond declared length")
                        digest.update(chunk)
                        crc = zlib.crc32(chunk, crc)
                        if writer is not None:
                            writer.write(chunk)
            finally:
                if writer is not None:
                    writer.close()
            row = {"member": name, "bytes": size, "sha256": digest.hexdigest(),
                   "crc32": format(crc & 0xffffffff, "08x"),
                   "compressed_bytes": info.compress_size, "directory": info.is_dir(),
                   "retained_complete": keep,
                   "export_selection": "explicit_complete_report" if keep else
                                       "directory" if info.is_dir() else
                                       "not_selected_by_report_allowlist"}
            require(size == info.file_size and crc & 0xffffffff == info.CRC,
                    "complete ZIP member CRC or length differs")
            entries.append(row)
            if keep:
                require(pin_file(destination) == {"bytes": size, "sha256": row["sha256"]},
                        "exported complete member differs")
                selected[name] = row
    require(identity(archive_path.lstat()) == before and pin_file(archive_path) == expected,
            "whole ZIP changed during member reads")
    required = {"manifest.json", "diagnostics.json", "diagnostics/result.json",
                "diagnostics/historical-public-source.json"}
    require(required <= set(selected), "original manifest, result or source binding is missing")
    manifest = strict_json((files / "manifest.json").read_bytes())
    diagnostics = strict_json((files / "diagnostics.json").read_bytes())
    result = strict_json((files / "diagnostics/result.json").read_bytes())
    source = strict_json((files / "diagnostics/historical-public-source.json").read_bytes())
    require(manifest["schema"] == "hepta.runtime.native-evidence-zstd.v1"
            and manifest["status"] == "COMPLETE" and manifest["diagnostics_complete"] is True
            and manifest["diagnostic_scan_error"] is None and manifest["archive"]["complete"] is True,
            "original retention report is incomplete")
    payload = [row for row in entries if row["member"] == PAYLOAD and not row["directory"]]
    require(len(payload) == 1, "complete Unix archive member missing")
    payload_pin = {key: payload[0][key] for key in ("bytes", "sha256")}
    declared = manifest["archive"]["archive"]
    require({key: declared[key] for key in ("bytes", "sha256")} == payload_pin,
            "original retained Unix archive pin differs from full ZIP member")
    require(diagnostics == {"files": manifest["diagnostics"], "scan_error": None},
            "original diagnostic manifests disagree")
    complete_members = {row['member']: row for row in entries if not row['directory']}
    for name, row in manifest["diagnostics"].items():
        member = "diagnostics/" + name
        require(row["complete"] is True and row["destination"] == member and member in complete_members,
                "original complete diagnostic is absent")
        require(row["copy"] == {key: complete_members[member][key] for key in ("bytes", "sha256")},
                "original diagnostic pin differs from fully read ZIP member bytes")
    require({name for name in complete_members if name.startswith("diagnostics/")}
            == {"diagnostics/" + name for name in manifest["diagnostics"]},
            "unbound diagnostic member in original artifact")
    require(type(result) is dict and type(source) is dict, "source result is not an object")
    return {"archive_readback_complete": True, "all_zip_members_read": True,
            "all_zip_member_crc_verified": True, "all_zip_member_sha256_recorded": True,
            "zip": expected, "entries": entries, "retained_bytes": retained,
            "retained_files": len(selected), "large_payload_exported": False,
            "diagnostic_raw_streams_exported": False,
            "report_export_allowlist": sorted(EXPORTED_REPORTS),
            "original_result_status": result.get("status"),
            "original_result_schema": result.get("schema"),
            "source_binding_files": {name: {key: selected[name][key] for key in ("bytes", "sha256")}
                                     for name in sorted(required)},
            "original_qualification_rerun": False, "qualification_transferred_to_observer_source": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and sys.flags.optimize == 0,
            "observer requires isolated unoptimized Python without bytecode writes")
    fresh_directory(args.output)
    report_dir = args.output / "reports"
    report_dir.mkdir(mode=0o700)
    receipt = {"schema": "hepta.runtime.original-artifact-readback.v1", "status": "INCOMPLETE",
               "original_run": ORIGINAL_RUN, "original_head": ORIGINAL_HEAD,
               "artifact_id": ARTIFACT_ID, "original_qualification_rerun": False,
               "qualification_transferred_to_observer_source": False, "readback": None}
    phase = "observer source"
    try:
        root = Path(__file__).resolve().parents[2]
        head = subprocess.check_output(["git", "--no-replace-objects", "rev-parse", "HEAD"], cwd=root).decode().strip()
        tree = subprocess.check_output(["git", "--no-replace-objects", "rev-parse", "HEAD^{tree}"], cwd=root).decode().strip()
        require(head == os.environ["GITHUB_SHA"] and os.environ["GITHUB_REPOSITORY"] == REPOSITORY,
                "observer checkout identity differs")
        require(not subprocess.check_output(["git", "status", "--porcelain=v1", "--untracked-files=no"], cwd=root),
                "observer tracked source differs")
        receipt["observer_source"] = {"head": head, "tree": tree, "script": pin_file(Path(__file__).resolve()),
                                      "run": os.environ["GITHUB_RUN_ID"], "attempt": os.environ["GITHUB_RUN_ATTEMPT"]}
        phase = "original API binding"
        token = os.environ["GITHUB_TOKEN"]
        artifact = api_json(f"/actions/artifacts/{ARTIFACT_ID}", token)
        run = api_json(f"/actions/runs/{ORIGINAL_RUN}", token)
        verify_api_binding(artifact, run)
        save(report_dir / "original-artifact-api.json", artifact)
        save(report_dir / "original-run-api.json", run)
        phase = "complete original ZIP transport"
        archive = args.output / "original.zip"
        download = download_archive(archive, token)
        receipt["download"] = download
        phase = "all ZIP members and original report bindings"
        receipt["readback"] = read_archive(archive, report_dir, download)
        receipt["status"] = "COMPLETE"
    except Exception as error:
        # Never serialize headers, signed URLs, tokens or raw network errors.
        receipt["error"] = {"phase": phase, "type": type(error).__name__,
                            "reason": str(error) if isinstance(error, ValueError) else "observer operation failed"}
    save(report_dir / "readback.json", receipt)
    print(json.dumps({"status": receipt["status"], "phase": phase,
                      "report": str(report_dir / "readback.json"),
                      "original_qualification_rerun": False}, sort_keys=True))
    return 0 if receipt["status"] == "COMPLETE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
