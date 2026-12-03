"""Fully retain one failed original aggregate without requalifying its archive.

The fixed #281 reader is left byte-for-byte unchanged. It reads the entire
official ZIP and losslessly exports its original reports before refusing the
original INCOMPLETE archive manifest. This independent transport profile then
checks that precise refusal and every copied diagnostic binding. Success means
complete custody of the failure, never success of the failed original gate.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import types


ORIGINAL_READER = {
    "bytes": 28599,
    "sha256": "92507df915f6da06e689c2f2a9e35ab887fb58ef3f756a49ad047853d15c25ce",
    "git_blob": "d670afc6342f91af1d4a0fe4b7c55e8ee232c257",
}
REPOSITORY = "TrillionniumFoundation/hepta-runtime"
REPOSITORY_ID = 1400900949
ORIGINAL_RUN = 47007855018
ORIGINAL_JOB = 143949785216
ORIGINAL_HEAD = "cc02b29459bcb8320c241c65015279d37b3f2836"
ORIGINAL_TREE = "6d014aea62521f2440b739de452e316742eb54a9"
ARTIFACT_ID = 15679529492
ARTIFACT_SIZE = 4059238747
ARTIFACT_SHA256 = "849b3bdc45b68ae5fefb4805f4f61352fdf25de9bc8415aa7505729ecadf01eb"
ARTIFACT_NAME = "hia-native-failure-" + ORIGINAL_HEAD + "-1-aggregate"
EXPECTED_REFUSAL = "original retention report is incomplete"
PROFILE = "complete-original-failed-aggregate-custody.v1"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def exact_source(path, expected):
    """Compile precisely the pinned source bytes, without reopening the path."""
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "original reader must remain an ordinary single-link source")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    with os.fdopen(fd, "rb") as stream:
        require(identity(os.fstat(stream.fileno())) == identity(before), "original reader changed before open")
        raw = stream.read(expected["bytes"] + 1)
        require(identity(os.fstat(stream.fileno())) == identity(before), "original reader changed while read")
    require(identity(path.lstat()) == identity(before), "original reader changed after read")
    require(len(raw) == expected["bytes"] and hashlib.sha256(raw).hexdigest() == expected["sha256"]
            and hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == expected["git_blob"],
            "original reader whole source bytes differ")
    return raw


def load_original():
    path = Path(__file__).absolute().with_name("read_hia_native_artifact.py")
    raw = exact_source(path, ORIGINAL_READER)
    reader = types.ModuleType("fixed_original_native_artifact_reader")
    reader.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True, optimize=0), reader.__dict__)
    require(reader.ijson.__version__ == reader.PARSER_VERSION == "3.6.0"
            and reader.PARSER_BACKEND == "python", "pinned complete streaming parser required")
    require(reader.REPOSITORY == REPOSITORY and reader.REPOSITORY_ID == REPOSITORY_ID,
            "original reader repository differs")
    # Only the complete-download input identity changes in this private module.
    # Original source, successful-manifest predicate, limits, and allowlist stay
    # unchanged. verify_api_binding is intentionally NOT called for this failure.
    reader.ARTIFACT_ID = ARTIFACT_ID
    reader.ARTIFACT_SIZE = ARTIFACT_SIZE
    reader.ARTIFACT_SHA256 = ARTIFACT_SHA256
    return reader


def verify_failed_api(artifact, run, job):
    require(type(artifact) is dict and artifact.get("id") == ARTIFACT_ID
            and artifact.get("name") == ARTIFACT_NAME and artifact.get("size_in_bytes") == ARTIFACT_SIZE
            and artifact.get("digest") == "sha256:" + ARTIFACT_SHA256 and artifact.get("expired") is False,
            "failed original artifact API identity differs")
    binding = artifact.get("workflow_run", {})
    require(binding.get("id") == ORIGINAL_RUN and binding.get("head_sha") == ORIGINAL_HEAD
            and binding.get("repository_id") == binding.get("head_repository_id") == REPOSITORY_ID,
            "failed artifact producer binding differs")
    require(type(run) is dict and run.get("id") == ORIGINAL_RUN and run.get("head_sha") == ORIGINAL_HEAD
            and run.get("head_commit", {}).get("tree_id") == ORIGINAL_TREE
            and run.get("repository", {}).get("id") == run.get("head_repository", {}).get("id") == REPOSITORY_ID
            and type(run.get("run_attempt")) is int and run["run_attempt"] == 1 and run.get("status") == "completed"
            and run.get("conclusion") == "failure" and run.get("path") == ".github/workflows/hia-runtime-native.yml",
            "failed original workflow API identity differs")
    require(type(job) is dict and job.get("id") == ORIGINAL_JOB and job.get("run_id") == ORIGINAL_RUN
            and type(job.get("run_attempt")) is int and job["run_attempt"] == 1 and job.get("head_sha") == ORIGINAL_HEAD
            and job.get("status") == "completed" and job.get("conclusion") == "failure",
            "failed original aggregate job API identity differs")


def held_json(reader, path, maximum=64 << 20):
    pin = reader.pin_file(path)
    require(pin["bytes"] <= maximum, "complete custody JSON exceeds its observer bound")
    with reader.pinned_file(path, pin, "custody JSON") as stream:
        value = reader.strict_json(stream.read(maximum + 1))
    require(type(value) is dict, "complete custody JSON object required")
    return value, pin


def read_failed_archive(reader, archive, output, expected):
    try:
        reader.read_archive(archive, output, expected)
    except ValueError as error:
        require(str(error) == EXPECTED_REFUSAL, "original complete reader refused before the expected archive failure")
    else:
        raise ValueError("failure-only observer cannot relabel a successful original manifest")

    inventory, inventory_pin = held_json(reader, output / "all-member-readback.json")
    require(inventory.get("schema") == "hepta.runtime.all-member-readback.v2"
            and inventory.get("zip") == expected and inventory.get("all_zip_members_read") is True
            and inventory.get("all_zip_member_crc_verified") is True
            and inventory.get("all_zip_member_sha256_recorded") is True
            and inventory.get("export_failures") == [], "original full ZIP readback is incomplete")
    rows = inventory.get("entries")
    require(type(rows) is list and 0 < len(rows) <= 100000, "complete original ZIP inventory required")
    members = {row["member"]: row for row in rows}
    require(len(members) == len(rows), "complete original ZIP inventory repeats a member")
    selected = {name: row for name, row in members.items() if name in reader.EXPORTED_REPORTS
                and row.get("directory") is False}
    require(reader.REQUIRED_REPORTS <= set(selected), "required original reports are absent")
    for name, row in selected.items():
        transport = row.get("transport", {})
        require(row.get("retained_complete") is True and transport.get("complete") is True
                and transport.get("encoding") == "gzip" and transport.get("path") == "files/" + name + ".gz",
                "original complete report transport differs")
        actual = reader.gzip_roundtrip(output / transport["path"],
            {key: row[key] for key in ("bytes", "sha256")}, transport["retained"])
        require(actual == transport["retained"] == transport["whole_encoded_output"],
                "original lossless report changed after its refusal")

    def report(name):
        row = selected[name]
        return reader.small_gzip_json(output / row["transport"]["path"], row["transport"]["retained"])

    manifest, diagnostics = report("manifest.json"), report("diagnostics.json")
    archive_result, archive_error = manifest.get("archive"), manifest.get("archive_error")
    known_failure = ((type(archive_result) is dict and archive_result.get("complete") is False)
                     or (archive_result is None and type(archive_error) is dict and bool(archive_error)))
    require(manifest.get("schema") == "hepta.runtime.native-evidence-zstd.v1"
            and manifest.get("status") == "INCOMPLETE" and manifest.get("diagnostics_complete") is True
            and manifest.get("diagnostic_scan_error") is None and known_failure,
            "original incomplete archive or complete diagnostics classification differs")
    require(diagnostics == {"files": manifest["diagnostics"], "scan_error": None},
            "original diagnostic manifests disagree")
    complete = {name: row for name, row in members.items() if row.get("directory") is False}
    require(type(manifest["diagnostics"]) is dict, "original diagnostics must be an exact object")
    for name, row in manifest["diagnostics"].items():
        member = "diagnostics/" + name
        require(row.get("complete") is True and row.get("destination") == member and member in complete,
                "original complete diagnostic is absent")
        require(row.get("copy") == {key: complete[member][key] for key in ("bytes", "sha256")},
                "original diagnostic pin differs from fully read ZIP member bytes")
    require({name for name in complete if name.startswith("diagnostics/")}
            == {"diagnostics/" + name for name in manifest["diagnostics"]},
            "unbound diagnostic member in original artifact")
    source = report("diagnostics/historical-public-source.json")
    require(type(source) is dict, "original source binding must be an object")
    result_row = selected["diagnostics/result.json"]
    with reader.pinned_file(output / result_row["transport"]["path"],
                            result_row["transport"]["retained"], "gzip report") as admitted, \
            gzip.GzipFile(fileobj=admitted, mode="rb") as stream:
        result = reader.result_summary(stream)
    for row in selected.values():
        require(reader.pin_file(output / row["transport"]["path"]) == row["transport"]["retained"],
                "original complete report changed during failure interpretation")
    require(reader.pin_file(output / "all-member-readback.json") == inventory_pin,
            "original complete ZIP inventory changed during failure interpretation")
    return {"status": "FAILED_ORIGINAL_ARTIFACT_CUSTODY_COMPLETE", "transport_profile": PROFILE,
        "zip": expected, "all_zip_members_read": True, "all_zip_member_crc_verified": True,
        "all_zip_member_sha256_recorded": True, "zip_members": len(rows),
        "logical_bytes": inventory["logical_bytes"], "all_member_inventory": inventory_pin,
        "central_directory": reader.pin_file(output / "original-zip-central-directory.json"),
        "original_reader_refusal": EXPECTED_REFUSAL,
        "original_archive_status": manifest["status"], "original_archive_complete": False,
        "original_archive_failure": {"archive": archive_result, "archive_error": archive_error},
        "original_diagnostics_complete": True,
        "original_result_summary": result,
        "retained_payload_if_present": {key: complete[reader.PAYLOAD][key] for key in ("bytes", "sha256")}
            if reader.PAYLOAD in complete else None,
        "retained_payload_inner_archive_complete": False,
        "exported_report_paths": sorted(selected),
        "optional_allowlisted_reports_absent": sorted(reader.EXPORTED_REPORTS - set(selected)),
        "all_report_bytes_losslessly_roundtripped": True,
        "original_qualification_rerun": False, "original_failure_reclassified": False,
        "qualification_transferred_to_observer_source": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and sys.flags.optimize == 0,
            "observer requires isolated unoptimized Python without bytecode writes")
    reader = load_original()
    reader.fresh_directory(args.output)
    report_dir = args.output / "reports"
    report_dir.mkdir(mode=0o700)
    started = time.monotonic()
    receipt = {"schema": "hepta.runtime.failed-original-artifact-custody.v1", "status": "INCOMPLETE",
        "original_run": ORIGINAL_RUN, "original_job": ORIGINAL_JOB, "original_head": ORIGINAL_HEAD,
        "original_tree": ORIGINAL_TREE, "artifact_id": ARTIFACT_ID, "original_conclusion": "failure",
        "transport_profile": PROFILE, "original_reader_source": ORIGINAL_READER,
        "original_qualification_rerun": False, "original_failure_reclassified": False,
        "qualification_transferred_to_observer_source": False, "readback": None}
    phase = "observer source"
    try:
        root = Path(__file__).absolute().parents[2]
        head = subprocess.check_output(["git", "--no-replace-objects", "rev-parse", "HEAD"], cwd=root, timeout=30).decode().strip()
        tree = subprocess.check_output(["git", "--no-replace-objects", "rev-parse", "HEAD^{tree}"], cwd=root, timeout=30).decode().strip()
        require(head == os.environ["GITHUB_SHA"] and os.environ["GITHUB_REPOSITORY"] == REPOSITORY,
                "observer checkout identity differs")
        require(not subprocess.check_output(["git", "status", "--porcelain=v1", "--untracked-files=no"], cwd=root, timeout=30),
                "observer tracked source differs")
        script_before = reader.pin_file(Path(__file__).absolute())
        receipt["observer_source"] = {"head": head, "tree": tree, "script": script_before,
            "run": os.environ["GITHUB_RUN_ID"], "attempt": os.environ["GITHUB_RUN_ATTEMPT"]}
        phase = "failed original API binding"
        token = os.environ["GITHUB_TOKEN"]
        artifact = reader.api_json(f"/actions/artifacts/{ARTIFACT_ID}", token)
        run = reader.api_json(f"/actions/runs/{ORIGINAL_RUN}", token)
        job = reader.api_json(f"/actions/jobs/{ORIGINAL_JOB}", token)
        verify_failed_api(artifact, run, job)
        for name, value in (("artifact", artifact), ("run", run), ("job", job)):
            reader.save(report_dir / ("original-" + name + "-api.json"), value)
        phase = "complete original ZIP transport"
        archive = args.output / "original.zip"
        download_started = time.monotonic()
        download = reader.download_archive(archive, token)
        require(time.monotonic() < download_started + 900,
                "complete download returned after its original 900-second observer bound")
        receipt["download"] = download
        phase = "complete ZIP and original failed manifest"
        receipt["readback"] = read_failed_archive(reader, archive, report_dir, download)
        require(reader.pin_file(Path(__file__).absolute()) == script_before,
                "observer source changed during complete readback")
        exact_source(Path(reader.__file__), ORIGINAL_READER)
        receipt["status"] = "FAILED_ORIGINAL_ARTIFACT_CUSTODY_COMPLETE"
    except Exception as error:
        receipt["error"] = {"phase": phase, "type": type(error).__name__,
            "reason": str(error) if isinstance(error, ValueError) else "observer operation failed"}
    receipt["observer_elapsed_seconds"] = time.monotonic() - started
    reader.save(report_dir / "failed-readback.json", receipt)
    print(json.dumps({"status": receipt["status"], "phase": phase,
                      "report": str(report_dir / "failed-readback.json"),
                      "original_failure_reclassified": False}, sort_keys=True))
    return 0 if receipt["status"] == "FAILED_ORIGINAL_ARTIFACT_CUSTODY_COMPLETE" else 1


if __name__ == "__main__":
    raise SystemExit(main())
