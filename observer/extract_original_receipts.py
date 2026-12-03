# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Reopen the fixed completed readback and current source artifact, without products."""
from __future__ import annotations
import base64
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import time
import zipfile
sys.path.insert(0, str(Path(__file__).resolve().parent))
import read_fixed_evidence as old
import recover_completed_readback as recovery

ITEM = recovery.ITEM
OLD_RUN = recovery.OLD_RUN
OLD_JOB = recovery.OLD_JOB
OLD_HEAD = recovery.OLD_HEAD
R5 = "24ddfd69abe1e7376a5790c1946f90f78ff4e549"
R5_RUN = 47146611381
R5_JOB = 144396245208
R5_ITEM = ("R5-source", 15748330753, 17508,
    "94929b266a9ad8c2a9db50123e68a77170fae66cb00cb4e2a37359aacd933e5c",
    "hia-current-source-" + R5 + "-" + str(R5_RUN) + "-1")
ORIGINAL_REPORT = {"bytes": 69819182,
    "sha256": "e706e9816788b04ff3428c8843a3254b7c697b8f9ed2922c3cd67796c65dea97"}
DATA_REF = "evidence/hia-r5-admission-r4-owner-custody-20261203-a0c846c577cc-v2"

def read_secondary(github, output):
    job=github.api("/actions/jobs/"+str(OLD_JOB))
    run=github.api("/actions/runs/"+str(OLD_RUN))
    old.need(job["run_id"]==OLD_RUN and job["status"]=="completed" and job["conclusion"]=="failure"
             and run["head_sha"]==OLD_HEAD,"exact failed custody job required")
    metadata=github.artifact(ITEM,OLD_RUN,OLD_HEAD)
    path=old.download(github,ITEM,output)
    before=path.lstat()
    old.need(stat.S_ISREG(before.st_mode) and not path.is_symlink(),"ordinary held ZIP required")
    with path.open("rb") as stream:
        fd_before=os.fstat(stream.fileno())
        old.need(old.identity(before)==old.identity(fd_before),"ZIP descriptor identity differs")
        first=hashlib.file_digest(stream,"sha256").hexdigest()
        stream.seek(0)
        with zipfile.ZipFile(stream) as archive:
            members=archive.infolist()
            old.need(len(members)==1 and members[0].filename=="complete-readback.json"
                     and not members[0].is_dir(),"one complete original report required")
            row=old.zip_row(members[0])
            mode=row["unix_mode"]
            old.need(not stat.S_ISLNK(mode) and stat.S_IFMT(mode) in (0,stat.S_IFREG),
                     "ordinary report member required")
            old.need(0<members[0].file_size<=320<<20,"complete report transport logical bound")
            raw=archive.read(members[0])
            old.need(len(raw)==members[0].file_size,"full original report read required")
        stream.seek(0)
        last=hashlib.file_digest(stream,"sha256").hexdigest()
        old.need(first==last==ITEM[3] and old.identity(fd_before)==old.identity(os.fstat(stream.fileno()))
                 ==old.identity(path.lstat()),"full held ZIP changed")
    original=old.decode(raw)
    old.need(original["schema"]=="hepta.runtime.r4-prepare-r3-archive-readback.v1"
             and original["status"]=="COMPLETE_FIXED_ZIP_AND_ORIGINAL_ARCHIVE_RECEIPT_READBACK"
             and "error" not in original and original["original_gates_rerun"] is False
             and original["product_executed"] is False,"original read did not complete")
    old.need(set(original["full_zip_reads"])=={"preparation","build","source"},"three original full reads required")
    for name,ident,size,digest,artifact_name in old.ARTIFACTS:
        row=original["full_zip_reads"][name]
        old.need(row["downloaded_zip"]=={"bytes":size,"sha256":digest}
                 and row["whole_zip_before_after_sha256"]==digest
                 and row["all_member_crc_and_sha256"] is True,"fixed full original ZIP scope differs")
    archive=original["r3_original_archive"]
    old.need(archive["manifest"]["status"]=="COMPLETE"
             and archive["manifest"]["archive"]["complete"] is True,
             "original archive manifest not complete")
    old.need(github.artifact(ITEM,OLD_RUN,OLD_HEAD)==metadata,"secondary artifact changed")
    old.need(old.pin(raw) == ORIGINAL_REPORT, "whole original readback report pin differs")
    return original, metadata, old.pin(path.read_bytes())

def retain(raw_row):
    raw = base64.b64decode(raw_row["base64"], validate=True)
    old.need(old.pin(raw) == {key: raw_row[key] for key in ("bytes", "sha256")},
             "full original retained member pin differs")
    return raw

def r4_extract(original):
    preparation = original["full_zip_reads"]["preparation"]
    build = original["full_zip_reads"]["build"]
    inventory = {}
    selected = {}
    for label, group in (("preparation", preparation), ("build", build),
                         ("source", original["full_zip_reads"]["source"])):
        rows = group["selected_full_members"]
        inventory[label] = {name: {"bytes": value["bytes"], "sha256": value["sha256"]}
                            for name, value in rows.items()}
        values = {}
        for name, value in rows.items():
            base = PurePosixPath(name).name.lower()
            interesting = label in ("preparation", "source") or any(
                word in base for word in ("owner", "seal", "cold", "prepare", "terminal", "process"))
            if interesting and value["bytes"] <= 131072 and not name.endswith(".gz"):
                raw = retain(value)
                values[name] = {**old.pin(raw), "base64": base64.b64encode(raw).decode("ascii")}
        selected[label] = values
    return {"schema": "hepta.runtime.r4-original-prepare-receipts-extraction.v1",
        "status": "COMPLETE_FIXED_ORIGINAL_RECEIPTS_REEXTRACTED",
        "original_report": ORIGINAL_REPORT, "original_readback_run": OLD_RUN,
        "original_read_seconds": original["seconds"],
        "original_jobs": original["actual_original_jobs"],
        "original_R4_head": old.R4, "original_R4_prepare_run": old.R4_RUN,
        "original_R4_prepare_job": old.R4_JOB,
        "scope": "original historical public58 compiler d3e2, not F299/D93 installation",
        "full_zip_scope": {key: {name: group[name] for name in (
            "downloaded_zip", "whole_zip_before_after_sha256", "all_member_crc_and_sha256",
            "members", "logical_bytes", "nested_archives_decoded")}
            for key, group in original["full_zip_reads"].items()},
        "selected_full_members": selected, "retained_member_inventory": inventory,
        "new_product_execution": False, "original_artifacts_redownloaded": False,
        "current_native_or_install_qualified": False}

def publish(github, contents):
    old.need(github.api("/git/ref/heads/" + DATA_REF, missing=True) is None,
             "new fixed custody ref must be absent")
    entries, inventory = [], {}
    for name, raw in contents.items():
        old.need("/" not in name and 0 < len(raw) <= 4 << 20, "bounded root-level receipt")
        text = raw.decode("utf-8")
        created = github.api("/git/blobs", "POST", {"encoding": "utf-8", "content": text})
        readback = github.api("/git/blobs/" + created["sha"])
        old.need(readback["encoding"] == "base64", "whole Git blob encoding differs")
        value = base64.b64decode(readback["content"].replace("\n", ""), validate=True)
        old.need(value == raw, "whole original receipt Git readback differs")
        entries.append({"path": name, "mode": "100644", "type": "blob", "sha": created["sha"]})
        inventory[name] = {**old.pin(raw), "git_blob": created["sha"]}
    tree = github.api("/git/trees", "POST", {"tree": entries})
    parent = os.environ["GITHUB_SHA"]
    old.need(len(parent) == 40 and all(x in "0123456789abcdef" for x in parent), "exact observer parent")
    commit = github.api("/git/commits", "POST", {"tree": tree["sha"], "parents": [parent],
        "message": "evidence: exact R5 source and R4 original prepare owner readback"})
    github.api("/git/refs", "POST", {"ref": "refs/heads/" + DATA_REF, "sha": commit["sha"]})
    fresh = github.api("/git/ref/heads/" + DATA_REF)
    old.need(fresh["object"]["sha"] == commit["sha"], "new data custody ref differs")
    return {"branch": DATA_REF, "head": commit["sha"], "tree": tree["sha"], "files": inventory}

def main():
    os.umask(0o077)
    clock = old.Clock(900)
    github = recovery.GitHub(clock)
    output = Path("receipt-output").absolute()
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.r5-admission-r4-owner-readback.v1", "status": "HOLD",
        "work_seconds": 900, "original_product_or_gate_rerun": False,
        "R4_original_three_artifacts_redownloaded": False,
        "original_R3_archive_redownloaded": False}
    status = 1
    try:
        original, metadata, secondary = read_secondary(github, output)
        old.durable(output / "R4-original-prepare-receipts.json", old.encoded(r4_extract(original)))
        job = github.api("/actions/jobs/" + str(R5_JOB))
        run = github.api("/actions/runs/" + str(R5_RUN))
        old.need(job["run_id"] == R5_RUN and job["status"] == "completed"
                 and job["conclusion"] == "success" and run["head_sha"] == R5,
                 "actual exact R5 source admission success required")
        r5_metadata = github.artifact(R5_ITEM, R5_RUN, R5)
        path = old.download(github, R5_ITEM, output)
        r5 = old.complete_zip(path, "preparation", clock, [0])
        old.need(r5["whole_zip_before_after_sha256"] == R5_ITEM[3], "R5 full ZIP pin differs")
        old.need(github.artifact(R5_ITEM, R5_RUN, R5) == r5_metadata,
                 "R5 original source artifact changed")
        r5.update(schema="hepta.runtime.r5-source-artifact-full-readback.v1",
                  status="COMPLETE_SOURCE_ARTIFACT_FULL_READBACK", head=R5,
                  run=R5_RUN, job=R5_JOB, original_job=job, artifact=r5_metadata)
        old.durable(output / "R5-source-artifact.json", old.encoded(r5))
        report.update(status="COMPLETE_READONLY_RECEIPT_EXTRACTION",
            original_readback_report=ORIGINAL_REPORT,
            secondary_artifact=metadata, secondary_whole_zip=secondary,
            original_R4_read_seconds=original["seconds"],
            R5_source_artifact=r5_metadata, R5_members=r5["members"],
            R5_logical_bytes=r5["logical_bytes"],
            R5_whole_zip=old.pin(path.read_bytes()),
            current_native_or_install_qualified=False)
        clock.remaining()
        old.durable(output / "readback.json", old.encoded(report))
        contents = {name: (output / name).read_bytes() for name in
                    ("readback.json", "R4-original-prepare-receipts.json", "R5-source-artifact.json")}
        report["custody"] = publish(github, contents)
        clock.remaining()
        status = 0
    except BaseException as error:
        report["status"] = "HOLD"
        report["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        report["seconds"] = time.monotonic() - clock.started
        old.durable(output / "terminal.json", old.encoded(report))
    try:
        clock.remaining()
        print("HIA_FIXED_RECEIPT_CUSTODY " + json.dumps(report, sort_keys=True), flush=True)
        clock.remaining()
    except BaseException as error:
        report["status"] = "HOLD"
        report["late_error"] = {"type": type(error).__name__, "message": str(error)}
        old.durable(output / "late-terminal.json", old.encoded(report))
        status = 1
    return status

if __name__ == "__main__":
    raise SystemExit(main())
