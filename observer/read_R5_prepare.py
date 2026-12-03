# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Read all three fixed R5 prepare ZIPs; preserve complete inventories and receipts."""
from __future__ import annotations
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import sys
import time
sys.path.insert(0, str(Path(__file__).resolve().parent))
import read_fixed_evidence as old
import recover_completed_readback as recovery

HEAD = "24ddfd69abe1e7376a5790c1946f90f78ff4e549"
RUN = 47146611381
JOB = 144397077383
ITEMS = [["preparation",15746629086,3146093,"088b9569025eb5e7db026fc1c083daea12b1b2ae287b287d56ac83d63863d162","hia-native-preparation-24ddfd69abe1e7376a5790c1946f90f78ff4e549-47146611381-1"],["build",15746813984,293544391,"09aa084ede3b30de23399ab91c6c6ff76734189dd2f4966e4f4bce85cf31f5a0","hia-native-build-24ddfd69abe1e7376a5790c1946f90f78ff4e549-47146611381-1"],["source",15748237379,136869394,"30e116ff6f4d31d826bf46110ed476fe0672b9c5f1dc5717b9249848b99627ef","hia-native-prepared-source-24ddfd69abe1e7376a5790c1946f90f78ff4e549-47146611381-1"]]
DATA_REF = "evidence/hia-r5-original-prepare-custody-20261203-a0c846c577cc-v1"
FIXED = {"compiler-cold.json", "prepared-report.json",
         "compiler-cold.cold/process-owner.json",
         "compiler-cold.cold/process-owner.json.request.json"}

def raw_member(row):
    value = base64.b64decode(row["base64"], validate=True)
    old.need(old.pin(value) == {"bytes": row["bytes"], "sha256": row["sha256"]},
             "complete retained member pin differs")
    return value

def projection(group, name):
    members = group["selected_full_members"]
    selected = {}
    for path, value in members.items():
        basename = PurePosixPath(path).name.lower()
        keep = path in FIXED or (name in ("preparation", "source")
            and value["bytes"] <= 131072 and not path.endswith(".gz"))
        if keep:
            raw_member(value)
            selected[path] = value
    return {**{key: value for key, value in group.items() if key != "selected_full_members"},
            "selected_full_members": selected,
            "all_retained_original_member_pins": {
                path: {"bytes": value["bytes"], "sha256": value["sha256"]}
                for path, value in members.items()}}

def publish(github, raw, summary):
    old.need(github.api("/git/ref/heads/" + DATA_REF, missing=True) is None,
             "new receipt custody ref must be absent")
    compressed = gzip.compress(raw, mtime=0)
    old.need(gzip.decompress(compressed) == raw, "whole compressed receipt roundtrip differs")
    index = {"schema": "hepta.runtime.original-prepare-readback-gzip-custody.v1",
             "raw": old.pin(raw), "gzip": old.pin(compressed), "chunks": [],
             "runtime": HEAD, "run": RUN, "job": JOB,
             "original_product_or_gate_reexecuted": False}
    entries = []
    for number, offset in enumerate(range(0, len(compressed), 512 << 10)):
        block = compressed[offset:offset + (512 << 10)]
        encoded = base64.b64encode(block) + b"\n"
        row = github.api("/git/blobs", "POST",
                         {"encoding": "utf-8", "content": encoded.decode("ascii")})
        fresh = github.api("/git/blobs/" + row["sha"])
        old.need(fresh["encoding"] == "base64" and base64.b64decode(
            fresh["content"].replace("\n", ""), validate=True) == encoded,
            "whole compressed custody chunk Git readback differs")
        name = "receipt-" + format(number, "04d") + ".gz.base64"
        entries.append({"path": name, "mode": "100644", "type": "blob", "sha": row["sha"]})
        index["chunks"].append({"number": number, "offset": offset, "path": name,
            "raw": old.pin(block), "ascii": old.pin(encoded), "git_blob": row["sha"]})
    saved = {}
    for name, value in (("index.json", index), ("summary.json", summary)):
        value_raw = old.encoded(value)
        row = github.api("/git/blobs", "POST", {"encoding": "utf-8", "content": value_raw.decode()})
        fresh = github.api("/git/blobs/" + row["sha"])
        old.need(base64.b64decode(fresh["content"].replace("\n", ""), validate=True) == value_raw,
                 "whole custody summary Git readback differs")
        entries.append({"path": name, "mode": "100644", "type": "blob", "sha": row["sha"]})
        saved[name] = {**old.pin(value_raw), "git_blob": row["sha"]}
    tree = github.api("/git/trees", "POST", {"tree": entries})
    commit = github.api("/git/commits", "POST", {"tree": tree["sha"],
        "parents": [os.environ["GITHUB_SHA"]],
        "message": "evidence: full original R5 prepare ZIP inventories and exact owner receipts"})
    github.api("/git/refs", "POST", {"ref": "refs/heads/" + DATA_REF, "sha": commit["sha"]})
    old.need(github.api("/git/ref/heads/" + DATA_REF)["object"]["sha"] == commit["sha"],
             "new data custody ref differs")
    return {"branch": DATA_REF, "head": commit["sha"], "tree": tree["sha"], "files": saved,
            "raw": old.pin(raw), "gzip": old.pin(compressed), "chunks": len(index["chunks"])}

def main():
    os.umask(0o077)
    clock = old.Clock(900)
    github = recovery.GitHub(clock)
    output = Path("R5-prepare-readback").absolute()
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.r5-original-prepare-full-readback.v1",
        "status": "HOLD", "head": HEAD, "run": RUN, "job": JOB,
        "observer_work_seconds": 900, "original_job_limit_seconds": 900,
        "original_product_or_gate_reexecuted": False,
        "original_scope": "historical public58 and compiler d3e2",
        "current_F299_D93_native_or_install_qualified": False,
        "nested_tar_payloads_decoded": False, "whole_zip_reads": {}}
    status = 1
    try:
        job = github.api("/actions/jobs/" + str(JOB))
        run = github.api("/actions/runs/" + str(RUN))
        old.need(job["run_id"] == RUN and job["conclusion"] == "success"
                 and job["status"] == "completed" and run["head_sha"] == HEAD,
                 "exact original completed prepare job required")
        report["original_job"] = job
        retained = [0]
        for item in ITEMS:
            metadata = github.artifact(item, RUN, HEAD)
            path = old.download(github, item, output)
            complete = old.complete_zip(path, item[0], clock, retained)
            old.need(complete["whole_zip_before_after_sha256"] == item[3],
                     "complete original ZIP pin differs")
            old.need(github.artifact(item, RUN, HEAD) == metadata, "original artifact changed")
            complete.update(artifact=metadata, downloaded_zip=old.pin(path.read_bytes()))
            report["whole_zip_reads"][item[0]] = projection(complete, item[0])
        preparation = report["whole_zip_reads"]["preparation"]["selected_full_members"]
        build = report["whole_zip_reads"]["build"]["selected_full_members"]
        source = report["whole_zip_reads"]["source"]["selected_full_members"]
        owner = old.decode(raw_member(preparation["hia-runtime-native-preparation/preparation-result.json"]))
        terminal = old.decode(raw_member(preparation["hia-runtime-native-preparation/prepare.stdout"]))
        seal = old.decode(raw_member(source["source-seal.json"]))
        cold = old.decode(raw_member(build["compiler-cold.json"]))
        cold_owner = old.decode(raw_member(build["compiler-cold.cold/process-owner.json"]))
        prepared_raw = raw_member(build["prepared-report.json"])
        native_seal_rows = [row for row in report["whole_zip_reads"]["build"]["members_inventory"]
                            if row["path"] == "native-build.json"]
        old.need(len(native_seal_rows) == 1, "one complete native-build seal required")
        native_seal = native_seal_rows[0]
        old.need(owner["status"] == "CURRENT_PREPARATION_PASS" and owner["current_source_head"] == HEAD
                 and owner["prepare_returncode"] == 0 and owner["interrupted_signal"] is None
                 and len(owner["guards"]) == 6 and all(x["returncode"] == 0 for x in owner["guards"])
                 and owner["cleanup"]["complete"] is True and owner["cleanup"]["observed_echild"] is True
                 and owner["cleanup"]["remaining_children"] == [], "original prepare ownership incomplete")
        old.need(terminal["status"] == "NATIVE_BUILD_READY"
                 and terminal["prepared_sha256"] == native_seal["sha256"]
                 == seal["prepared_sha256"] and seal["status"] == "FRESH_PREPARED_SOURCE_SEALED"
                 and seal["current_source_head"] == HEAD, "complete original report terminal seal differs")
        old.need(cold["status"] == "COLD_SELFHOST_REPLAY_PASS"
                 and cold["qualification_wall_limit_seconds"] == 180
                 and cold["cleanup_wall_limit_seconds"] == 3
                 and cold_owner["returncode"] == 0 and cold_owner["timed_out"] is False
                 and cold_owner["exit_observed_before_deadline"] is True
                 and cold_owner["cleanup"]["complete"] is True
                 and cold_owner["cleanup"]["observed_echild"] is True, "original cold owner incomplete")
        report.update(status="COMPLETE_ORIGINAL_PREPARE_THREE_ZIP_READBACK",
            terminal_seal=seal, preparation_owner=owner, cold_owner=cold_owner,
            cold_wall_elapsed_ns=cold["wall_elapsed_ns"], complete_prepared_report=old.pin(prepared_raw),
            complete_native_build_seal={"bytes": native_seal["bytes"], "sha256": native_seal["sha256"]},
            retained_original_bytes=retained[0])
        report["seconds"] = time.monotonic() - clock.started
        raw = old.encoded(report)
        old.durable(output / "complete-readback.json", raw)
        summary = {key: value for key, value in report.items() if key != "whole_zip_reads"}
        summary["whole_zip_reads"] = {name: {
            key: group[key] for key in ("artifact", "downloaded_zip", "members", "logical_bytes",
                                        "all_member_crc_and_sha256", "whole_zip_before_after_sha256")}
            for name, group in report["whole_zip_reads"].items()}
        summary["complete_report"] = old.pin(raw)
        old.durable(output / "summary.json", old.encoded(summary))
        clock.remaining()
        report["custody"] = publish(github, raw, summary)
        clock.remaining()
        status = 0
    except BaseException as error:
        report["status"] = "HOLD"
        report["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        report["seconds"] = time.monotonic() - clock.started
        terminal_report = {key: value for key, value in report.items()
                           if key not in ("whole_zip_reads", "original_job", "preparation_owner", "cold_owner")}
        old.durable(output / "terminal.json", old.encoded(terminal_report))
    try:
        clock.remaining()
        print("HIA_R5_PREPARE_READBACK " + json.dumps(terminal_report, sort_keys=True), flush=True)
        clock.remaining()
    except BaseException as error:
        old.durable(output / "late-terminal.json", old.encoded({
            "status": "HOLD", "error": {"type": type(error).__name__, "message": str(error)},
            "original_terminal": terminal_report}))
        status = 1
    return status

if __name__ == "__main__":
    raise SystemExit(main())
