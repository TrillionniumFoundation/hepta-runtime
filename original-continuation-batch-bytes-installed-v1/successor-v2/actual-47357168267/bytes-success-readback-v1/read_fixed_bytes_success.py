# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read one completed original bytes-group ZIP as data; never run an archive member."""
from __future__ import annotations
import argparse
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import signal
import stat
import sys
import time
import types
import zipfile
import zlib

REPOSITORY = "TrillionniumFoundation/hepta-runtime"
RUN = 47357168267
HEAD = "68c938c834a7d88be8a902d6039ec9de0e5da9ce"
TREE = "d1edeb2e5371cb38dd0e9734499c7377b8970583"
JOB = 145138295484
JOB_NAME = "Complete original bytes group with explicit continuation"
ARTIFACT = {"id": 15856709000,
 "name": "hia-original-shard-6f91f697f1025281f428267b1a871d46bc71fdec-47239181793-1-bytes",
 "bytes": 686980631, "sha256": "8ee37b0580b38acffe20d2d969486d4814afb34bd0897e05d7da429bb94d83a6"}
NATIVE_INVOCATION = "47239181793-1"
NATIVE_SHA256 = "8874e133ecdfaa1fa6a49d6c64a0c8f21dc2cf37aba52df1261d039a5cbfb0c0"
SEAL_SHA256 = "5e48d6e06ed2ac66379d3d8c89f3efb1dc06f67a9bdb3703167b40e60792ed67"
RECIPES = ("runtime_bytes", "text_budget", "line_verify", "editable_content", "view_render",
 "view_render_growth", "view_read", "view_params", "view_call", "runtime_mcp", "line_endpoint",
 "delta", "binary_codec", "policy", "filesystem_public", "text_editor_params")
SEAL = "original-shard.json"
RESULT = "original-shard-report.json"
LIMIT, CLEANUP = 300, 3
MAX_LOGICAL, MAX_MEMBER, MAX_RETAINED_ENCODED = 16 << 30, 64 << 20, 128 << 20
HELPER = {"bytes": 24884, "sha256": "c4763fbe6e8c3aecf807c719690412bc5f24183e37ffbc1bead3dc1fc9b85e0d",
          "git_blob": "710432967953ad93d58dc91cf33997474515ef0c"}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid, st.st_gid,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def read_source(path):
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        pbefore = os.fstat(parent)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and before.st_size < 1 << 20, "ordinary bounded observer source required")
            raw = stream.read((1 << 20) + 1)
            require(len(raw) == before.st_size and stamp(before) == stamp(os.fstat(stream.fileno()))
                    == stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                    "observer source changed while read")
        require(stamp(pbefore) == stamp(os.fstat(parent))
                == stamp(path.parent.lstat()), "observer source directory identity changed")
        return raw, stamp(before)
    finally:
        os.close(parent)

def load_helper(path):
    raw, identity = read_source(path)
    require(pin(raw) == HELPER, "complete original transport helper differs")
    module = types.ModuleType("fixed_original_artifact_transport")
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module, raw, identity

class Budget:
    def __init__(self, start, clock=time.monotonic_ns):
        self.started, self.clock = start, clock
        self.deadline = start + LIMIT * 1000000000
    def remaining(self):
        left = (self.deadline - self.clock()) / 1000000000
        if left <= 0:
            raise TimeoutError("fixed original bytes ZIP 300-second readback deadline")
        return left

def full_hash(stream, budget):
    stream.seek(0)
    digest, size = hashlib.sha256(), 0
    while True:
        budget.remaining()
        raw = stream.read(1 << 20)
        if not raw:
            break
        size += len(raw)
        digest.update(raw)
    return {"bytes": size, "sha256": digest.hexdigest()}

def read_member(zipped, entry, budget):
    require(entry.file_size <= MAX_MEMBER, "selected original report exceeds 64 MiB")
    chunks, size = [], 0
    with zipped.open(entry) as stream:
        while True:
            budget.remaining()
            raw = stream.read(1 << 20)
            if not raw:
                break
            size += len(raw)
            require(size <= entry.file_size, "original report exceeds declared ZIP size")
            chunks.append(raw)
    require(size == entry.file_size, "short original report")
    return b"".join(chunks)

def verify_api(run, jobs, artifact, commit):
    require(run["id"] == RUN and run["run_attempt"] == 1 and run["head_sha"] == HEAD
            and run["status"] == "completed" and run["conclusion"] == "failure"
            and run["repository"]["full_name"] == REPOSITORY,
            "completed original run identity differs")
    require(commit["sha"] == HEAD and commit["tree"]["sha"] == TREE,
            "original continuation tree differs")
    require(type(jobs["total_count"]) is int and jobs["total_count"] <= 100
            and jobs["total_count"] == len(jobs["jobs"]), "complete original jobs page required")
    found = [x for x in jobs["jobs"] if x["id"] == JOB]
    require(len(found) == 1, "original bytes job is missing or duplicated")
    job = found[0]
    require(job["run_id"] == RUN and job["run_attempt"] == 1 and job["head_sha"] == HEAD
            and job["name"] == JOB_NAME and job["status"] == "completed"
            and job["conclusion"] == "success", "original bytes job terminal differs")
    for name in ("Execute every complete original recipe in this group",
                 "Retain complete successful original process and corpus evidence",
                 "Retain complete explicit continuation implementation and deployment receipt"):
        rows = [x for x in job["steps"] if x["name"] == name]
        require(len(rows) == 1 and rows[0]["status"] == "completed"
                and rows[0]["conclusion"] == "success", "original required step differs: " + name)
    started = datetime.datetime.fromisoformat(job["started_at"].replace("Z", "+00:00"))
    completed = datetime.datetime.fromisoformat(job["completed_at"].replace("Z", "+00:00"))
    elapsed = (completed - started).total_seconds()
    require(0 < elapsed <= 2700, "original 45-minute job interval differs")
    require(artifact["id"] == ARTIFACT["id"] and artifact["name"] == ARTIFACT["name"]
            and artifact["size_in_bytes"] == ARTIFACT["bytes"]
            and artifact["digest"] == "sha256:" + ARTIFACT["sha256"]
            and artifact["expired"] is False and artifact["workflow_run"]["id"] == RUN
            and artifact["workflow_run"]["head_sha"] == HEAD, "fixed original artifact differs")
    return {"job": JOB, "name": JOB_NAME, "started_at": job["started_at"],
            "completed_at": job["completed_at"], "whole_job_seconds": elapsed,
            "whole_job_budget_seconds": 2700, "conclusion": "success",
            "parent_run_conclusion": "failure", "parent_failure_preserved": True}

def report_domain(helper, seal, result, result_raw, seal_raw):
    require(hashlib.sha256(seal_raw).hexdigest() == SEAL_SHA256, "original stdout-bound shard seal differs")
    require(type(seal) is dict and set(seal) == {"schema", "binding", "files", "directories", "report_sha256"}
            and seal["schema"] == "hepta.runtime.original-shard.v1"
            and seal["report_sha256"] == hashlib.sha256(result_raw).hexdigest(),
            "complete original shard seal/report binding differs")
    binding = {"group": "bytes", "invocation": NATIVE_INVOCATION,
               "native_sha256": NATIVE_SHA256, "recipes": list(RECIPES)}
    require(seal["binding"] == binding and result["original_shard"] == binding,
            "original producer invocation or complete recipe domain differs")
    require(result["status"] == "ORIGINAL_SHARD_PASS" and result["phase"] == "original_shard_complete"
            and result["rust_comparison_status"] == "PARTIAL"
            and type(result["original_rust_comparisons"]) is dict
            and set(result["original_rust_comparisons"]) == set(RECIPES),
            "original complete group result differs")
    for name in RECIPES:
        require(type(result["original_rust_comparisons"][name]) is dict
                and result["original_rust_comparisons"][name].get("status") == "PASS",
                "original recipe result is not PASS: " + name)
    require(all(result.get(name) is False for name in
                ("production_activated", "whole_runtime_replaced", "old_stack_removal_qualified")),
            "original report promoted its scope")
    files, directories = seal["files"], seal["directories"]
    require(type(files) is dict and files and type(directories) is list
            and len(directories) == len(set(directories)), "original payload namespace type differs")
    dirs = set(directories)
    for name in directories:
        helper.member_parts(name)
    for name, row in files.items():
        parts = helper.member_parts(name)
        require(type(row) is dict and set(row) == {"bytes", "sha256", "mode"}
                and type(row["bytes"]) is int and row["bytes"] >= 0
                and type(row["mode"]) is int and 0 <= row["mode"] <= 0o777
                and type(row["sha256"]) is str and len(row["sha256"]) == 64
                and all(c in "0123456789abcdef" for c in row["sha256"]),
                "original payload leaf pin differs")
        for index in range(1, len(parts)):
            require("/".join(parts[:index]) in dirs, "original payload parent omitted")
    require(not (set(files) & dirs), "original payload file/directory collision")
    process_map = result["rust_recipe_processes"]
    require(type(process_map) is dict and set(process_map) == set(RECIPES),
            "original recipe process map differs")
    names = set()
    for recipe, values in process_map.items():
        require(type(values) is list and all(type(x) is str and x and "/" not in x and "\\" not in x
                for x in values), "original process names differ")
        names.update(values)
    require(names, "original recipe process records are absent")
    checks = []
    for name in sorted(names):
        rows = [x for x in result["checks"] if x.get("name") == name]
        require(len(rows) == 1, "original process check missing or duplicate: " + name)
        row = rows[0]
        require(row["exit_code"] == 0 and row["timed_out"] is False
                and type(row["timeout_seconds"]) is int and row["timeout_seconds"] > 0,
                "original process did not complete under its declared bound")
        checks.append(row)
    selected = {SEAL, RESULT}
    for name in names:
        for suffix in (".stdout", ".stderr"):
            path = name + suffix
            require(path in files, "original full process stream is absent: " + path)
            selected.add("data/" + path)
    selected.update("data/" + name for name in files if name.startswith("original-continuation/")
                    and name.endswith(".json"))
    return files, selected, checks

def scan_zip(helper, archive, expected, destination, budget, report):
    selected_rows = []
    inventory = []
    report["inventory"] = inventory
    report["selected"] = selected_rows
    fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as held:
        before = os.fstat(held.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                "original ZIP must be an ordinary held file")
        require(full_hash(held, budget) == expected, "complete original ZIP pin differs")
        held.seek(0)
        with zipfile.ZipFile(held) as zipped:
            entries = zipped.infolist()
            require(0 < len(entries) <= 1000000
                    and len({x.filename for x in entries}) == len(entries),
                    "original ZIP member set is empty, duplicate or oversized")
            require(sum(x.file_size for x in entries) <= MAX_LOGICAL,
                    "original ZIP logical domain exceeds 16 GiB")
            for entry in entries:
                helper.member_parts(entry.filename)
                require(not entry.is_dir() and not entry.flag_bits & 1
                        and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG),
                        "special, encrypted or directory ZIP member")
            by_name = {x.filename: x for x in entries}
            require(SEAL in by_name and RESULT in by_name, "two original root reports are missing")
            seal_raw = read_member(zipped, by_name[SEAL], budget)
            result_raw = read_member(zipped, by_name[RESULT], budget)
            seal, result = helper.strict_json(seal_raw), helper.strict_json(result_raw)
            files, selected, checks = report_domain(helper, seal, result, result_raw, seal_raw)
            require(set(by_name) == {SEAL, RESULT, *("data/" + name for name in files)},
                    "original ZIP omits or adds a declared shard member")
            encoded = 0
            for name in selected:
                size = by_name[name].file_size
                require(size <= MAX_MEMBER, "selected complete original member exceeds 64 MiB: " + name)
                encoded += 4 * ((size + 2) // 3)
            require(encoded <= MAX_RETAINED_ENCODED, "selected full originals exceed 128 MiB encoded domain")
            with helper.AnchoredDirectory(destination, create=True) as anchor:
                payload = helper.Payload(anchor, budget)
                for entry in entries:
                    budget.remaining()
                    parts = helper.member_parts(entry.filename)
                    with zipped.open(entry) as stream:
                        if entry.filename in selected:
                            identity = payload.write(parts, stream, entry.file_size, entry.CRC)
                            selected_rows.append({"name": entry.filename, **identity})
                        else:
                            digest, crc, size = hashlib.sha256(), 0, 0
                            while True:
                                budget.remaining()
                                raw = stream.read(1 << 20)
                                if not raw:
                                    break
                                size += len(raw)
                                require(size <= entry.file_size, "original ZIP member exceeds its length")
                                digest.update(raw)
                                crc = zlib.crc32(raw, crc)
                            require(size == entry.file_size and (crc & 0xffffffff) == entry.CRC,
                                    "original ZIP member CRC or length differs")
                            identity = {"bytes": size, "sha256": digest.hexdigest(),
                                        "crc32": "%08x" % (crc & 0xffffffff)}
                    if entry.filename.startswith("data/"):
                        expected_leaf = files[entry.filename[5:]]
                        require(identity["bytes"] == expected_leaf["bytes"]
                                and identity["sha256"] == expected_leaf["sha256"],
                                "complete original shard payload pin differs: " + entry.filename)
                    inventory.append({"name": entry.filename, **identity,
                                      "compressed_bytes": entry.compress_size,
                                      "original_external_attr": entry.external_attr})
                report["selected_readback"] = payload.verify()
                anchor.fence()
            report["retained_encoded_bytes"] = encoded
            report["original_reports"] = {SEAL: pin(seal_raw), RESULT: pin(result_raw)}
            report["original_binding"] = seal["binding"]
            report["original_recipe_process_checks"] = checks
            report["original_recipe_statuses"] = {
                key: result["original_rust_comparisons"][key]["status"] for key in RECIPES}
            report["original_elapsed_seconds"] = result.get("original_shard_elapsed_seconds")
            report["original_process_map"] = result["rust_recipe_processes"]
            report["declared_directories"] = seal["directories"]
            report["original_scope_flags"] = {key: result.get(key) for key in
                    ("production_activated", "whole_runtime_replaced", "old_stack_removal_qualified")}
            report["declared_permission_bits_verified_as_metadata_not_restored"] = True
        require(full_hash(held, budget) == expected, "original ZIP changed after complete scan")
        require(stamp(before) == stamp(os.fstat(held.fileno())) == stamp(archive.lstat()),
                "original ZIP identity changed while scanning")
    require(len(inventory) == len(entries), "incomplete original member inventory")
    report["all_zip_members_crc_sha_and_namespace_checked"] = True
    report["logical_bytes"] = sum(x["bytes"] for x in inventory)
    report["member_count"] = len(inventory)
    budget.remaining()

def final_receipt(helper, root, report, budget):
    saved = None
    try:
        budget.remaining()
        saved = helper.durable_json(root / "report.json", report)
        print(json.dumps({"status": report["status"], "report": saved,
                          "elapsed_ns": budget.clock() - budget.started,
                          "original_run": RUN, "original_job": JOB,
                          "native_or_installed_qualification": False}, sort_keys=True), flush=True)
        budget.remaining()
        return report["status"] == "COMPLETE_FIXED_SUCCESS_ARCHIVE_READBACK"
    except BaseException as error:
        helper.durable_json(root / "terminal-hold.json",
            {"status": "HOLD", "first_report": saved, "first_error": report.get("error"),
             "terminal_error": {"type": type(error).__name__, "message": str(error)},
             "same_deadline_ns": budget.deadline, "completed_within_budget": False})
        return False

def main():
    started = time.monotonic_ns()
    budget = Budget(started)
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "reader requires Python -I -B and no optimization")
    require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY,
            "fixed repository execution required")
    root = Path(args.output).absolute()
    root.mkdir(mode=0o700, parents=False, exist_ok=False)
    source = Path(__file__).absolute()
    helper_path = source.with_name("transport_original_artifact.py")
    report = {"schema": "hepta.runtime.r8-fixed-bytes-success-readback.v1", "status": "HOLD",
              "original_run": RUN, "original_job": JOB, "original_artifact": ARTIFACT,
              "original_native_invocation": NATIVE_INVOCATION,
              "historical_compiler": "d3e2c90173cf733e42b299d0c4274df4b593a12f",
              "frozen_runtime": "6f91f697f1025281f428267b1a871d46bc71fdec",
              "observer_wall_seconds": LIMIT, "cleanup_seconds": CLEANUP,
              "logical_limit": MAX_LOGICAL, "per_member_limit": MAX_MEMBER,
              "retained_encoded_limit": MAX_RETAINED_ENCODED,
              "new_run": os.environ.get("GITHUB_RUN_ID"),
              "new_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
              "artifact_programs_executed": False, "new_native_calls": 0,
              "new_runtime_qualification": False, "installed_qualification": False,
              "old_failures_reclassified": False, "commands": [], "error": None}
    require(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0), "an existing watchdog may not be replaced")
    def alarm(*_):
        raise TimeoutError("fixed original bytes ZIP 300-second readback deadline")
    previous = signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, budget.remaining())
    helper = None
    try:
        helper, helper_raw, helper_stamp = load_helper(helper_path)
        self_raw, self_stamp = read_source(source)
        report["observer_sources"] = {source.name: pin(self_raw), helper_path.name: pin(helper_raw)}
        run = helper.api("actions/runs/" + str(RUN), root / "original-run.json", budget, report["commands"])
        jobs = helper.api("actions/runs/" + str(RUN) + "/jobs?per_page=100&filter=latest",
                          root / "original-jobs.json", budget, report["commands"])
        artifact = helper.api("actions/artifacts/" + str(ARTIFACT["id"]),
                              root / "original-artifact.json", budget, report["commands"])
        commit = helper.api("git/commits/" + HEAD, root / "original-commit.json", budget, report["commands"])
        report["original_job_terminal"] = verify_api(run, jobs, artifact, commit)
        archive = root / "original.zip"
        expected = {k: ARTIFACT[k] for k in ("bytes", "sha256")}
        actual = helper.command_to_file(["gh", "api", "repos/" + REPOSITORY +
            "/actions/artifacts/" + str(ARTIFACT["id"]) + "/zip"], archive, ARTIFACT["bytes"],
            budget, report["commands"])
        require(actual == expected, "whole official ZIP download differs")
        scan_zip(helper, archive, expected, root / "selected", budget, report)
        require(read_source(source) == (self_raw, self_stamp)
                and read_source(helper_path) == (helper_raw, helper_stamp),
                "complete observer source changed during readback")
        report["status"] = "COMPLETE_FIXED_SUCCESS_ARCHIVE_READBACK"
        report["elapsed_ns"] = budget.clock() - budget.started
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        report["elapsed_ns"] = budget.clock() - budget.started
    try:
        if helper is None:
            with (root / "early-hold.json").open("x", encoding="utf-8") as stream:
                json.dump(report, stream, sort_keys=True, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            return 1
        return 0 if final_receipt(helper, root, report, budget) else 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)

if __name__ == "__main__":
    raise SystemExit(main())
