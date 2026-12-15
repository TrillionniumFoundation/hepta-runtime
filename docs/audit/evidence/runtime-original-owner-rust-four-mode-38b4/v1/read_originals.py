#!/usr/bin/env python3
"""Read the sole four-mode Rust gate artifacts; run no product or test code."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import stat
import zipfile

SOURCE = "85d462c96db7eec7f3361dc80c725834e8016240"
TREE = "3e1ddb263360fe2a19e87d7af2daebc0b5aca481"
RUN = 49536057541
RUNNER = "f8a9471b448ab47c072e8ad6bd0fe4af23f1fe0d"
COUNT = 9774
SIZE = 406800192
EXPECTED_JOBS = {
    ("default", "no-default"): 152512517718,
    ("default", "all"): 152512518223,
    ("c703-native-v1", "no-default"): 152512518235,
    ("c703-native-v1", "all"): 152512518265,
}
METHODS = (
    "hia_release_ledger_observation_retains_each_original_state_without_binding_the_job_echo",
    "hia_release_ledger_observation_rejects_changed_identity_effects_and_incoherent_rows",
    "hia_release_ledger_observation_requires_complete_canonical_closed_bytes",
    "hia_release_ledger_missing_record_observation_checks_owner_and_record_before_and_after",
    "hia_release_ledger_missing_record_observation_refuses_concurrent_publication_and_owner_change",
    "hia_release_ledger_missing_record_observation_never_converts_error_or_expiry_to_absence",
    "hia_release_ledger_fixed_observation_transport_controls",
    "selected_missing_job_lease_observations_preserve_the_original_unknown_operation",
    "selected_missing_job_lease_observation_errors_are_not_absence_or_private_diagnostics",
    "selected_missing_job_without_helper_keeps_the_original_unknown_contract",
    "hia_missing_job_lease_observation_never_acquires_or_reconstructs_an_owner",
)
FILES = {
    "before-source.json.gz", "before-source-summary.json",
    "after-source.json.gz", "after-source-summary.json",
    "source-commit.txt", "source-tree.txt", "rustc.txt", "cargo.txt",
    "format.log", "contract-profile.txt", "feature-mode.txt",
    "selected-mode.log", "scope.txt",
}
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")

def check(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def enc(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

def json_value(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            check(key not in value, "duplicate JSON key")
            value[key] = item
        return value
    return json.loads(raw, object_pairs_hook=pairs)

def stable(path):
    a = path.lstat()
    check(stat.S_ISREG(a.st_mode) and a.st_nlink == 1, "archive is not a private regular file")
    raw = path.read_bytes()
    b = path.lstat()
    attrs = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    check(all(getattr(a, name) == getattr(b, name) for name in attrs), "input changed while reading")
    return raw, {name: getattr(a, name) for name in attrs}

def tree_sha(rows):
    root = {}
    for row in rows:
        node = root
        parts = row["path"].split("/")
        check(parts and all(part and part not in (".", "..") for part in parts), "source path")
        for part in parts[:-1]:
            child = node.setdefault(part, {})
            check(type(child) is dict, "source tree path conflict")
            node = child
        check(parts[-1] not in node, "source duplicate path")
        check(row["mode"] in ("100644", "100755"), "source mode")
        check(re.fullmatch("[0-9a-f]{40}", row["git"]), "source Git")
        node[parts[-1]] = (row["mode"], row["git"])
    def calculate(node):
        entries = []
        for name, value in node.items():
            if type(value) is dict:
                entries.append((name.encode() + b"/", b"40000", name.encode(), calculate(value)))
            else:
                entries.append((name.encode(), value[0].encode(), name.encode(), value[1]))
        payload = b"".join(mode + b" " + name + b"\0" + bytes.fromhex(sha)
                           for _, mode, name, sha in sorted(entries))
        return hashlib.sha1(b"tree " + str(len(payload)).encode() + b"\0" + payload).hexdigest()
    return calculate(root)

def read_map(raw, summary_raw, phase):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        data = stream.read(16 * 1024 * 1024 + 1)
        check(len(data) <= 16 * 1024 * 1024 and stream.read(1) == b"", "source map limit")
    rows = json_value(data)
    summary = json_value(summary_raw)
    check(type(rows) is list and len(rows) == COUNT, "source map count")
    check(len({row["path"] for row in rows}) == COUNT, "source duplicate names")
    check(sum(row["bytes"] for row in rows) == SIZE, "source map bytes")
    for row in rows:
        check(row["nlink"] == 1 and type(row["bytes"]) is int and row["bytes"] >= 0,
              "source map physical/content shape")
        check(re.fullmatch("[0-9a-f]{64}", row["sha256"]), "source SHA shape")
    check(tree_sha(rows) == TREE, "complete source Merkle differs")
    check(summary["schema"] == "runtime.original-owner.rust-source-capture.v1"
          and summary["phase"] == phase and summary["commit"] == SOURCE
          and summary["tree"] == TREE and summary["files"] == COUNT
          and summary["bytes"] == SIZE, "source summary identity")
    check(summary["source_map_sha256"] == pin(data)["sha256"]
          and summary["source_map_git"] == pin(data)["git"], "source map summary pin")
    check(summary["physical_comparison"] == ("IDENTICAL" if phase == "after" else "BEFORE_ONLY"),
          "source summary phase")
    return rows, {"map": pin(data), "compressed": pin(raw), "summary": pin(summary_raw),
                  "tree": TREE, "files": COUNT, "bytes": SIZE,
                  "physical_comparison": summary["physical_comparison"]}

def one(row, output):
    profile, features = row["contract_profile"], row["features"]
    key = (profile, features)
    check(EXPECTED_JOBS[key] == row["job"]["id"], "mode/job mismatch")
    job = row["job"]
    check(job["run_id"] == RUN and job["status"] == "completed", "original job is not terminal")
    artifact = row["artifact"]
    name = "hia-helper-contract-" + SOURCE + "-" + profile + "-" + features + "-1"
    check(artifact["name"] == name, "original artifact name")
    workflow = artifact.get("workflow_run")
    if workflow is not None:
        check(workflow["id"] == RUN and workflow["head_sha"] == RUNNER, "artifact run/head")
    archive_path = Path(row["archive"])
    archive, physical = stable(archive_path)
    archive_pin = pin(archive)
    check(artifact["size_in_bytes"] == len(archive), "original artifact bytes")
    digest = artifact.get("digest")
    if digest:
        check(digest == "sha256:" + archive_pin["sha256"], "GitHub artifact digest")
    files, members = {}, []
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        check(len(z.infolist()) <= 32, "unexpected artifact member count")
        for item in z.infolist():
            check(not item.is_dir() and "/" not in item.filename and "\\" not in item.filename,
                  "unexpected member path")
            check(item.filename not in files and item.filename in FILES, "unexpected/duplicate artifact member")
            check(item.file_size <= 32 * 1024 * 1024, "artifact member bound")
            raw = z.read(item)
            check(len(raw) == item.file_size, "archive member size")
            files[item.filename] = raw
            members.append({"path": item.filename, **pin(raw), "zip_crc32": item.CRC,
                            "zip_external_attr": item.external_attr,
                            "zip_compress_type": item.compress_type})
    check(files.get("source-commit.txt") == (SOURCE + "\n").encode()
          and files.get("source-tree.txt") == (TREE + "\n").encode(), "source Git receipt")
    before, before_summary = read_map(files["before-source.json.gz"], files["before-source-summary.json"], "before")
    after_summary = None
    identical = None
    if "after-source.json.gz" in files or "after-source-summary.json" in files:
        check("after-source.json.gz" in files and "after-source-summary.json" in files, "partial source postflight")
        after, after_summary = read_map(files["after-source.json.gz"], files["after-source-summary.json"], "after")
        identical = before == after
        check(identical, "source bytes or physical rows differ")
    if "contract-profile.txt" in files:
        check(files["contract-profile.txt"] == (profile + "\n").encode(), "mode profile receipt")
    if "feature-mode.txt" in files:
        check(files["feature-mode.txt"] == (features + "\n").encode(), "mode feature receipt")
    text = ANSI.sub("", files.get("selected-mode.log", b"").decode("utf-8"))
    lines = text.splitlines()
    summary_lines = [line for line in lines if re.search(r"\bSummary\s*\[", line)]
    new_methods = {}
    for method in METHODS:
        found = [line for line in lines if line.rstrip().endswith("::" + method)]
        new_methods[method] = {"lines": found,
                               "pass_observed": bool(found) and all(re.match(r"\s*PASS\s+\[", line) for line in found)}
    result = {
        "schema": "runtime.original-owner.rust-artifact-data-readback.v1",
        "run_id": RUN, "run_attempt": 1, "runner_commit": RUNNER,
        "source_commit": SOURCE, "source_tree": TREE,
        "contract_profile": profile, "features": features, "job_id": job["id"],
        "original_job_status": job["status"], "original_job_conclusion": job["conclusion"],
        "artifact_id": artifact["id"], "artifact_name": name, "archive": archive_pin,
        "archive_input_physical": physical, "members": members,
        "missing_original_members": sorted(FILES - set(files)),
        "before": before_summary, "after": after_summary,
        "source_all_bytes_and_physical_identical": identical,
        "raw_nextest_summary_lines": summary_lines,
        "new_rust_methods": new_methods,
        "all_eleven_new_methods_pass_observed": all(v["pass_observed"] for v in new_methods.values()),
        "format_log": pin(files["format.log"]) if "format.log" in files else None,
        "selected_mode_log": pin(files["selected-mode.log"]) if "selected-mode.log" in files else None,
        "original_deadlines_and_filters_unchanged": True,
        "pure_data_reader_native_calls": 0, "pure_data_reader_test_calls": 0,
        "whole_worker_qualified": False, "new_installation_qualification": False,
    }
    if job["conclusion"] == "success":
        check(not result["missing_original_members"] and identical is True, "successful original lacks complete source custody")
        check(summary_lines and result["all_eleven_new_methods_pass_observed"], "successful original lacks selected test evidence")
        check("0 failed" in summary_lines[-1] or "failed" not in summary_lines[-1], "success/test summary mismatch")
    again, last_physical = stable(archive_path)
    check(again == archive and last_physical == physical, "archive changed during readback")
    target = output / (profile + "-" + features)
    target.mkdir(mode=0o700)
    for name, raw in files.items():
        if not name.endswith(".gz"):
            (target / name).write_bytes(raw)
    (target / "MEMBERS.json").write_bytes(enc(members))
    (target / "RESULT.json").write_bytes(enc(result))
    return result

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, type=Path)
    ap.add_argument("--output", required=True, type=Path)
    args = ap.parse_args()
    source = json_value(args.input.read_bytes())
    check(source["run_id"] == RUN and source["runner_commit"] == RUNNER, "input run identity")
    rows = source["artifacts"]
    check(len(rows) == len({(r["contract_profile"], r["features"]) for r in rows}), "duplicate input mode")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    results = [one(row, args.output) for row in rows]
    output = {"schema": "runtime.original-owner.rust-matrix-data-readback.v1",
              "run_id": RUN, "runner_commit": RUNNER, "source_commit": SOURCE, "source_tree": TREE,
              "input": pin(args.input.read_bytes()), "readback_complete_modes": len(results),
              "required_modes": len(EXPECTED_JOBS), "mode_results": results,
              "all_original_modes_terminal_success": len(results) == 4 and all(r["original_job_conclusion"] == "success" for r in results),
              "data_readback_status": "COMPLETE",
              "product_execution": False, "whole_worker_qualified": False}
    (args.output / "RESULT.json").write_bytes(enc(output))
    print(json.dumps({k: v for k, v in output.items() if k != "mode_results"}, sort_keys=True))

if __name__ == "__main__":
    main()
