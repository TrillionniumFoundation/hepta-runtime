#!/usr/bin/env python3
"""Pure-data readback of the original PR475 postmerge run; executes no project code."""
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import zipfile

REPO = "TrillionniumFoundation/hepta-runtime"
RUN = 49610967832
ATTEMPT = 1
JOB = 152779837979
SKIPPED_JOB = 152779840762
HEAD = "f9dfe4f4b7ddebe0f715c051b0a1dac31316fbf9"
TREE = "c52e55d943cded2de5147a31327e250ba5d5fc24"
SOURCES = {
    "ci.yml": (24380, "362d59d08f453d487b443438eb4e57e05307228f"),
    "rea_javascript_cancellation_external.py": (25130, "2c6164c5a66e09bd2132fc6936af0bd76ea36a86"),
    "check_mcp_diagnostic_backpressure.py": (12257, "5735fdbddd901abd3d1264ce0db48b4a3840c1ff"),
}
NAMES = {
    "cancellation": f"rea-js-cancellation-runtime-head-ci-{HEAD}-1",
    "zip": f"rea-zip-preview-{HEAD}-1",
    "backpressure": f"mcp-diagnostic-backpressure-runtime-head-ci-{HEAD}-1",
}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key: " + key)
        out[key] = value
    return out


def decoded(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def require(condition, description):
    if not condition:
        raise ValueError(description)


def member_by_suffix(members, suffix):
    matched = [name for name in members if name == suffix or name.endswith("/" + suffix)]
    require(len(matched) == 1, "expected one member: " + suffix)
    return matched[0], members[matched[0]]


def read_zip(path, metadata):
    raw = path.read_bytes()
    row = {"path": str(path), "original": pin(raw), "members": [], "errors": []}
    digest = metadata.get("digest")
    if digest is not None:
        require(digest == "sha256:" + row["original"]["sha256"], "original ZIP digest mismatch")
    require(type(metadata.get("size_in_bytes")) is int and len(raw) == metadata["size_in_bytes"],
            "original ZIP metadata size mismatch")
    members = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = set()
        for info in archive.infolist():
            name = info.filename
            item = {"name": name, "declared_bytes": info.file_size, "compressed_bytes": info.compress_size,
                    "crc32": f"{info.CRC:08x}", "external_attr": info.external_attr,
                    "zip_mode": info.external_attr >> 16, "is_directory": info.is_dir()}
            row["members"].append(item)
            try:
                p = PurePosixPath(name)
                require(name not in names, "duplicate member")
                names.add(name)
                require(not p.is_absolute() and ".." not in p.parts and "\\" not in name, "unsafe ZIP name")
                require(not stat.S_ISLNK(info.external_attr >> 16), "unexpected symlink member")
                content = archive.read(info)  # reads the complete member and verifies the original CRC
                require(len(content) == info.file_size, "member length mismatch")
                item.update(pin(content))
                item["complete_crc_readback"] = True
                if not info.is_dir():
                    members[name] = content
            except Exception as error:
                item["error"] = {"type": type(error).__name__, "message": str(error)}
                row["errors"].append({"name": name, **item["error"]})
    row["member_count"] = len(row["members"])
    row["file_count"] = len(members)
    row["uncompressed_bytes"] = sum(x.get("bytes", 0) for x in row["members"])
    row["complete_readback"] = not row["errors"]
    return row, members


def cancellation(members, sources):
    name, raw = member_by_suffix(members, "qualification.json")
    q = decoded(raw)
    require(q.get("qualified") is True and not q.get("failure"), "cancellation original did not qualify")
    require(q["harness"]["sha256"] == sources["rea_javascript_cancellation_external.py"]["sha256"],
            "cancellation harness identity")
    expected_gates = {"baseline_mcp_worker_succeeds", "actual_owned_worker_stopped",
                      "cancelled_worker_terminated_and_reaped_by_live_original_owner", "same_owner_next_call_recovers"}
    require(set(q["gates"]) == expected_gates and all(v is True for v in q["gates"].values()), "cancellation gates")
    image = q["runtime"]["sha256"]
    require(bool(re.fullmatch("[0-9a-f]{64}", image)) and q["runtime_copy_sha256_after"] == image, "cancellation image pin")
    require(q["source_bytes_unchanged"] is True, "cancellation source bytes changed")
    cleanup = q["cleanup"]
    require(cleanup.get("manual_worker_sigkill_sent") is False, "manual kill cannot qualify cancellation")
    require(cleanup.get("observed_worker_absent_at_end") is True and cleanup.get("worker_proc_absent_before_parent_close") is True,
            "original worker not reaped")
    require(cleanup.get("parent_alive_before_close") is True, "original parent unavailable before close")
    parent = cleanup["parent"]
    require(parent["owner_reaped"] is True and parent["reader_threads_joined"] is True and not parent["reader_errors"],
            "original owner/reader cleanup")
    related = []
    for relative, expected in q["artifacts"].items():
        _, content = member_by_suffix(members, relative)
        require(pin(content)["bytes"] == expected["bytes"] and pin(content)["sha256"] == expected["sha256"],
                "cancellation report artifact mismatch: " + relative)
        related.append(relative)
    fixture_sources = []
    for absolute, digest in q["fixture"]["source_sha256"].items():
        _, content = member_by_suffix(members, "inputs/" + PurePosixPath(absolute).name)
        require(hashlib.sha256(content).hexdigest() == digest, "cancellation actual authored input mismatch")
        fixture_sources.append(PurePosixPath(absolute).name)
    return {"original_report": {"member": name, **pin(raw)}, "qualified": True, "image_sha256": image,
            "scope": q["scope"], "gates": q["gates"], "cleanup": cleanup,
            "report_member_bindings_checked": len(related), "fixture_source_bindings_checked": len(fixture_sources),
            "not_whole_worker_or_language_qualification": True}


def zip_structure(members):
    observed_name, observed_raw = member_by_suffix(members, "observed.json")
    signing_name, signing_raw = member_by_suffix(members, "signing-block-structure.json")
    observed, signing = decoded(observed_raw), decoded(signing_raw)
    for value in (observed, signing):
        require(value["rea_evidence_compatible"] is False and value["coverage"]["status"] == "partial", "ZIP scope widened")
        require(value["normalized_result"]["format"] == "zip", "ZIP normalized format")
    facts = observed["normalized_result"]["header_facts"]
    require(facts["declared_entries"] == facts["checked_central_and_local_entries"] == 4, "ZIP entry count")
    require(facts["apk_structure_hint_only"] is True and facts["legacy_signature_entry_count"] == 1, "APK structural hints")
    require("signature" in " ".join(observed["limitations"]).lower(), "ZIP limitations missing")
    facts = signing["normalized_result"]["header_facts"]
    require(facts["apk_signing_block_structure_present"] is True and facts["apk_signing_block_id_pairs"] == 1,
            "APK signing-block framing")
    require(facts["apk_v2_scheme_id_present"] is True and facts["apk_v3_scheme_id_present"] is False, "APK scheme framing")
    require("NOT cryptographic" in " ".join(signing["limitations"]), "cryptographic scope missing")
    negatives = {}
    for invalid in ("truncated", "duplicate", "bad-apk-signing-block", "bad-local-crc"):
        _, stdout = member_by_suffix(members, invalid + ".out")
        _, stderr = member_by_suffix(members, invalid + ".err")
        require(not stdout and bool(stderr), "original invalid ZIP response: " + invalid)
        negatives[invalid] = {"stdout": pin(stdout), "stderr": pin(stderr)}
    return {"reports": [{"member": observed_name, **pin(observed_raw)}, {"member": signing_name, **pin(signing_raw)}],
            "structural_checks_passed": True, "original_negatives": negatives,
            "cryptographic_signature_verification": False, "rea_evidence_compatible": False}


def backpressure(members, sources):
    name, raw = member_by_suffix(members, "report.json")
    q = decoded(raw)
    require(q["source_commit"] == HEAD and q["source_tree"] == TREE and q["tracked_status"] == "", "backpressure source identity")
    require(q["source_script_sha256"] == sources["check_mcp_diagnostic_backpressure.py"]["sha256"], "backpressure harness identity")
    require(q["status"] == "PASS" and q["all_replies_before_stderr_release"] is True and q["installed_image_unchanged"] is True
            and q["original_error_responses_equal"] is True, "backpressure result")
    require(q["whole_release_qualified"] is False and q["production_modified"] is False, "backpressure finite scope")
    cases = q["cases"]
    require(len(cases) == 2 and [x["trace_enabled"] for x in cases] == [False, True], "backpressure original two cases")
    for case, prefix in zip(cases, ("trace-off", "trace-on")):
        require(not case.get("error") and case["dispatch_refused"] is True and case["returncode"] == 0 and not case["cleanup_signals"],
                "backpressure original case failure")
        require(case["before_release_elapsed_ns"] < 5_000_000_000 and case["response_before_stderr_release"] is not None,
                "response did not meet original deadline")
        for key in ("child_alive_before_release", "stderr_one_byte_write_refused_before_call", "stderr_eof", "stdout_eof",
                    "stderr_collector_stopped", "stdout_only_expected_responses", "audit_refusal_file_unchanged"):
            require(case[key] is True, "backpressure invariant " + key)
        for stream in ("stdout", "stderr"):
            _, content = member_by_suffix(members, prefix + "/" + stream + ".bin")
            require({k: pin(content)[k] for k in ("bytes", "sha256")} == case[stream], "backpressure stream identity")
    require(cases[0]["response_after_stderr_release"] == cases[1]["response_after_stderr_release"], "original errors differ")
    return {"original_report": {"member": name, **pin(raw)}, "status": "PASS", "source_commit": HEAD, "source_tree": TREE,
            "image_sha256": q["image_sha256"], "cases": cases, "whole_release_qualified": False,
            "scope": q["qualification_scope"]}


def main():
    root = Path(sys.argv[1]).absolute()
    report = {"schema": "runtime.pr475.postmerge.original-readback.v1", "repository": REPO, "run": RUN,
              "attempt": ATTEMPT, "job": JOB, "head": HEAD, "tree": TREE, "errors": [], "artifacts": [],
              "project_imported": False, "native_executed": False, "ci_rerun": False, "deployment": False,
              "old_premerge_results_transferred": False}
    sources = {}
    for file, expected in SOURCES.items():
        raw = (root / "source-inputs" / file).read_bytes()
        actual = pin(raw)
        require((actual["bytes"], actual["git_blob"]) == expected, "fixed source input: " + file)
        sources[file] = actual
    report["reader_source_inputs"] = sources
    run_raw = (root / "ORIGINAL_RUN.json").read_bytes()
    jobs_raw = (root / "ORIGINAL_JOBS.json").read_bytes()
    log_raw = (root / "ORIGINAL_JOB.log").read_bytes()
    manifest_raw = (root / "DOWNLOADS.json").read_bytes()
    report["originals"] = {"run": pin(run_raw), "jobs": pin(jobs_raw), "full_log": pin(log_raw), "downloads": pin(manifest_raw)}
    run, jobs, downloads = decoded(run_raw), decoded(jobs_raw), decoded(manifest_raw)
    require(run["id"] == RUN and run["run_attempt"] == ATTEMPT and run["head_sha"] == HEAD and run["event"] == "push", "original run identity")
    require(run["status"] == "completed", "original run not terminal")
    exact = next(x for x in jobs["jobs"] if x["id"] == JOB)
    skipped = next(x for x in jobs["jobs"] if x["id"] == SKIPPED_JOB)
    require(exact["run_id"] == RUN and exact["head_sha"] == HEAD and exact["status"] == "completed", "exact job identity/terminal")
    require(skipped["conclusion"] == "skipped", "prospective push semantics changed")
    report["official"] = {"run_conclusion": run["conclusion"], "exact_job": exact, "prospective_job": skipped}
    clean_log = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", log_raw.decode("utf-8"))
    require("SOURCE_HEAD_SHA=" + HEAD in clean_log, "source marker absent from original log")
    summaries = []
    for match in re.finditer(r"Summary\s+\[([^\]]+)\]\s+([0-9,]+) tests run:\s*([^\r\n]+)", clean_log):
        tail = match.group(3)
        counts = {key: int(m.group(1).replace(",", "")) for key in ("passed", "skipped", "failed", "timed out")
                  if (m := re.search(r"([0-9,]+) " + re.escape(key), tail))}
        summaries.append({"raw": match.group(0), "elapsed_literal": match.group(1),
                          "tests_run": int(match.group(2).replace(",", "")), "counts": counts})
    report["nextest_summaries"] = summaries
    if run["conclusion"] == "success":
        require(exact["conclusion"] == "success" and len(summaries) == 2, "successful original Rust summaries")
        for row, feature_mode in zip(summaries, ("--all-features", "--no-default-features")):
            row["feature_mode"] = feature_mode
            require(row["counts"].get("passed") == row["tests_run"] and row["counts"].get("failed", 0) == 0
                    and row["counts"].get("timed out", 0) == 0, "original nextest failure")
    require(set(downloads) <= set(NAMES), "unexpected artifact category")
    report["missing_artifact_categories"] = sorted(set(NAMES) - set(downloads))
    if run["conclusion"] == "success" and report["missing_artifact_categories"]:
        report["errors"].append({"error": "successful original workflow lacks expected artifact categories",
                                 "missing": report["missing_artifact_categories"]})
    checks = {}
    for category, expected_name in NAMES.items():
        if category not in downloads:
            continue
        item = downloads[category]
        row = {"category": category, "metadata": item["metadata"]}
        report["artifacts"].append(row)
        try:
            metadata = item["metadata"]
            require(metadata["name"] == expected_name and metadata.get("expired") is False, "artifact metadata/name")
            if metadata.get("workflow_run") is not None:
                require(metadata["workflow_run"]["id"] == RUN and metadata["workflow_run"]["head_sha"] == HEAD,
                        "artifact workflow identity")
            data, members = read_zip(Path(item["path"]), metadata)
            row.update(data)
            require(data["complete_readback"], "member readback failed")
            check = cancellation(members, sources) if category == "cancellation" else (zip_structure(members) if category == "zip" else backpressure(members, sources))
            row["semantic_readback"] = check
            checks[category] = check
        except Exception as error:
            row["error"] = {"type": type(error).__name__, "message": str(error)}
            report["errors"].append({"category": category, **row["error"]})
    if "cancellation" in checks and "backpressure" in checks:
        report["same_actual_release_image"] = checks["cancellation"]["image_sha256"] == checks["backpressure"]["image_sha256"]
        if not report["same_actual_release_image"]:
            report["errors"].append({"error": "original finite consumers used different release images"})
    report["available_original_artifact_bytes_completely_read"] = all(row.get("complete_readback") is True for row in report["artifacts"])
    report["status"] = ("READBACK_PASS" if not report["errors"] and run["conclusion"] == "success" else
                        "ORIGINAL_FAILURE_DATA_RECORDED" if run["conclusion"] != "success"
                        and report["available_original_artifact_bytes_completely_read"] else "READBACK_HOLD")
    destination = root / "ORIGINAL_READBACK.json"
    with destination.open("xb") as stream:
        stream.write((json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
    print(json.dumps({"path": str(destination), **pin(destination.read_bytes()), "status": report["status"],
                      "errors": report["errors"], "nextest": summaries,
                      "artifacts": [{"category": x["category"], "original": x.get("original"), "members": x.get("member_count")} for x in report["artifacts"]]}))
    return 0 if report["status"] == "READBACK_PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
