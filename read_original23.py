"""Independently read the completed original CI capture; never execute tests."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import shutil
import zipfile
import yaml

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parent
RUN = 47264927805
JOB = 144813115887
HEAD = "3d02d5ff79dd844e4721d87e86679bf30a400596"
PRODUCT = "3b623b54cc5326736f6e23a5ca826f0de7c68326"
SOURCE_TREE = "8bff88d3c3a6ba43b00d61398b64530d2278c607"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def load(path):
    return json.loads(path.read_bytes())


def main():
    originals = ROOT / "original-source"
    originals.mkdir(exist_ok=True)
    expected = {"original-ci.yml": "1f6e824c442b818510f96676ec9050b3fd629298",
                "runtime-r9-staged-original-acceptance.yml": "5a9e5fc04f4041f0eb099f3d36f66a9a5b96d129",
                "staged-source-pins.json": "6c7ce68dd9f96f0d34b63d0c9032fca0934b06c3",
                "staged-command-proof.json": "8b4b9318d0dd3f5f3cf332c8c0c12cd0cd142426"}
    for name, blob in expected.items():
        raw = (WORK / name).read_bytes()
        assert pin(raw)["git_blob"] == blob, name
        (originals / name).write_bytes(raw)
    original = yaml.safe_load((originals / "original-ci.yml").read_bytes())
    staged = yaml.safe_load((originals / "runtime-r9-staged-original-acceptance.yml").read_bytes())
    oj = original["jobs"]["runtime-head-ci"]
    sj = staged["jobs"]["runtime-r9-staged-original"]
    assert sj["timeout-minutes"] == oj["timeout-minutes"] == 150
    assert sj["runs-on"] == oj["runs-on"] == "ubuntu-24.04"
    assert staged["env"] == original["env"] == {"CARGO_INCREMENTAL": "0", "CARGO_BUILD_JOBS": "1"}
    assert staged["permissions"] == {"contents": "read"}
    originals_steps = [s for s in oj["steps"] if "run" in s]
    assert len(originals_steps) == 23
    names = [s["name"] for s in originals_steps]
    actual_steps = [s for s in sj["steps"] if s.get("name") in names]
    assert [s["name"] for s in actual_steps] == names
    run = load(ROOT / "metadata/run.json")
    jobs = load(ROOT / "metadata/jobs.json")
    assert run["id"] == RUN and run["head_sha"] == HEAD and run["conclusion"] == "success"
    assert run["status"] == "completed" and run["run_attempt"] == 1
    job = next(j for j in jobs["jobs"] if j["id"] == JOB)
    assert job["status"] == "completed" and job["conclusion"] == "success"
    steps = {s["name"]: s for s in job["steps"]}
    captured = ROOT / "15812719470"
    records = [load(p) for p in captured.glob("*.result.json")]
    assert len(records) == 25 and all(r["exit_code"] == 0 for r in records)
    by_hash = {}
    for r in records:
        label = r["label"]
        command = (captured / (label + ".command")).read_bytes()
        assert hashlib.sha256(command).hexdigest() == r["command_sha256"]
        assert r["command_sha256"] not in by_hash
        by_hash[r["command_sha256"]] = (r, command)
        for stream in ("stdout", "stderr"):
            data = (captured / (label + "." + stream)).read_bytes()
            assert r[stream] == {k: v for k, v in pin(data).items() if k != "git_blob"}
    rows = []
    for before, after in zip(originals_steps, actual_steps):
        assert before["run"] == after["run"]
        assert before.get("env", {}) == {k: v for k, v in after.get("env", {}).items()
                                         if k != "HEPTA_METADATA_CAPTURE_LABEL"}
        raw = before["run"].encode()
        digest = hashlib.sha256(raw).hexdigest()
        record, command = by_hash[digest]
        assert command == raw
        api = steps[before["name"]]
        assert api["status"] == "completed" and api["conclusion"] == "success"
        rows.append({"name": before["name"], "original_command": pin(raw),
                     "capture_label": record["label"], "actual": record, "api_step": api})
    before_raw = (captured / "before-source.json").read_bytes()
    after_raw = (captured / "after-source.json").read_bytes()
    assert before_raw == after_raw
    source = json.loads(before_raw)
    assert source["head"] == HEAD and source["product"] == PRODUCT
    assert source["source_tree"] == SOURCE_TREE and source["tracked_source_status"] == ""
    tree = load(ROOT / "metadata/src-tree.json")
    product_tree = load(ROOT / "metadata/product-tree.json")
    delivery_tree = load(ROOT / "metadata/delivery-tree.json")
    assert {e["path"]: e for e in product_tree["tree"] if e["path"] != ".github"} == {
        e["path"]: e for e in delivery_tree["tree"] if e["path"] != ".github"}
    pg = load(ROOT / "metadata/product-github-tree.json")
    dg = load(ROOT / "metadata/delivery-github-tree.json")
    assert pg["truncated"] is False and dg["truncated"] is False
    pfiles = {e["path"]: e for e in pg["tree"] if e["type"] == "blob"}
    dfiles = {e["path"]: e for e in dg["tree"] if e["type"] == "blob"}
    expected_added = {
        "workflows/runtime-r9-staged-original-acceptance.yml": "5a9e5fc04f4041f0eb099f3d36f66a9a5b96d129",
        "evidence/runtime-r9-staged-original-command-proof.json": "8b4b9318d0dd3f5f3cf332c8c0c12cd0cd142426",
        "evidence/runtime-r9-staged-source-pins.json": "6c7ce68dd9f96f0d34b63d0c9032fca0934b06c3",
        "evidence/runtime-r9-original-rea-data-result.json": "7d9a562a46c689cb1e896f06550c71fd088d1f9c",
        "evidence/runtime-r9-original-rea-data-job.log": "01ee7558138b61153bba13648740fb43e2b6dbfd",
    }
    assert set(dfiles) - set(pfiles) == set(expected_added)
    assert not set(pfiles) - set(dfiles)
    assert all(pfiles[k] == dfiles[k] for k in pfiles)
    assert all(dfiles[k]["sha"] == sha and dfiles[k]["mode"] == "100644" for k, sha in expected_added.items())
    assert tree["sha"] == SOURCE_TREE and tree["truncated"] is False
    entries = {"src/" + e["path"]: e for e in tree["tree"] if e["type"] == "blob"}
    for name in ("Cargo.lock", "Cargo.toml", "rustfmt.toml"):
        entry = next(e for e in product_tree["tree"] if e["path"] == name)
        other = next(e for e in delivery_tree["tree"] if e["path"] == name)
        assert entry == other
        entries[name] = entry
    assert next(e for e in product_tree["tree"] if e["path"] == "src")["sha"] == SOURCE_TREE
    assert next(e for e in delivery_tree["tree"] if e["path"] == "src")["sha"] == SOURCE_TREE
    assert len(source["files"]) == len(entries) == 515
    assert {r["path"] for r in source["files"]} == set(entries)
    for r in source["files"]:
        assert r["blob"] == entries[r["path"]]["sha"]
        assert r["bytes"] == entries[r["path"]]["size"]
    nextest = []
    for label, passed, skipped in (("14", 2768, 46), ("21", 2722, 34)):
        text = (captured / (label + ".stderr")).read_text()
        lines = text.splitlines()
        cases = []
        for line in lines:
            m = re.fullmatch(r"\s*PASS \[\s*([\d.]+)s\] \(\s*(\d+)/(\d+)\) (.+)", line)
            if m:
                cases.append({"ordinal": int(m[2]), "total": int(m[3]), "id": m[4], "seconds_text": m[1]})
        assert len(cases) == passed and [x["ordinal"] for x in cases] == list(range(1, passed + 1))
        assert len({x["id"] for x in cases}) == passed and all(x["total"] == passed for x in cases)
        summary = [line for line in lines if "Summary [" in line]
        assert len(summary) == 1 and f"{passed} tests run: {passed} passed, {skipped} skipped" in summary[0]
        assert not any(re.match(r"\s*(FAIL|TIMEOUT|ABORT|LEAK)\b", line) for line in lines)
        nextest.append({"capture_label": label, "passed": passed, "original_skipped": skipped,
                        "summary": summary[0], "case_ids": cases})
    jsroot = ROOT / "15811864828"
    js = load(jsroot / "qualification.json")
    assert js["qualified"] is True and js["source_bytes_unchanged"] is True
    assert all(v is True for v in js["gates"].values())
    for name, expected_pin in js["artifacts"].items():
        assert {k: v for k, v in pin((jsroot / name).read_bytes()).items() if k != "git_blob"} == expected_pin
    assert (jsroot / "baseline-graph.json").read_bytes() == (jsroot / "recovery-graph.json").read_bytes()
    assert js["cleanup"]["manual_worker_sigkill_sent"] is False
    assert js["cleanup"]["parent"]["owner_reaped"] is True
    assert js["cleanup"]["parent"]["exit_code"] == 0
    assert js["runtime"]["sha256"] == js["runtime_copy_sha256_after"]
    back = load(ROOT / "15812213937/report.json")
    assert back["status"] == "PASS" and len(back["cases"]) == 2
    assert back["image_sha256"] == js["runtime"]["sha256"]
    assert back["all_replies_before_stderr_release"] and back["original_error_responses_equal"]
    assert back["installed_image_unchanged"] and back["production_modified"] is False
    for c in back["cases"]:
        assert c["returncode"] == 0 and c["stdout_eof"] and c["stderr_eof"]
        assert c["stderr_one_byte_write_refused_before_call"] and c["audit_refusal_file_unchanged"]
        assert not c["cleanup_signals"]
    artifacts = load(ROOT / "metadata/artifacts.json")["artifacts"]
    downloads = load(ROOT / "download-manifest.json")
    for a in artifacts:
        raw = (ROOT / (str(a["id"]) + ".zip")).read_bytes()
        assert len(raw) == a["size_in_bytes"] and "sha256:" + hashlib.sha256(raw).hexdigest() == a["digest"]
        d = next(d for d in downloads if d["artifact_id"] == a["id"])
        with zipfile.ZipFile(ROOT / (str(a["id"]) + ".zip")) as z:
            assert z.testzip() is None
            assert len([i for i in z.infolist() if not i.is_dir()]) == len(d["members"])
            for m in d["members"]:
                raw = z.read(m["path"])
                assert raw == (ROOT / str(a["id"]) / m["path"]).read_bytes()
                assert len(raw) == m["bytes"] and hashlib.sha256(raw).hexdigest() == m["sha256"]
    report = {"schema": "hepta.runtime.r9-staged-original-acceptance-readback.v1",
              "run_id": RUN, "job_id": JOB, "delivery_head": HEAD, "source_product": PRODUCT,
              "source_tree": SOURCE_TREE, "original_23_commands": rows,
              "all_original_command_bytes_order_environment_equal": True,
              "all_original_23_returned_zero": True, "original_19_gate_steps_passed": True,
              "original_job_minutes": 150, "source_files": source["files"],
              "source_before_and_after_whole_bytes_equal": True, "source_515_blobs_match_fresh_git_tree": True,
              "delivery_only_added_five_observer_and_data_files": expected_added,
              "all_other_product_tree_paths_exactly_preserved": True,
              "nextest": nextest, "javascript_original_gates": js["gates"],
              "release_image": js["runtime"], "backpressure_original_status": back["status"],
              "full_artifact_member_count": sum(len(d["members"]) for d in downloads),
              "full_artifact_decoded_bytes": sum(m["bytes"] for d in downloads for m in d["members"]),
              "artifacts": artifacts,
              "limits": {"final_R9_frozen": False, "current_fusion_relation_qualified": False,
                         "whole_Hepta_native_installation_qualified": False, "production_activated": False,
                         "independent_custody_old_pin_failure_preserved": True,
                         "unregistered_native_worker43_or_address_experiments": False}}
    (ROOT / "READBACK.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: report[k] for k in ("run_id", "job_id", "delivery_head", "source_product", "source_tree",
          "all_original_23_returned_zero", "original_19_gate_steps_passed", "source_515_blobs_match_fresh_git_tree",
          "full_artifact_member_count", "full_artifact_decoded_bytes")}))


if __name__ == "__main__":
    main()
