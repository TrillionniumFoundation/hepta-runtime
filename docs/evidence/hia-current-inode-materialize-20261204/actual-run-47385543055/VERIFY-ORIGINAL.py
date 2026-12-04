"""Re-read the complete retained original, without starting a native workload."""
import hashlib
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parent
MEMBERS = ROOT / "members"
ARCHIVE_SHA = "4239094956fd02083673d496c9d59a2d6304413852c5f48046404096d81c3026"

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def doc(name):
    return json.loads((MEMBERS / name).read_bytes())

archive = (ROOT / "ORIGINAL.zip").read_bytes()
assert len(archive) == 7237254 and hashlib.sha256(archive).hexdigest() == ARCHIVE_SHA
members = []
with zipfile.ZipFile(ROOT / "ORIGINAL.zip") as z:
    assert len(z.infolist()) == 11
    for entry in z.infolist():
        raw = z.read(entry)
        assert len(raw) == entry.file_size
        assert raw == (MEMBERS / entry.filename).read_bytes()
        members.append({"path": entry.filename, **pin(raw)})

result = doc("RESULT.json")
execution = doc("current-inode-execution.json")
source = doc("SOURCE.json")
outer = doc("qualification.preparation-evidence/source-files.json")
inner = doc("qualification.inode207.inode-source-files.json")
custody = doc("qualification.inode207.inode-source-custody.json")
mapping = doc("qualification.preparation-evidence/source-map.json")
original = doc("qualification.inode207.original.stdout")
public = doc("current-materialize.stdout")
assert source["selected_files"] == outer["current_files"]
assert outer["historical_input_files"] == inner["current_files"]
assert result["current_receipt"] == execution
assert result["normalization"] == mapping == result["source_map"]
assert original | {"inode_source_boundary": custody} == execution["result"]
receipt_identity = public.pop("current_inode_execution_receipt_identity")
receipt_path = public.pop("current_inode_execution_receipt")
assert receipt_identity == pin((MEMBERS / "current-inode-execution.json").read_bytes())
assert public == execution["result"]
assert str(receipt_path).endswith("/current-inode-execution.json")
assert set(inner["current_files"]) - set(inner["retained_files"]) == set(custody["excluded_paths"])
assert set(inner["retained_files"]) - set(inner["current_files"]) == set()
assert len(custody["restored_paths"]) == 9
assert len(custody["excluded_paths"]) == 119
different = {k for k in inner["retained_files"] if inner["retained_files"][k] != inner["current_files"][k]}
assert different == set(custody["restored_paths"])
joined = []
for index, snapshot in enumerate(execution["execution"]["snapshots"]):
    files = inner["retained_files"] if snapshot["root"].endswith(".inode207") else inner["current_files"]
    canonical = (json.dumps(files, sort_keys=True, separators=(",", ":")) + "\n").encode()
    assert pin(canonical) == snapshot["inventory"]
    assert snapshot["files"] == len(files)
    assert snapshot["bytes"] == sum(row["bytes"] for row in files.values())
    assert snapshot["ended_ns"] - snapshot["started_ns"] == snapshot["elapsed_ns"]
    assert snapshot["fresh_complete_scan"] is True
    joined.append({"index": index, "files": len(files), "source_bytes": snapshot["bytes"],
                   "elapsed_ns": snapshot["elapsed_ns"], "complete_inventory": pin(canonical)})
assert len(joined) == 5
assert result["qualification_seconds"] == 840 and result["cleanup_seconds"] == 3
assert result["returncode"] == 0 and result["error"] is None
assert result["status"] == "PASS_SOURCE_COMPOSITION"
assert result["events"][0]["kind"] == "started" and result["events"][1]["kind"] == "reaped"
assert result["events"][0]["pid"] == result["events"][1]["pid"]
assert result["events"][1]["returncode"] == 0
assert result["cleanup"]["complete"] is True
assert result["cleanup"]["observed_echild"] is True
assert result["cleanup"]["remaining_children"] == result["cleanup"]["errors"] == []
assert result["cleanup"]["elapsed_seconds"] <= 3
for name in ["native_executed", "native_gate_qualified", "whole_worker_qualified",
             "historical_pass_relabelled"]:
    assert result[name] is False
for name in ["native_product_qualified", "whole_worker_qualified"]:
    assert execution[name] is False
for name in ["historical_execution_relabelled", "native_product_qualified",
             "original_deadlines_extended", "retained_module_globals_modified",
             "retained_source_files_modified", "snapshot_results_cached"]:
    assert execution["execution"][name] is False
assert execution["execution"]["fresh_scanner_explicitly_selected"] is True
review = {
    "schema": "hepta.current-inode.original-artifact-independent-review.v2",
    "passed": True, "source_commit": result["source_commit"], "source_parent": result["source_parent"],
    "archive": pin(archive), "members": members,
    "complete_source_map_equalities": True,
    "original_materializer_output_plus_exact_inode_boundary": True,
    "public_output_matches_same_execution_receipt": True,
    "all_five_complete_inventory_hashes_joined": joined,
    "fresh_scan_total_ns": sum(x["elapsed_ns"] for x in joined),
    "whole_qualification_elapsed_ns": result["finished_ns"] - result["started_ns"],
    "stage_measurements": result["stages"], "cleanup": result["cleanup"],
    "original_qualification_seconds": 840, "original_cleanup_seconds": 3,
    "retained_exclusions": 119, "retained_restorations": 9,
    "native_execution_qualified": False, "whole_sdk_qualified": False,
    "default_pipeline_selected": False, "controlled_whole_pipeline_speedup_claimed": False,
}
(ROOT / "INDEPENDENT-RESULT-REVIEW.json").write_text(json.dumps(review, sort_keys=True, indent=2) + "\n")
print(json.dumps({"passed": True, "members": len(members), "complete_inventories": len(joined),
                  "fresh_scan_total_ns": review["fresh_scan_total_ns"],
                  "whole_qualification_elapsed_ns": review["whole_qualification_elapsed_ns"]}))

