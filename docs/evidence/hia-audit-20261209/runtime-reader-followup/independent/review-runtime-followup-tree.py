"""Verify the follow-up using all previously checked immutable source identities."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
REPO = ROOT / "runtime-portability-audit"
BASE = ROOT / "audit-evidence/runtime/reader-followup-53"
SOURCE = "b00c812619d91b5d6c3fd639312311a240d23bb2"
PARENT = "53ce7d73e4e849aea6eeb96d7d0591f6213d626f"


def git(*args):
    return subprocess.check_output(["git", "-c", "remote.origin.promisor=false", "-C", str(REPO), *args],
                                   env={**os.environ, "GIT_NO_LAZY_FETCH": "1"}, timeout=60)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def tree(rev):
    values = {}
    for item in git("ls-tree", "-rz", rev).split(b"\0"):
        if item:
            header, name = item.split(b"\t", 1)
            mode, kind, oid = header.decode().split()
            assert kind == "blob" and name.decode() not in values
            values[name.decode()] = {"mode": mode, "git_blob": oid}
    return values


snapshot_raw = (BASE / "SOURCE_CANDIDATE.json").read_bytes()
snapshot = json.loads(snapshot_raw)
manifest_raw = (BASE / "SOURCE_MANIFEST.json").read_bytes()
manifest = json.loads(manifest_raw)
assert snapshot["commit"] == SOURCE and snapshot["parent_commit"] == PARENT
assert git("show", "-s", "--format=%P", SOURCE).decode().strip() == PARENT
assert git("rev-parse", SOURCE + "^{tree}").decode().strip() == snapshot["tree"] == "e2b853dc8c7318ff30efff6140aec294f738a54c"
assert pin(manifest_raw) == {k: snapshot["source_manifest"][k] for k in ("bytes", "sha256")}
prior_source = json.loads((ROOT / "audit-evidence/runtime/convergence-39e/SOURCE_MANIFEST.json").read_bytes())
prior_publication = json.loads((ROOT / "audit-evidence/runtime/convergence-publication/PREPARED_PUBLICATION.json").read_bytes())
prior_review = json.loads((ROOT / "audit-evidence/root/runtime-converged-tree-independent-review.json").read_bytes())
assert prior_review["passed"] and prior_review["all_file_modes_git_blobs_and_sha256_independently_checked"]
assert prior_publication["publication_tree"] == git("rev-parse", PARENT + "^{tree}").decode().strip()
prior = {r["path"]: r for r in prior_source["files"]}
for row in prior_publication["evidence_entries"]:
    assert row["path"] not in prior
    prior[row["path"]] = row
parent, current = tree(PARENT), tree(SOURCE)
assert set(prior) == set(parent) == set(current) and len(current) == 8608
for name, row in parent.items():
    assert all(prior[name][key] == row[key] for key in row), name
changed = {name for name in current if current[name] != parent[name]}
assert len(changed) == 13
listed = {r["path"]: r for r in manifest["files"]}
assert set(listed) == set(current) and len(listed) == len(manifest["files"])
checks = []
for name in sorted(current):
    row = listed[name]
    assert all(row[key] == current[name][key] for key in current[name]), name
    if name in changed:
        raw = git("cat-file", "blob", row["git_blob"])
        assert pin(raw) == {k: row[k] for k in ("bytes", "sha256")}, name
        assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == row["git_blob"]
        checks.append({"path": name, "mode": row["mode"], "git_blob": row["git_blob"], **pin(raw)})
    else:
        assert all(row[k] == prior[name][k] for k in ("bytes", "sha256", "git_blob", "mode")), name
assert sum(row["bytes"] for row in listed.values()) == 325517961
assert sum(row["bytes"] for name, row in listed.items() if name not in changed) == 323626741
assert set(changed) == {r["path"] for r in snapshot["changed"]}
binding = json.loads(git("show", SOURCE + ":hia/native/runtime_mcp_sources.json"))
prior_binding = json.loads(git("show", PARENT + ":hia/native/runtime_mcp_sources.json"))
assert set(binding["sources"]) == set(prior_binding["sources"]) and len(binding["sources"]) == 2617
report = {
    "schema": "hia-audit.runtime-followup-tree-independent-review.v1", "passed": True,
    "source_commit": SOURCE, "source_tree": snapshot["tree"], "parent": PARENT,
    "full_files": 8608, "full_bytes": 325517961, "modified_files": 13,
    "unchanged_files": 8595, "added_or_deleted_paths": 0,
    "unchanged_sha256_authority": "Previously independently read Git blobs of the complete3a source plus exact148 published evidence blobs; every parent/current blob and mode still identical.",
    "all13_changed_blobs_independently_read_and_hashed": True,
    "all8608_manifest_members_checked_against_immutable_git_and_prior_full_hashes": True,
    "complete_original_binding_name_domain": 2617, "changed_sources": checks,
    "source_manifest": pin(manifest_raw), "candidate_snapshot": pin(snapshot_raw),
    "previous_source_review": pin((ROOT / "audit-evidence/root/runtime-converged-tree-independent-review.json").read_bytes()),
    "tests_rerun_by_this_tree_review": False, "native_qualification_transferred": False,
    "whole300s_qualified_by_this_review": False,
}
out = ROOT / "audit-evidence/root/runtime-followup-tree-independent-review.json"
out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
print(json.dumps({"passed": True, "report": str(out), "identity": pin(out.read_bytes()),
                  "files": 8608, "changed": 13, "source_names": 2617}, indent=2))
