"""Independently hash every immutable source blob in the fixed 2cf candidate."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
REPO = ROOT / "runtime-portability-audit"
EVIDENCE = ROOT / "audit-evidence/runtime/reader-convergence-413-v2"
CURRENT = "2cfad8b211eb9bb37ddc8ddc7a49db1a6a64e0ed"
PARENT = "413d0984dd5e3cf40909c264a728d69780668d04"
PREVIOUS = "53ce7d73e4e849aea6eeb96d7d0591f6213d626f"
ENV = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}


def git(*args):
    return subprocess.check_output(
        ["git", "-c", "remote.origin.promisor=false", "-C", str(REPO), *args],
        env=ENV, timeout=60,
    )


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def tree(rev):
    found = {}
    for item in git("ls-tree", "-rz", rev).split(b"\0"):
        if not item:
            continue
        header, path = item.split(b"\t", 1)
        mode, kind, oid = header.decode().split()
        name = path.decode()
        assert kind == "blob" and name not in found
        found[name] = {"mode": mode, "git_blob": oid}
    return found


snapshot_raw = (EVIDENCE / "SOURCE_CANDIDATE.json").read_bytes()
manifest_raw = (EVIDENCE / "SOURCE_MANIFEST.json").read_bytes()
relation_raw = (EVIDENCE / "REGENERATION.json").read_bytes()
snapshot, manifest, relation = map(json.loads, (snapshot_raw, manifest_raw, relation_raw))
assert snapshot["commit"] == CURRENT and snapshot["parent_commit"] == PARENT
assert git("show", "-s", "--format=%P", CURRENT).decode().strip() == PARENT
assert git("rev-parse", CURRENT + "^{tree}").decode().strip() == snapshot["tree"] == "a7fbc66b790b09ebe3b70fde7b68df93f7b9f26d"
assert git("rev-parse", PARENT + "^{tree}").decode().strip() == snapshot["parent_tree"] == "1647b6964b2112a2f7ff35bd643568267894d7a8"
assert pin(manifest_raw) == {k: snapshot["source_manifest"][k] for k in ("bytes", "sha256")}
commit_raw = git("cat-file", "commit", CURRENT)
assert commit_raw == base64.b64decode(snapshot["raw_commit_base64"])
assert pin(commit_raw) == {"bytes": snapshot["raw_commit_bytes"], "sha256": snapshot["raw_commit_sha256"]}
current, parent, previous = map(tree, (CURRENT, PARENT, PREVIOUS))
assert len(current) == 8614 and set(current) == set(parent)
changed = {name for name in current if current[name] != parent[name]}
assert len(changed) == 13 and changed == {r["path"] for r in snapshot["changed"]}
listed = {r["path"]: r for r in manifest["files"]}
assert len(listed) == len(manifest["files"]) and set(listed) == set(current)

reader = subprocess.Popen(
    ["git", "-c", "remote.origin.promisor=false", "-C", str(REPO), "cat-file", "--batch"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=ENV,
)
digests = {}
try:
    for name, source in current.items():
        row = listed[name]
        assert all(row[k] == v for k, v in source.items()), name
        oid = source["git_blob"]
        if oid not in digests:
            reader.stdin.write((oid + "\n").encode())
            reader.stdin.flush()
            header = reader.stdout.readline().decode().split()
            assert header == [oid, "blob", str(row["bytes"])], name
            raw = reader.stdout.read(int(header[2]))
            assert len(raw) == int(header[2]) and reader.stdout.read(1) == b"\n", name
            assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == oid
            digests[oid] = pin(raw)
        assert digests[oid] == {k: row[k] for k in ("bytes", "sha256")}, name
finally:
    reader.stdin.close()
    reader.stdout.close()
    assert reader.wait(timeout=30) == 0

full_bytes = sum(r["bytes"] for r in listed.values())
unchanged_bytes = sum(r["bytes"] for n, r in listed.items() if n not in changed)
assert full_bytes == manifest["bytes"] == snapshot["bytes"] == 325723864
assert unchanged_bytes == snapshot["unchanged_parent_bytes"] == 323716548
for row in snapshot["changed"]:
    assert row == listed[row["path"]]
six = set(parent) - set(previous)
assert len(six) == 6 and set(previous) <= set(parent)
assert six == {"hia/" + n for n in relation["all_six_rebuilt_campaign_files_identical_to_actual_parent"]}
for name in six:
    assert current[name] == parent[name]
    row = relation["all_six_rebuilt_campaign_files_identical_to_actual_parent"][name[4:]]
    assert all(listed[name][k] == row[k] for k in ("bytes", "git_blob", "sha256"))
binding = json.loads(git("show", CURRENT + ":hia/native/runtime_mcp_sources.json"))
parent_binding = json.loads(git("show", PARENT + ":hia/native/runtime_mcp_sources.json"))
old_binding = json.loads(git("show", PREVIOUS + ":hia/native/runtime_mcp_sources.json"))
assert len(binding["sources"]) == 2623 and set(binding["sources"]) == set(parent_binding["sources"])
assert len(old_binding["sources"]) == 2617
assert set(binding["sources"]) - set(old_binding["sources"]) == {n[4:] for n in six}
for name, row in binding["sources"].items():
    actual = listed["hia/" + name]
    assert all(actual[k] == row[k] for k in ("bytes", "sha256")), name

report = {
    "schema": "hia.audit.runtime-413-convergence-full-tree-review.v1",
    "passed": True, "commit": CURRENT, "tree": snapshot["tree"], "parent": PARENT,
    "all_source_files": len(current), "all_source_bytes": full_bytes,
    "unique_blobs_fully_read": len(digests),
    "unique_blob_bytes_fully_read": sum(r["bytes"] for r in digests.values()),
    "all_git_blobs_modes_sha256_extents_checked": True,
    "changed_files": 13, "unchanged_parent_files": 8601, "added_or_deleted_paths": 0,
    "changed": [listed[n] for n in sorted(changed)],
    "all_six_external_campaign_sources_retained_exactly": sorted(six),
    "current_complete_binding_domain": 2623, "original53_complete_binding_domain": 2617,
    "binding_names_equal_complete413_domain": True,
    "snapshot": pin(snapshot_raw), "manifest": pin(manifest_raw), "regeneration": pin(relation_raw),
    "only_immutable_git_objects_checked_here": True,
    "assertion_tests_executed_by_this_review": False,
    "whole_current_assertion_gate_pass_claimed": False,
    "original300_second_gate_qualified": False,
    "native_or_installation_qualification_transferred": False,
}
out = ROOT / "audit-evidence/root/runtime-413-convergence-full-tree-review.json"
out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
print(json.dumps({"passed": True, "path": str(out), "pin": pin(out.read_bytes()),
                  "files": len(current), "fully_read_unique_blob_bytes": report["unique_blob_bytes_fully_read"]}, indent=2))
