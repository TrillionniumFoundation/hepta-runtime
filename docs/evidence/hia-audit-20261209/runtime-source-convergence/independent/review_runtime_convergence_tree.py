"""Read immutable Git objects to review the full converged runtime source tree."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
REPO = ROOT / "runtime-portability-audit"
EVIDENCE = ROOT / "audit-evidence/runtime/convergence-39e"
PARENT = "39e1f996e666b732466a0f33ccd184ec3e6d5bf4"
CURRENT = "3a017a709f8a25617926f67b849d47432bb946b3"
DONOR = "45b28f2bdd87757f03ad1c78db82964402064398"
RECOVERY = "9a042852ff48fb647700f5f722293edf68d71ef2"
FROZEN = "54c3250a13b4cf8a9ad796aa12c671faca174844"


def git(*args):
    return subprocess.check_output(["git", "-c", "remote.origin.promisor=false", "-C", str(REPO), *args],
                                   env={**os.environ, "GIT_NO_LAZY_FETCH": "1"}, timeout=60)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def require(value, message):
    if not value:
        raise AssertionError(message)


def tree(rev):
    result = {}
    for item in git("ls-tree", "-rz", rev).split(b"\0"):
        if not item:
            continue
        head, name = item.split(b"\t", 1)
        mode, kind, oid = head.decode().split()
        require(kind == "blob", "non-blob source entry")
        require(name.decode() not in result, "duplicate source path")
        result[name.decode()] = {"mode": mode, "git_blob": oid}
    return result


snapshot = json.loads((EVIDENCE / "SOURCE_CANDIDATE.json").read_bytes())
manifest_raw = (EVIDENCE / "SOURCE_MANIFEST.json").read_bytes()
manifest = json.loads(manifest_raw)
publication_raw = (EVIDENCE / "PUBLICATION_MANIFEST.json").read_bytes()
publication = json.loads(publication_raw)
require(git("show", "-s", "--format=%P", CURRENT).decode().strip() == PARENT, "actual parent")
require(git("rev-parse", CURRENT + "^{tree}").decode().strip() == snapshot["tree"]
        == "308ee5c106da56636fe570f0b94f9a9ee56c5198", "actual candidate tree")
require(pin(manifest_raw) == {k: snapshot["source_manifest"][k] for k in ("bytes", "sha256")}, "full source manifest pin")
current, parent, donor, recovered, frozen = map(tree, (CURRENT, PARENT, DONOR, RECOVERY, FROZEN))
require(len(current) == 8460 and len(parent) == 8221, "full Git path domains")
require(set(parent) <= set(current), "parent path deleted")
added = set(current) - set(parent)
modified = {name for name in parent if current[name] != parent[name]}
unchanged = set(parent) - modified
require((len(added), len(modified), len(unchanged)) == (239, 15, 8206), "source delta domain")
listed = {row["path"]: row for row in manifest["files"]}
require(len(listed) == len(manifest["files"]) and set(listed) == set(current), "manifest exact file domain")

process = subprocess.Popen(["git", "-c", "remote.origin.promisor=false", "-C", str(REPO), "cat-file", "--batch"],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                           env={**os.environ, "GIT_NO_LAZY_FETCH": "1"})
digest_cache = {}
actual_sizes = {}
total_unique_bytes = 0
try:
    for name, row in current.items():
        require(all(listed[name][key] == row[key] for key in row), "full source Git identity: " + name)
        oid = row["git_blob"]
        if oid not in digest_cache:
            process.stdin.write((oid + "\n").encode())
            process.stdin.flush()
            header = process.stdout.readline().decode().split()
            require(header == [oid, "blob", str(listed[name]["bytes"])], "batch object header: " + name)
            raw = process.stdout.read(int(header[2]))
            require(len(raw) == int(header[2]) and process.stdout.read(1) == b"\n", "complete object body")
            require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == oid, "actual blob identity")
            digest_cache[oid] = hashlib.sha256(raw).hexdigest()
            actual_sizes[oid] = len(raw)
            total_unique_bytes += len(raw)
        require(listed[name]["sha256"] == digest_cache[oid], "complete source SHA256: " + name)
        require(listed[name]["bytes"] == actual_sizes[oid], "complete source extent: " + name)
finally:
    process.stdin.close()
    process.stdout.close()
    require(process.wait() == 0, "Git reader completion")

full_bytes = sum(actual_sizes[row["git_blob"]] for row in current.values())
unchanged_bytes = sum(actual_sizes[current[name]["git_blob"]] for name in unchanged)
require(full_bytes == 318705901, "source bytes")
require(unchanged_bytes == 310615622, "unchanged bytes")

source_entries = {row["path"]: row for row in publication["source_entries"]}
require(len(source_entries) == 254 and set(source_entries) == added | modified, "publication exact source delta")
reused, derived = [], []
for name, row in source_entries.items():
    require(all(row[k] == current[name][k] for k in current[name]), "publication Git tuple")
    require(row["sha256"] == listed[name]["sha256"], "publication source pin")
    require(row["bytes"] == actual_sizes[row["git_blob"]], "publication actual source extent")
    require(row["change"] == ("A" if name in added else "M"), "publication delta kind")
    if row["reuse_remote_blob"]:
        authority = row["remote_blob_authority"]
        require(authority["commit"] == DONOR and donor[authority["path"]] == current[name], "exact donor authority")
        reused.append(name)
    else:
        derived.append(name)
require(len(reused) == 238 and len(derived) == 16, "remote blob reuse domain")
corrected_fixture = sorted(added - set(reused))
require(len(corrected_fixture) == 1 and current[corrected_fixture[0]] == recovered[corrected_fixture[0]], "exact prior-reviewed fixture")

main_paths = ["hia/authoring/main_runtime_composition/" + n for n in
              ("read_relation.py", "compose.py", "rust_inputs.json", "ADMISSION_PROGRAMS.json")]
main_paths += ["hia/authoring/public_observation_composition/author_configuration.py",
               "hia/native/public_observation_config_validation_composition.json"]
require(all(current[name] == frozen[name] for name in main_paths), "six frozen capture members")
selection_paths = ["hia/native/current_hia_compiler_7dffa867.json"] + [
    "hia/authoring/ssh_master_async/" + name for name in
    ("qualify_postfork_7dffa867.py", "read_postfork_7dffa867.py", "test_7dffa867_compiler_provider.py")]
require(all(current[name] == parent[name] for name in selection_paths), "external compiler selection modified")
binding = json.loads(git("show", CURRENT + ":hia/native/runtime_mcp_sources.json"))
previous_binding = json.loads(git("show", PARENT + ":hia/native/runtime_mcp_sources.json"))
require(len(binding["sources"]) == 2617 and set(binding["sources"]) == set(previous_binding["sources"]), "original complete binding domain")
for row in publication["evidence_entries"]:
    require(row["path"].startswith("docs/evidence/hia-audit-20261209/runtime-source-convergence/"), "evidence outside source domain")
    require(row["path"] not in current, "evidence unexpectedly in source tuple")
    raw = Path(row["source_path"]).read_bytes()
    require(pin(raw) == {k: row[k] for k in ("bytes", "sha256")}, "publication evidence changed")

review = {
    "schema": "hia-audit.independent-runtime-converged-tree-review.v1", "passed": True,
    "parent": PARENT, "source_commit": CURRENT, "source_tree": snapshot["tree"],
    "full_files": len(current), "full_bytes": full_bytes,
    "all_file_modes_git_blobs_and_sha256_independently_checked": True,
    "unique_blobs_read": len(digest_cache), "unique_blob_bytes_read": total_unique_bytes,
    "added_files": len(added), "modified_files": len(modified),
    "unchanged_parent_files": len(unchanged), "parent_paths_deleted": 0,
    "exact_donor_blobs": len(reused), "derived_source_blobs": len(derived),
    "corrected_fixture": corrected_fixture[0],
    "complete_original_binding_domain": 2617,
    "six_main_capture_members_equal_frozen_source_tree": True,
    "external_four_compiler_selection_files_unchanged": True,
    "source_manifest": pin(manifest_raw), "publication_manifest": pin(publication_raw),
    "publication_original_evidence_files_checked": len(publication["evidence_entries"]),
    "source_modified_paths": sorted(modified),
    "new_assertion_or_native_gates_executed_by_this_review": False,
    "single_full_assertion_runner_pass": False, "whole_300_second_job_qualified": False,
    "native_or_installed_product_qualified": False,
}
out = ROOT / "audit-evidence/root/runtime-converged-tree-independent-review.json"
out.write_text(json.dumps(review, sort_keys=True, indent=2) + "\n")
print(json.dumps({"passed": True, "report": str(out), "pin": pin(out.read_bytes()),
                  "files": len(current), "delta": len(source_entries),
                  "unique_blob_bytes_read": total_unique_bytes}, indent=2))
