"""Bind the standalone release capsule for the parent's exclusive Git publisher."""
from pathlib import Path
import hashlib
import json

ROOT = Path(__file__).resolve().parent
PREFIX = "tools/cloud-compute/release-candidates/pft-r7-colab-work-budget-20261214"
sha = lambda data: hashlib.sha256(data).hexdigest()
blob = lambda data: hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
roots = ["bundle", "proposals", "live_sources", "installer"]
files = {p.relative_to(ROOT).as_posix(): p for name in roots for p in (ROOT / name).rglob("*")
         if p.is_file() and "__pycache__" not in p.parts and p.suffix not in (".pyc", ".pyo")}
selected = ["RELEASE_PATH.md", "QUALIFICATION_SUMMARY.json", "bundle_manifest.json", "forward_port_preparation.json",
    "live-forward-port.patch", "baseline_file_metadata.json", "release-map-observed.json", "github_ci.json",
    "source_inventory.json", "source_binding.json", "readonly_audit_v1.json", "readonly_audit_v2.json",
    "retained_runner_inventory.json", "qualification_v1.json", "qualification_v1_native_status.json",
    "qualification_v2.json", "qualification_v2_native_status.json", "qualification_v2_native_read.json",
    "prepare_forward_port.py", "prepare_review_bundle.py", "prepare_publication.py",
    "native_qualification_controller.py", "native_qualification_controller_v2.py",
    "native_test_payload.json", "native_test_payload_v2.json",
    "offline_suites/offline_test_runner.py", "offline_suites/tests/test_forward_port.py", "offline_suites/tests/test_schema2_release.py"]
files.update({name: ROOT / name for name in selected})
for name in files:
    assert files[name].is_file(), name
entries = []
for name, path in sorted(files.items()):
    data = path.read_bytes(); data.decode()
    entries.append({"source_path": str(path), "repository_path": PREFIX + "/" + name,
                    "bytes": len(data), "sha256": sha(data), "git_blob_sha1": blob(data), "git_mode": "100644"})
rollback = {name: {"repository_path": PREFIX + "/" + name,
                   "sha256": sha((ROOT / name).read_bytes()), "bytes": (ROOT / name).stat().st_size}
            for name in ("release-map-observed.json", "live_sources/hepta-compute.entrypoint")}
manifest = {"schema": "pft.r7.release-capsule-git-publication.v1",
    "repository": "TrillionniumFoundation/hepta-runtime",
    "branch": "research/pft-r7-colab-work-budget-20261214-bf5b",
    "base_commit": "d5be552929fbb9ddda63ab69c304a4c6596992f8",
    "base_tree": "996e693bd3854d7fcdcbd2bae16d98f89a018284",
    "prefix": PREFIX, "published_by_this_script": False, "installed": False, "activated": False,
    "file_count_excluding_this_manifest": len(entries), "total_bytes_excluding_this_manifest": sum(x["bytes"] for x in entries),
    "complete_original_rollback_bytes": rollback, "rollback_requires_no_v2_effects": True,
    "original_installed_source_files_overwritten": False,
    "qualification": {"differential_report": PREFIX + "/QUALIFICATION_SUMMARY.json",
                      "installer_synthetic_report": PREFIX + "/installer/INSTALLER_QUALIFICATION.json",
                      "native_v1_failure_preserved": True, "baseline_three_failures_preserved": True,
                      "native_v2_tests": "11 + 23 passed", "installer_tests": "8 + 8 passed",
                      "installation_receipt": "Not yet executed; future receipts append under installation_receipts without rewriting qualification history."},
    "files": entries}
manifest_path = ROOT / "PUBLICATION_MANIFEST.json"
manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
tree = [{"path": row["repository_path"], "mode": row["git_mode"], "type": "blob",
         "content": Path(row["source_path"]).read_text()} for row in entries]
tree.append({"path": PREFIX + "/PUBLICATION_MANIFEST.json", "mode": "100644", "type": "blob", "content": manifest_path.read_text()})
(ROOT / "git_tree_elements.json").write_text(json.dumps(tree, ensure_ascii=False, separators=(",", ":")) + "\n")
print(json.dumps({"files_including_manifest": len(tree), "manifest_sha256": sha(manifest_path.read_bytes()),
                  "tree_elements_bytes": (ROOT / "git_tree_elements.json").stat().st_size,
                  "original_rollback_bytes_retained": rollback}))
