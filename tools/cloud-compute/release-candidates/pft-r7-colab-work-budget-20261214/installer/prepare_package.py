"""Build a deterministic release review package, without remote operations."""
from pathlib import Path
import base64
import gzip
import hashlib
import json
import re

ROOT = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
sha = lambda content: hashlib.sha256(content).hexdigest()
manifest = json.loads((ROOT / "bundle_manifest.json").read_text())
files = {}
for name, entry in manifest["files"].items():
    data = (ROOT / "bundle" / name).read_bytes()
    assert len(data) == entry["bytes"] and sha(data) == entry["sha256"]
    files[name] = data.decode()
assert len(files) == 44
proposals = {name: (ROOT / "proposals" / name).read_text() for name in
    ("stage-registry.json", "activate-registry.json", "rollback-registry.json", "hepta-compute.entrypoint")}
preconditions = json.loads((ROOT / "proposals/preconditions.json").read_text())
package = {"schema": "pft.r7.immutable-release-package.v1", "files": files,
    "bundle_manifest": (ROOT / "bundle_manifest.json").read_text(), "proposals": proposals,
    "preconditions": preconditions, "baseline_registry": (ROOT / "release-map-observed.json").read_text(),
    "dispatcher_source": (ROOT / "live_sources/release_dispatcher.py").read_text()}
raw = json.dumps(package, sort_keys=True, separators=(",", ":")).encode()
archive = gzip.compress(raw, mtime=0)
digest = sha(archive)
request = {"archive_base64": base64.b64encode(archive).decode(), "archive_sha256": digest}
(HERE / "package.json").write_text(json.dumps(request, separators=(",", ":")) + "\n")
stager = HERE / "stage_release.py"
source, replacements = re.subn(r'^EXPECTED_ARCHIVE_SHA256 = "[^"]+"$',
    'EXPECTED_ARCHIVE_SHA256 = "' + digest + '"', stager.read_text(), count=1, flags=re.M)
assert replacements == 1
stager.write_text(source)
home = "/home/qian-qi"
result = {"schema": "pft.r7.release-install-manifest.v1", "source_commit": preconditions["source_commit"],
    "source_tree": preconditions["source_tree"], "installed": False, "activated": False,
    "operation_id": "pft-r7-workfile-" + digest[:16], "archive_sha256": digest,
    "uncompressed_package_sha256": sha(raw), "uncompressed_bytes": len(raw), "compressed_bytes": len(archive),
    "package_json_sha256": sha((HERE / "package.json").read_bytes()),
    "bundle_manifest_sha256": sha((ROOT / "bundle_manifest.json").read_bytes()),
    "stage_source_sha256": sha(stager.read_bytes()),
    "stage_job_key": "pft-r7-release-stage-" + digest[:16],
    "verify_job_key": "pft-r7-release-verify-" + digest[:16],
    "stage_receipt_path": home + "/HeptaRuntimeTasks/pft-r7-release-stage-" + digest[:16] + "/stage.receipt.json",
    "live_baseline": {
        "registry": {"path": home + "/.config/hepta-colab/release-map.json", "sha256": preconditions["observed_release_map_sha256"]},
        "router_entrypoint": {"path": home + "/.local/bin/hepta-compute", "sha256": preconditions["observed_router_entrypoint_sha256"]},
        "colab_entrypoint": {"path": home + "/.local/bin/hepta-colab-account", "sha256": preconditions["unchanged_colab_entrypoint_sha256"]},
        "dispatcher": {"path": home + "/.hepta-colab-releases/20261201-manage-control-dispatch-v2/release_dispatcher.py",
                       "sha256": preconditions["unchanged_colab_dispatcher_sha256"]}},
    "proposal_sha256": {name: sha(content.encode()) for name, content in proposals.items()},
    "phase_order": ["verify_initial_baseline", "create_immutable_directories_and_verify",
                    "cas_stage_registry", "cas_router_entrypoint", "cas_activate_registry", "verify_active_release"],
    "resource_limits": {"native_timeout_seconds": 240, "memory_max_bytes": 1073741824, "cpu_quota_percent": 100},
    "rollback_requires_no_v2_effects": True, "automatic_rollback": False,
    "original_releases_overwritten": False, "cloud_dispatch_included": False,
    "active_write_primitive": "h_binary_write with exact expected_version and post-write metadata/SHA verification"}
(HERE / "INSTALL_MANIFEST.json").write_text(json.dumps(result, indent=2) + "\n")
print(json.dumps({"archive_sha256": digest, "compressed_bytes": len(archive),
                  "stage_source_sha256": result["stage_source_sha256"], "files": len(files)}))
