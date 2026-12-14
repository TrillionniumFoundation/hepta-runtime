"""Expose only hash-verified installer inputs to the tool orchestrator."""
from pathlib import Path
import base64
import hashlib
import json

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sha = lambda content: hashlib.sha256(content).hexdigest()
manifest = json.loads((HERE / "INSTALL_MANIFEST.json").read_text())
if (ROOT / "installation_receipts" / manifest["operation_id"]).exists():
    raise RuntimeError("An installer attempt exists; reconcile its original receipts before any new action")
source = (HERE / "stage_release.py").read_bytes()
request = (HERE / "package.json").read_bytes()
bundle = (ROOT / "bundle_manifest.json").read_bytes()
assert sha(source) == manifest["stage_source_sha256"]
assert sha(request) == manifest["package_json_sha256"]
assert sha(bundle) == manifest["bundle_manifest_sha256"]
proposals = {}
for name, expected in manifest["proposal_sha256"].items():
    body = (ROOT / "proposals" / name).read_bytes()
    assert sha(body) == expected
    proposals[name] = {"data_base64": base64.b64encode(body).decode(), "bytes": len(body), "sha256": expected}
print(json.dumps({"manifest": manifest, "stage_source": source.decode(), "stage_request": request.decode(),
                  "bundle_manifest": json.loads(bundle), "proposals": proposals}))
