"""Transmit one existing public native worker with exact byte identities; no execution."""
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile

def sha(value):
    return hashlib.sha256(value).hexdigest()

root = Path(sys.argv[1])
manifest_raw = (root/"MANIFEST.json").read_bytes()
manifest = json.loads(manifest_raw)
expected = "99bd90dc94664bea8e6720d9b4e50e22987b380dc6b131f53886a15413b28604"
if manifest["source_commit"] != "8d0c11e662c6460aa48d67ce295de36dbf245858" or manifest["real_models"] != 0:
    raise ValueError("original zero-model package identity required")
binding = [x for x in manifest["files"] if x["path"] == "target/release/hepta-renewal-q147-active"]
if len(binding) != 1 or binding[0]["bytes"] != 811120 or binding[0]["sha256"] != expected:
    raise ValueError("original worker manifest differs")
with tarfile.open(root/"worker.tar", "r:") as archive:
    members = archive.getmembers()
    if len(members) != 1 or members[0].name != "q147-active" or not members[0].isfile() or members[0].size != 811120:
        raise ValueError("one exact original worker member required")
    with archive.extractfile(members[0]) as stream:
        raw = stream.read(811121)
if len(raw) != 811120 or sha(raw) != expected or raw[:4] != b"\x7fELF":
    raise ValueError("original worker bytes differ")
compressed = gzip.compress(raw, compresslevel=9, mtime=0)
chunks = [compressed[i:i+8192] for i in range(0, len(compressed), 8192)]
metadata = dict(schema="hepta-existing-public-worker-byte-relay-v1",
    original_artifact_id=15318656105, original_run_id=46281675177,
    original_source_commit=manifest["source_commit"], original_manifest_sha256=sha(manifest_raw),
    original_binary_bytes=len(raw), original_binary_sha256=sha(raw),
    codec="gzip", transport_bytes=len(compressed), transport_sha256=sha(compressed),
    chunk_bytes=8192, chunks=len(chunks), compiler_runs=0, worker_executions=0,
    model_inputs=0, model_forwards=0, original_outer_zip_byte_verification_claimed=False)
print("WSP_RELAY_META "+json.dumps(metadata, sort_keys=True), flush=True)
for index, value in enumerate(chunks):
    print("WSP_RELAY_CHUNK "+json.dumps(dict(index=index, bytes=len(value),
        sha256=sha(value), base64=base64.b64encode(value).decode()),sort_keys=True),flush=True)
print("WSP_RELAY_COMPLETE "+json.dumps(dict(transport_sha256=sha(compressed),
    original_binary_sha256=expected,chunks=len(chunks)),sort_keys=True),flush=True)
