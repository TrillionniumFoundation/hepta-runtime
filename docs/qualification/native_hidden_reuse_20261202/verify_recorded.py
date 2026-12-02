#!/usr/bin/env python3
"""Strengthen the frozen benchmark comparison using only recorded responses."""
import hashlib
import json
import pathlib
import resource
import sys
import tarfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from qualify_actual import encode, normalize, pin, sha, write_new

root = pathlib.Path(sys.argv[1])
directory = root / "actual_v1"
started = time.perf_counter()
cpu_before = time.process_time()
rows = json.loads((directory / "ROWS.json").read_bytes())
result = json.loads((directory / "RESULTS.json").read_bytes())
assert len(rows) == 20 and result["executed_transactions"] == 20
groups = {}
for row in rows:
    path = directory / (row["label"] + ".stdout.json")
    raw = path.read_bytes()
    assert sha(raw) == row["raw_response_sha256"]
    response = json.loads(raw)
    # Canonical JSON byte comparison keeps bool/int, float/int and signed-zero
    # differences, unlike Python equality. Numerical model words and traces are
    # additionally protected by exact hex/raw-byte hashes in the frozen run.
    canonical = encode(normalize(response))
    key = row["case"]
    if key not in groups:
        groups[key] = {"canonical": canonical, "responses": 0, "raw_by_implementation": {}}
    group = groups[key]
    assert canonical == group["canonical"], row["label"]
    assert sha(canonical) == result["cases"][key]["normalized_result_sha256"]
    group["responses"] += 1
    group["raw_by_implementation"].setdefault(row["implementation"], set()).add(sha(raw))
for group in groups.values():
    assert group["responses"] == 10
    assert all(len(values) == 1 for values in group["raw_by_implementation"].values())
record = {
    "schema": "hepta.hidden-reuse.recorded-canonical-comparison.v1", "status": "PASS",
    "scope": "Byte comparison of canonical JSON after the frozen difference whitelist; no model or DP execution",
    "model_calls": 0, "DP_evaluations": 0,
    "cases": {key: {"canonical_result_sha256": sha(value["canonical"]),
                    "response_count": value["responses"],
                    "raw_response_pins": {kind: sorted(pins) for kind, pins in value["raw_by_implementation"].items()}}
              for key, value in groups.items()},
    "process_CPU_seconds": time.process_time() - cpu_before,
    "wall_seconds": time.perf_counter() - started,
    "harness_sha256": sha(pathlib.Path(__file__).read_bytes()),
}
write_new(directory / "CANONICAL_RESPONSE_REVIEW.json", encode(record) + b"\n")
manifest = {str(path.relative_to(root)): pin(path) for path in sorted(directory.iterdir()) if path.is_file()}
write_new(directory / "OUTPUT_MANIFEST.json", encode(manifest) + b"\n")
archive = root / "actual_v1_evidence.tar.gz"
with tarfile.open(archive, "x:gz") as tar:
    for path in sorted(directory.iterdir()):
        if path.is_file():
            tar.add(path, arcname=str(path.relative_to(root)), recursive=False)
    for name in ["qualify_actual.py", "verify_recorded.py", "PROTOCOL_v2.json", "RETAINED_EXPECTATIONS.json"]:
        tar.add(root / "inputs" / name, arcname="inputs/" + name, recursive=False)
print(json.dumps({"canonical_comparison": record, "private_evidence_archive": pin(archive),
                  "archive_path": str(archive)}), flush=True)
