"""Build a two-word, UTF-8-encodable synthetic safetensors compatibility fixture."""
from pathlib import Path
import hashlib
import json
import struct
import zipfile

BASE = Path(__file__).resolve().parent
HEADER = json.dumps({"F64_W": {"dtype": "F64", "shape": [2], "data_offsets": [0, 16]}}, separators=(",", ":")).encode()
HEADER = HEADER + b" " * (120 - len(HEADER))
SOURCE = struct.pack("<Q", len(HEADER)) + HEADER + bytes.fromhex("303030303030303f313131313131313f")
CANDIDATE = SOURCE[:128] + bytes.fromhex("313030303030303f") + SOURCE[136:]
assert len(SOURCE) == len(CANDIDATE) == 144
assert SOURCE.decode("utf-8").encode("utf-8") == SOURCE
source_sha = hashlib.sha256(SOURCE).hexdigest()
candidate_sha = hashlib.sha256(CANDIDATE).hexdigest()
source_path = "/tmp/wsp-f64-live-contract-20261225-7b12/source.safetensors"
protocol = {
    "schema": "hepta-native-f64-live-contract-v1",
    "purpose": "Check whether the installed native MCP artifact service accepts exact finite F64 words; distinguish source capability from deployed capability.",
    "source_commit": "4e0225bf4d426743ee800189d326e4d68fed0a59",
    "source_blob": "486671079f61297bb12df998ec7aff4e7779046b",
    "installed_tool_description_advertises": ["F32", "F16", "BF16"],
    "fixture": {"synthetic": True, "bytes": 144, "dtype": "F64", "elements": 2, "source_sha256": source_sha, "candidate_sha256": candidate_sha, "source_words_le_hex": ["303030303030303f", "313131313131313f"], "replacement_word_le_hex": "313030303030303f", "changed_byte_count": 1, "utf8_encodable": True},
    "controller_path": source_path,
    "actions": [
        "Create the chosen workspace directory and synthetic file without overwrite.",
        "Inspect full SHA and tensor layout; stop if not admitted.",
        "Request one exact F64 element replacement. On explicit unsupported rejection, retain the result and stop; no precision conversion or permission change.",
        "On verified success only: repeat the identical patch to check artifact reuse, restore the exact original artifact, and reject one NaN replacement.",
        "Read the original source identity again to confirm immutability."
    ],
    "limits": {"directory_create": 1, "source_create": 1, "model_inspect": 2, "artifact_patch": 3, "artifact_restore": 1, "inference": 0, "gradient": 0, "production_activation": 0, "schema_or_permission_changes": 0},
    "unknown_outcomes": "Retain exact response identity and observe it; no blind retry or alternate key.",
    "scope": "Synthetic byte-artifact compatibility and reversal only. No model-quality, F64 inference, multi-tensor transaction or HIA-native claim."
}
patch = {"path": source_path, "expected_sha256": source_sha, "tensor_name": "F64_W", "edits": [{"index": 0, "expected_hex": "303030303030303f", "replacement_hex": "313030303030303f"}]}
for name, data in [("source.safetensors", SOURCE), ("expected_candidate.safetensors", CANDIDATE), ("PROTOCOL.json", (json.dumps(protocol, indent=2)+"\n").encode()), ("PATCH_REQUEST.json", (json.dumps(patch, indent=2)+"\n").encode()), ("SOURCE_TEXT_TRANSPORT.json", json.dumps({"content": SOURCE.decode("utf-8")}).encode())]:
    with (BASE / name).open("xb") as f:
        f.write(data)
freeze = {name: {"bytes": (BASE/name).stat().st_size, "sha256": hashlib.sha256((BASE/name).read_bytes()).hexdigest()} for name in ["prepare.py", "source.safetensors", "expected_candidate.safetensors", "PROTOCOL.json", "PATCH_REQUEST.json", "SOURCE_TEXT_TRANSPORT.json"]}
with (BASE / "SOURCE_FREEZE.json").open("x") as f:
    json.dump(freeze, f, indent=2); f.write("\n")
archive = BASE / "Hepta_F64_Live_Contract_Source_20261225_7b12.zip"
with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as z:
    for name in [*freeze, "SOURCE_FREEZE.json"]:
        z.write(BASE/name, name)
print(json.dumps({"protocol": protocol, "source_archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(), "source_archive_bytes": archive.stat().st_size}))
