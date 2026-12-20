#!/usr/bin/env python3
"""Prepare a new path-bound replay from retained, byte-identical ACT evidence.

This command copies and hashes files only. It does not import experiment code,
Torch, NumPy or a model, and never executes native artifacts.
"""
import argparse
import copy
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import time

ORIGINAL_MANIFEST_SHA = "8d9af71c4cd5316121ec024d74f35006132ab36be23296632c6662c6c2abc5c6"
SNAPSHOT_SHA = "1616fd793dd7328364d0c854152231712320af3f6299ee05389c7f5a0913d8ac"
MODULES = {"integrity.py", "tokenizer.py", "model.py", "resident_model.py", "resident_action_v2_research.py"}

def need(condition, message):
    if not condition:
        raise ValueError(message)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode()

def relative(name):
    need(type(name) is str, "relative path must be a string")
    p = Path(name)
    need(not p.is_absolute() and p.parts and all(x not in (".", "..") for x in p.parts), "invalid relative path")
    return p

def pinned(path, expected, size=None, cap=4 * 1024 * 1024):
    p = Path(path)
    before = p.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "regular single-link input required")
    need(0 <= before.st_size <= cap, "input exceeds bound")
    raw = p.read_bytes()
    after = p.lstat()
    fields = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    need(fields(before) == fields(after), "input changed during read")
    need(digest(raw) == expected and (size is None or len(raw) == size), "input byte identity mismatch")
    return raw

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for field in ("original-bundle", "dependencies", "snapshot", "output", "self-sha256"):
        ap.add_argument("--" + field, required=True)
    a = ap.parse_args()
    started = time.monotonic()
    source = Path(__file__).resolve()
    pinned(source, a.self_sha256, cap=65536)
    bundle, deps, snapshot, out = [Path(x).resolve() for x in (a.original_bundle, a.dependencies, a.snapshot, a.output)]
    need(not out.exists(), "output must be new; historical evidence cannot be overwritten")
    manifest_raw = pinned(bundle / "FROZEN_INPUTS.json", ORIGINAL_MANIFEST_SHA, cap=65536)
    original = json.loads(manifest_raw)
    need(original["schema"] == "hepta.laya-act.frozen-torch-validation-inputs.v1", "manifest schema")
    need(len(original["files"]) == 12, "original twelve input files required")
    payloads = {}
    observed_sources = []

    def add(name, source_path, expected, size=None, cap=4 * 1024 * 1024):
        key = str(relative(name))
        need(key not in payloads, "duplicate target name")
        raw = pinned(source_path, expected, size, cap)
        payloads[key] = raw
        observed_sources.append({"path": str(source_path), "bytes": len(raw), "sha256": expected})
        return raw

    for name, info in original["files"].items():
        add(name, bundle / relative(name), info["sha256"], info["bytes"])
    runtime = original["original_runtime"]
    need(set(runtime["sources"]) == MODULES, "original five module domain")
    for name, expected in runtime["sources"].items():
        add("original_runtime/source/" + name, deps / "source" / relative(name), expected)
    for key, filename in (("candidate_manifest", "candidate_manifest.private.json"), ("config", "original_config.private.json")):
        add("original_runtime/" + key + ".json", deps / filename, runtime[key]["sha256"])
    raw_snapshot = add("original_runtime/snapshot/MANIFEST.json", snapshot / "MANIFEST.json", SNAPSHOT_SHA, cap=65536)
    snap = json.loads(raw_snapshot)
    capture = json.loads(gzip.decompress(payloads[original["capture"]]))
    need(capture["head_manifest_sha256"] == SNAPSHOT_SHA, "capture snapshot identity")
    need(snap["schema"] == "wsp.laya.readonly-head-snapshot.v1" and len(snap["tensors"]) == 9, "nine snapshot tensors required")
    count = 0
    for tensor in snap["tensors"]:
        fragments, offset = [], 0
        for part in tensor["parts"]:
            need(part["offset"] == offset, "snapshot offsets must be contiguous")
            data = add("original_runtime/snapshot/" + part["name"], snapshot / relative(part["name"]), part["sha256"], part["bytes"], 1024 * 1024)
            fragments.append(data)
            offset += len(data)
            count += 1
        joined = b"".join(fragments)
        need(len(joined) == tensor["bytes"] and digest(joined) == tensor["sha256"], "reassembled tensor identity")
    need(count == 11, "eleven actual snapshot parts required")

    derived = copy.deepcopy(original)
    runtime_new = derived["original_runtime"]
    changes = []
    def relocate(field, value, nested=False):
        if nested:
            old = runtime_new[field]["path"]
            runtime_new[field]["path"] = str(value)
        else:
            old = runtime_new[field]
            runtime_new[field] = str(value)
        changes.append({"field": "original_runtime." + field + (".path" if nested else ""), "before": old, "after": str(value)})
    relocate("source_directory", out / "original_runtime/source")
    relocate("snapshot_directory", out / "original_runtime/snapshot")
    relocate("candidate_manifest", out / "original_runtime/candidate_manifest.json", True)
    relocate("config", out / "original_runtime/config.json", True)
    reversed_copy = copy.deepcopy(derived)
    reversed_copy["original_runtime"] = copy.deepcopy(runtime)
    need(reversed_copy == original, "only runtime paths may change")
    payloads["original/FROZEN_INPUTS.json"] = manifest_raw
    payloads["FROZEN_INPUTS.json"] = canonical(derived)
    inventory = {name: {"bytes": len(raw), "sha256": digest(raw)} for name, raw in sorted(payloads.items())}
    out.mkdir(mode=0o700)
    for name, raw in payloads.items():
        target = out / relative(name)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with target.open("xb") as f:
            f.write(raw)
        os.chmod(target, 0o600)
    for name, info in inventory.items():
        pinned(out / name, info["sha256"], info["bytes"])
    for info in observed_sources:
        pinned(info["path"], info["sha256"], info["bytes"])
    pinned(bundle / "FROZEN_INPUTS.json", ORIGINAL_MANIFEST_SHA, cap=65536)
    pinned(source, a.self_sha256, cap=65536)
    receipt = {
        "schema": "hepta.act.original-torch-replay-relocation.v1",
        "status": "PREPARED_AND_FULL_BYTE_READBACK_VERIFIED_NOT_EXECUTED",
        "original_manifest_sha256": ORIGINAL_MANIFEST_SHA,
        "derived_manifest_sha256": digest(payloads["FROZEN_INPUTS.json"]),
        "preparation_source_sha256": a.self_sha256,
        "source_input_files": len(observed_sources) + 1,
        "relocated_runtime_path_fields": changes,
        "original_frozen_files_unchanged": 12,
        "original_runtime_modules_unchanged": 5,
        "actual_snapshot_parts_unchanged": 11,
        "actual_snapshot_tensor_count": 9,
        "original_config_and_candidate_bytes_unchanged": True,
        "output_root": str(out),
        "files": inventory,
        "inputs_before_after_verified": True,
        "copied_file_count": len(inventory),
        "copied_bytes": sum(x["bytes"] for x in inventory.values()),
        "model_calls": 0, "tests_run": 0, "owner_calls": 0, "native_calls": 0,
        "torch_imports": 0, "network_calls": 0,
        "runtime_environment_not_vendored": True,
        "historical_output_reused": False,
        "next_execution_requires_new_output_and_environment_record": True,
        "wall_seconds": time.monotonic() - started,
    }
    with (out / "RELOCATION_RECEIPT.private.json").open("xb") as f:
        f.write(canonical(receipt))
    print(json.dumps({k: v for k, v in receipt.items() if k not in ("files", "relocated_runtime_path_fields")}, sort_keys=True))

if __name__ == "__main__":
    main()
