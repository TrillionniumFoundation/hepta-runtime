#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read saved exact native evidence without reapplying any kernel effect."""
import argparse
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "build", "execution", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, build, execution = (getattr(args, name).resolve(strict=True) for name in ("runtime", "build", "execution"))
    out = args.output.absolute(); out.mkdir(parents=True, exist_ok=False)
    construction = json.loads((build / "BUILD.json").read_bytes())
    observed = json.loads((execution / "report.json").read_bytes())
    assert observed["status"] == "NATIVE_GROUP_ASYNC_PASS" and observed["build"] == PIN(build / "BUILD.json")
    assert construction["status"] == "PASS"
    for name, expected in construction["inputs"].items():
        assert PIN(root / name) == expected
    assert PIN(build / "group-async.so") == construction["runtime_object"]
    assert PIN(build / "group-async-fixture") == construction["private_fixture"]
    qualifier = root / "authoring/ssh_group_async/qualify.py"
    original = root / "authoring/ssh_original_group/qualify.py"
    assert PIN(qualifier) == observed["qualifier"] and PIN(original) == observed["original_trace_reader"]
    assert PIN(root / "scripts/hia_native_loader.py") == observed["native_loader"]
    check, trace = load(qualifier, "group_async_exact_qualification"), load(original, "group_original_exact_trace")
    manifest = build / construction["local_manifest"]
    assert PIN(manifest) == construction["manifest"]
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_loader import NativeModule
    module = NativeModule(manifest, manifest_sha256=construction["manifest"]["sha256"])
    cases = []
    for case in observed["cases"]:
        folder = execution / case["name"]
        assert PIN(folder / "stdout") == case["stdout"] and PIN(folder / "stderr") == case["stderr"]
        assert (folder / "stderr").read_bytes() == b"" and case["exit_code"] == 0
        physical = json.loads((folder / "stdout").read_bytes())
        assert physical == case["physical"]
        compressed = folder / "native-calls.bin.gz"
        assert PIN(compressed) == case["compressed_journal"]
        raw = gzip.decompress(compressed.read_bytes())
        assert dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()) == case["native_journal"]
        checked = check.validate(module, check.records(raw), physical)
        # JSON normalizes the per-child counter keys to strings.
        assert json.loads(json.dumps(checked)) == case["replay"]
        if case["trace"]:
            assert PIN(folder / "native.trace") == case["trace"]
            assert trace.events((folder / "native.trace").read_text())
            assert check.trace_check(trace.events((folder / "native.trace").read_text()), physical) == case["kernel_trace"]
        cases.append(dict(name=case["name"], native_calls=checked["native_calls"], original_children=checked["original_children"]))
    assert sum(case["native_calls"] for case in cases) == observed["native_calls"]
    assert sum(case["original_children"] for case in cases) == observed["original_children"]
    assert len(observed["negative_controls"]) == 12 and all(row["rejected"] is True and row["synthetic_mutation"] is True for row in observed["negative_controls"])
    assert observed["current_d5_qualified"] is False and observed["master_public_async_integrated"] is False
    result = dict(schema="hepta.runtime.ssh-group-async.read.v1", status="NATIVE_GROUP_ASYNC_READ_PASS",
        reader=PIN(Path(__file__)), execution=PIN(execution / "report.json"), build=PIN(build / "BUILD.json"),
        cases=cases, native_calls=observed["native_calls"], original_children=observed["original_children"],
        recorded_qualified_negative_controls=12, complete_native_bytes_replayed=True,
        kernel_applications_replayed=0, public_route_qualified=False, current_d5_qualified=False,
        master_public_async_integrated=False, production_activated=False)
    (out / "report.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status=result["status"], native_calls=result["native_calls"], report=PIN(out / "report.json"))))


if __name__ == "__main__":
    main()
