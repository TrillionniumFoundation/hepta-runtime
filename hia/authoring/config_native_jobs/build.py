#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build new configuration owners with the admitted current native compiler."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold-receipt", "compiler-adapter", "source", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--compiler-adapter-sha256", required=True)
    args = parser.parse_args()
    adapter = args.compiler_adapter.resolve(strict=True)
    source = args.source.resolve(strict=True)
    captures = {path: path.read_bytes() for path in (adapter, source / "SOURCE.json", Path(__file__).resolve())}
    if SHA(captures[adapter]) != args.compiler_adapter_sha256:
        raise ValueError("current compiler adapter identity differs")
    inventory = json.loads(captures[source / "SOURCE.json"])
    paths, proofs = {}, {}
    for kind, suffix in (("json", "json_span"), ("identity", "identity"), ("validation", "validation_span")):
        path = source / ("config_" + suffix + "_native_jobs.hepta")
        proof_path = path.with_name(path.stem + "_composition.json")
        captures[path], captures[proof_path] = path.read_bytes(), proof_path.read_bytes()
        proof = json.loads(captures[proof_path])
        pin = dict(bytes=len(captures[path]), sha256=SHA(captures[path]))
        if (proof["source"] != pin or inventory["members"][kind]["source"] != pin
                or not proof["whole_original_program_inverse_exact"]
                or not proof["existing_host_field_indices_unchanged"]):
            raise ValueError("native_jobs source/inverse binding differs: " + kind)
        paths[kind], proofs[kind] = path, proof
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    spec = importlib.util.spec_from_file_location("config_native_jobs_current_compiler", adapter)
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(adapter.parent))
    exec(compile(captures[adapter], str(adapter), "exec"), module.__dict__)
    compiler = module.CurrentServiceCompiler(args.runtime.resolve(strict=True),
        args.hepta.resolve(strict=True), args.cold_receipt.resolve(strict=True), output)
    members = {}
    for kind, path in paths.items():
        manifest_path = Path(compiler.compile("config-native-jobs-" + kind,
            path, standalone=None, buffer_profile="history.v1"))
        raw = manifest_path.read_bytes()
        manifest = json.loads(raw)
        image = (manifest_path.parent / manifest["image"]).read_bytes()
        if (manifest["source_sha256"] != SHA(captures[path])
                or (manifest_path.parent / manifest["source"]).read_bytes() != captures[path]
                or manifest["image_sha256"] != SHA(image)):
            raise ValueError("compiled configuration source/image custody differs: " + kind)
        members[kind] = dict(manifest=str(manifest_path), manifest_sha256=SHA(raw),
            source_sha256=SHA(captures[path]), image_sha256=SHA(image), image_bytes=len(image),
            composition_sha256=SHA(captures[path.with_name(path.stem + "_composition.json")]))
    compiler._recheck()
    if any(path.read_bytes() != raw for path, raw in captures.items()):
        raise ValueError("configuration build input changed during compilation")
    report = dict(schema="hepta.runtime.native-jobs-config.build.v1", members=members,
        captured_inputs_rechecked=True, adapter_executed_from_captured_bytes=True,
        compiler_adapter_sha256=SHA(captures[adapter]), public_activated=False,
        native_behavior_qualified=False, runtime_python_required=False, runtime_rust_required=False)
    (output / "build.json").write_bytes(ENCODE(report))
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
