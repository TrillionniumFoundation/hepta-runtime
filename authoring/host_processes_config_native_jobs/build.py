#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile the paired config projector and both schema admission controls."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler-adapter", "hepta", "cold-receipt",
                 "source", "composition", "native-jobs", "legacy-projection", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--compiler-adapter-sha256", required=True)
    args = parser.parse_args()
    adapter = args.compiler_adapter.resolve(strict=True)
    source = args.source.resolve(strict=True)
    composition = args.composition.resolve(strict=True)
    paired = args.native_jobs.resolve(strict=True)
    captures = {path: path.read_bytes() for path in (adapter, source, composition, Path(__file__))}
    proof = json.loads(captures[composition])
    if sha(captures[adapter]) != args.compiler_adapter_sha256:
        raise ValueError("current compiler adapter identity differs")
    if (proof["source"] != dict(bytes=len(captures[source]), sha256=sha(captures[source]))
            or not proof["whole_original_arena_validator_inverse_exact"]
            or not proof["native_jobs_schema_supported"]
            or proof["validator_original_functions"] != 49):
        raise ValueError("paired config source or whole admission inverse differs")
    paths = {
        "host-processes-config-native-jobs": source,
        "config-json-native-jobs-control": paired / "config_json_span_native_jobs.hepta",
        "config-identity-native-jobs-control": paired / "config_identity_native_jobs.hepta",
        "host-processes-config-legacy-control": args.legacy_projection.resolve(strict=True),
    }
    for name, path in paths.items():
        raw = path.read_bytes()
        captures[path] = raw
        if name in ("config-json-native-jobs-control", "config-identity-native-jobs-control"):
            key = "config_json" if name == "config-json-native-jobs-control" else "identity"
            if proof["input_pins"][key] != dict(bytes=len(raw), sha256=sha(raw)):
                raise ValueError("paired source differs: " + name)
            composition_path = paired / (path.stem + "_composition.json")
            meta_raw = composition_path.read_bytes()
            captures[composition_path] = meta_raw
            if proof["input_pins"][key + "_composition"] != dict(bytes=len(meta_raw), sha256=sha(meta_raw)):
                raise ValueError("paired composition differs: " + name)
        elif name == "host-processes-config-legacy-control":
            if sha(raw) != "3848286b636cc08dfffafb12ed907a83951daf57305e7a4103a003ebfede4e16":
                raise ValueError("unchanged legacy projection control differs")
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(adapter.parent))
    spec = importlib.util.spec_from_file_location("current_paired_process_config_compiler", adapter)
    module = importlib.util.module_from_spec(spec)
    exec(compile(captures[adapter], str(adapter), "exec"), module.__dict__)
    compiler = module.CurrentServiceCompiler(args.runtime.resolve(strict=True),
        args.hepta.resolve(strict=True), args.cold_receipt.resolve(strict=True), output)
    members = {}
    for name, path in paths.items():
        manifest_path = Path(compiler.compile(name, path,
            standalone=None, buffer_profile="history.v1"))
        raw = manifest_path.read_bytes()
        manifest = json.loads(raw)
        image = (manifest_path.parent / manifest["image"]).read_bytes()
        if (manifest["source_sha256"] != sha(captures[path])
                or (manifest_path.parent / manifest["source"]).read_bytes() != captures[path]
                or manifest["image_sha256"] != sha(image)):
            raise ValueError("compiled source/image custody differs: " + name)
        if (name == "host-processes-config-legacy-control" and
                sha(image) != "4fcb2e1b5b16b38af3da0354130f48ad010ad443b8e1ece4183895dad7ea9f5a"):
            raise ValueError("legacy control image changed")
        members[name] = dict(manifest=str(manifest_path), manifest_sha256=sha(raw),
            source_sha256=sha(captures[path]), image_sha256=sha(image), image_bytes=len(image))
    compiler._recheck()
    if any(path.read_bytes() != raw for path, raw in captures.items()):
        raise ValueError("paired config build input changed during compilation")
    report = dict(schema="hepta.runtime.host-processes-config-native-jobs.build.v1", members=members,
        composition_sha256=sha(captures[composition]),
        compiler_adapter_sha256=sha(captures[adapter]), captured_inputs_rechecked=True,
        adapter_executed_from_captured_bytes=True, public_registered=False,
        runtime_python_required=False, runtime_rust_required=False)
    (output / "build.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
