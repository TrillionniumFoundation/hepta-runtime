#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile the typed parameter projection with an admitted current HIA compiler."""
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
    for name in ("runtime", "compiler-adapter", "hepta", "cold-receipt", "source", "composition", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--compiler-adapter-sha256", required=True)
    args = parser.parse_args()
    adapter = args.compiler_adapter.resolve(strict=True)
    source = args.source.resolve(strict=True)
    composition = args.composition.resolve(strict=True)
    captured = {path: path.read_bytes() for path in (adapter, source, composition, Path(__file__))}
    if sha(captured[adapter]) != args.compiler_adapter_sha256:
        raise ValueError("current compiler adapter differs")
    proof = json.loads(captured[composition])
    if (proof["source"] != dict(bytes=len(captured[source]), sha256=sha(captured[source]))
            or not proof["whole_original_parser_inverse_exact"]):
        raise ValueError("authored parameter source or inverse proof differs")
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(adapter.parent))
    spec = importlib.util.spec_from_file_location("current_host_processes_params_compiler", adapter)
    module = importlib.util.module_from_spec(spec)
    exec(compile(captured[adapter], str(adapter), "exec"), module.__dict__)
    compiler = module.CurrentServiceCompiler(args.runtime.resolve(strict=True),
        args.hepta.resolve(strict=True), args.cold_receipt.resolve(strict=True), output)
    manifest_path = Path(compiler.compile("host-processes-params", source,
        standalone=None, buffer_profile="history.v1"))
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    if (manifest["source_sha256"] != sha(captured[source])
            or (manifest_path.parent / manifest["source"]).read_bytes() != captured[source]):
        raise ValueError("compiler consumed another parameter source")
    image = manifest_path.parent / manifest["image"]
    image_bytes = image.read_bytes()
    if sha(image_bytes) != manifest["image_sha256"]:
        raise ValueError("native parameter image differs")
    compiler._recheck()
    if any(path.read_bytes() != raw for path, raw in captured.items()):
        raise ValueError("parameter build input changed while compiling")
    report = dict(schema="hepta.runtime.host-processes-params.build.v1",
        source=str(source), source_sha256=sha(captured[source]),
        composition=str(composition), composition_sha256=sha(captured[composition]),
        manifest=str(manifest_path), manifest_sha256=sha(manifest_bytes),
        image_sha256=sha(image_bytes), image_bytes=len(image_bytes),
        compiler_adapter_sha256=sha(captured[adapter]),
        build_script_sha256=sha(captured[Path(__file__)]),
        captured_inputs_rechecked=True, canonical_map_input=True,
        configuration_authority=False, public_registered=False,
        runtime_python_required=False, runtime_rust_required=False)
    (output / "build.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
