#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile the standalone orchestration through the admitted current compiler."""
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
    for name in ("runtime", "hepta", "cold-receipt", "compiler-adapter", "source", "composition", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--compiler-adapter-sha256", required=True)
    args = parser.parse_args()
    adapter, source, composition = [p.resolve(strict=True) for p in
                                   (args.compiler_adapter, args.source, args.composition)]
    captured = {p: p.read_bytes() for p in (adapter, source, composition, Path(__file__))}
    if sha(captured[adapter]) != args.compiler_adapter_sha256:
        raise ValueError("admitted compiler adapter differs")
    proof = json.loads(captured[composition])
    if proof["source"] != dict(bytes=len(captured[source]), sha256=sha(captured[source])):
        raise ValueError("authored gateway source differs")
    if not proof["whole_original_gateway_inverse_exact"]:
        raise ValueError("gateway inverse proof missing")
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(adapter.parent))
    spec = importlib.util.spec_from_file_location("host_processes_public_compiler", adapter)
    module = importlib.util.module_from_spec(spec)
    exec(compile(captured[adapter], str(adapter), "exec"), module.__dict__)
    compiler = module.CurrentServiceCompiler(args.runtime.resolve(strict=True),
        args.hepta.resolve(strict=True), args.cold_receipt.resolve(strict=True), output)
    manifest_path = Path(compiler.compile("host-processes-call", source,
        standalone=None, buffer_profile="history.v1"))
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    if manifest["source_sha256"] != sha(captured[source]):
        raise ValueError("compiled gateway source digest differs")
    if (manifest_path.parent / manifest["source"]).read_bytes() != captured[source]:
        raise ValueError("compiled gateway source bytes differ")
    image_path = manifest_path.parent / manifest["image"]
    image = image_path.read_bytes()
    if sha(image) != manifest["image_sha256"]:
        raise ValueError("compiled gateway image differs")
    compiler._recheck()
    if any(path.read_bytes() != raw for path, raw in captured.items()):
        raise ValueError("gateway build input changed")
    report = dict(schema="hepta.runtime.host-processes-call.build.v1",
        source_sha256=sha(captured[source]), composition_sha256=sha(captured[composition]),
        compiler_adapter_sha256=sha(captured[adapter]),
        build_script_sha256=sha(captured[Path(__file__)]), manifest=str(manifest_path),
        manifest_sha256=sha(manifest_bytes), image=str(image_path),
        image_sha256=sha(image), image_bytes=len(image), captured_inputs_rechecked=True,
        public_registered=False, transport_qualified=False, result_projection_qualified=False)
    (output / "build.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
