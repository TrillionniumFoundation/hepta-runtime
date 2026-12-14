#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build one new component using an existing pinned B3, then run its differential."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler", "bootstrap", "source", "qualifier", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    root = args.output / "build"
    bootstrap = root / "bootstrap"
    bootstrap.mkdir(parents=True)
    for name in ("B1.image.bin", "B2.image.bin", "B3.image.bin", "bootstrap.json"):
        shutil.copyfile(args.bootstrap / name, bootstrap / name)
    sys.path.insert(0, str(args.runtime / "scripts"))
    from hia_native_build import NativeBuild
    build = NativeBuild(args.compiler, root)
    manifest = build.compile("service-status-observation", args.source, standalone="filter")
    command = [sys.executable, "-I", "-S", "-B", str(args.qualifier),
               "--runtime", str(args.runtime), "--manifest", str(manifest),
               "--original", str(args.runtime / "src/mcp/runtime/service_inspect.py"),
               "--output", str(args.output / "differential")]
    result = subprocess.run(command, check=False)
    if result.returncode:
        raise SystemExit(result.returncode)
    print(json.dumps({"manifest": str(manifest),
                      "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                      "whole_runtime_replaced": False}), flush=True)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
