#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Construct named observation components with the admitted current compiler.

PASS records actual compilation and complete input custody only. Semantic,
physical-process and public-route qualifications have independent receipts.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import traceback


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--source", action="append", required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    sources = {}
    for value in args.source:
        name, path = value.split("=", 1)
        assert re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", name) and name not in sources
        path = Path(path).resolve(strict=True)
        assert path.suffix == ".hepta"
        sources[name] = path
    sys.path.insert(0, str(runtime / "scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler, read_regular
    imports = ("scripts/public_hia_service_compiler.py", "native/public_hia_service_compiler.json")
    captured = {path: read_regular(path) for path in sources.values()}
    captured.update({runtime / name: read_regular(runtime / name) for name in imports})
    captured[Path(__file__).resolve(strict=True)] = Path(__file__).read_bytes()
    args.output.mkdir(parents=True, exist_ok=False)
    output = args.output.resolve(strict=True)
    report = {"schema": "hepta.runtime.observation-current-components.v1", "status": "PARTIAL",
              "components": {}, "public_route_qualified": False,
              "whole_runtime_replaced": False, "semantic_qualification_executed": False,
              "source_inputs": {str(path): pin(raw) for path, raw in captured.items()}}
    try:
        compiler = CurrentServiceCompiler(runtime, args.hepta.resolve(strict=True),
                                          args.cold.resolve(strict=True), output)
        report["compiler_admission"] = pin((output / "COMPILER_ADMISSION.json").read_bytes())
        for name, path in sources.items():
            manifest = compiler.compile(name, path)
            raw = manifest.read_bytes()
            metadata = json.loads(raw)
            image = manifest.parent / metadata["image"]
            row = {"source": pin(captured[path]), "source_path": str(path),
                   "manifest": str(manifest.relative_to(output)), "manifest_identity": pin(raw),
                   "image_identity": pin(image.read_bytes())}
            assert metadata["source_sha256"] == row["source"]["sha256"]
            report["components"][name] = row
            print(json.dumps({"component": name, **row}), flush=True)
        compiler._recheck()
        assert all(read_regular(path) == raw for path, raw in captured.items())
        report["all_input_bookends_unchanged"] = True
        report["status"] = "PASS"
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
        with (output / "CONSTRUCTION.json").open("xb") as stream:
            stream.write(raw)
        print(json.dumps({"status": report["status"], "report": pin(raw),
                          "components": list(report["components"])}), flush=True)


if __name__ == "__main__":
    main()
