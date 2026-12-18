#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build only a development B1/B2/B3 compiler, without claiming cold qualification."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time

COMPILER_SOURCE = {"bytes": 471232, "sha256": "aa97df7c4e635a6723ed4074f1b794ec8a2beab920754d055b8181ed94ac5b8c"}
COMPILER_IMAGE = {"bytes": 627843, "sha256": "515c38463d19e40c88f136b70386902d5dfc9b6cc7ca8ddd2f18bee7a702aa3a"}

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(not sys.flags.optimize, "native qualification requires enabled assertions")
    root = args.hepta.resolve(strict=True)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(root))
    from tools import qualify_hia_selfhost as compiler
    before = compiler.source_manifest()
    source = compiler.SOURCE.read_bytes()
    require(identity(source) == COMPILER_SOURCE, "complete compiler source differs")
    started = time.monotonic()
    previous, seed_receipt = compiler.build_seed(output, source)
    images, receipts = [], []
    for label in ("B1", "B2", "B3"):
        previous, receipt = compiler.compile_stage(
            output, label, previous, source,
            image_format="seed-shared" if label == "B1" else "flat-x86-64",
            workspace_fill=0x5a if label == "B3" else 0)
        raw = previous.read_bytes()
        require(identity(raw) == COMPILER_IMAGE, "development compiler image differs: " + label)
        images.append(raw)
        receipts.append(receipt)
    require(images[0] == images[1] == images[2], "development fixed point differs")
    require(compiler.source_manifest() == before, "compiler source manifest changed")
    report = {
        "schema": "hepta.runtime.slot-transport-development-bootstrap.v1",
        "status": "PASS", "profile": "development-B0-to-B3-only",
        "source": COMPILER_SOURCE, "compiler": COMPILER_IMAGE,
        "source_manifest": before, "source_manifest_unchanged": True,
        "checkout": compiler.checkout_identity(),
        "fixed_point": True, "seed_foreign_trust_boundary": True,
        "cold_qualified": False, "public_route_qualified": False,
        "elapsed_seconds": time.monotonic() - started,
    }
    (output / "DEVELOPMENT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "profile", "compiler", "elapsed_seconds", "cold_qualified")}, sort_keys=True))

if __name__ == "__main__":
    main()
