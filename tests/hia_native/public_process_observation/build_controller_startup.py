#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Construct the private startup graph with the complete admitted HIA compiler."""

import argparse
import hashlib
import json
from pathlib import Path
import sys


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--with-release-capture", action="store_true")
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    args.output.mkdir()
    sys.path.insert(0, str(runtime / "scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    compiler = CurrentServiceCompiler(runtime, args.hepta, args.cold, args.output)
    members = {
        "controller_startup": runtime / "authoring/public_process_v1/staged/public_process_controller_startup_v1.hepta",
        "controller_manifest": runtime / "authoring/public_process_v1/staged/public_process_controller_manifest_v1.hepta",
        "controller_manifest_error": runtime / "authoring/public_process_v1/staged/public_process_controller_manifest_error_v1.hepta",
        "controller_role": runtime / "authoring/public_process_v1/staged/public_process_controller_role_file_v1.hepta",
        "sha256": args.hepta / "examples/hia_bootstrap/sha256.hepta",
    }
    if args.with_release_capture:
        members.update(
            controller_release=runtime / "authoring/public_process_v1/staged/public_process_controller_release_v1.hepta",
            capture=runtime / "authoring/public_process_v1/staged/public_process_observation_capture_v1.hepta",
            admission=runtime / "authoring/public_process_v1/staged/public_process_observation_admission_v1.hepta",
            errno=runtime / "native/public_process_original_errno_v1.hepta",
        )
    components = {}
    for role, source in members.items():
        pin = identity(source.read_bytes())
        artifact = compiler.compile(role, source)
        metadata = json.loads(artifact.read_bytes())
        binary = artifact.parent / metadata["image"]
        assert pin["sha256"] == metadata["source_sha256"] and pin == identity(source.read_bytes())
        assert metadata["image_sha256"] == identity(binary.read_bytes())["sha256"]
        components[role] = dict(
            source=pin, manifest=str(artifact.relative_to(args.output)),
            manifest_identity=identity(artifact.read_bytes()), image_identity=identity(binary.read_bytes()),
        )
    compiler._recheck()
    result = dict(status="PASS", components=components, public_route_qualified=False,
                  compiler_admission=identity((args.output / "COMPILER_ADMISSION.json").read_bytes()))
    (args.output / "CONSTRUCTION.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"status": "PASS", "fresh_native_images": len(components),
                      "construction": identity((args.output / "CONSTRUCTION.json").read_bytes())}, sort_keys=True))


if __name__ == "__main__":
    main()
