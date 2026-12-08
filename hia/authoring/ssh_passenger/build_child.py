#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile the explicitly derived passenger custody owner with the HIA ABI."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler", "bootstrap", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    selected = ("native/ssh_passenger_child.hepta", "native/ssh_passenger_child_composition.json",
        "native/ssh_original_child.hepta", "native/ssh_original_child_composition.json", "scripts/hia_native_build.py",
        "authoring/ssh_passenger/build_child.py", "authoring/ssh_passenger/author_child.py",
        "authoring/ssh_passenger/child.pseudo")
    before = {name: PIN(root / name) for name in selected}
    proof = json.loads((root / selected[1]).read_bytes())
    assert proof["source"] == before[selected[0]] and proof["source_import"] == before[selected[2]]
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_build import NativeBuild
    (out / "build").mkdir()
    shutil.copytree(args.bootstrap, out / "build/bootstrap")
    builder = NativeBuild(args.compiler, out / "build")
    original_manifest = builder.compile("ssh-original-child-control", root / selected[2], standalone=None,
                                        buffer_profile="history.v1")
    original_metadata = json.loads(original_manifest.read_bytes())
    original_image = original_manifest.parent / original_metadata["image"]
    assert PIN(original_image) == json.loads((root / selected[3]).read_bytes())["qualified_image"]
    manifest = builder.compile("ssh-passenger-child", root / selected[0], standalone=None,
                               buffer_profile="history.v1")
    metadata = json.loads(manifest.read_bytes())
    shutil.copyfile(manifest.parent / metadata["image"], out / "child.bin")
    builder._recheck()
    assert before == {name: PIN(root / name) for name in selected}
    report = dict(schema="hepta.runtime.ssh-passenger-child.build.v1", inputs=before,
        manifest_path=str(manifest), manifest=PIN(manifest), image=PIN(out / "child.bin"),
        original_manifest_path=str(original_manifest), original_manifest=PIN(original_manifest),
        original_image=PIN(original_image),
        runtime_python_required=False, runtime_rust_required=False, actual_native_qualified=False,
        complete_master_passenger_composition=False, public_async_integrated=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
