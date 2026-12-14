#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile the source-bound endpoint setup owner with the unmodified HIA ABI."""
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
    selected = ("native/ssh_endpoint_setup.hepta", "native/ssh_endpoint_setup_composition.json",
        "scripts/hia_native_build.py", "authoring/ssh_endpoint_setup/build.py",
        "authoring/ssh_endpoint_setup/author.py", "authoring/ssh_endpoint_setup/registry.pseudo")
    before = {name: PIN(root / name) for name in selected}
    assert json.loads((root / selected[1]).read_bytes())["source"] == before[selected[0]]
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_build import NativeBuild
    (out / "build").mkdir()
    shutil.copytree(args.bootstrap, out / "build/bootstrap")
    builder = NativeBuild(args.compiler, out / "build")
    manifest = builder.compile("ssh-endpoint-setup", root / selected[0], standalone=None)
    metadata = json.loads(manifest.read_bytes())
    shutil.copyfile(manifest.parent / metadata["image"], out / "endpoint.bin")
    builder._recheck()
    assert before == {name: PIN(root / name) for name in selected}
    report = dict(schema="hepta.runtime.ssh-endpoint-setup.build.v1", inputs=before,
        manifest_path=str(manifest), manifest=PIN(manifest), image=PIN(out / "endpoint.bin"),
        runtime_python_required=False, runtime_rust_required=False, actual_native_qualified=False,
        production_endpoint_registry_integrated=False, complete_master_passenger_composition=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
