#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile the source-bound asynchronous master/passenger custody parent."""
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
    selected = ("native/ssh_mux_capture_owner.hepta", "native/ssh_mux_capture_owner_composition.json",
        "scripts/hia_native_build.py", "authoring/ssh_mux_capture/build.py",
        "authoring/ssh_mux_capture/author.py", "authoring/ssh_mux_capture/owner.pseudo")
    before = {name: PIN(root / name) for name in selected}
    proof = json.loads((root / selected[1]).read_bytes())
    assert proof["source"] == before[selected[0]]
    assert all(PIN(root / name) == expected for name, expected in proof["children"].items())
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_build import NativeBuild
    shutil.copytree(args.bootstrap, out / "build/bootstrap")
    builder = NativeBuild(args.compiler, out / "build")
    manifest = builder.compile("ssh-mux-capture-owner", root / selected[0], standalone=None)
    metadata = json.loads(manifest.read_bytes())
    shutil.copyfile(manifest.parent / metadata["image"], out / "owner.bin")
    builder._recheck()
    assert before == {name: PIN(root / name) for name in selected}
    report = dict(schema="hepta.runtime.ssh-mux-capture.build.v1", inputs=before,
        children=proof["children"], manifest_path=str(manifest), manifest=PIN(manifest), image=PIN(out / "owner.bin"),
        runtime_python_required=False, runtime_rust_required=False, actual_native_qualified=False,
        setup_and_passenger_submission_integrated=False, original_cancel_before_queue_bound=False,
        complete_master_passenger_composition=False, public_async_integrated=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
