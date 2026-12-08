#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile native HIA master root and wire, with a static root syscall boundary."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler", "bootstrap", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    selected = ["scripts/hia_native_build.py", "authoring/ssh_master_lifecycle/root_carrier.S",
                "authoring/ssh_master_lifecycle/build.py"]
    for name in ("root", "wire"):
        selected += ["native/ssh_master_" + name + suffix for suffix in (".hepta", "_composition.json")]
    before = {name: PIN(root / name) for name in selected}
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_build import NativeBuild
    (out / "build").mkdir()
    shutil.copytree(args.bootstrap, out / "build/bootstrap")
    builder = NativeBuild(args.compiler, out / "build")
    members = {}
    for name in ("root", "wire"):
        source = "native/ssh_master_" + name + ".hepta"
        assert json.loads((root / source.replace(".hepta", "_composition.json")).read_bytes())["source"] == before[source]
        manifest = builder.compile("ssh-master-" + name, root / source, standalone=None)
        metadata = json.loads(manifest.read_bytes())
        shutil.copyfile(manifest.parent / metadata["image"], out / (name + ".bin"))
        members[name] = dict(manifest_path=str(manifest), manifest=PIN(manifest), image=PIN(out / (name + ".bin")))
    shutil.copyfile(root / selected[1], out / "carrier.S")
    (out / "image.S").write_text('.intel_syntax noprefix\n.section .text\n.balign 16\n.global mr_hia\nmr_hia:\n.incbin "root.bin"\n.section .note.GNU-stack,"",@progbits\n')
    commands = [["as", "--64", "-o", name + ".o", name + ".S"] for name in ("carrier", "image")]
    commands.append(["ld", "-static", "--no-dynamic-linker", "--no-undefined", "--fatal-warnings",
                     "--build-id=none", "-z", "noexecstack", "-e", "_start", "-o", "master-root",
                     "carrier.o", "image.o"])
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=out, capture_output=True, timeout=60)
        (out / f"{index}.stdout").write_bytes(result.stdout)
        (out / f"{index}.stderr").write_bytes(result.stderr)
        assert result.returncode == 0, (command, result.stderr)
    builder._recheck()
    assert before == {name: PIN(root / name) for name in selected}
    report = dict(schema="hepta.runtime.ssh-master-lifecycle.build.v1", inputs=before, members=members,
        root_executable=PIN(out / "master-root"), actual_native_qualified=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
