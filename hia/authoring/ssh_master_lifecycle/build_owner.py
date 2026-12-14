#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the real static HIA master lifecycle composition and physical bridges."""
import argparse
import hashlib
import importlib.util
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
    selected = ["scripts/hia_native_build.py"]
    selected += ["authoring/ssh_master_lifecycle/" + name for name in
        ("build_owner.py", "author_owner.py", "owner.pseudo", "owner_carrier.S", "owner_spawn.S",
         "author_owner_carrier.py", "root_carrier.S")]
    selected += ["authoring/ssh_master_control/carrier.S", "authoring/ssh_original_group/carrier.S"]
    names = ("root", "wire", "control", "group", "owner")
    paths = {name: "native/ssh_" + ("original_group" if name == "group" else "master_" + name)
             for name in names}
    for base in paths.values():
        selected += [base + suffix for suffix in (".hepta", "_composition.json")]
    before = {name: PIN(root / name) for name in selected}
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_build import NativeBuild
    (out / "build").mkdir()
    shutil.copytree(args.bootstrap, out / "build/bootstrap")
    builder = NativeBuild(args.compiler, out / "build")
    members = {}
    for name in names:
        source = paths[name] + ".hepta"
        assert json.loads((root / (paths[name] + "_composition.json")).read_bytes())["source"] == before[source]
        manifest = builder.compile("ssh-master-composed-" + name, root / source, standalone=None)
        metadata = json.loads(manifest.read_bytes())
        shutil.copyfile(manifest.parent / metadata["image"], out / (name + ".bin"))
        members[name] = dict(manifest_path=str(manifest), manifest=PIN(manifest), image=PIN(out / (name + ".bin")))
    spec = importlib.util.spec_from_file_location("master_owner_physical_derivation",
        root / "authoring/ssh_master_lifecycle/author_owner_carrier.py")
    author = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(author)
    children, derivation = author.derive(root)
    (out / "children.S").write_bytes(children)
    (out / "children.json").write_text(json.dumps(derivation, sort_keys=True, indent=2) + "\n")
    carrier = b"\n".join((root / ("authoring/ssh_master_lifecycle/" + name)).read_bytes()
                          for name in ("owner_carrier.S", "owner_spawn.S")) + b"\n" + children
    (out / "carrier.S").write_bytes(carrier)
    image = '.intel_syntax noprefix\n.section .text\n'
    for name in names:
        image += f'.balign 16\n.global mo_{name}_hia\nmo_{name}_hia:\n.incbin "{name}.bin"\n'
    image += '.section .note.GNU-stack,"",@progbits\n'
    (out / "image.S").write_text(image)
    commands = [["as", "--64", "-o", name + ".o", name + ".S"] for name in ("carrier", "image")]
    commands.append(["ld", "-static", "--no-dynamic-linker", "--no-undefined", "--fatal-warnings",
                     "--build-id=none", "-z", "noexecstack", "-e", "_start", "-o", "master-owner",
                     "carrier.o", "image.o"])
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=out, capture_output=True, timeout=60)
        (out / f"{index}.stdout").write_bytes(result.stdout)
        (out / f"{index}.stderr").write_bytes(result.stderr)
        assert result.returncode == 0, (command, result.stderr)
    builder._recheck()
    assert before == {name: PIN(root / name) for name in selected}
    report = dict(schema="hepta.runtime.ssh-master-owner.build.v1", inputs=before, members=members,
        executable=PIN(out / "master-owner"), carrier=PIN(out / "carrier.S"), children=PIN(out / "children.json"),
        runtime_python_required=False, runtime_rust_required=False, native_master_spawn=True,
        fixed_private_exec_path="/usr/bin/ssh", source_command_name="ssh",
        native_hia_diagnostic_bound=8388608, maximum_private_request_bytes=65664,
        actual_native_qualified=False, complete_master_passenger_composition=False,
        endpoint_singleflight_integrated=False, production_registry_integrated=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(executable=report["executable"], members=members, build=PIN(out / "BUILD.json")), sort_keys=True))


if __name__ == "__main__":
    main()
