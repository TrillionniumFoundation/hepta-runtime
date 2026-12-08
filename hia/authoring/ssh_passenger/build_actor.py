#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the independently identified five-policy isolated passenger library."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
PARTS = ("core.S", "api.S", "spawn.S", "ownership.S", "io.S", "owner.S", "future.S", "qualified-relocatable.ld")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler", "bootstrap", "child", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, child, out = args.runtime.resolve(strict=True), args.child.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    layout = (("ssh_passenger_child", "child"), ("ssh_request_admission", "admission"),
        ("ssh_shared_owner", "core"), ("ssh_capture_io", "io"), ("ssh_capture_future", "future"))
    selected = ["scripts/hia_native_build.py", "scripts/hia_native_public_read_dependencies.py",
        "native/ssh_direct_sources.json", "asm/ssh_public_exec_path.S"]
    selected += ["asm/ssh_direct/" + name for name in PARTS]
    selected += ["authoring/ssh_passenger/" + name for name in ("build_actor.py", "derive_actor.py", "actor_fixture.c")]
    selected += ["native/" + name + suffix for name, _ in layout for suffix in (".hepta", "_composition.json")]
    before = {name: PIN(root / name) for name in selected}
    child_build = json.loads((child / "BUILD.json").read_bytes())
    assert child_build["inputs"]["native/ssh_passenger_child.hepta"] == before["native/ssh_passenger_child.hepta"]
    assert PIN(child / "child.bin") == child_build["image"]
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_build import NativeBuild
    from hia_native_public_read_dependencies import elf_layout
    shutil.copytree(args.bootstrap, out / "build/bootstrap")
    builder = NativeBuild(args.compiler, out / "build")
    members = {}
    for name, label in layout:
        if label == "child":
            manifest = Path(child_build["manifest_path"])
            assert PIN(manifest) == child_build["manifest"]
        else:
            manifest = builder.compile(name.replace("_", "-"), root / ("native/" + name + ".hepta"),
                                       standalone=None, buffer_profile="history.v1")
        metadata = json.loads(manifest.read_bytes())
        image = manifest.parent / metadata["image"]
        assert metadata["source_sha256"] == before["native/" + name + ".hepta"]["sha256"]
        composition = json.loads((root / ("native/" + name + "_composition.json")).read_bytes())
        if label != "child":
            assert PIN(image) == composition["qualified_image"], name
        else:
            assert PIN(image) == child_build["image"]
        shutil.copyfile(image, out / (label + ".bin"))
        members[label] = dict(source=before["native/" + name + ".hepta"], manifest=PIN(manifest),
            manifest_path=str(manifest), image=PIN(image), original_image_unchanged=label != "child")
    spec = importlib.util.spec_from_file_location("ssh_passenger_actor_derivation", root / "authoring/ssh_passenger/derive_actor.py")
    author = importlib.util.module_from_spec(spec); spec.loader.exec_module(author)
    raw, derivation = author.derive(root)
    (out / "actor.S").write_bytes(raw)
    (out / "DERIVATION.json").write_text(json.dumps(derivation, sort_keys=True, indent=2) + "\n")
    assembly = '.intel_syntax noprefix\n.section .text\n'
    for _, label in layout:
        assembly += f'.balign 16\n.global ssh_hia_{label}\nssh_hia_{label}:\n.incbin "{label}.bin"\n'
    assembly += '.section .note.GNU-stack,"",@progbits\n'
    (out / "images.S").write_text(assembly)
    shutil.copyfile(root / "asm/ssh_direct/qualified-relocatable.ld", out / "qualified-relocatable.ld")
    shutil.copyfile(root / "authoring/ssh_passenger/actor_fixture.c", out / "actor_fixture.c")
    commands = [["as", "--64", "-o", name + ".o", name + ".S"] for name in ("actor", "images")]
    commands += [["ld", "-r", "-T", "qualified-relocatable.ld", "-o", "ssh-passenger.o", "actor.o", "images.o"],
        ["ld", "-nostdlib", "--no-undefined", "--fatal-warnings", "--build-id=none", "-z", "noexecstack",
         "-e", "ssh_direct_start", "-o", "ssh-passenger.elf", "ssh-passenger.o"],
        ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-stack-protector", "-no-pie",
         "-Wl,-z,noexecstack", "-o", "passenger-fixture", "actor_fixture.c", "ssh-passenger.o"]]
    commands_log = []
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=out, capture_output=True, timeout=60)
        stdout, stderr = out / f"{index}.stdout", out / f"{index}.stderr"
        stdout.write_bytes(result.stdout); stderr.write_bytes(result.stderr)
        commands_log.append(dict(argv=command, exit_code=result.returncode, stdout=PIN(stdout), stderr=PIN(stderr)))
        assert result.returncode == 0, (command, result.stderr)
    exports, segments, relocs = elf_layout((out / "ssh-passenger.elf").read_bytes())
    _, _, object_relocs = elf_layout((out / "ssh-passenger.o").read_bytes())
    assert not relocs and set(object_relocs) <= {2, 4} and len(exports) >= 9
    origin = min(row["address"] for row in segments)
    memory = max(row["address"] + row["memory_bytes"] for row in segments) - origin
    builder._recheck()
    assert before == {name: PIN(root / name) for name in selected}
    report = dict(schema="hepta.runtime.ssh-passenger-actor.build.v1", status="PASS", inputs=before,
        members=members, child_build=PIN(child / "BUILD.json"), derivation=PIN(out / "DERIVATION.json"),
        object=PIN(out / "ssh-passenger.o"), elf=PIN(out / "ssh-passenger.elf"), fixture=PIN(out / "passenger-fixture"),
        segments=segments, origin=origin, memory_bytes=(memory + 4095) & ~4095,
        exports={name: value - origin for name, value in sorted(exports.items())}, commands=commands_log,
        library_runtime_python_required=False, library_runtime_rust_required=False, library_runtime_libc_required=False,
        fixture_libc_only=True, actual_native_qualified=False, complete_master_passenger_composition=False,
        public_async_integrated=False, current_unix_master_transport_qualified=False,
        public_route_qualified=False, production_activated=False)
    (out / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "elf", "fixture", "object", "exports")}))


if __name__ == "__main__":
    main()
