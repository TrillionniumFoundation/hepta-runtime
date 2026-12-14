#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Link the exact previously compiled HIA policies into one private native owner."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "parent", "master", "passenger", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    selected = ["authoring/ssh_mux_capture/" + name for name in
                ("build_capsule.py", "derive_capsule.py", "capsule.S")]
    selected += ["authoring/ssh_passenger/derive_actor.py", "authoring/ssh_master_lifecycle/author_owner_carrier.py",
        "authoring/ssh_master_lifecycle/owner_carrier.S", "authoring/ssh_master_lifecycle/owner_spawn.S",
        "authoring/ssh_master_lifecycle/root_carrier.S", "authoring/ssh_master_control/carrier.S",
        "authoring/ssh_original_group/carrier.S", "native/ssh_direct_sources.json", "asm/ssh_public_exec_path.S"]
    selected += ["asm/ssh_direct/" + name for name in
                 ("core.S", "api.S", "spawn.S", "ownership.S", "io.S", "owner.S", "future.S")]
    sources = {"parent": "ssh_mux_capture_owner", "master": "ssh_master_owner", "root": "ssh_master_root",
        "wire": "ssh_master_wire", "control": "ssh_master_control", "group": "ssh_original_group",
        "child": "ssh_passenger_child", "admission": "ssh_request_admission", "core": "ssh_shared_owner",
        "io": "ssh_capture_io", "future": "ssh_capture_future"}
    selected += ["native/" + name + suffix for name in sources.values()
                 for suffix in (".hepta", "_composition.json")]
    before = {name: PIN(root / name) for name in selected}
    builds = {name: json.loads((getattr(args, name) / "BUILD.json").read_bytes())
              for name in ("parent", "master", "passenger")}
    members = {}
    for label, name in sources.items():
        if label == "parent":
            old = builds["parent"]
        elif label in ("master", "root", "wire", "control", "group"):
            old = builds["master"]["members"]["owner" if label == "master" else label]
        else:
            old = builds["passenger"]["members"][label]
        manifest = Path(old["manifest_path"])
        assert PIN(manifest) == old["manifest"]
        meta = json.loads(manifest.read_bytes())
        image = manifest.parent / meta["image"]
        assert PIN(image) == old["image"]
        assert meta["source_sha256"] == before["native/" + name + ".hepta"]["sha256"]
        shutil.copyfile(image, out / (label + ".bin"))
        members[label] = dict(source=before["native/" + name + ".hepta"], image=PIN(image),
            manifest_path=str(manifest), manifest=PIN(manifest), reused_exact_qualified_bytes=True)
    spec = importlib.util.spec_from_file_location("mx_capsule_derivation", root / selected[1])
    author = importlib.util.module_from_spec(spec); spec.loader.exec_module(author)
    carrier, derivation = author.derive(root)
    (out / "capsule.S").write_bytes(carrier)
    (out / "DERIVATION.json").write_text(json.dumps(derivation, sort_keys=True, indent=2) + "\n")
    assembly = '.intel_syntax noprefix\n.section .text\n'
    for label in sources:
        symbol = "mx_parent_hia" if label == "parent" else (
            "mo_" + ("owner" if label == "master" else label) + "_hia" if label in
            ("master", "root", "wire", "control", "group") else "ssh_hia_" + label)
        assembly += f'.balign 16\n.global {symbol}\n{symbol}:\n.incbin "{label}.bin"\n'
    assembly += '.section .note.GNU-stack,"",@progbits\n'
    (out / "images.S").write_text(assembly)
    commands = [["as", "--64", "-o", name + ".o", name + ".S"] for name in ("capsule", "images")]
    commands += [["ld", "-nostdlib", "--no-dynamic-linker", "--no-undefined", "--fatal-warnings",
        "--build-id=none", "-z", "noexecstack", "-e", "_start", "-o", "mux-capture", "capsule.o", "images.o"]]
    log = []
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=out, capture_output=True, timeout=60)
        stdout, stderr = out / f"{index}.stdout", out / f"{index}.stderr"
        stdout.write_bytes(result.stdout); stderr.write_bytes(result.stderr)
        log.append(dict(argv=command, exit_code=result.returncode, stdout=PIN(stdout), stderr=PIN(stderr)))
        assert result.returncode == 0, (command, result.stderr)
    assert before == {name: PIN(root / name) for name in selected}
    report = dict(schema="hepta.runtime.ssh-mux-capture.capsule-build.v1", status="PASS", inputs=before,
        earlier_builds={name: PIN(getattr(args, name) / "BUILD.json") for name in builds}, members=members,
        derivation=PIN(out / "DERIVATION.json"), carrier=PIN(out / "capsule.S"),
        executable=PIN(out / "mux-capture"), commands=log, runtime_python_required=False,
        runtime_rust_required=False, runtime_libc_required=False, actual_native_qualified=False,
        synchronous_private_root_and_group_drivers=True, endpoint_singleflight_integrated=False,
        original_cancel_before_queue_bound=False, outer_caller_future_integrated=False,
        public_async_integrated=False, current_unix_master_transport_qualified=False,
        public_route_qualified=False, production_activated=False)
    (out / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status="PASS", executable=report["executable"], build=PIN(out / "BUILD.json"))))


if __name__ == "__main__":
    main()
