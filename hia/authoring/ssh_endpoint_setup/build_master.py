#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose the real HIA endpoint registry with the qualified native master."""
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
    for name in ("runtime", "endpoint", "master", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, endpoint, master = (getattr(args, name).resolve(strict=True) for name in ("runtime", "endpoint", "master"))
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    reports = {"endpoint": json.loads((endpoint / "BUILD.json").read_bytes()),
               "master": json.loads((master / "BUILD.json").read_bytes())}
    inputs = {}
    for report in reports.values():
        for name, identity in report["inputs"].items():
            assert PIN(root / name) == identity, name
            assert name not in inputs or inputs[name] == identity
            inputs[name] = identity
    selected = ["authoring/ssh_endpoint_setup/" + name for name in
                ("build_master.py", "derive_master.py", "shared_carrier.S")]
    inputs.update({name: PIN(root / name) for name in selected})
    spec = importlib.util.spec_from_file_location("endpoint_master_derivation", root / selected[1])
    author = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(author)
    derived, relation = author.derive(root)
    (out / "master-derived.S").write_bytes(derived)
    (out / "RELATION.json").write_text(json.dumps(relation, sort_keys=True, indent=2) + "\n")
    assert PIN(master / "children.json") == reports["master"]["children"]
    # The prior exact physical children record independently binds its assembly.
    children = (master / "children.S").read_bytes()
    children_record = json.loads((master / "children.json").read_bytes())
    assert dict(bytes=len(children), sha256=hashlib.sha256(children).hexdigest()) == children_record["generated"]
    carrier = b"\n".join((derived, (root / "authoring/ssh_master_lifecycle/owner_spawn.S").read_bytes(),
                           children, (root / selected[2]).read_bytes()))
    (out / "carrier.S").write_bytes(carrier)
    image = '.intel_syntax noprefix\n.section .text\n'
    images = {}
    for name, record in reports["master"]["members"].items():
        assert PIN(master / (name + ".bin")) == record["image"]
        shutil.copyfile(master / (name + ".bin"), out / (name + ".bin"))
        images[name] = record["image"]
        image += f'.balign 16\n.global mo_{name}_hia\nmo_{name}_hia:\n.incbin "{name}.bin"\n'
    assert PIN(endpoint / "endpoint.bin") == reports["endpoint"]["image"]
    shutil.copyfile(endpoint / "endpoint.bin", out / "endpoint.bin")
    images["endpoint"] = reports["endpoint"]["image"]
    image += '.balign 16\n.global se_hia\nse_hia:\n.incbin "endpoint.bin"\n.section .note.GNU-stack,"",@progbits\n'
    (out / "image.S").write_text(image)
    commands = [["as", "--64", "-o", name + ".o", name + ".S"] for name in ("carrier", "image")]
    commands.append(["ld", "-static", "--no-dynamic-linker", "--no-undefined", "--fatal-warnings",
                     "--build-id=none", "-z", "noexecstack", "-e", "_start", "-o", "endpoint-master",
                     "carrier.o", "image.o"])
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=out, capture_output=True, timeout=60)
        (out / f"{index}.stdout").write_bytes(result.stdout)
        (out / f"{index}.stderr").write_bytes(result.stderr)
        assert result.returncode == 0, (command, result.stderr)
    assert inputs == {name: PIN(root / name) for name in inputs}
    report = dict(schema="hepta.runtime.ssh-endpoint-setup.master-build.v1", inputs=inputs,
        prior_constructions={name: PIN(path / "BUILD.json") for name, path in (("endpoint", endpoint), ("master", master))},
        images=images, executable=PIN(out / "endpoint-master"), carrier=PIN(out / "carrier.S"),
        relation=PIN(out / "RELATION.json"), runtime_python_required=False, runtime_rust_required=False,
        actual_native_qualified=False, production_endpoint_registry_integrated=False,
        complete_master_passenger_composition=False, current_unix_master_transport_qualified=False,
        public_route_qualified=False, production_activated=False)
    (out / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(executable=report["executable"], build=PIN(out / "BUILD.json"))))


if __name__ == "__main__":
    main()
