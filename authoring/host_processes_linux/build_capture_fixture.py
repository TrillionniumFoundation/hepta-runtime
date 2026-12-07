#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Link a private harness around the fixed native asynchronous SSH actor."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler", "bootstrap", "library", "helper", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    paths = ["native/public_read_transport_component.json", "native/public_read_bootstrap.hepta",
             "native/host_processes_wire.hepta", "asm/public_host_processes_ssh.S",
             "asm/public_host_processes_ssh_composition.json", "scripts/view_call_engine.S",
             "scripts/hia_native_build.py", "authoring/host_processes_linux/capture_fixture.S",
             "authoring/host_processes_linux/build_capture_fixture.py"]
    before = {path: PIN(root / path) for path in paths}
    before.update(library=PIN(args.library), helper=PIN(args.helper))
    profile = json.loads((root / paths[0]).read_bytes())
    assert PIN(args.library) == profile["elf_identity"], "fixed complete SSH actor differs"
    composition = json.loads((root / paths[4]).read_bytes())
    assert composition["source"] == before[paths[3]] and composition["complete_original_text_inverse_exact"]
    sys.path.insert(0, str(root / "scripts"))
    from hia_native_build import NativeBuild
    (out / "build").mkdir()
    shutil.copytree(args.bootstrap, out / "build/bootstrap")
    builder = NativeBuild(args.compiler, out / "build")
    manifests = {}
    for label, name in (("bootstrap", "public_read_bootstrap"), ("wire", "host_processes_wire")):
        manifest = builder.compile("host-processes-capture-" + label, root / ("native/" + name + ".hepta"), standalone=None)
        metadata = json.loads(manifest.read_bytes())
        shutil.copyfile(manifest.parent / metadata["image"], out / (label + ".bin"))
        manifests[label] = PIN(manifest)
    shutil.copyfile(args.library, out / "library.bin")
    helper = args.helper.read_bytes()
    (out / "helpers.bin").write_bytes(b"HPCPIMG1" + struct.pack("<7Q", len(helper), 0, 0, 0, 0, 0, 0) + helper)
    images = [".intel_syntax noprefix", ".section .text"]
    for label in ("bootstrap", "wire"):
        images += [".balign 16", ".global hp_fixture_" + label, "hp_fixture_" + label + ":", '.incbin "' + label + '.bin"']
    images += [".section .rodata"]
    for label in ("library", "helpers"):
        images += [".balign 16", ".global hp_fixture_" + label, "hp_fixture_" + label + ":", '.incbin "' + label + '.bin"']
    images += ['.section .note.GNU-stack,"",@progbits']
    (out / "images.S").write_text("\n".join(images) + "\n")
    constants = "".join(f".equ {name.replace('RS_', 'HP_')},{value}\n" for name, value in profile["assembly_constants"].items())
    (out / "capture.S").write_text(constants + (root / paths[3]).read_text())
    original_mapping = (root / paths[5]).read_text()
    begin = original_mapping.index("/* rdi = page-aligned capacity;")
    end = original_mapping.index("view_dispatch:")
    mapping = original_mapping[begin:end]
    (out / "mapping.S").write_text(".intel_syntax noprefix\n.section .text\n.global view_allocate\n.global view_resize\n.global view_write_all\n" + mapping + '.section .note.GNU-stack,"",@progbits\n')
    shutil.copyfile(root / paths[7], out / "fixture.S")
    commands = [["as", "--64", "-o", name + ".o", name + ".S"] for name in ("fixture", "images", "capture", "mapping")]
    commands += [["ld", "-static", "--no-dynamic-linker", "--no-undefined", "--fatal-warnings", "--build-id=none",
                  "-z", "noexecstack", "-e", "_start", "-o", "capture-fixture", "fixture.o", "images.o", "capture.o", "mapping.o"]]
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=out, capture_output=True, timeout=60)
        (out / f"{index}.stdout").write_bytes(result.stdout)
        (out / f"{index}.stderr").write_bytes(result.stderr)
        assert result.returncode == 0, (command, result.stderr)
    builder._recheck()
    assert before == {**{path: PIN(root / path) for path in paths}, "library": PIN(args.library), "helper": PIN(args.helper)}
    report = dict(schema="hepta.runtime.host-processes-linux.capture-fixture-build.v1", inputs=before,
        manifests=manifests, executable=PIN(out / "capture-fixture"), mapping_function_span_exact=True,
        library_exact_qualified_profile=True, native_images_executed=False,
        actual_capture_qualified=False, public_route_qualified=False, production_activated=False)
    (out / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
