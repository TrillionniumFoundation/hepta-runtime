#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build current configuration startup and native observation preflight members.

The fixed administrator startup, filesystem leases, JSON/validation graph and
shutdown are retained in full. Only the private post-startup transport reads
the two immutable configuration queries used by observation preflight.
"""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import subprocess
import sys

def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

def selected_config(runtime):
    source = runtime / "scripts/public_nine_build.py"
    tree = ast.parse(source.read_bytes())
    values = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in ("MEMBERS", "CONFIG", "CONFIG_SYMBOLS"):
                values[node.targets[0].id] = ast.literal_eval(node.value)
    rows = values["MEMBERS"][:17]
    assert [row[0] for row in rows] == values["CONFIG"]
    assert len(rows) == len(values["CONFIG_SYMBOLS"]) == 17
    assert rows[:5] == [
        ("owner", "config_rea_profiles_owner_span", "history.v1"),
        ("fs", "config_fs_span", "history.v1"),
        ("json", "config_json_span_native_jobs", "history.v1"),
        ("validation", "config_validation_span_native_jobs_current_catalog", "history.v1"),
        ("identity", "config_identity_native_jobs", "history.v1"),
    ]
    return rows, values["CONFIG_SYMBOLS"], identity(source.read_bytes())

def configuration_boundary(runtime, images, rows, symbols):
    before = (runtime / "scripts/config_mcp_grow_adapter.S").read_text()
    current = before
    changes = []
    def replace(old, new):
        nonlocal current
        assert current.count(old) == 1, (old, current.count(old))
        current = current.replace(old, new)
        changes.append((old, new))
    replace("_start:\n    cld\n", ".type _start, @function\n_start:\n    add rsp,8 /* Original HIA static linker entry call. */\n    cld\n")
    replace("    cmp qword ptr [rbx], 3\n    jne argv_fatal\n",
            "    cmp qword ptr [rbx], 1\n    je observation_config_absent\n"
            "    cmp qword ptr [rbx], 3\n    jne argv_fatal\n")
    replace("    cmp qword ptr [rdx + 120], 0\n    je startup_completed\n",
            "    cmp qword ptr [rdx + 120], 0\n    je startup_completed\n"
            "    cmp qword ptr [rdx + 120], 4\n    je startup_completed\n"
            "    cmp qword ptr [rdx + 120], 1\n    je observation_config_completed\n")
    replace("startup_completed:\n    test eax, eax\n    jz frame_next\n",
            "startup_completed:\n    test eax, eax\n    jz observation_config_ready\n")
    # This is a private query fixture. No request can reinstall configuration.
    addition = (runtime / "tests/hia_native/public_process_observation/installed_config_fixture.S").read_text()
    for row, symbol in zip(rows, symbols, strict=True):
        replace("\n" + symbol + "_call_displacement:\n    .long 0",
                "\n" + symbol + "_call_displacement:\n    .long observation_config_" + symbol + " - (. + 4)")
    check = current
    for old, new in reversed(changes):
        assert check.count(new) == 1
        check = check.replace(new, old)
    assert check == before
    current += "\n" + addition
    for row, symbol in zip(rows, symbols, strict=True):
        current += "\n.balign 16\nobservation_config_" + symbol + ":\n    .incbin " + json.dumps(str(images["config_" + row[0]])) + "\n"
    return current, dict(
        adapter=identity(before.encode()), fixture=identity(addition.encode()),
        changes=changes, whole_original_adapter_inverse_exact=True,
        configuration_from_stdin=False, allowed_queries=[6, 16],
        public_route_qualified=False,
    )

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("runtime", "hepta", "cold", "output"):
        p.add_argument("--" + field, type=Path, required=True)
    args = p.parse_args()
    runtime, hepta = args.runtime.resolve(strict=True), args.hepta.resolve(strict=True)
    args.output.mkdir()
    sys.path.insert(0, str(runtime / "scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    compiler = CurrentServiceCompiler(runtime, hepta, args.cold, args.output)
    rows, symbols, public_builder_pin = selected_config(runtime)
    builder_pin = identity(Path(__file__).read_bytes())
    sources = {"config_" + name: runtime / ("native/" + stem + ".hepta") for name, stem, _ in rows}
    for name in ("preflight", "params", "binding", "directory", "profile"):
        sources[name] = runtime / ("authoring/public_process_v1/staged/public_process_observation_" + name + "_v1.hepta")
    sources.update(
        value=runtime/"native/serde_json_span.hepta",
        mkdir=runtime/"native/shell_capture_mkdir.hepta",
        errno=runtime/"native/public_process_original_errno_v1.hepta",
        record_io=runtime/"native/public_process_record_io_v1.hepta",
        record=runtime/"native/public_process_record_v1.hepta",
        elf_linker=hepta/"examples/hia_bootstrap/elf_static_linker.hepta",
    )
    components, images = {}, {}
    for name, source in sources.items():
        pin = identity(source.read_bytes())
        manifest = compiler.compile("preflight-" + name.replace("_", "-"), source)
        meta = json.loads(manifest.read_bytes())
        image = manifest.parent/meta["image"]
        assert pin == identity(source.read_bytes()) and pin["sha256"] == meta["source_sha256"]
        assert meta["image_sha256"] == identity(image.read_bytes())["sha256"]
        components[name] = dict(source=pin, source_path=str(source.relative_to(runtime)) if source.is_relative_to(runtime) else str(source),
            manifest=str(manifest.relative_to(args.output)), manifest_identity=identity(manifest.read_bytes()),
            image_identity=identity(image.read_bytes()))
        images[name] = image
        print(json.dumps(dict(compiled=name, image_bytes=image.stat().st_size)), flush=True)
    compiler._recheck()
    receipt = dict(status="PASS", components=components, public_route_qualified=False,
        compiler_admission=identity((args.output/"COMPILER_ADMISSION.json").read_bytes()),
        current_public_configuration_selection=public_builder_pin, builder_source=builder_pin)
    (args.output/"CONSTRUCTION.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    source, proof = configuration_boundary(runtime, images, rows, symbols)
    (args.output/"installed-config.S").write_text(source)
    subprocess.run(["as","--64",str(args.output/"installed-config.S"),"-o",str(args.output/"installed-config.o")],check=True)
    import struct
    from qualify_controller_startup import Guarded, load_images, native_call
    loaded = load_images(runtime,args.output)
    try:
        obj = (args.output/"installed-config.o").read_bytes()
        entry=b"_start"
        frame=b"HIALNK01"+struct.pack("<3Q",1,len(entry),0)+entry+struct.pack("<Q",len(obj))+obj
        with Guarded(16<<20) as out, Guarded(64<<20) as work:
            count=native_call(loaded["elf_linker"],frame,out,work)
            assert 176<=count<=out.size, hex(count)
            raw=out.read(count)
        assert raw[:5]==b"\x7fELF\x02"
        target=args.output/"installed-config.elf"
        target.write_bytes(raw);target.chmod(0o500)
        hdr=subprocess.check_output(["readelf","-lW",str(target)])
        assert b"INTERP" not in hdr and b"RWE" not in hdr and b"GNU_STACK" in hdr
        proof.update(executable=target.name,executable_identity=identity(raw),
            assembled_source=identity(source.encode()),object=identity(obj),
            link_request=identity(frame),native_linker=components["elf_linker"]["image_identity"],
            actual_native_static_linker=True)
        (args.output/"INSTALLED_CONFIG.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    finally:
        for image in loaded.values():image.close()
    compiler._recheck()
    assert selected_config(runtime)[2]==public_builder_pin
    assert identity(Path(__file__).read_bytes())==builder_pin
    print(json.dumps(dict(status="PASS",fresh_native_images=len(components),installed_config=proof["executable_identity"]),sort_keys=True))

if __name__=="__main__":
    main()
