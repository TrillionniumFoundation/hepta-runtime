#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build a private process capture from current HIA and unchanged SSH owners."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import sys

HERE = Path(__file__).resolve().parent
OWNER_LAYOUT = [("ssh_original_child", "child"), ("ssh_request_admission", "admission"),
    ("ssh_shared_owner", "core"), ("ssh_capture_io", "io"), ("ssh_capture_future", "future")]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(raw):
    return dict(bytes=len(raw), sha256=sha(raw))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def captured_module(name, path, captures):
    raw = captures.setdefault(path, path.read_bytes())
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def symbols(raw, prefix):
    offset = struct.unpack_from("<Q", raw, 40)[0]
    count = struct.unpack_from("<H", raw, 60)[0]
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, offset + i * 64) for i in range(count)]
    result = {}
    for section in sections:
        if section[1] != 2:
            continue
        strings = sections[section[6]]
        names = raw[strings[4]:strings[4] + strings[5]]
        for at in range(section[4], section[4] + section[5], 24):
            name, info, _, shndx, value, _ = struct.unpack_from("<IBBHQQ", raw, at)
            if shndx:
                label = names[name:names.index(0, name)].decode()
                if label.startswith(prefix):
                    result[label] = value
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "original-runtime", "compiler-adapter", "hepta", "cold-receipt",
                 "source", "composition", "helper", "helper-build-receipt", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--compiler-adapter-sha256", required=True)
    args = parser.parse_args()
    original = args.original_runtime.resolve(strict=True)
    adapter = args.compiler_adapter.resolve(strict=True)
    source = args.source.resolve(strict=True)
    composition = args.composition.resolve(strict=True)
    helper = args.helper.resolve(strict=True)
    helper_receipt = args.helper_build_receipt.resolve(strict=True)
    captures = {path: path.read_bytes() for path in (adapter, source, composition, helper,
        helper_receipt, Path(__file__), HERE / "transport.S", HERE / "allocator.S",
        HERE / "step.S", HERE / "adapter_composition.json")}
    require(sha(captures[adapter]) == args.compiler_adapter_sha256, "current compiler adapter differs")
    wire_proof = json.loads(captures[composition])
    require(wire_proof["source"] == identity(captures[source]), "authored HIA wire source differs")
    helper_proof = json.loads(captures[helper_receipt])
    require(helper_proof["executable_sha256"] == sha(captures[helper])
        and helper_proof["executable_bytes"] == len(captures[helper])
        and helper_proof["source_sha256"] == "8d9d1f0497b62a7cfe4140153f3bf168394051d251156e15e1e3a26c0c9db5b7"
        and helper_proof["image_sha256"] == "727325a30f8320e7b50d25eb70f0cd9a93332e08c18d5036724f1353f25dfb79"
        and sha(captures[helper]) == "a3f50913bab8034a939359a7646abaa0eddb66d33ea3c1754322608a423715b4",
        "fixed qualified Linux helper differs")
    adapter_author = captured_module("processes_storage_author", HERE / "author_adapter.py", captures)
    read_storage = original / "asm/public_read_ssh.S"
    memory_storage = original / "scripts/view_call_engine.S"
    for path in (read_storage, memory_storage):
        captures[path] = path.read_bytes()
    generated, allocator, storage_proof = adapter_author.transform(captures[read_storage],
        captures[memory_storage], captures[HERE / "step.S"])
    storage_proof["author"] = identity(captures[HERE / "author_adapter.py"])
    require(generated == captures[HERE / "transport.S"] and allocator == captures[HERE / "allocator.S"]
        and storage_proof == json.loads(captures[HERE / "adapter_composition.json"]),
        "whole private adapter generation/inverse differs")
    owner_tools = captured_module("processes_original_ssh_tools",
        original / "scripts/hia_native_ssh_direct_build.py", captures)
    elf_tools = captured_module("processes_original_elf_tools",
        original / "scripts/hia_native_public_read_dependencies.py", captures)
    binding = owner_tools.sources(original)
    manifest_source = original / "native/ssh_direct_sources.json"
    captures[manifest_source] = manifest_source.read_bytes()
    for row in binding["files"]:
        path = original / row["path"]
        captures[path] = path.read_bytes()
    paths = {name: original / ("native/" + name + ".hepta") for name, _ in OWNER_LAYOUT}
    paths.update(host_processes_wire=source, public_read_bootstrap=original / "native/public_read_bootstrap.hepta")
    for path in paths.values():
        captures.setdefault(path, path.read_bytes())
    for relative in ("asm/ssh_public_exec_path.S", "asm/ssh_direct/qualified-relocatable.ld",
                     "native/public_read_bootstrap_composition.json"):
        path = original / relative
        captures[path] = path.read_bytes()
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(adapter.parent))
    module = captured_module("current_processes_transport_compiler", adapter, captures)
    (output / "compile").mkdir()
    compiler = module.CurrentServiceCompiler(args.runtime.resolve(strict=True),
        args.hepta.resolve(strict=True), args.cold_receipt.resolve(strict=True), output / "compile")
    members = {}
    images = {}
    for name, path in paths.items():
        manifest_path = Path(compiler.compile(name.replace("_", "-"), path,
            standalone=None, buffer_profile="history.v1"))
        raw = manifest_path.read_bytes()
        manifest = json.loads(raw)
        image = manifest_path.parent / manifest["image"]
        image_raw = image.read_bytes()
        require(manifest["source_sha256"] == sha(captures[path])
            and (manifest_path.parent / manifest["source"]).read_bytes() == captures[path]
            and manifest["image_sha256"] == sha(image_raw), "compiled source/image custody differs: " + name)
        members[name] = dict(manifest=str(manifest_path), manifest_sha256=sha(raw),
            source=identity(captures[path]), image=identity(image_raw), image_path=str(image))
        images[name] = image
    actor = output / "actor"
    actor.mkdir()
    original_owner = "\n".join(captures[original / ("asm/ssh_direct/" + name)].decode()
        for name in ("core.S", "api.S", "spawn.S", "ownership.S", "io.S", "owner.S", "future.S"))
    original_owner += '\n.section .note.GNU-stack,"",@progbits\n'
    old = ("    mov rdi, QWORD PTR [r13+R_COMMAND]\n    add rdi, 64\n"
           "    mov rsi, QWORD PTR [r13+R_ARGV]\n    mov rdx, QWORD PTR [r13+R_ENVP]\n"
           "    mov eax, 59\n    syscall\n")
    new = old.replace("    mov eax, 59\n    syscall\n", "    call ssh_public_execvp\n")
    require(original_owner.count(old) == 1, "original execve boundary differs")
    public_owner = original_owner.replace(old, new)
    require(public_owner.count(new) == 1 and public_owner.replace(new, old) == original_owner,
        "whole original SSH mechanical source inverse differs")
    public_owner += captures[original / "asm/ssh_public_exec_path.S"].decode()
    (actor / "owner.S").write_text(public_owner)
    embedded = [".intel_syntax noprefix", ".section .text"]
    for name, label in OWNER_LAYOUT:
        shutil.copyfile(images[name], actor / (name + ".bin"))
        embedded += [".balign 16", ".global ssh_hia_" + label, "ssh_hia_" + label + ":",
                     '.incbin "' + name + '.bin"']
    embedded += ['.section .note.GNU-stack,"",@progbits']
    (actor / "images.S").write_text("\n".join(embedded) + "\n")
    (actor / "qualified-relocatable.ld").write_bytes(captures[original / "asm/ssh_direct/qualified-relocatable.ld"])
    commands = []
    for argv, label in [(["as", "--64", "-o", "owner.o", "owner.S"], "assemble-owner"),
        (["as", "--64", "-o", "images.o", "images.S"], "assemble-images"),
        (["ld", "-r", "-T", "qualified-relocatable.ld", "-o", "ssh-direct-owner.o", "owner.o", "images.o"], "link-object"),
        (["ld", "-nostdlib", "-z", "noexecstack", "-e", "ssh_direct_start", "-o", "ssh-direct-owner.elf", "ssh-direct-owner.o"], "link-actor")]:
        commands.append(owner_tools.tool(argv, actor, label))
    actor_elf = actor / "ssh-direct-owner.elf"
    exports, segments, relocs = elf_tools.elf_layout(actor_elf.read_bytes())
    _, _, object_relocs = elf_tools.elf_layout((actor / "ssh-direct-owner.o").read_bytes())
    require(not relocs and set(object_relocs) <= {2, 4}, "SSH owner is not fixed position-independent native code")
    origin = min(row["address"] for row in segments)
    memory = (max(row["address"] + row["memory_bytes"] for row in segments) - origin + 4095) & ~4095
    actor_exports = {name: value - origin for name, value in sorted(exports.items())}
    constants = dict(HPS_ACTOR_LIBRARY_MEMORY=memory, HPS_ACTOR_LIBRARY_ORIGIN=origin)
    for suffix, name in dict(START="start", SUBMIT="submit", CAPTURE="capture_result",
                            RELEASE="request_release", SHUTDOWN="shutdown", JOIN="join_result").items():
        constants["HPS_ACTOR_" + suffix] = actor_exports["ssh_direct_" + name]
    native = output / "transport"
    native.mkdir()
    constants_raw = "".join(".equ %s,%d\n" % (key, value) for key, value in sorted(constants.items())).encode()
    (native / "transport.S").write_bytes(constants_raw + captures[HERE / "transport.S"])
    (native / "allocator.S").write_bytes(captures[HERE / "allocator.S"])
    for argv, label in [(["as", "--64", "-o", "transport.o", "transport.S"], "assemble-transport"),
        (["as", "--64", "-o", "allocator.o", "allocator.S"], "assemble-allocator"),
        (["ld", "-nostdlib", "-z", "noexecstack", "-e", "host_processes_capture_step", "-o", "transport.elf", "transport.o", "allocator.o"], "link-transport")]:
        commands.append(owner_tools.tool(argv, native, label))
    transport_elf = native / "transport.elf"
    _, tsegments, trelocs = elf_tools.elf_layout(transport_elf.read_bytes())
    require(not trelocs, "private storage adapter contains final relocations")
    torigin = min(row["address"] for row in tsegments)
    texports = {name: value - torigin for name, value in symbols(transport_elf.read_bytes(), "host_processes_").items()}
    # Negative qualification control: remove only the new final-release fix.
    # It is never packed into the transport or remote helper.
    baseline = output / "release-baseline-control"
    baseline.mkdir()
    delta = storage_proof["changes"][-1]
    old, new = delta["old"], delta["new"]
    for before, after in (("runtime_read_", "host_processes_"), ("rsh_", "hps_"),
                          ("RSH_", "HPS_"), ("RS_", "HPS_ACTOR_")):
        old, new = old.replace(before, after), new.replace(before, after)
    candidate_text = captures[HERE / "transport.S"].decode()
    require(candidate_text.count(new) == 1, "release-failure control inverse anchor differs")
    baseline_text = candidate_text.replace(new, old)
    require(baseline_text.count(old) == 1 and baseline_text.replace(old, new) == candidate_text,
            "release-failure control whole inverse differs")
    (baseline / "transport.S").write_bytes(constants_raw + baseline_text.encode())
    for argv, label in [(["as", "--64", "-o", "transport.o", "transport.S"], "assemble-release-control"),
        (["ld", "-nostdlib", "-z", "noexecstack", "-e", "host_processes_capture_step", "-o", "transport.elf",
          "transport.o", "../transport/allocator.o"], "link-release-control")]:
        commands.append(owner_tools.tool(argv, baseline, label))
    baseline_elf = baseline / "transport.elf"
    _, bsegments, brelocs = elf_tools.elf_layout(baseline_elf.read_bytes())
    require(not brelocs, "qualification control contains final relocations")
    borigin = min(row["address"] for row in bsegments)
    bexports = {name: value - borigin for name, value in symbols(baseline_elf.read_bytes(), "host_processes_").items()}
    release_control = dict(transport_elf=str(baseline_elf), transport=identity(baseline_elf.read_bytes()),
        transport_exports=bexports, transport_segments=bsegments, transport_origin=borigin,
        source=identity(baseline_text.encode()), whole_candidate_inverse_except_release_fix=True,
        qualification_only=True)
    helper_bundle = output / "fixed-helper.bin"
    helper_bundle.write_bytes(b"HPHFIMG1" + struct.pack("<7Q", len(captures[helper]), 0, 0, 0, 0, 0, 0) + captures[helper])
    compiler._recheck()
    require(owner_tools.sources(original) == binding, "original owner binding changed")
    require(all(path.read_bytes() == raw for path, raw in captures.items()), "transport build source changed")
    report = dict(schema="hepta.runtime.host-processes-transport.build.v1", status="PASS",
        members=members, original_ssh_binding=binding, actor_elf=str(actor_elf),
        actor=identity(actor_elf.read_bytes()), actor_exports=actor_exports, actor_segments=segments,
        actor_origin=origin, actor_memory=memory, assembly_constants=constants,
        transport_elf=str(transport_elf), transport=identity(transport_elf.read_bytes()),
        transport_exports=texports, transport_segments=tsegments, transport_origin=torigin,
        release_baseline_control=release_control,
        fixed_helper_bundle=str(helper_bundle), helper_bundle=identity(helper_bundle.read_bytes()),
        helper=identity(captures[helper]), helper_build_receipt=identity(captures[helper_receipt]),
        adapter_composition=storage_proof, compiler_adapter=identity(captures[adapter]),
        source_inputs={str(path): identity(raw) for path, raw in captures.items()}, build_tools=commands,
        whole_original_ssh_mechanical_inverse_exact=True, unchanged_ssh_hia_sources=True,
        current_compiler_fresh_images=True, historical_object_identity_claimed=False,
        captured_inputs_rechecked=True, captured_source_modules_executed=True,
        applications_executed=0, public_registered=False, darwin_implemented=False,
        runtime_python_required=False, runtime_rust_required=False,
        native_images_runtime_libc_required=False,
        external_transport_requirements=["OpenSSH", "existing POSIX shell bootstrap"])
    (output / "build.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"status": "PASS", "members": len(members), "wire": members["host_processes_wire"],
        "actor": report["actor"], "transport": report["transport"], "helper": report["helper"]}, sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
