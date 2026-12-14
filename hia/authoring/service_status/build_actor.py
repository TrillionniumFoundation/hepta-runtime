#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose the HIA process owners for deadline-bounded service observations.

This private profile reuses the qualified five-policy owner and the health
profile's after-spawn timeout / confirmed-reap adaptation. A separately derived
HIA IO policy preserves inherited stdin and dynamically retained stdout/stderr.
The original generic IO policy and shared actor sources remain unchanged.
"""
from pathlib import Path
import argparse
import hashlib
import json
import shutil
import subprocess
import sys

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda path: {"bytes": path.stat().st_size, "sha256": SHA(path.read_bytes())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "bootstrap", "output", "inputs"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    bootstrap = output / "build/bootstrap"
    bootstrap.mkdir(parents=True)
    for name in ("B1.image.bin", "B2.image.bin", "B3.image.bin", "bootstrap.json"):
        shutil.copyfile(args.bootstrap / name, bootstrap / name)
    sys.path.insert(0, str(runtime / "scripts"))
    from hia_native_build import NativeBuild
    builder = NativeBuild(args.hepta, output / "build")
    layout = (("child", "host_health_probe_child"), ("admission", "ssh_request_admission"),
              ("core", "ssh_shared_owner"), ("io", "service_status_capture_io"), ("future", "ssh_capture_future"))
    members = {}
    for label, name in layout:
        source = (args.inputs if label == "io" else runtime / "native") / (name + ".hepta")
        manifest = builder.compile("service-probe-" + label, source,
                                   standalone=None, buffer_profile="history.v1")
        meta = json.loads(manifest.read_bytes())
        image = manifest.parent / meta["image"]
        expected = json.loads(((args.inputs if label == "io" else runtime / "native") / (name + "_composition.json")).read_bytes())
        if "qualified_image" in expected:
            assert PIN(image) == expected["qualified_image"], name
        shutil.copyfile(image, output / (label + ".bin"))
        members[label] = {"source": PIN(source), "image": PIN(image), "manifest": PIN(manifest)}
    parts = ("core.S", "api.S", "spawn.S", "ownership.S", "io.S", "owner.S", "future.S")
    original = {name: (runtime / "asm/ssh_direct" / name).read_text() for name in parts}
    sources = dict(original)
    edits = []

    def edit(name, before, after):
        assert sources[name].count(before) == 1, (name, before)
        sources[name] = sources[name].replace(before, after)
        edits.append({"path": "asm/ssh_direct/" + name, "before": before, "after": after})

    edit("core.S", ".equ R_PROGRESS, 440\n", ".equ R_PROGRESS, 440\n.equ R_SERVICE_TIMEOUT, 496\n")
    edit("core.S", """.Lio_deadline:
    mov rax, QWORD PTR [r12+R_DEADLINE_LO]
    mov QWORD PTR [rsp+56], rax
    mov rax, QWORD PTR [r12+R_DEADLINE_HI]
    mov QWORD PTR [rsp+64], rax
""", """.Lio_deadline:
    call ssh_now
    cmp rdx, -1
    je .Lio_clock_failed
    add rax, QWORD PTR [r12+R_SERVICE_TIMEOUT]
    adc rdx, 0
    jc .Lio_clock_failed
    mov QWORD PTR [rsp+56], rax
    mov QWORD PTR [rsp+64], rdx
""")
    edit("api.S", """    cmp QWORD PTR [r14+48], 0
    jne .Lsubmit_invalid
""", """    cmp QWORD PTR [r14], -1
    jne .Lsubmit_invalid
    cmp QWORD PTR [r14+8], -1
    jne .Lsubmit_invalid
    mov rax, 3000000000
    cmp QWORD PTR [r14+48], rax
    ja .Lsubmit_invalid
    cmp QWORD PTR [r14+48], 0
    je .Lsubmit_invalid
""")
    edit("api.S", """    mov QWORD PTR [r13+R_DEADLINE_HI], rax
    mov rax, QWORD PTR [r14+16]
""", """    mov QWORD PTR [r13+R_DEADLINE_HI], rax
    mov rax, QWORD PTR [r14+48]
    mov QWORD PTR [r13+R_SERVICE_TIMEOUT], rax
    mov rax, QWORD PTR [r14+16]
""")
    edit("spawn.S", """.Lexec_now:
    mov edi, 2
""", """.Lexec_now:
    sub rsp, 32
    mov QWORD PTR [rsp], 0
    mov QWORD PTR [rsp+8], 0
    mov QWORD PTR [rsp+16], 0
    mov QWORD PTR [rsp+24], 0
    mov edi, 13
    mov rsi, rsp
    xor edx, edx
    mov r10d, 8
    mov eax, 13
    syscall
    add rsp, 32
    test rax, rax
    js .Lexec_errno
    mov edi, 2
""")
    edit("spawn.S", """    mov rdi, QWORD PTR [r13+R_COMMAND]
    add rdi, 64
    mov rsi, QWORD PTR [r13+R_ARGV]
    mov rdx, QWORD PTR [r13+R_ENVP]
    mov eax, 59
    syscall
""", """    mov rdi, QWORD PTR [r13+R_COMMAND]
    add rdi, 64
    mov rsi, QWORD PTR [r13+R_ARGV]
    mov rdx, QWORD PTR [r13+R_ENVP]
    call ssh_public_execvp
""")
    for stream in ("STDOUT", "STDERR"):
        edit("api.S", "    mov edi, 8388608\n    call ssh_alloc\n    test rax, rax\n    js .Lsubmit_allocation_failed\n    mov QWORD PTR [r13+R_"+stream+"], rax\n",
             "    mov edi, 8192\n    call ssh_alloc\n    test rax, rax\n    js .Lsubmit_allocation_failed\n    mov QWORD PTR [r13+R_"+stream+"], rax\n")
    edit("io.S", ".Ldrive_append:\n    add rdi, QWORD PTR [r13+R_IO_WORK+208]\n",
         ".Ldrive_append:\n    mov rdi, r13\n    mov rsi, QWORD PTR [r13+R_IO_WORK+200]\n"
         "    mov rdx, QWORD PTR [r13+R_IO_WORK+208]\n    add rdx, QWORD PTR [r13+R_IO_WORK+216]\n"
         "    call ssh_service_reserve\n    test rax, rax\n    js .Ldrive_service_resource\n"
         "    mov rdi, QWORD PTR [r13+R_STDOUT]\n    cmp QWORD PTR [r13+R_IO_WORK+200], 1\n"
         "    je .Ldrive_service_append\n    mov rdi, QWORD PTR [r13+R_STDERR]\n"
         ".Ldrive_service_append:\n    add rdi, QWORD PTR [r13+R_IO_WORK+208]\n")
    edit("io.S", ".Ldrive_protocol:\n",
         ".Ldrive_service_resource:\n    neg rax\n    mov QWORD PTR [r13+R_ERRNO], rax\n"
         "    mov QWORD PTR [r13+R_KIND], 1\n    mov QWORD PTR [r13+R_REASON], 207\n"
         "    mov rdi, r13\n    call ssh_cleanup_start\n    jmp .Ldrive_progress\n.Ldrive_protocol:\n")
    for name in parts:
        restored = sources[name]
        for item in reversed(edits):
            if item["path"] == "asm/ssh_direct/" + name:
                assert restored.count(item["after"]) == 1
                restored = restored.replace(item["after"], item["before"])
        assert restored == original[name]
    (output / "owner.S").write_text("\n".join(sources[name] for name in parts) + "\n" +
        (runtime / "asm/ssh_public_exec_path.S").read_text() + "\n" +
        (args.inputs / "dynamic_capture.S").read_text() + '\n.section .note.GNU-stack,"",@progbits\n')
    image_source = [".intel_syntax noprefix", ".section .text"]
    for label, _ in layout:
        image_source += [".balign 16", ".global ssh_hia_" + label,
                         "ssh_hia_" + label + ":", '.incbin "' + label + '.bin"']
    image_source += ['.section .note.GNU-stack,"",@progbits']
    (output / "images.S").write_text("\n".join(image_source) + "\n")
    commands = [
        ["as", "--64", "-o", "owner.o", "owner.S"],
        ["as", "--64", "-o", "images.o", "images.S"],
        ["ld", "-shared", "-Bsymbolic", "--no-undefined", "--fatal-warnings", "--build-id=none",
         "-z", "noexecstack", "-o", "service-probe-actor.so", "owner.o", "images.o"],
    ]
    for index, command in enumerate(commands):
        completed = subprocess.run(command, cwd=output, capture_output=True, timeout=90)
        (output / (str(index) + ".stdout")).write_bytes(completed.stdout)
        (output / (str(index) + ".stderr")).write_bytes(completed.stderr)
        assert completed.returncode == 0, (command, completed.stderr)
    details = subprocess.run(["readelf", "-dr", "service-probe-actor.so"], cwd=output,
                             capture_output=True, check=True).stdout
    assert b"NEEDED" not in details and b"There are no relocations" in details
    (output / "readelf.txt").write_bytes(details)
    report = {"schema": "hepta.runtime.service-status-actor.build.v1", "members": members,
        "library": PIN(output / "service-probe-actor.so"), "source_edits": edits,
        "whole_original_inverse_exact": True, "runtime_dependencies": [],
        "maximum_probe_ns": 3000000000, "initial_stream_capacity": 8192,
        "capture_byte_cap": None, "dynamic_capture_boundary": PIN(args.inputs / "dynamic_capture.S"),
        "timeout_starts_after_spawn": True, "cleanup_requires_confirmed_reap": True,
        "public_route_qualified": False, "capture_qualified": False}
    (output / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True), flush=True)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
