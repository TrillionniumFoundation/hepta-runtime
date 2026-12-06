#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Whole-source inverse derivation of the direct legacy read carrier.

The original continuation carrier is retained in full. The only production
adaptations are its private seven-image/hub constructor, the original wire
child in place of preparation, and copying the actual environment into the
new HIA materializer. Clock, actor and lifecycle implementations are shared.
"""
import argparse
import hashlib
import json
from pathlib import Path

ORIGINAL_BYTES = 27860
ORIGINAL_SHA256 = "9a02532ed52c491009e2ce0dc1c20098570aca55334c1fc7c0d8204fe6cdd7de"

MATERIAL = r'''/* p,input,n,extent*. Copy the real hub environment into the HIA
 * materializer request during this same serialized call. No program or
 * environment pointer can be supplied through the public request. */
.Llr_materialize:
    LR_ENTER 56
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
    mov qword ptr [r15],0
    mov qword ptr [rsp],0
    mov qword ptr [rsp+8],0
    mov qword ptr [rsp+16],0
    cmp r14,32
    jb .Llr_material_invalid
    mov rax,0x3130514d4c4f4a50 /* PJOLMQ01 */
    cmp [r13],rax
    jne .Llr_material_invalid
    cmp qword ptr [r13+8],4
    jb .Llr_material_invalid
    cmp qword ptr [r13+8],5
    ja .Llr_material_invalid
    mov rax,r14
    sub rax,32
    cmp [r13+16],rax
    ja .Llr_material_invalid
    sub rax,[r13+16]
    cmp [r13+24],rax
    jne .Llr_material_invalid
    cmp rax,48
    jbe .Llr_material_invalid
    mov rdi,[r12+LR_HUB]
    mov rsi,rsp
    lea rdx,[rsp+8]
    lea rcx,[rsp+16]
    call runtime_observation_direct_environment_native
    test rax,rax
    jnz .Llr_material_invalid
    mov rax,[rsp]
    cmp qword ptr [rsp+8],0
    je .Llr_material_span_ready
    test rax,rax
    jz .Llr_material_invalid
    add rax,[rsp+8]
    jc .Llr_material_invalid
.Llr_material_span_ready:
    mov rbx,r14
    add rbx,32
    jc .Llr_material_resource
    add rbx,[rsp+8]
    jc .Llr_material_resource
    lea rdi,[r12+LR_MATERIAL_INPUT]
    mov rsi,rbx
    call .Llr_resize
    test eax,eax
    jnz .Llr_material_resource
    mov rbp,[r12+LR_MATERIAL_INPUT+8]
    mov rax,0x3130494d4c4f4a50 /* PJOLMI01 */
    mov [rbp],rax
    mov rax,[r13+8]
    mov [rbp+8],rax
    mov rax,[r13+16]
    mov [rbp+16],rax
    mov rax,[r13+24]
    mov [rbp+24],rax
    mov rax,[rsp+8]
    mov [rbp+32],rax
    mov rax,[rsp+16]
    mov [rbp+40],rax
    mov qword ptr [rbp+48],0
    mov qword ptr [rbp+56],0
    lea rdi,[rbp+64]
    lea rsi,[r13+32]
    lea rcx,[r14-32]
    cld
    rep movsb
    mov rsi,[rsp]
    mov rcx,[rsp+8]
    rep movsb
    mov rdi,[r12+16]
    mov esi,2
    mov rdx,rbp
    mov rcx,rbx
    lea r8,[r12+LR_CHILD_OUTPUT]
    mov r9,r15
    call .Llr_pure
    mov [rsp+24],rax
    lea rdi,[r12+LR_MATERIAL_INPUT]
    call .Llr_release
    mov rax,[rsp+24]
    jmp .Llr_material_return
.Llr_material_invalid:
    mov eax,LR_INVALID
    jmp .Llr_material_return
.Llr_material_resource:
    mov eax,LR_RESOURCE
.Llr_material_return:
    LR_LEAVE 56

'''

WIRE = r'''.Llr_execute_wire:
    inc qword ptr [r12+LR_WIRE_CALLS]
    mov rdi,[r12+8]
    jmp .Llr_execute_pure
'''

CONSTRUCTOR = r'''LR_EXPORT runtime_observation_legacy_read_new_native
    LR_ENTER 8
    mov r12,rdi
    mov r14,rsi
    test rdi,rdi
    jz .Llr_new_bad
    test rsi,rsi
    jz .Llr_new_bad
    mov ecx,7
    mov rax,rdi
.Llr_new_images:
    cmp qword ptr [rax],0
    je .Llr_new_bad
    add rax,8
    dec ecx
    jnz .Llr_new_images
    mov rax,0x3142554848535248 /* Original actual shared read hub. */
    cmp [r14],rax
    jne .Llr_new_bad
    xor edi,edi
    mov esi,LR_REQUEST_BYTES
    mov edx,3
    mov r10d,34
    mov r8,-1
    xor r9d,r9d
    mov eax,9
    syscall
    cmp rax,-4095
    jae .Llr_new_bad
    mov rbx,rax
    mov rdi,rax
    mov rsi,r12
    mov ecx,7
    cld
    rep movsq
    mov [rbx+LR_HUB],r14
    mov rax,rbx
    jmp .Llr_new_return
.Llr_new_bad:
    xor eax,eax
.Llr_new_return:
    LR_LEAVE 8

'''


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def derive(original):
    assert identity(original) == {"bytes": ORIGINAL_BYTES, "sha256": ORIGINAL_SHA256}
    source = original.decode("utf-8")
    edits = []

    def replace(old, new, count=1):
        nonlocal source
        assert old != new and source.count(old) == count, (old[:100], source.count(old), count)
        source = source.replace(old, new)
        edits.append({"old": old, "new": new, "count": count})

    def block(begin, end, new):
        assert source.count(begin) == source.count(end) == 1
        start = source.index(begin)
        stop = source.index(end, start)
        replace(source[start:stop], new)

    replace("NO_", "LR_", source.count("NO_"))
    replace(".Lno", ".Llr", source.count(".Lno"))
    replace("runtime_observation_native_operation_", "runtime_observation_legacy_read_",
            source.count("runtime_observation_native_operation_"))
    replace("/* Mechanical Linux x86-64 continuation for one native observation operation.\n"
            " * HIA owns the absolute deadline, child sequence, wire and public result.\n"
            " * The installed release cache and original actor hub are private borrows.\n",
            "/* Mechanical Linux x86-64 continuation for direct system/Python read.\n"
            " * HIA owns the original deadline, child sequence, wire and public result.\n"
            " * The original actor hub is borrowed from actual process startup.\n")
    block("/* A real monotonic sample.", "/* p, child, input, bytes, output map, extent*.",
          ".extern runtime_observation_monotonic_native\n\n")
    replace("LR_PREPARE_CALLS", "LR_WIRE_CALLS", source.count("LR_PREPARE_CALLS"))
    replace("LR_PREPARE_STEPS", "LR_UNUSED_PREPARE_STEPS", source.count("LR_PREPARE_STEPS"))
    block("/* p,input,n,extent*. Only private successful preparation", "/* p,child,input,n,extent*.", MATERIAL)
    replace("/* p,child,input,n,extent*. Preparation's original 131072-byte local result\n"
            " * is provided in full once. SHORT never reopens or reexecutes preparation. */",
            "/* p,child,input,n,extent*. Pure original wire may retry SHORT for output\n"
            " * capacity. Completed physical children remain retained across delivery. */")
    block(".Llr_execute_prepare:\n", ".Llr_execute_material:\n", WIRE)
    replace("je .Llr_execute_prepare", "je .Llr_execute_wire")
    replace("mov rdi,[r12+r13*8-16]", "mov rdi,[r12+r13*8-8]")
    replace(".Llr_execute_command:\n    mov rdi,[r12+16]",
            ".Llr_execute_command:\n    mov rdi,[r12+24]")
    block("LR_EXPORT runtime_observation_legacy_read_new_native\n",
          "LR_EXPORT runtime_observation_legacy_read_start_native\n", CONSTRUCTOR)
    replace("    mov edx,LR_GROW\n    cmp rax,rdx\n    je .Llr_pure_grow\n",
            "    mov edx,LR_SHORT\n    cmp rax,rdx\n    jne .Llr_pure_check_grow\n"
            "    cmp r13,1\n    jne .Llr_pure_done\n"
            "    mov rsi,[rbx+24]\n    add rsi,rsi\n    jc .Llr_pure_resource\n"
            "    mov rdi,rbx\n    call .Llr_resize\n    test eax,eax\n"
            "    jnz .Llr_pure_resource\n    jmp .Llr_pure_call\n"
            ".Llr_pure_check_grow:\n    mov edx,LR_GROW\n    cmp rax,rdx\n    je .Llr_pure_grow\n")
    replace("0x3130414f4e4f4a50 /* PJONOA01 */", "0x313041524c4f4a50 /* PJOLRA01 */")
    replace("/* No yield occurs between clock, preparation and actor submission.",
            "/* No yield occurs between clock, wire, materialization and actor submission.")
    result = source.encode("utf-8")
    inverse = source
    for edit in reversed(edits):
        assert inverse.count(edit["new"]) == edit["count"], edit["new"][:100]
        inverse = inverse.replace(edit["new"], edit["old"])
    assert inverse.encode("utf-8") == original
    return result, {"schema": "runtime-legacy-read-native-whole-inverse-v1",
                    "original": identity(original), "derived": identity(result),
                    "whole_original_restored": True, "changes": edits,
                    "behavior_qualification_claimed": False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--proof", type=Path, required=True)
    args = parser.parse_args()
    original = args.original.read_bytes()
    result, proof = derive(original)
    args.output.write_bytes(result)
    args.proof.write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    assert args.original.read_bytes() == original
    assert args.output.read_bytes() == result
    print(json.dumps({"source": identity(result), "whole_original_restored": True}))


if __name__ == "__main__":
    main()
