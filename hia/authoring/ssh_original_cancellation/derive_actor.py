#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind an earlier original Admission instance to the unchanged queue owner.

This is a named assembly capability/lifetime adaptation. Admission, I/O,
caller-future, original child and core decisions remain the existing HIA images.
The complete earlier passenger assembly is recoverable through this inverse.
"""
import hashlib
import importlib.util
from pathlib import Path


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def derive(root, author=None):
    author = Path(author) if author is not None else Path(__file__).resolve().parent
    path = root / "authoring/ssh_passenger/derive_actor.py"
    spec = importlib.util.spec_from_file_location("original_cancellation_passenger_source", path)
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    original, original_relation = base.derive(root)
    value, edits = original.decode(), []

    def edit(before, after, count=1):
        nonlocal value
        assert before != after and value.count(before) == count, before
        prior = value
        value = value.replace(before, after)
        assert value.count(after) == count and value.replace(after, before) == prior, before
        edits.append({"removed": before, "inserted": after, "count": count})

    edit(".equ R_PGID, 496\n", ".equ R_PGID, 496\n.equ R_CANCEL_PTR, 504\n")
    edit("""ssh_admission:
    push r12
    sub rsp, 464
    mov r12, rdi
""", """ssh_admission:
    push r12
    sub rsp, 464
    mov r12, rdi
    # All Admission calls use the exact earlier instance, never a phase copy.
    mov rax, QWORD PTR [r12+R_CANCEL_PTR]
    test rax, rax
    cmovnz r12, rax
""")
    edit(""".global ssh_direct_submit
ssh_direct_submit:
    push rbp
""", """.global ssh_direct_submit
ssh_direct_submit:
    xor r11d, r11d
    jmp .Lsubmit_common
.global ssh_direct_submit_with_cancellation
ssh_direct_submit_with_cancellation:
    mov r11d, 1
.Lsubmit_common:
    push rbp
""")
    edit("""    mov QWORD PTR [rsp+24], r8
    mov r14, r9
    call ssh_identity
""", """    mov QWORD PTR [rsp+24], r8
    mov QWORD PTR [rsp+32], r11
    mov QWORD PTR [rsp+40], 0
    mov r14, r9
    call ssh_identity
""")
    edit("""    cmp QWORD PTR [r14+48], 0
    jne .Lsubmit_invalid
    cmp QWORD PTR [r14+56], 0
    jne .Lsubmit_invalid
    cmp QWORD PTR [rsp+8], 64
""", """    cmp QWORD PTR [rsp+32], 0
    jne .Lsubmit_external_options
    cmp QWORD PTR [r14+48], 0
    jne .Lsubmit_invalid
    cmp QWORD PTR [r14+56], 0
    jne .Lsubmit_invalid
    jmp .Lsubmit_options_valid
.Lsubmit_external_options:
    mov rdi, QWORD PTR [r14+48]
    mov rsi, r12
    mov rdx, r14
    call ssh_cancellation_match
    test rax, rax
    jnz .Lsubmit_return
    mov rax, QWORD PTR [r14+48]
    mov QWORD PTR [rsp+40], rax
.Lsubmit_options_valid:
    cmp QWORD PTR [rsp+8], 64
""")
    edit("""    mov QWORD PTR [r13+R_CTX], r12
    mov rax, QWORD PTR [r12+C_GENERATION]
.Lsubmit_generation:
""", """    mov QWORD PTR [r13+R_CTX], r12
    mov r15, QWORD PTR [rsp+40]
    test r15, r15
    jz .Lsubmit_embedded_generation
    mov rdi, r15
    call ssh_direct_cancellation_retain
    test rax, rax
    jnz .Lsubmit_external_unaccepted
    xor eax, eax
    lock cmpxchg QWORD PTR [r15+X_BOUND], r13
    jnz .Lsubmit_external_claimed
    mov QWORD PTR [r13+R_CANCEL_PTR], r15
    mov rax, QWORD PTR [r15+R_GENERATION]
    jmp .Lsubmit_generation_ready
.Lsubmit_external_claimed:
    mov rdi, r15
    call ssh_direct_cancellation_release
    mov rax, -16
.Lsubmit_external_unaccepted:
    mov QWORD PTR [rsp+48], rax
    mov rdi, r13
    mov esi, R_BYTES
    call ssh_free
    mov rax, QWORD PTR [rsp+48]
    jmp .Lsubmit_return
.Lsubmit_embedded_generation:
    mov rax, QWORD PTR [r12+C_GENERATION]
.Lsubmit_generation:
""")
    edit("""    jnz .Lsubmit_generation
    mov QWORD PTR [r13+R_GENERATION], rax
""", """    jnz .Lsubmit_generation
.Lsubmit_generation_ready:
    mov QWORD PTR [r13+R_GENERATION], rax
""")
    edit("""    lea rdi, [r13+R_ADMISSION]
    mov esi, 1
    lea rdx, [rip+ssh_hia_admission]
    lea rcx, [r13+R_ADM_WORK]
    mov r8d, 256
    lea r9, [r13+R_ADM_OUT]
    mov r10d, 320
    call ssh_policy_init
    lea rdi, [r13+R_CHILD]
""", """    cmp QWORD PTR [r13+R_CANCEL_PTR], 0
    jne .Lsubmit_existing_admission
    lea rdi, [r13+R_ADMISSION]
    mov esi, 1
    lea rdx, [rip+ssh_hia_admission]
    lea rcx, [r13+R_ADM_WORK]
    mov r8d, 256
    lea r9, [r13+R_ADM_OUT]
    mov r10d, 320
    call ssh_policy_init
.Lsubmit_existing_admission:
    lea rdi, [r13+R_CHILD]
""")
    edit("""    cmp eax, 192
    jne .Lsubmit_protocol_failed
    mov rdi, r13
    xor esi, esi
    xor edx, edx
    cmp QWORD PTR [r13+R_ENTRY], 0
    setne dl
    xor ecx, ecx
    xor r8d, r8d
    xor r9d, r9d
    call ssh_admission
    cmp eax, 320
    jne .Lsubmit_protocol_failed
    mov rdi, r13
    mov esi, 1
""", """    cmp eax, 192
    jne .Lsubmit_protocol_failed
    cmp QWORD PTR [r13+R_CANCEL_PTR], 0
    jne .Lsubmit_original_active_check
    mov rdi, r13
    xor esi, esi
    xor edx, edx
    cmp QWORD PTR [r13+R_ENTRY], 0
    setne dl
    xor ecx, ecx
    xor r8d, r8d
    xor r9d, r9d
    call ssh_admission
    cmp eax, 320
    jne .Lsubmit_protocol_failed
.Lsubmit_original_active_check:
    mov rdi, r13
    mov esi, 1
""")
    # Every direct physical observation/deferred journal uses the same base.
    base13 = "    mov r11, QWORD PTR [r13+R_CANCEL_PTR]\n    test r11, r11\n    cmovz r11, r13\n"
    base12 = "    mov r11, QWORD PTR [r12+R_CANCEL_PTR]\n    test r11, r11\n    cmovz r11, r12\n"
    edit("    mov DWORD PTR [r13+R_ADMISSION+4], eax\n",
         base13 + "    mov DWORD PTR [r11+R_ADMISSION+4], eax\n")
    edit("    lea rdi, [r13+R_ADMISSION]\n    call ssh_take_journal\n",
         base13 + "    lea rdi, [r11+R_ADMISSION]\n    call ssh_take_journal\n")
    edit("    mov r9, QWORD PTR [r13+R_ADM_WORK+104]\n",
         base13 + "    mov r9, QWORD PTR [r11+R_ADM_WORK+104]\n", 5)
    edit("    mov rdx, QWORD PTR [r13+R_ADM_WORK+32]\n",
         base13 + "    mov rdx, QWORD PTR [r11+R_ADM_WORK+32]\n")
    edit("    mov rax, QWORD PTR [r12+R_ADM_WORK+32]\n",
         base12 + "    mov rax, QWORD PTR [r11+R_ADM_WORK+32]\n")
    edit("    cmp QWORD PTR [r12+R_ADM_WORK], 0\n",
         base12 + "    cmp QWORD PTR [r11+R_ADM_WORK], 0\n", 2)
    edit("""    mov rax, QWORD PTR [r12+R_CTX]
    lock inc QWORD PTR [rax+C_FREED]
    mov rdi, r12
""", """    mov rdi, QWORD PTR [r12+R_CANCEL_PTR]
    test rdi, rdi
    jz .Lrequest_no_external_cancellation
    mov QWORD PTR [r12+R_CANCEL_PTR], 0
    call ssh_direct_cancellation_release
.Lrequest_no_external_cancellation:
    mov rax, QWORD PTR [r12+R_CTX]
    lock inc QWORD PTR [rax+C_FREED]
    mov rdi, r12
""")
    inverse = value
    for row in reversed(edits):
        assert inverse.count(row["inserted"]) == row["count"]
        inverse = inverse.replace(row["inserted"], row["removed"])
    assert inverse.encode() == original
    bridge = (author / "capability.S").read_bytes()
    raw = value.encode() + b"\n" + bridge
    return raw, {
        "schema": "hepta.runtime.original-cancellation-actor-derivation.v1",
        "original_passenger": pin(original), "original_passenger_relation": original_relation,
        "original_passenger_author": pin(path.read_bytes()), "edits": edits,
        "complete_original_passenger_inverse_exact": True, "capability_adapter": pin(bridge),
        "derived": pin(raw), "original_hia_sources_changed": False,
        "same_original_admission_workspace_and_metadata": True,
        "original_phase_cas_and_token_publication_separate": True,
        "original_generation_and_u128_deadline_retained": True,
        "legacy_submit_options_unchanged": True, "original_entry_and_guard_ownership_retained": True,
        "runtime_python_required": False, "runtime_rust_required": False,
        "native_behavior_qualified": False, "public_async_integrated": False,
        "outer_master_caller_future_integrated": False, "public_route_qualified": False,
        "production_activated": False}
