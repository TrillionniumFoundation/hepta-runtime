#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive the isolated original-process group boundary with a complete inverse."""
import hashlib
import json
from pathlib import Path

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
PARTS = ("core.S", "api.S", "spawn.S", "ownership.S", "io.S", "owner.S", "future.S")


def derive(root):
    declared = {row["path"]: {key: row[key] for key in ("bytes", "sha256")}
                for row in json.loads((root / "native/ssh_direct_sources.json").read_bytes())["files"]}
    original = {name: (root / "asm/ssh_direct" / name).read_text() for name in PARTS}
    for name, raw in original.items():
        assert PIN(raw.encode()) == declared["asm/ssh_direct/" + name]
    sources, edits = dict(original), []

    def edit(name, before, after):
        assert sources[name].count(before) == 1 and before != after, name
        old = sources[name]
        sources[name] = old.replace(before, after)
        assert sources[name].replace(after, before) == old, name
        edits.append(dict(path="asm/ssh_direct/" + name, removed=before, inserted=after))

    edit("core.S", ".equ R_PROGRESS, 440\n", ".equ R_PROGRESS, 440\n.equ R_PGID, 496\n")
    edit("spawn.S", """    mov r14, QWORD PTR [rsp]
    test r14, r14
    jz .Lspawn_handshake_uncertain
""", """    mov r14, QWORD PTR [rsp]
    test r14, r14
    js .Lspawn_group_receipt
    jz .Lspawn_handshake_uncertain
""")
    edit("spawn.S", ".Lspawn_exec_success:\n", """.Lspawn_group_receipt:
    # The marker originates in this fork child after actual setpgid/getpgrp.
    # Its high bit separates every PID, including PID <= 4095, from errno.
    mov rax, r15
    bts rax, 63
    cmp r14, rax
    jne .Lspawn_handshake_uncertain
    cmp QWORD PTR [r13+R_PGID], 0
    jne .Lspawn_handshake_uncertain
    mov QWORD PTR [r13+R_PGID], r15
    jmp .Lspawn_exec_receipt
.Lspawn_exec_success:
    cmp QWORD PTR [r13+R_PGID], r15
    jne .Lspawn_handshake_uncertain
""")
    edit("spawn.S", """    cmp rax, QWORD PTR [r12+C_PID]
    jne .Lexec_controller_missing
    xor r14d, r14d
""", """    cmp rax, QWORD PTR [r12+C_PID]
    jne .Lexec_controller_missing
    xor edi, edi
    xor esi, esi
    mov eax, 109
    syscall
    test rax, rax
    js .Lexec_errno
    mov eax, 39
    syscall
    mov r15, rax
    mov eax, 111
    syscall
    cmp rax, r15
    jne .Lexec_group_unknown
    bts rax, 63
    mov QWORD PTR [rsp], rax
.Lexec_group_write:
    mov edi, DWORD PTR [r13+R_PIPES+28]
    mov rsi, rsp
    mov edx, 8
    mov eax, 1
    syscall
    cmp rax, -4
    je .Lexec_group_write
    cmp rax, 8
    je .Lexec_group_confirmed
.Lexec_group_unknown:
    mov rax, -71
    jmp .Lexec_errno
.Lexec_group_confirmed:
    xor r14d, r14d
""")
    begin = original["io.S"].index("    mov esi, 5\n    call ssh_child_simple\n", original["io.S"].index("ssh_cleanup_start:"))
    end = original["io.S"].index("    mov esi, 9\n    mov eax, 62\n", begin)
    removed = original["io.S"][begin:end]
    assert ".Lcleanup_try_wait:" in removed and ".Lcleanup_try_ack:" in removed
    edit("io.S", removed, """    call ssh_now
    cmp rdx, -1
    je .Lcleanup_protocol
    mov r9, rax
    mov r10, rdx
    mov rdi, r13
    mov esi, 5
    xor edx, edx
    xor ecx, ecx
    xor r8d, r8d
    call ssh_child
    cmp eax, 576
    jne .Lcleanup_protocol
    test rdx, rdx
    jz .Lcleanup_release
    cmp rdx, 3
    je .Lcleanup_error
    cmp rdx, 1
    jne .Lcleanup_protocol
    cmp r8, 3
    jne .Lcleanup_protocol
    mov QWORD PTR [r13+R_CLEAN_SEQ], r9
    mov rdi, QWORD PTR [r13+R_PID]
    test rdi, rdi
    jle .Lcleanup_protocol
    cmp rdi, QWORD PTR [r13+R_PGID]
    jne .Lcleanup_protocol
    neg rdi
""")
    exec_before = """    mov rdi, QWORD PTR [r13+R_COMMAND]
    add rdi, 64
    mov rsi, QWORD PTR [r13+R_ARGV]
    mov rdx, QWORD PTR [r13+R_ENVP]
    mov eax, 59
    syscall
"""
    edit("spawn.S", exec_before, exec_before.replace("    mov eax, 59\n    syscall\n", "    call ssh_public_execvp\n"))
    restored = dict(sources)
    for row in reversed(edits):
        name = Path(row["path"]).name
        assert restored[name].count(row["inserted"]) == 1
        restored[name] = restored[name].replace(row["inserted"], row["removed"])
    assert restored == original
    boundary = (root / "asm/ssh_public_exec_path.S").read_bytes()
    assert PIN(boundary) == dict(bytes=4562, sha256="0d3652539504898533b51aa920cc932a9e5c57919cba96c9257d3491fe55af77")
    combined = ("\n".join(sources[name] for name in PARTS) + "\n").encode() + boundary
    combined += b'\n.section .note.GNU-stack,"",@progbits\n'
    report = dict(schema="hepta.runtime.ssh-passenger-actor.derivation.v1",
        original={"asm/ssh_direct/" + name: PIN(raw.encode()) for name, raw in original.items()},
        edits=edits, whole_original_native_source_inverse_exact=True,
        unchanged_same_child_exec_path_boundary=PIN(boundary), derived=PIN(combined),
        group_confirmation_from_original_fork_child=True, group_before_original_cleanup_wait=True,
        original_entry_and_guard_unchanged=True, original_caller_future_unchanged=True,
        original_shared_owner_and_unique_join_unchanged=True, runtime_python_required=False,
        runtime_rust_required=False, complete_master_passenger_composition=False,
        public_async_integrated=False, public_route_qualified=False, production_activated=False)
    return combined, report
