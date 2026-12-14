#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind setup acquire/READY release around the complete retained master carrier."""
import hashlib
from pathlib import Path

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
ORIGINAL = "237a69119f1bc02def08fa4ac2c6ea2ea0c8764e943878ed118256a9c8aba70f"


def derive(root):
    path = "authoring/ssh_master_lifecycle/owner_carrier.S"
    raw = (root / path).read_bytes()
    assert PIN(raw)["sha256"] == ORIGINAL
    text = raw.decode()
    changes = [
        ("    cmp qword ptr [rsp],1\n    jne mo_invalid\n    and rsp,-16\n",
         "    cmp qword ptr [rsp],2\n    jne mo_invalid\n    mov rdi,[rsp+16]\n"
         "    call se_initialize\n    and rsp,-16\n"),
        ("    lea rdi,[rip+mo_input]\n    mov rsi,r12\nmo_invoke:\n",
         "    mov [rip+se_initial_size],r12\n    call se_before_master\n"
         "    test eax,eax\n    jz mo_next_frame\n    mov r12,[rip+se_initial_size]\n"
         "    lea rdi,[rip+mo_input]\n    mov rsi,r12\nmo_invoke:\n"),
        ("    cmp eax,512\n    ja mo_failed\n    mov [rip+mo_length],rax\n",
         "    cmp eax,512\n    ja mo_failed\n    mov [rip+se_master_result_length],rax\n"
         "    call se_after_master\n    mov rax,[rip+se_master_result_length]\n"
         "    mov [rip+mo_length],rax\n"),
        ("mo_exit:\n    mov eax,231\n",
         "mo_exit:\n    mov [rip+se_exit_status],rdi\n    call se_drop_ticket\n"
         "    mov rdi,[rip+se_exit_status]\n    mov eax,231\n"),
    ]
    records = []
    for old, new in changes:
        assert text.count(old) == 1 and new not in text
        text = text.replace(old, new)
        records.append(dict(before=old, after=new, count=1))
    inverse = text
    for old, new in reversed(changes):
        assert inverse.count(new) == 1
        inverse = inverse.replace(new, old)
    assert inverse.encode() == raw
    output = text.encode()
    return output, dict(schema="hepta.runtime.ssh-endpoint-setup.master-carrier-relation.v1",
        original_path=path, original=PIN(raw), generated=PIN(output), operations=records,
        whole_original_carrier_inverse_exact=True, author=PIN(Path(__file__).read_bytes()),
        native_master_and_original_child_drivers_unchanged=True, public_async_gateway_integrated=False)
