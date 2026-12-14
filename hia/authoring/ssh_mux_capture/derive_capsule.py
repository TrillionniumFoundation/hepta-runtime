#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive a private composed execution boundary, preserving both original actors."""
import hashlib
import importlib.util
from pathlib import Path

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def derive(root):
    passenger, passenger_proof = load(root / "authoring/ssh_passenger/derive_actor.py", "mx_passenger").derive(root)
    children, children_proof = load(root / "authoring/ssh_master_lifecycle/author_owner_carrier.py", "mx_children").derive(root)
    paths = ("authoring/ssh_master_lifecycle/owner_carrier.S", "authoring/ssh_master_lifecycle/owner_spawn.S")
    original = b"\n".join((root / name).read_bytes() for name in paths) + b"\n" + children
    derived, edits = original.decode(), []

    def edit(before, after):
        nonlocal derived
        assert derived.count(before) == 1 and before != after, before
        old = derived
        derived = derived.replace(before, after)
        assert derived.replace(after, before) == old
        edits.append(dict(removed=before, inserted=after))

    edit("mo_next_frame:\n", "    call mx_initialize\nmo_next_frame:\n")
    edit("    call mo_owner_hia\n    cmp eax,0xffffffdf\n", "    call mx_master_call\n    cmp qword ptr [rip+mx_mode],2\n    je mx_master_return\n    cmp eax,0xffffffdf\n")
    edit("    mov rax,0x313030454f4d5348\n    cmp [rip+mo_output],rax\n", "mo_dispatch_effect:\n    mov rax,0x313030454f4d5348\n    cmp [rip+mo_output],rax\n")
    edit("    lea rdi,[rip+mo_ack]\n    lea rsi,[r15+128]\n    jmp mo_invoke\n", "    cmp qword ptr [rip+mx_mode],2\n    je mx_physical_return\n    lea rdi,[rip+mo_ack]\n    lea rsi,[r15+128]\n    jmp mo_invoke\n")
    begin, end = derived.index("mo_completed:\n"), derived.index("mo_eof:\n")
    edit(derived[begin:end], "mo_completed:\n    jmp mx_master_complete\n")
    edit("mo_eof_clean:\n    xor edi,edi\n    jmp mo_exit\n", "mo_eof_clean:\n    jmp mx_shutdown\n")
    for label, replacement in (("root", "root"), ("wire", "wire"), ("control", "control"), ("group", "group")):
        edit("    call mo_" + label + "_hia\n", "    call mx_" + replacement + "_call\n")
    inverse = derived
    for row in reversed(edits):
        assert inverse.count(row["inserted"]) == 1
        inverse = inverse.replace(row["inserted"], row["removed"])
    assert inverse.encode() == original
    addition = (root / "authoring/ssh_mux_capture/capsule.S").read_bytes()
    combined = passenger + b"\n" + derived.encode() + b"\n" + addition
    report = dict(schema="hepta.runtime.ssh-mux-capture.capsule-derivation.v1",
        passenger_derivation=passenger_proof, passenger_source_unchanged=PIN(passenger),
        master_inputs={name: PIN((root / name).read_bytes()) for name in paths},
        master_physical_derivation=children_proof, master_original=PIN(original), master_edits=edits,
        complete_master_source_inverse_exact=True, capsule_boundary=PIN(addition), generated=PIN(combined),
        runtime_rust_required=False, runtime_python_required=False, runtime_libc_required=False,
        synchronous_private_root_and_group_drivers=True, endpoint_singleflight_integrated=False,
        original_cancel_before_queue_bound=False, public_async_integrated=False,
        current_unix_master_transport_qualified=False, public_route_qualified=False, production_activated=False)
    return combined, report
