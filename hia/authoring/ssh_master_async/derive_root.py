#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain each original root syscall as one request-owned continuation."""
import hashlib
from pathlib import Path

PIN = lambda b: dict(bytes=len(b), sha256=hashlib.sha256(b).hexdigest())
SOURCE = dict(bytes=4023, sha256="e58d92ae662c7aa112efb52f12e374d5eb559838221524e13313875632cd368c")


def derive(root, folder=None):
    folder = folder or Path(__file__).resolve().parent
    original = (root / "authoring/ssh_master_lifecycle/root_carrier.S").read_bytes()
    assert PIN(original) == SOURCE
    text = original.decode()
    begin, end = "    mov rax,0x31303045524d5348\n", "mr_completed:\n"
    assert text.count(begin) == text.count(end) == 1
    selected = text[text.index(begin):text.index(end)]
    changed, changes = selected, []

    def replace(before, after, count):
        nonlocal changed
        assert changed.count(before) == count and before != after and after not in changed
        prior = changed; changed = changed.replace(before, after)
        assert changed.replace(after, before) == prior
        changes.append(dict(before=before, after=after, count=count))

    replace("mr_failed", "ra_protocol", 2)
    replace("    jmp mr_invoke\n", "    call ra_invoke\n    jmp ra_accept\n", 1)
    for name, destination in (("mr_output", "RA_OUTPUT"), ("mr_workspace", "RA_WORK"), ("mr_ack", "RA_ACK")):
        before = "[rip+" + name
        replace(before, "[rbp+" + destination, changed.count(before))
    replace("    syscall\n", "    inc qword ptr [rbp+RA_SYSCALLS]\n    syscall\n", 8)
    before = changed
    changed = changed.replace("mr_", "ra_native_")
    assert changed.replace("ra_native_", "mr_") == before
    inverse = changed.replace("ra_native_", "mr_")
    for change in reversed(changes):
        assert inverse.count(change["after"]) == change["count"]
        inverse = inverse.replace(change["after"], change["before"])
    assert inverse == selected and "[rip+" not in changed
    physical = (".section .text\nra_native_dispatch:\n" + changed).encode()
    wrapper = (folder / "root.S").read_bytes()
    raw = wrapper + b"\n" + physical + b'.section .note.GNU-stack,"",@progbits\n'
    return raw, dict(schema="hepta.runtime.ssh-master-root-continuation.source.v1",
        original=SOURCE, complete_original_selection=PIN(selected.encode()), changes=changes,
        complete_original_syscalls_inverse_exact=True, selected_syscall_sites=8,
        mutable_global_storage=False, one_original_effect_per_step=True,
        filesystem_syscalls_may_block=True, public_owned_filesystem_worker_required=True,
        wrapper=PIN(wrapper), generated=PIN(raw), actual_native_qualified=False,
        master_public_async_integrated=False, production_activated=False)
