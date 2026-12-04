#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce the private storage adapter with a complete predecessor inverse."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def transform(original, allocator, step):
    text = original.decode()
    changes = []

    def replace(old, new):
        nonlocal text
        if text.count(old) != 1:
            raise ValueError("unique original transport anchor differs: " + old[:100])
        text = text.replace(old, new)
        changes.append((old, new))

    replace("    mov rax,0x3130305153535248\n", "    mov rax,0x%016x /* HPCPQ001 */\n" % int.from_bytes(b"HPCPQ001", "little"))
    replace("    mov rax,0x3154534853535248 /* HRSSHST1 */\n", "    mov rax,0x%016x /* HPCPS001 */\n" % int.from_bytes(b"HPCPS001", "little"))
    replace("    mov rax,0x3142554848535248 /* HRSHHUB1 */\n", "    mov rax,0x%016x /* HPCHUB01 */\n" % int.from_bytes(b"HPCHUB01", "little"))
    replace("    mov rcx,30000000000\n", "    mov rcx,20000000000\n")
    begin = text.index("    /* Fixed helper images are never selected by a path or executable string. */")
    end = text.index("    test rcx,rcx\n", begin)
    replace(text[begin:end], "    /* One build-bound helper; HIA admits Linux and the complete request. */\n"
        "    mov rbx,[r13+40]\n    lea rdi,[rbx+64]\n    mov rcx,[rbx+8]\n")
    replace("    mov rax,0x3130305152575248 /* HRWRQ001 */\n", "    mov rax,0x%016x /* HPWCQ001 */\n" % int.from_bytes(b"HPWCQ001", "little"))
    replace("    mov rax,0x3130305252575248 /* HRWRR001 */\n", "    mov rax,0x%016x /* HPWCR001 */\n" % int.from_bytes(b"HPWCR001", "little"))
    replace("    add r14,128\n", "    add r14,64\n")
    replace("    mov ecx,16\n", "    mov ecx,8\n")
    replace("    mov rax,0x3130504143535248 /* HRSCAP01 */\n", "    mov rax,0x%016x /* HPCPR001 */\n" % int.from_bytes(b"HPCPR001", "little"))
    replace("    mov rax,[r13+80]\n    mov [rbx+56],rax\n    lea rdi,[rbx+128]\n",
        "    /* Reserved result word56 stays zero; generation remains owner-private. */\n    lea rdi,[rbx+64]\n")
    replace("    call rax\n    test rax,rax\n    jnz .Lrsh_drop_done\n    mov qword ptr [r12+24],0\n",
        "    call rax\n"
        "    /* request_release consumes the caller reference even if final munmap fails. */\n"
        "    mov qword ptr [r12+24],0\n    mov qword ptr [r12+8],3\n"
        "    mov [r12+464],rax\n    test rax,rax\n    jnz .Lrsh_drop_done\n")
    inverse = text
    for old, new in reversed(changes):
        if inverse.count(new) != 1:
            raise ValueError("transport inverse anchor is not unique")
        inverse = inverse.replace(new, old)
    if inverse.encode() != original:
        raise ValueError("whole original transport inverse differs")
    # Prefix renaming changes linkage only and is separately reversible.
    names = (("runtime_read_", "host_processes_"), ("rsh_", "hps_"), ("RSH_", "HPS_"), ("RS_", "HPS_ACTOR_"))
    renamed = text
    for old, new in names:
        if new in renamed:
            raise ValueError("new private linkage prefix already occurs")
        renamed = renamed.replace(old, new)
    inverse = renamed
    for old, new in reversed(names):
        inverse = inverse.replace(new, old)
    if inverse != text:
        raise ValueError("private linkage rename inverse differs")
    wrapper = renamed.encode() + b"\n" + step + b'\n.section .note.GNU-stack,"",@progbits\n'
    engine = allocator.decode()
    begin = engine.index("view_allocate:\n")
    end = engine.index("/* Actual partial writes.", begin)
    memory = (".intel_syntax noprefix\n.section .text\n.global view_allocate\n.global view_resize\n"
              + engine[begin:end] + '.section .note.GNU-stack,"",@progbits\n').encode()
    proof = dict(schema="hepta.runtime.host-processes-transport.storage-author.v1",
        original=identity(original), allocator_original=identity(allocator), step=identity(step),
        adapter=identity(wrapper), allocator=identity(memory),
        whole_predecessor_inverse_exact=True, linkage_rename_inverse_exact=True,
        changes=[dict(old=old, new=new) for old, new in changes],
        allocator_complete_functions_retained=["view_allocate", "view_resize"],
        deadline_ns=20_000_000_000, capture_header_bytes=64,
        original_capture_future=True, original_request_release=True,
        caller_reference_consumed_before_cleanup_error=True,
        release_error_offset=464,
        no_selected_pid_or_alternate_wait=True, public_registered=False)
    return wrapper, memory, proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    here = Path(__file__).resolve().parent
    paths = [root / "asm/public_read_ssh.S", root / "scripts/view_call_engine.S", here / "step.S", Path(__file__)]
    captured = [path.read_bytes() for path in paths]
    adapter, memory, proof = transform(*captured[:3])
    proof["author"] = identity(captured[3])
    if [path.read_bytes() for path in paths] != captured:
        raise ValueError("adapter author source changed")
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=True)
    (output / "transport.S").write_bytes(adapter)
    (output / "allocator.S").write_bytes(memory)
    (output / "adapter_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"adapter": identity(adapter), "allocator": identity(memory)}, sort_keys=True))


if __name__ == "__main__":
    main()
