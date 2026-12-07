#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain the SSH actor lifecycle under a separate host-process namespace.

The original mapping, submit, poll, release, cancellation and join mechanics
are preserved. HIA's existing wire owner constructs argv/stdin and validates
the 20-second request; the carrier only copies the fixed helper and spans.
"""
import argparse
import hashlib
import json
from pathlib import Path

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
ORIGINAL_SHA256 = "d9ab656d9141754bdd5d50c988b3862691073e2fcb1b0e22846c1b6e8e10873d"


def derive(original):
    assert PIN(original)["sha256"] == ORIGINAL_SHA256, "original SSH lifecycle source changed"
    text = original.decode()
    namespace = [("runtime_read_", "runtime_host_processes_"), ("RSH_", "HPS_"),
                 ("RS_", "HP_"), ("rsh_", "hps_")]
    for before, after in namespace:
        previous = text
        text = text.replace(before, after)
        assert text.replace(after, before) == previous
    renamed = text
    changes = []

    def edit(before, after):
        nonlocal text
        assert text.count(before) == 1, (before, text.count(before))
        text = text.replace(before, after, 1)
        changes.append(dict(before=before, after=after))

    edit("0x3142554848535248 /* HRSHHUB1 */", "0x3142554850435048 /* HPCPHUB1 */")
    edit(" * rdx=complete borrowed HRSSQ001 request, rcx=extent.",
         " * rdx=complete borrowed HPCPQ001 request, rcx=extent.")
    edit("    cmp r15,64\n    jb .Lhps_start_invalid\n    mov rax,0x3130305153535248\n",
         "    cmp r15,96\n    jb .Lhps_start_invalid\n    mov rax,0x3130305150435048 /* HPCPQ001 */\n")
    edit("0x3154534853535248 /* HRSSHST1 */", "0x3130485353435048 /* HPCSSH01 */")
    edit("    mov rcx,30000000000\n", "    mov rcx,[r14+32] /* HIA wire admits exactly 20000000000 ns. */\n")
    begin = "    /* Fixed helper images are never selected by a path or executable string. */\n"
    end = "    test rcx,rcx\n    jz .Lhps_start_missing\n"
    start = text.index(begin)
    stop = text.index(end, start)
    edit(text[start:stop],
         "    /* One source-bound helper image, with the original 64-byte bundle header. */\n"
         "    cmp qword ptr [r14+8],0\n    jne .Lhps_start_invalid\n"
         "    mov rbx,[r13+40]\n    lea rdi,[rbx+64]\n    mov rcx,[rbx+8]\n")
    edit("0x3130305152575248 /* HRWRQ001 */", "0x3130305143575048 /* HPWCQ001 */")
    edit("0x3130305252575248 /* HRWRR001 */", "0x3130305243575048 /* HPWCR001 */")
    edit("/* 1 pending; 0 complete with owned HRSCAP01 at context+224/+232.",
         "/* 1 pending; 0 complete with owned HPCPR001 at context+224/+232.")
    edit("    add r14,128\n    lea rdi,[r12+224]\n", "    add r14,64\n    lea rdi,[r12+224]\n")
    edit("    mov ecx,16\n    cld\n    rep stosq\n    mov rax,0x3130504143535248 /* HRSCAP01 */\n",
         "    mov ecx,8\n    cld\n    rep stosq\n    mov rax,0x3130305250435048 /* HPCPR001 */\n")
    edit("    mov rax,[r13+80]\n    mov [rbx+56],rax\n    lea rdi,[rbx+128]\n",
         "    /* HSSRES01+80 is the actor generation, not a public result field.\n"
         "     * HPCPR001+56 is reserved and remains zero from the header clear. */\n"
         "    lea rdi,[rbx+64]\n")
    restored = text
    for change in reversed(changes):
        assert restored.count(change["after"]) == 1, change
        restored = restored.replace(change["after"], change["before"], 1)
    assert restored == renamed
    for before, after in reversed(namespace):
        restored = restored.replace(after, before)
    assert restored.encode() == original
    proof = dict(schema="hepta.runtime.host-processes-linux.capture-author.v1",
        original=PIN(original), source=PIN(text.encode()), namespace_changes=namespace,
        changes=changes, complete_original_text_inverse_exact=True,
        source_author_only=True, actual_execution_qualified=False,
        public_route_qualified=False, production_activated=False,
        fixed_helper_bundle_index=1, helper_selected_by_request=False,
        request_magic="HPCPQ001", result_magic="HPCPR001", result_header_bytes=64,
        actor_generation_offset=80, result_reserved_offset=56, result_reserved_value=0,
        actor_symbols_prefix="HP_", slot_independent=True,
        lifecycle="original map/submit/capture/release/drop/shutdown/join retained",
        author=PIN(Path(__file__).read_bytes()))
    return text.encode(), proof


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = (args.runtime / "asm/public_io_ssh.S").read_bytes()
    raw, proof = derive(source)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "public_host_processes_ssh.S").write_bytes(raw)
    (args.output / "public_host_processes_ssh_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2)+"\n")


if __name__ == "__main__":
    main()
