#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the process parameter result boundary without assigning global slots."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
ORIGINAL = "authoring/host_health/public_params_boundary.S"
ORIGINAL_SHA = "126cb845067f1c152dc3414760962d0f15b2a1bd6bbd8fc281bbda271b906675"


def derive(original):
    if SHA(original) != ORIGINAL_SHA:
        raise ValueError("retained host parameter boundary differs")
    raw = original.decode()
    edits = []
    def change(before, after, count=1):
        nonlocal raw
        if raw.count(before) != count:
            raise ValueError("original boundary anchor differs: " + before[:80])
        edits.append(dict(before=before, after=after, count=count))
        raw = raw.replace(before, after)

    change("runtime_grow_host_params", "runtime_grow_process_params", raw.count("runtime_grow_host_params"))
    change("/* The two original Host parameter projections return a 256-byte header.\n"
           " * Only kind, owned extent and requested capacity are interpreted here. */",
           "/* The HIA process parameter owner returns a 256-byte HPPRR001 header.\n"
           " * The boundary retains after_pid and limit; it never parses arguments\n"
           " * or chooses an SSH target. Global descriptor assignment is separate. */")
    change("    mov rdx,0x3130305252504848 /* HHPRR001 */\n"
           "    cmp ebp,85\n"
           "    je runtime_grow_process_params_magic\n"
           "    mov rdx,0x3130305250505748 /* HWPPR001 */\n"
           "runtime_grow_process_params_magic:\n",
           "    mov rdx,0x3130305252505048 /* HPPRR001 */\n")
    change("    mov rdx,[r13+24]\n    or rdx,[r13+32]\n    or rdx,[r13+40]\n",
           "    mov rdx,[r13+40]\n")
    change("    jz runtime_grow_process_params_success\n    cmp qword ptr [r13+56],0\n",
           "    jz runtime_grow_process_params_success\n"
           "    mov rdx,[r13+24]\n    or rdx,[r13+32]\n"
           "    jnz runtime_grow_bad\n    cmp qword ptr [r13+56],0\n")
    change("runtime_grow_process_params_success:\n    mov rdx,[r13+72]\n",
           "runtime_grow_process_params_success:\n"
           "    mov rdx,[r13+24]\n    shr rdx,32\n    jnz runtime_grow_bad\n"
           "    mov rdx,[r13+32]\n    dec rdx\n    cmp rdx,127\n    ja runtime_grow_bad\n"
           "    mov rdx,[r13+72]\n")
    change("    cmp ebp,85\n    je runtime_grow_process_params_extent\n"
           "    test rax,rax\n    jnz runtime_grow_bad\n"
           "runtime_grow_process_params_extent:\n", "")
    inverse = raw
    for edit in reversed(edits):
        if edit["after"]:
            if inverse.count(edit["after"]) != edit["count"]:
                raise ValueError("boundary inverse anchor differs")
            inverse = inverse.replace(edit["after"], edit["before"])
        else:
            # This removed block has one exact retained predecessor/successor.
            anchor = "    mov rax,[r13+56]\n    add rax,256\n"
            if inverse.count(anchor) != 1:
                raise ValueError("removed selector inverse differs")
            inverse = inverse.replace(anchor, "    mov rax,[r13+56]\n" + edit["before"] + "    add rax,256\n")
    if inverse.encode() != original:
        raise ValueError("complete original boundary inverse differs")
    return raw.encode(), edits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    path = args.runtime.resolve(strict=True) / ORIGINAL
    original, author = path.read_bytes(), Path(__file__).read_bytes()
    raw, edits = derive(original)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "params_boundary.S").write_bytes(raw)
    proof = dict(schema="hepta.runtime.host-processes-params-boundary.author.v1",
        original=dict(path=ORIGINAL, bytes=len(original), sha256=SHA(original)),
        source=dict(bytes=len(raw), sha256=SHA(raw)), author_sha256=SHA(author),
        edits=edits, whole_original_boundary_inverse_exact=True,
        success_after_pid_u32=True, success_limit_min=1, success_limit_max=128,
        non_success_pagination_zero=True, original_status_and_growth_boundaries_retained=True,
        global_slots_assigned=False, native_executed=False, public_registered=False)
    if path.read_bytes() != original or Path(__file__).read_bytes() != author:
        raise ValueError("boundary source changed during authoring")
    (args.output / "params_boundary_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: proof[key] for key in ("source", "whole_original_boundary_inverse_exact")}, sort_keys=True))


if __name__ == "__main__":
    main()
