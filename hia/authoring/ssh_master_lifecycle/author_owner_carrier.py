#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reuse the already qualified physical child boundaries inside one native owner."""
import hashlib
import json
from pathlib import Path

PIN = lambda raw: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def derive(root):
    report, pieces = {}, []

    def extract(path, begin, end, changes, prefix, suffix):
        raw = (root / path).read_bytes()
        text = raw.decode()
        assert text.count(begin) == text.count(end) == 1
        original = text[text.index(begin):text.index(end)]
        selected = original
        operations = []
        for old, new in changes:
            count = selected.count(old)
            assert count > 0, (path, old)
            selected = selected.replace(old, new)
            operations.append(dict(before=old, after=new, count=count))
        # Independent inverse of each exact rewrite proves retained instruction text.
        inverse = selected
        for item in reversed(operations):
            assert inverse.count(item["after"]) == item["count"], item
            inverse = inverse.replace(item["after"], item["before"])
        assert inverse == original
        generated = (prefix + selected + suffix).encode()
        pieces.append(generated)
        report[path] = dict(source=PIN(raw), selected=PIN(original.encode()), generated=PIN(generated),
                            rewrites=operations, inverse_text_exact=True)

    extract("authoring/ssh_master_lifecycle/root_carrier.S", "mr_invoke:\n", "mr_completed:\n",
        [("mr_failed", "mo_failed"), ("call mr_hia", "call mo_root_hia")],
        ".section .text\nmo_root_driver:\n",
        "mr_completed:\n    cmp eax,128\n    jb mo_failed\n    cmp eax,4224\n    ja mo_failed\n    ret\n"
        ".section .bss\n.balign 16\nmr_output: .zero 4224\nmr_workspace: .zero 8192\nmr_ack: .zero 4224\n")
    extract("authoring/ssh_master_control/carrier.S", "sm_dispatch_effect:\n", "sm_completed:\n",
        [("sm_failed", "mo_failed"), ("    jmp sm_invoke\n", "    mov rax,rsi\n    ret\n")],
        ".section .text\nmo_control_physical:\n",
        ".section .bss\n.balign 16\nsm_ack: .zero 8320\nsm_output: .zero 256\nsm_work: .zero 1024\n"
        "sm_address: .zero 128\nsm_option_length: .zero 8\nsm_pollfd: .zero 8\n"
        "sm_liveness: .zero 8\nsm_pidfd: .zero 8\nsm_clock: .zero 16\n")
    extract("authoring/ssh_original_group/carrier.S", "sg_invoke:\n", "sg_completed:\n",
        [("sg_failed", "mo_failed"), ("call sg_hia", "call mo_group_hia"),
         ("sg_meta+24", "mo_child+0"), ("sg_original_reaped", "mo_child+24"),
         ("sg_meta+72", "mo_counters+0"), ("sg_meta+80", "mo_counters+8"),
         ("sg_meta+88", "mo_counters+16"), ("sg_meta+136", "mo_child+64"),
         ("sg_request+16", "sg_workspace+8"), ("call sg_clock_now", "call mo_clock_now"),
         ("[rip+sg_clock]", "[rip+mo_clock]"), ("[rip+sg_clock+8]", "[rip+mo_clock+8]")],
        ".section .text\nmo_group_driver:\n",
        "sg_completed:\n    ret\n.section .bss\n.balign 16\nsg_output: .zero 160\n"
        "sg_workspace: .zero 256\nsg_ack: .zero 128\nsg_wait_status: .zero 8\nsg_delay: .zero 16\n")
    result = b"\n".join(pieces)
    return result, dict(schema="hepta.runtime.ssh-master-owner.physical-children.v1", children=report,
                        generated=PIN(result), author=PIN(Path(__file__).read_bytes()))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    raw, proof = derive(args.runtime.resolve(strict=True))
    (args.output / "children.S").write_bytes(raw)
    (args.output / "children.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
