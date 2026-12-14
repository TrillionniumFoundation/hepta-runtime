#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extend the complete observation assembly with one shared-pair selector.

The descriptor, detached ownership, cancellation and private process ABI stay
unchanged. This source inverse is not an execution or installation receipt.
"""
import hashlib
import re

BASE = {"bytes": 2431841, "sha256": "fc52611fc64ab9aafd1cb14ab721865ae07ea617bdc24fde4457e65aa17b93f0"}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def derive(raw):
    require(pin(raw) == BASE, "complete retained observation assembly differs")
    previous = raw.decode()
    current = previous
    changes = []

    def replace(old, new):
        nonlocal current
        require(current.count(old) == 1, "wait integration anchor is ambiguous")
        current = current.replace(old, new, 1)
        changes.append([old, new])

    # The source registry reads these literal rewrites independently.
    replace("runtime_grow_target_frontend:\n    cmp rsi, 44\n",
            "runtime_grow_target_frontend:\n    cmp rsi, 45\n")
    replace("    .byte 142, 142, 126 /* process_read42, process_status43, host_processes44 */\n",
            "    .byte 142, 142, 126 /* process_read42, process_status43, host_processes44 */\n"
            "    .byte 142 /* process_wait45 shares the owned observation pair */\n")
    inverse = current
    for old, new in reversed(changes):
        require(inverse.count(new) == 1, "wait integration inverse is ambiguous")
        inverse = inverse.replace(new, old, 1)
    require(inverse.encode() == raw, "complete retained observation inverse differs")
    fields = r"^\.equ(?:iv)? ([A-Z][A-Z0-9_]*),\s*([0-9]+)\s*$"
    require(re.findall(fields, current, re.M) == re.findall(fields, previous, re.M),
            "wait integration moved a native layout field")
    return current.encode(), {
        "schema": "hepta.runtime.public-process-wait-integration.v1",
        "baseline": BASE, "source": pin(current.encode()), "changes": changes,
        "whole_original_source_inverse_exact": True,
        "descriptor_slots": 144, "gateway": 142, "owned_body": 143,
        "selectors": {"42": 142, "43": 142, "44": 126, "45": 142},
        "pending_kind": 9, "node_wait_kind": 13, "ownership_bits": [14, 15],
        "process_image_entries": 57, "original_layout_fields_unchanged": True,
        "native_executed": False, "public_route_qualified": False,
        "whole_runtime_qualified": False, "production_activated": False,
    }
