#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the optional public selector 46 to native owner 98 assembly mapping."""
from __future__ import annotations
import hashlib

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def derive(original):
    edits = (
        (b"runtime_grow_target_frontend:\n    cmp rsi, 45",
         b"runtime_grow_target_frontend:\n    cmp rsi, 46"),
        (b"    .byte 142, 142, 126, 142\n",
         b"    .byte 142, 142, 126, 142, 98\n"),
    )
    current = original
    for old, new in edits:
        if current.count(old) != 1 or new in current:
            raise ValueError("complete native target mapping anchor differs")
        current = current.replace(old, new, 1)
    inverse = current
    for old, new in reversed(edits):
        if inverse.count(new) != 1:
            raise ValueError("native target mapping inverse anchor differs")
        inverse = inverse.replace(new, old, 1)
    if inverse != original:
        raise ValueError("whole native target mapping inverse differs")
    return current, {
        "schema": "hepta.runtime.public-hia-slot-target-map.v1",
        "predecessor": identity(original), "source": identity(current),
        "changes": 2, "whole_predecessor_inverse_exact": True,
        "public_selector": 46, "private_owner_slot": 98,
        "default_route_enabled": False, "public_route_qualified": False,
    }
