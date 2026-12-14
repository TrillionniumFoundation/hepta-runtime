# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Malformed private frames derived from actual native pipeline packets."""
import struct

NONE = (1 << 64) - 1
U = lambda raw, at: struct.unpack_from("<Q", raw, at)[0]


def controls(original):
    seeds = {c["label"]: c for c in original}
    result = []

    def add(label, seed="minimal", changes=(), cut=None, code=225,
            capacity=None, workspace=8192, retain=False):
        baseline = seeds[seed]
        data = bytearray(baseline["input"])
        for at, value in changes:
            struct.pack_into("<Q", data, at, value)
        if cut is not None:
            data = data[:cut]
            if len(data) >= 24:
                struct.pack_into("<Q", data, 16, len(data))
        reference = baseline["reference"] if retain else b""
        result.append({"label": "private-" + label, "input": bytes(data), "reference": reference,
                       "code": code, "capacity": capacity if capacity is not None else 4096,
                       "workspace": workspace, "vm": True, "original_reference": False})

    for n in (0, 1, 7, 8, 15, 23, 63, 127, 255, 256, 671):
        add("truncated-%d" % n, cut=n)
    for offset, value in [(0, 0), (8, 2), (16, 671), (24, 1), (32, 2),
                          (40, 1), (48, 1), (56, 1), (64, 0), (64, 257),
                          (64, NONE), (72, 191), (80, 0), (88, 191),
                          (96, 0), (104, 31), (112, 256), (120, 64),
                          (128, 256), (136, 1)]:
        add("header-%d-%d" % (offset, value), changes=[(offset, value)])
    for offset in range(144, 256, 8):
        add("reserved-%d" % offset, changes=[(offset, 1)])
    raw = seeds["minimal"]["input"]
    request, admission, mappings = U(raw, 64), U(raw, 80), U(raw, 96)
    for offset, value in [(0, 0), (8, 2), (16, 0), (24, 8388609), (32, 4),
                          (40, 1), (48, 0), (48, 257), (56, 1),
                          (64, 0), (128, NONE)]:
        add("request-%d-%d" % (offset, value), changes=[(request + offset, value)])
    for offset, value in [(0, 0), (8, 3), (16, 1), (24, 1), (32, 1), (40, 1),
                          (48, 16385), (56, 16385), (64, 16385), (72, 1000001),
                          (80, 200), (88, 200), (96, 200), (104, 1),
                          (112, NONE), (120, NONE), (136, 1), (152, 1),
                          (160, 1), (168, 1), (176, 3), (184, 16385)]:
        add("admission-%d-%d" % (offset, value), changes=[(admission + offset, value)])
    for offset, value in [(0, 0), (8, 1), (16, 200001), (16, 1), (24, 1)]:
        add("mappings-header-%d-%d" % (offset, value), changes=[(mappings + offset, value)])
    raw = seeds["mapped-page"]["input"]
    admission, mappings, query, descriptors = U(raw, 80), U(raw, 96), U(raw, 112), U(raw, 128)
    source = admission + 192
    for offset, value in [(0, 0), (8, 16385), (16, NONE), (24, NONE),
                          (32, 0), (40, NONE), (48, 2), (48, 0), (56, 1)]:
        add("source-%d-%d" % (offset, value), "mapped-page", [(source + offset, value)])
    add("ignore-selected-zero", "mapped-page", [(admission + 184, 0)])
    add("source-pool-invalid-utf8", "mapped-page", [(admission + U(raw, source), NONE)])
    for offset, value in [(0, 0), (8, 63), (16, 0), (24, 191)]:
        add("content-descriptor-%d" % offset, "mapped-page", [(descriptors + offset, value)])
    index, identity = U(raw, descriptors), U(raw, descriptors + 16)
    for offset, value in [(0, 0), (8, 2), (16, 0), (16, 1000001), (24, NONE),
                          (32, 0), (40, 1), (48, 1), (56, 0), (64, 1),
                          (72, NONE), (80, 6), (104, 0)]:
        add("content-index-%d-%d" % (offset, value), "mapped-page", [(index + offset, value)])
    for offset, value in [(16, 0), (24, U(raw, identity + 24) + 1),
                          (32, 1), (40, 1), (56, 1), (64, 0)]:
        add("content-identity-%d" % offset, "mapped-page", [(identity + offset, value)])
    for offset, value in [(0, 1000000), (0, 1), (8, 4294967295), (16, NONE),
                          (16, 1), (24, 4294967295), (32, 4294967295), (40, 0)]:
        add("mapping-row-%d-%d" % (offset, value), "mapped-page", [(mappings + 32 + offset, value)])
    for offset, value in [(0, 0), (8, 1), (16, 3), (24, 1), (32, 0),
                          (40, 0), (48, 2), (56, 1), (64, 1)]:
        add("query-%d" % offset, "mapped-page", [(query + offset, value)])
    add("query-line-zero", "mapped-page", [(40, 0)])
    add("query-line-over-u32", "mapped-page", [(40, 4294967296)])
    add("query-column-over-u32", "mapped-page", [(48, 4294967296)])
    raw = seeds["nullable-sources"]["input"]
    admission, descriptors = U(raw, 80), U(raw, 128)
    for i in range(U(raw, 136)):
        row = admission + 192 + i * 64
        if U(raw, row + 16) == NONE:
            add("absent-content-metadata", "nullable-sources", [(row + 32, 1)])
            add("absent-content-descriptor", "nullable-sources", [(descriptors + i * 32, 256)])
            break
    for capacity in (0, 31, 32 + len(seeds["minimal"]["reference"]) - 1):
        add("output-capacity-%d" % capacity, code=224, capacity=capacity)
    for workspace in (0, 8191):
        add("workspace-%d" % workspace, code=224, workspace=workspace)
    add("exact-output-capacity", code=0, retain=True,
        capacity=32 + len(seeds["minimal"]["reference"]))
    padded = bytearray(seeds["minimal"]["input"])
    padded.extend(bytes((64 << 20) - len(padded)))
    struct.pack_into("<Q", padded, 16, len(padded))
    result.append({"label": "private-exact-64mib-transport", "input": bytes(padded),
                   "reference": seeds["minimal"]["reference"], "code": 0,
                   "capacity": 4096, "workspace": 8192, "vm": False,
                   "original_reference": False})
    if len({c["label"] for c in result}) != len(result):
        raise AssertionError("duplicate control label")
    return result
