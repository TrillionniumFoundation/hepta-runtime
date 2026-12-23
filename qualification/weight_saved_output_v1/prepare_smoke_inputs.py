# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prepare two public synthetic byte packets and false request templates only.

No HIA, reference, model, optimizer, compiler or native observer is imported or
invoked. These are raw profile fixtures, not serialized real model checkpoints.
The operator separately binds a current host context and authorizes each event.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import stat
import struct

PROFILE = "hepta.weight.saved-output-owned.v1"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write_new(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
    os.chmod(path, 0o600)
    if path.read_bytes() != raw:
        raise ValueError("complete byte readback")
    return {"name": path.name, "bytes": len(raw), "sha256": digest(raw)}


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def packet(guard_diff):
    raw = bytearray(28800)
    # A finite A-only change makes the rejected transaction visibly non-noop.
    struct.pack_into("<I", raw, 9988 + 6912, 0x3f800000)
    header = (int.from_bytes(b"QS01", "little"), 1, 32, 40, 7, 2, 84, 152, 20032, 22720, 28800, 1, 0)
    struct.pack_into("<13I", raw, 19980, *header)
    mask_pair = (b"\x01" * 7 + b"\x00") * 2
    for row in range(32):
        base = 20032 + row * 84
        struct.pack_into("<3I", raw, base, row, row, 1)
        raw[base + 12:base + 28] = mask_pair
    # Baseline first-max index 0 misses target 1; candidate row 0 alone wins.
    struct.pack_into("<I", raw, 20032 + 56 + 4, 0x3f800000)
    for row in range(32, 72):
        base = 22720 + (row - 32) * 152
        struct.pack_into("<2I", raw, base, row, row)
        raw[base + 8:base + 24] = mask_pair
    if guard_diff:
        struct.pack_into("<I", raw, 22720 + 88, 0x3f800000)
    return bytes(raw)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    parser.add_argument("--host-context", required=True)
    parser.add_argument("--expected-context-sha256", required=True)
    args = parser.parse_args()
    context_path = Path(args.host_context)
    if not context_path.is_absolute() or context_path != context_path.resolve(strict=True):
        raise ValueError("canonical original context path required")
    before = context_path.stat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > 4 << 20:
        raise ValueError("bounded original context")
    context = context_path.read_bytes()
    after = context_path.stat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    if any(getattr(before, name) != getattr(after, name) for name in fields) or digest(context) != args.expected_context_sha256:
        raise ValueError("original context changed or digest differs")
    output = Path(args.output)
    if not output.is_absolute() or output.exists() or output.parent != output.parent.resolve(strict=True):
        raise ValueError("fresh canonical output directory required")
    output.mkdir(mode=0o700)
    protocol = {"schema": "hepta.weight.saved-output-host-synthetic-controls.v1",
                "cases": [{"name": "unknown", "native_status": 14, "fit": [0, 1], "guard_equal": True},
                          {"name": "restore", "native_status": 8, "fit": [0, 1], "guard_first": [32, 0, 0]}],
                "real_model_checkpoints": 0, "model_forwards": 0,
                "automatic_adoption": False, "full_quality_established": False,
                "actual_native_calls_in_this_preparer": 0}
    protocol_pin = write_new(output / "SYNTHETIC_PROTOCOL.json", encode(protocol))
    receipts = []
    for name, different in (("unknown", False), ("restore", True)):
        directory = output / name
        directory.mkdir(mode=0o700)
        data = packet(different)
        packet_pin = write_new(directory / "packet.bin", data)
        context_pin = write_new(directory / "HOST_CONTEXT.json", context)
        custody = {"schema": "hepta.weight.saved-output-packet-custody.v1", "kind": "SYNTHETIC_CONTROL",
                   "packet_sha256": digest(data), "original_adapter_sha256": digest(data[:9988]),
                   "candidate_adapter_sha256": digest(data[9988:19976]),
                   "upstream_output_receipt_sha256": protocol_pin["sha256"],
                   "original_labels_receipt_sha256": protocol_pin["sha256"],
                   "original_masks_receipt_sha256": protocol_pin["sha256"]}
        custody_pin = write_new(directory / "PACKET_CUSTODY.json", encode(custody))
        request = {"schema": "hepta.weight.saved-output-host-request.v1", "profile": PROFILE,
                   "execute": False, "packet": packet_pin, "custody": custody_pin, "host_context": context_pin}
        request_pin = write_new(directory / "REQUEST.template.json", encode(request))
        receipts.append({"case": name, "directory": str(directory), "request_template": request_pin,
                         "native_calls": 0, "expected_native_status": 8 if different else 14})
    print(json.dumps({"prepared": receipts, "native_calls": 0, "automatic_adoption": False}, sort_keys=True))


if __name__ == "__main__":
    main()
