"""Create an inactive F32 safetensors candidate through the HIA edit kernel.

The installed model is never selected or mutated here. The caller must run its
actual evaluator before a separate, authorized production adoption operation.
"""
import hashlib
import json
import math
import os
from pathlib import Path
import struct


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def f32_layout(raw):
    """Validate this bounded all-F32 adapter format without executing a loader."""
    if not 8 <= len(raw) <= 16 * 1024 * 1024:
        raise ValueError("adapter size outside the declared bounded format")
    size = struct.unpack("<Q", raw[:8])[0]
    if size > 65536 or size > len(raw) - 8:
        raise ValueError("invalid safetensors header size")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate safetensors header key")
            result[key] = value
        return result

    header = json.loads(raw[8:8 + size], object_pairs_hook=unique)
    if not isinstance(header, dict):
        raise ValueError("safetensors header must be an object")
    layout = {}
    for key, spec in header.items():
        if key == "__metadata__":
            if not isinstance(spec, dict) or any(type(v) is not str for v in spec.values()):
                raise ValueError("invalid metadata")
            continue
        if not isinstance(spec, dict) or spec.get("dtype") != "F32":
            raise ValueError("this adapter path supports F32 tensors only")
        shape, bounds = spec.get("shape"), spec.get("data_offsets")
        if not isinstance(shape, list) or any(type(d) is not int or d < 0 for d in shape):
            raise ValueError("invalid tensor shape")
        if not isinstance(bounds, list) or len(bounds) != 2:
            raise ValueError("invalid tensor bounds")
        lo, hi = bounds
        if any(type(v) is not int for v in bounds) or not 0 <= lo <= hi <= len(raw) - 8 - size:
            raise ValueError("tensor bounds exceed data extent")
        if hi - lo != 4 * math.prod(shape) or lo % 4:
            raise ValueError("F32 extent differs from shape")
        layout[key] = {"shape": shape, "begin": 8 + size + lo, "end": 8 + size + hi}
    cursor = 8 + size
    for spec in sorted(layout.values(), key=lambda item: (item["begin"], item["end"])):
        if spec["begin"] != cursor:
            raise ValueError("tensor overlap or unclaimed data")
        cursor = spec["end"]
    if cursor != len(raw):
        raise ValueError("trailing unclaimed data")
    return layout


def publish_inactive_f32(source, expected_source_sha, tensor, replacement, native, output):
    """Publish once by content address after native validation of every word.

    A pending file is retained after an uncertain I/O outcome. No automatic
    overwrite, active pointer mutation, or retry under a new identity occurs.
    """
    source, output = Path(source), Path(output)
    before = source.read_bytes()
    if sha(before) != expected_source_sha:
        raise ValueError("source adapter identity differs")
    layout = f32_layout(before)
    if tensor not in layout:
        raise ValueError("requested tensor is absent")
    spec = layout[tensor]
    lo, hi = spec["begin"], spec["end"]
    if type(replacement) is not bytes or len(replacement) != hi - lo:
        raise ValueError("replacement shape differs")
    receipt_start = len(native.receipts)
    verified = native.replace_tensor(before[lo:hi], before[lo:hi], replacement)
    candidate = before[:lo] + verified + before[hi:]
    f32_layout(candidate)
    if candidate[:lo] != before[:lo] or candidate[hi:] != before[hi:]:
        raise RuntimeError("bytes outside the declared tensor changed")
    if sha(source.read_bytes()) != expected_source_sha:
        raise ValueError("source changed while constructing the candidate")
    digest = sha(candidate)
    output.mkdir(parents=True, exist_ok=True)
    pending, destination = output / (digest + ".pending"), output / (digest + ".safetensors")
    fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(candidate)
        handle.flush()
        os.fsync(handle.fileno())
    if sha(pending.read_bytes()) != digest:
        raise RuntimeError("pending candidate readback identity differs")
    os.link(pending, destination)
    pending.unlink()
    directory_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    if sha(source.read_bytes()) != expected_source_sha:
        raise ValueError("source identity changed before returning inactive artifact")
    return {"schema": "hepta.wsp.inactive-f32-artifact.v1", "path": str(destination),
            "source_sha256": expected_source_sha, "candidate_sha256": digest,
            "changed_tensor": tensor, "shape": spec["shape"],
            "native_receipts": native.receipts[receipt_start:],
            "outside_tensor_bytes_unchanged": True, "source_unchanged": True,
            "production_adoption": False, "active_pointer_writes": 0}
