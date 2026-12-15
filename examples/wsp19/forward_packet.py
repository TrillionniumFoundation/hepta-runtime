"""Optional private WSP19 packet builder for the three-block Y layout."""
import fcntl
from fractions import Fraction
from hashlib import sha256
import io
import json
import os
import struct
import subprocess

import numpy as np


def _bytes(arr, shape, dtype):
    a = np.asarray(arr)
    if a.shape != shape or a.dtype.kind not in "fiu":
        raise ValueError(f"expected numeric {shape}")
    b = np.asarray(a, dtype=dtype, order="C")
    if not np.array_equal(a, b, equal_nan=True):
        raise ValueError("lossy packet conversion")
    return b.tobytes()


def packet(m, images, mixes):
    """Pair each edited image with a pre-frozen weight on the edited endpoint."""
    n = len(m["ids"])
    if not 1 <= n <= 360 or not 1 <= len(images) <= 64:
        raise ValueError("invalid cardinality")
    out = io.BytesIO()
    out.write(struct.pack("<8sII", b"WSPY019\0", n, len(images)))
    out.write(sha256(m["src"]).digest())
    for im, mix in zip(images, mixes, strict=True):
        f = Fraction(mix)
        out.write(struct.pack("<32sII", sha256(im).digest(), f.numerator, f.denominator))
    for key, shape, dtype in [
            ("W", (768,), "<f4"), ("b", (), "<f4"),
            ("M", (7,), "<f8"), ("V", (4, 3), "<f8"),
            ("ids", (n,), "<i4"), ("label", (n,), "<i4"),
            ("day", (n,), "<i4"), ("cost", (n,), "<f8"),
            ("pay", (360, 3, 2), "<f8"), ("H", (n, 7, 768), "<f4")]:
        out.write(_bytes(m[key], shape, dtype))
    return out.getvalue()


def call_binary(binary, source, images, data, *, pinned=None):
    """The benchmark caller supplies the packet. Pass an independent pin for reuse."""
    sha = lambda x: sha256(x).hexdigest()
    pin = sha(data) if pinned is None else pinned
    fd = os.memfd_create("wsp-offline", flags=os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    try:
        b = source + b"".join(images)
        if os.write(fd, b) != len(b):
            raise RuntimeError("short adapter bundle")
        # Linux x86-64 uapi/linux/fcntl.h also covers builds without these constants.
        fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", 1033), 15)
        run = subprocess.run(
            ["bash", "-c", 'exec "$1" --images "$2" "$3" 3<"/proc/self/fd/$4"', "_",
             binary, sha(source), pin, str(fd)], input=data, pass_fds=[fd],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    finally:
        os.close(fd)
    result = json.loads(run.stdout)
    if (result["packet_sha256"] != sha(data) or result["source_sha256"] != sha(source)
            or result["deployment_authorized"] or result["live_writes"] != 0
            or [r["candidate"] for r in result["reports"]] != list(map(sha, images))
            or not all(r["inverse_readback"] for r in result["reports"])):
        raise RuntimeError("inconsistent native receipt")
    return result


def native_forward(binary, m, images, mixes, *, pinned=None):
    return call_binary(binary, m["src"], images, packet(m, images, mixes), pinned=pinned)
