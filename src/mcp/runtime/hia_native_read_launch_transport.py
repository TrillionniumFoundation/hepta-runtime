# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded transport for complete compiled NativeRead launch sources."""


def _hnr_decode_launch_payload(encoded, expected_bytes, expected_sha256):
    import base64
    import binascii
    import hashlib
    import zlib

    if (type(encoded) is not str or not encoded or len(encoded) > 131072
            or len(encoded) % 4):
        raise ValueError("native Read launch transport: encoded source extent differs")
    if type(expected_bytes) is not int or not 0 < expected_bytes <= 262144:
        raise ValueError("native Read launch transport: complete source extent differs")
    if (type(expected_sha256) is not str or len(expected_sha256) != 64
            or any(c not in "0123456789abcdef" for c in expected_sha256)):
        raise ValueError("native Read launch transport: complete source digest differs")
    try:
        compressed = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError("native Read launch transport: encoded source format differs") from error
    if base64.b64encode(compressed).decode("ascii") != encoded:
        raise ValueError("native Read launch transport: encoded source is not canonical")
    decoder = zlib.decompressobj()
    try:
        raw = decoder.decompress(compressed, expected_bytes + 1)
    except zlib.error as error:
        raise ValueError("native Read launch transport: complete source stream differs") from error
    if (len(raw) != expected_bytes or not decoder.eof
            or decoder.unconsumed_tail or decoder.unused_data):
        raise ValueError("native Read launch transport: complete source stream differs")
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("native Read launch transport: complete source bytes differ")
    raw.decode("utf-8", errors="strict")
    return raw
