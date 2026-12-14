"""Hash-bound FFI and explicit matrix/RHS packing; no host numeric solve."""
from __future__ import annotations

import ctypes
import hashlib
import json
from pathlib import Path
import struct

import numpy as np

from contract import DIMENSION, RIGHT_HAND_SIDES, INPUT_BYTES, OUTPUT_BYTES, SCRATCH_BYTES


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def packet(matrix, rhs_columns):
    matrix = np.asarray(matrix, dtype=np.float64)
    rhs = np.asarray(rhs_columns, dtype=np.float64)
    if matrix.shape != (DIMENSION, DIMENSION) or rhs.shape != (DIMENSION, RIGHT_HAND_SIDES):
        raise ValueError("expected matrix9x9 and RHS9x10 columns")
    return matrix.astype('<f8', copy=False).tobytes(order='C') + rhs.T.astype('<f8', copy=False).tobytes(order='C')


class NativeLDLT9:
    def __init__(self, target, *, expected_build_sha256, expected_image_sha256):
        target = Path(target).resolve(strict=True)
        receipt_bytes = (target / 'build.json').read_bytes()
        if sha(receipt_bytes) != expected_build_sha256:
            raise ValueError("build receipt differs from frozen identity")
        self.record = json.loads(receipt_bytes)
        image = target / 'solver.so'
        if sha(image.read_bytes()) != expected_image_sha256 or self.record['build']['artifact_sha256'] != expected_image_sha256:
            raise ValueError("native image differs from frozen identity")
        self.lib = ctypes.CDLL(str(image))
        self.fn = getattr(self.lib, self.record['entry'])
        self.fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        self.fn.restype = ctypes.c_uint64

    def raw(self, wire, *, out_size=OUTPUT_BYTES, scratch_size=SCRATCH_BYTES, scratch_fill=0xa5):
        request = ctypes.create_string_buffer(wire, max(1, len(wire)))
        output = ctypes.create_string_buffer(bytes([0x5a]) * out_size, max(1, out_size))
        scratch = ctypes.create_string_buffer(bytes([scratch_fill]) * scratch_size, max(1, scratch_size))
        original = request.raw
        status = self.fn(request, len(wire), output, out_size, scratch, scratch_size)
        if request.raw != original:
            raise AssertionError("native call modified the input")
        return status, output.raw[:out_size]

    def solve(self, wire):
        if len(wire) != INPUT_BYTES:
            raise ValueError("incorrect native input extent")
        code, output = self.raw(wire)
        if code != OUTPUT_BYTES:
            raise ArithmeticError("native solve refused: " + hex(code))
        rhs_major = np.asarray(struct.unpack('<90d', output)).reshape(RIGHT_HAND_SIDES, DIMENSION)
        return rhs_major.T.copy(), output
