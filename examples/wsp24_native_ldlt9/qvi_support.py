"""Host-only HCSNQ001 schema, parent-gauge folding and linear readout.

This module does not implement physical dynamics or a complete QVI forward.
The layout follows the source-bound hcsn_qvi.rs native model export profile.
"""
from __future__ import annotations

import hashlib
import math
import struct

import numpy as np

HEADER_BYTES = 198
HEAD_OFFSET = 806
MODEL_BYTES = 1526
PARAMETERS = 166
CONSTANTS = (-.5, .25, .5, 1., .2, .1, -.45, -.05, 1.5, 2., .05)
SHAPES = ((2, 4, 5, 20), (1, 8, 1, 8), (2, 8, 2, 16), (1, 24, 1, 24),
          (1, 8, 1, 8), (2, 8, 10, 80), (1, 10, 1, 10))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def parse_model(data, *, expected_sha256):
    if sha(data) != expected_sha256:
        raise ValueError('complete parent identity mismatch')
    if len(data) != MODEL_BYTES or data[:8] != b'HCSNQ001':
        raise ValueError('wrong complete HCSNQ001 extent or magic')
    if struct.unpack_from('>5I', data, 8) != (1, 1, 7, 166, 1):
        raise ValueError('version/scalar/parameter/topology mismatch')
    if struct.unpack_from('>6H', data, 28) != (8, 4, 5, 10, 40, 8):
        raise ValueError('topology dimensions differ')
    if data[40:128] != struct.pack('<11d', *CONSTANTS):
        raise ValueError('physical constants differ')
    for index, shape in enumerate(SHAPES):
        if struct.unpack_from('>HHHI', data, 128 + 10 * index) != shape:
            raise ValueError('parameter block shape differs')
    values = np.frombuffer(data, dtype='<f8', count=PARAMETERS, offset=HEADER_BYTES).copy()
    if not np.isfinite(values).all():
        raise ValueError('nonfinite parameter')
    for v in values[28:44]:
        gain = max(float(v), 0.) + math.log1p(math.exp(-abs(float(v))))
        if not math.isfinite(gain) or not gain > 0:
            raise ValueError('nonpositive gain')
    return values


def head(values):
    values = np.asarray(values, dtype=np.float64)
    if values.shape != (PARAMETERS,):
        raise ValueError('wrong complete parameter shape')
    return values[76:156].reshape(8, 10).copy(), values[156:166].copy()


def fold_delta(parent_values, delta, mean, scale):
    delta, mean, scale = (np.asarray(v, dtype=np.float64) for v in (delta, mean, scale))
    if delta.shape != (9, 10) or mean.shape != (8,) or scale.shape != (8,):
        raise ValueError('wrong frozen folding dimensions')
    if not all(np.isfinite(v).all() for v in (delta, mean, scale)) or np.any(scale < 1e-4):
        raise ValueError('invalid scale or folding coefficients')
    weights, bias = head(parent_values)
    dw = delta[:8] / scale[:, None]
    db = delta[8] - mean @ dw
    result = np.asarray(parent_values, dtype=np.float64).copy()
    # Preserve old signed-zero bits when the represented update is exactly zero,
    # matching the upstream frozen parameter program rather than a fresh sum.
    result[76:156] = np.where(dw == 0., weights, weights + dw).reshape(-1)
    result[156:166] = np.where(db == 0., bias, bias + db)
    if not np.isfinite(result).all() or result[:76].tobytes() != np.asarray(parent_values)[:76].tobytes():
        raise ArithmeticError('invalid folded candidate or exceeded support')
    return result


def serialized_candidate(parent_bytes, candidate_values):
    candidate_values = np.asarray(candidate_values, dtype='<f8')
    if candidate_values.shape != (PARAMETERS,) or not np.isfinite(candidate_values).all():
        raise ValueError('candidate parameter extent or finite check failed')
    encoded = parent_bytes[:HEADER_BYTES] + candidate_values.tobytes()
    if len(encoded) != MODEL_BYTES or encoded[:HEAD_OFFSET] != parent_bytes[:HEAD_OFFSET]:
        raise ValueError('candidate changed the header or physical76 support')
    parsed = parse_model(encoded, expected_sha256=sha(encoded))
    if parsed.tobytes() != candidate_values.tobytes():
        raise AssertionError('candidate did not retain all binary64 words on reload')
    return encoded


def readout(features, values):
    features = np.asarray(features, dtype=np.float64)
    if features.ndim != 2 or features.shape[1] != 8 or not np.isfinite(features).all():
        raise ValueError('invalid supplied feature array')
    weights, bias = head(values)
    # Same separate multiply/add ordering as the native Rust head loop.
    logits = np.broadcast_to(bias, (len(features), 10)).copy()
    for feature in range(8):
        logits = logits + features[:, feature, None] * weights[feature]
    if not np.isfinite(logits).all():
        raise ArithmeticError('nonfinite head logits')
    return logits
