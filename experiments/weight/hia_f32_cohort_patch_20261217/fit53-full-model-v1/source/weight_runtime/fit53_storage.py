"""Complete canonical Fit53 F32 snapshot decoding into original FP64 arrays."""
import json
import struct
import numpy as np

TENSORS = (("w1", (48, 85)), ("b1", (48,)), ("w2", (4, 48)), ("b2", (4,)))
TENSOR_MAP = {}
_offset = 0
for _name, _shape in TENSORS:
    _words = 1
    for _dimension in _shape:
        _words *= _dimension
    TENSOR_MAP["network." + _name] = {"dtype": "F32", "shape": list(_shape),
        "data_offsets": [_offset, _offset + 4 * _words]}
    _offset += 4 * _words


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_TENSOR_HEADER")
        result[key] = value
    return result


def decode(raw):
    if type(raw) is not bytes or not 8 <= len(raw) <= 65536:
        raise ValueError("FIT53_COMPLETE_SNAPSHOT_REQUIRED")
    length, = struct.unpack('<Q', raw[:8])
    if not 2 <= length <= 4096 or 8 + length + 4324 * 4 != len(raw):
        raise ValueError("FIT53_COMPLETE_EXTENT")
    header = json.loads(raw[8:8 + length], object_pairs_hook=_unique)
    if header != TENSOR_MAP:
        raise ValueError("FIT53_EXACT_FOUR_TENSOR_MAP")
    result = {}
    for name, shape in TENSORS:
        first, end = TENSOR_MAP['network.' + name]['data_offsets']
        a = np.frombuffer(raw[8 + length + first:8 + length + end], dtype='<f4')
        if not np.isfinite(a).all():
            raise ValueError("FIT53_NONFINITE_WORD")
        result[name] = a.reshape(shape).astype(np.float64).tolist()
    return result
