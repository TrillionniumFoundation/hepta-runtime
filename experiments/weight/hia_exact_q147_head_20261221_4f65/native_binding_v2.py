"""Host payload binding without head evaluation or fixture reconstruction."""
import hashlib
import struct
from io_support import need, sha
from head_layout import *

def admit_bound_frame(wire, expected, wire_sha256, case, protocol):
    need(sha(wire) == wire_sha256, 'whole frozen wire identity')
    need(len(expected) == HEADER_BYTES and wire[:HEADER_BYTES] == expected, 'independent header bytes')
    header = struct.unpack('<32Q', expected)
    n = case['valid_rows']
    fixed = [MAGIC, VERSION, n, Q_WORDS, H_WORDS, INPUT_ROW_BYTES,
             OUTPUT_ROW_BYTES, SCALE, LIMBS, FLAGS, MAX_ROWS, 0]
    need(list(header[:12]) == fixed and 1 <= n <= MAX_ROWS, 'complete fixed valid-frame layout')
    need(len(wire) == input_bytes(n), 'complete payload length')
    need(case['preparation_protocol_sha256'] in protocol['allowed_preparation_protocol_sha256s'], 'frozen original or carry supplement preparation')
    actual = [
        hashlib.sha256(wire[Q_AT:INPUT_ROWS_AT]).digest(),
        hashlib.sha256(wire[INPUT_ROWS_AT:]).digest(),
        hashlib.sha256(('synthetic-group-masks:' + case['name']).encode()).digest(),
        bytes.fromhex(protocol['upstream_semantics_sha256']),
        bytes.fromhex(case['preparation_protocol_sha256']),
    ]
    need(expected[96:] == b''.join(actual), 'all five host-computed/source-bound digests')
    return {'payload_binding_checked': True, 'Q_words': Q_WORDS, 'H49_rows': n,
            'head_or_model_or_reference_evaluations': 0}
