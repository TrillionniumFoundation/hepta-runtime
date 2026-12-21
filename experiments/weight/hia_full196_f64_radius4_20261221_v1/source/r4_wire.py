"""Fixed synthetic wire bindings and output format, without native execution."""
import hashlib
import struct
from r4_layout import *


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pack_words(words):
    return b''.join(struct.pack('<Q', word) for word in words)


def synthetic_artifact(role, name, words):
    """Task-local synthetic framing, not a model/JSON/artifact-owner format."""
    need(role in ('original-reference', 'candidate'), 'synthetic role')
    prefix = hashlib.sha256(('synthetic-r4-v1:' + role + ':' + name).encode()).digest()
    return prefix + pack_words(words)


def body_words(raw):
    need(len(raw) == INPUT_BYTES, 'complete input size')
    reference = []
    candidate = []
    for i in range(DIM):
        _, a, b, _ = struct.unpack_from('<QQQQ', raw, HEADER_BYTES + i * ROW_BYTES)
        reference.append(a); candidate.append(b)
    return reference, candidate


def bound_wire(reference, candidate, name, math_sha):
    need(len(reference) == len(candidate) == DIM, 'complete synthetic heads')
    need(len(bytes.fromhex(math_sha)) == 32, 'math/specification digest')
    body = b''.join(struct.pack('<QQQQ', i, a, b, 0) for i, (a, b) in enumerate(zip(reference, candidate)))
    original_artifact = synthetic_artifact('original-reference', name, reference)
    candidate_artifact = synthetic_artifact('candidate', name, candidate)
    commitments = [math_sha, sha(original_artifact), sha(pack_words(reference)),
                   sha(candidate_artifact), sha(pack_words(candidate)), sha(body)]
    metadata = pack_words([MAGIC, VERSION, DIM, ROW_BYTES, OUTPUT_BYTES,
                           RADIUS_SQUARED, SQUARED_GRID_POWER, FLAGS])
    header = metadata + b''.join(bytes.fromhex(item) for item in commitments)
    need(len(header) == HEADER_BYTES, 'fixed header')
    return header + body, original_artifact, candidate_artifact


def rebind_body(raw, name, math_sha):
    """Rebind body and artifact words without repairing invalid row metadata."""
    reference, candidate = body_words(raw)
    bound, original, changed = bound_wire(reference, candidate, name, math_sha)
    header = bytearray(bound[:HEADER_BYTES])
    # The mutation may be an ordinal/reserved word, not a numerical value.
    header[64 + 5 * 32:64 + 6 * 32] = hashlib.sha256(raw[HEADER_BYTES:]).digest()
    return bytes(header) + raw[HEADER_BYTES:], original, changed


def admit_bound_wire(raw, expected_header, whole_sha, math_sha, original_artifact, candidate_artifact):
    need(sha(raw) == whole_sha, 'whole-wire-sha')
    need(len(raw) == INPUT_BYTES and len(expected_header) == HEADER_BYTES, 'bound-shape')
    need(raw[:HEADER_BYTES] == expected_header, 'expected-header-binding')
    metadata = struct.unpack('<8Q', raw[:64])
    need(metadata == (MAGIC, VERSION, DIM, ROW_BYTES, OUTPUT_BYTES, RADIUS_SQUARED, SQUARED_GRID_POWER, FLAGS), 'bound-header-metadata')
    commitments = [raw[64 + i * 32:96 + i * 32].hex() for i in range(6)]
    need(commitments[0] == math_sha, 'math-protocol-binding')
    need(commitments[1] == sha(original_artifact), 'original-artifact-binding')
    need(commitments[3] == sha(candidate_artifact), 'candidate-artifact-binding')
    need(commitments[5] == sha(raw[HEADER_BYTES:]), 'row-body-sha')
    reference, candidate = body_words(raw)
    need(commitments[2] == sha(pack_words(reference)), 'original-reference196-head-sha')
    need(commitments[4] == sha(pack_words(candidate)), 'candidate196-head-sha')
    need(original_artifact[32:] == pack_words(reference) and len(original_artifact) == 32 + DIM * 8, 'synthetic-original-body-binding')
    need(candidate_artifact[32:] == pack_words(candidate) and len(candidate_artifact) == 32 + DIM * 8, 'synthetic-candidate-body-binding')
    return {'binding_verified': True, 'fixed_original_reference_role': True,
            'synthetic_framing_only': True, 'new_model_or_owner_admission': False}


def expected_output(header, exact):
    need(len(header) == HEADER_BYTES, 'expected output header binding')
    total = int(exact['sum_grid_squared_hex'], 16)
    limit = 1 << INTEGER_BOUND_SHIFT
    comparison = 0 if total == limit else 1 if total < limit else 2
    out = bytearray(OUTPUT_BYTES)
    words = [DONE, VERSION, DIM, RADIUS_SQUARED, SQUARED_GRID_POWER,
             int(exact['within_radius4']), SUM_LIMBS, DIM, comparison, MAX_SUM_BITS]
    out[:len(words) * 8] = pack_words(words)
    out[64 * 8:96 * 8] = header
    out[SUM_AT:SUM_AT + SUM_BYTES] = exact['exact_sum_bytes_le']
    return bytes(out)


def sentinel(size):
    return bytes((37 * index + 165) & 255 for index in range(size))
