"""Materialize only the already approved fixed synthetic specifications."""
import struct
from r4_layout import DIM, HEADER_BYTES, OUTPUT_BYTES
from r4_wire import bound_wire, rebind_body, need


def repeated(words, count):
    values = [int(word, 16) for word in words]
    need(bool(values), 'nonempty fixed pattern')
    return [values[index % len(values)] for index in range(count)]


def valid_vectors(case):
    c = case['construction']
    need(c['dimension'] == DIM, 'fixed dimension')
    reference = [int(c['initial_fill'], 16)] * DIM
    candidate = list(reference)
    if 'reference_repeat' in c:
        reference = repeated(c['reference_repeat'], DIM)
    for region in c.get('reference_regions', []):
        lo, hi = region['range']
        need(0 <= lo <= hi <= DIM, 'confined fixed region')
        reference[lo:hi] = repeated(region['repeat'], hi - lo)
    for index, word in c.get('reference_patch', []):
        reference[index] = int(word, 16)
    if c.get('candidate_copy_reference'):
        candidate = list(reference)
    if 'candidate_repeat' in c:
        candidate = repeated(c['candidate_repeat'], DIM)
    for index, word in c.get('candidate_patch', []):
        candidate[index] = int(word, 16)
    return reference, candidate


def rejected_wire(case, math_sha):
    raw, original, changed = bound_wire([0] * DIM, [0] * DIM, case['name'], math_sha)
    header = raw[:HEADER_BYTES]
    output_bytes = OUTPUT_BYTES
    mutation = case['mutation']
    raw = bytearray(raw)
    if 'header_word' in mutation:
        struct.pack_into('<Q', raw, mutation['header_word'] * 8, mutation['replacement_u64'])
        if mutation.get('rebind_header'):
            header = bytes(raw[:HEADER_BYTES])
    if 'row' in mutation:
        at = HEADER_BYTES + mutation['row'] * 32 + mutation['word_in_row'] * 8
        word = mutation.get('replacement_u64')
        if word is None:
            word = int(mutation['replacement_hex'], 16)
        struct.pack_into('<Q', raw, at, word)
        if mutation.get('rebind_body'):
            raw, original, changed = rebind_body(bytes(raw), case['name'], math_sha)
            raw = bytearray(raw); header = bytes(raw[:HEADER_BYTES])
    if 'digest_slot' in mutation:
        raw[64 + mutation['digest_slot'] * 32] ^= mutation['xor_first_byte']
    if 'wire_bytes' in mutation:
        size = mutation['wire_bytes']
        raw = raw[:size] + bytes(max(0, size - len(raw)))
    if 'expected_bytes' in mutation:
        header = header[:mutation['expected_bytes']]
    if 'output_bytes' in mutation:
        output_bytes = mutation['output_bytes']
    return bytes(raw), bytes(header), output_bytes, original, changed
