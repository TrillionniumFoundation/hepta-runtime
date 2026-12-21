"""Byte-only bridge from saved N2 originals to the qualified exact-head ABI.
No F32/F64 arithmetic, score recomputation, or new argmax is performed here.
"""
import hashlib
import json
import struct
from head_layout import *

GROUPS = 48139
KEY_BYTES = 406
SAVED_SCORE_BYTES = 3 * SLOT_BYTES


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False).encode()


def original_lengths(q, keys, allowed, scores, actions):
    need(type(q) is bytes and len(q) == 147 * 4, 'saved Q147 F32 raw bytes')
    need(type(keys) is bytes and len(keys) == GROUPS * KEY_BYTES, 'all saved raw406 keys')
    need(type(allowed) is bytes and len(allowed) == GROUPS, 'saved complete group safe masks')
    need(type(scores) is bytes and len(scores) == GROUPS * SAVED_SCORE_BYTES, 'all saved i1408 triples')
    need(type(actions) is bytes and len(actions) == GROUPS, 'all saved exact actions')


def make_actual_batch(q, keys, allowed, scores, actions, start, count, provenance,
                      semantic_sha256, preparation_protocol_sha256):
    original_lengths(q, keys, allowed, scores, actions)
    need(type(start) is int and type(count) is int and 0 <= start < GROUPS
         and 1 <= count <= MAX_ROWS and start + count <= GROUPS,
         'bounded exact original group slice')
    need(start % MAX_ROWS == 0 and count == min(MAX_ROWS, GROUPS - start),
         'unique fixed 256-group partition')
    qslots = b''.join(q[4*j:4*j+4] + bytes(4) for j in range(Q_WORDS))
    body = bytearray()
    metadata = []
    total_comparisons = unsafe = 0
    for local in range(count):
        group = start + local
        key = keys[group*KEY_BYTES:(group+1)*KEY_BYTES]
        legal_bytes = key[384:390]
        need(all(x in (0, 1) for x in legal_bytes), 'strict original legal bits')
        legal = sum(value << action for action, value in enumerate(legal_bytes))
        safe, chosen = allowed[group], actions[group]
        need(1 <= legal <= 63 and 0 <= safe <= 63,
             'original nonempty legal and six-bit safe masks unchanged')
        need(chosen < ACTIONS and (legal & (1 << chosen)), 'saved original legal winner')
        is_safe = int(bool(safe & (1 << chosen)))
        comparisons = legal.bit_count() - 1
        total_comparisons += comparisons
        unsafe += 1 - is_safe
        body.extend(struct.pack('<4Q', local, group, legal, safe))
        body.extend(key[:384])
        body.extend(struct.pack('<Q', F64_ONE))
        body.extend(key[390:406])
        body.extend(bytes(8))
        metadata.append((local, group, legal, safe, chosen, is_safe, comparisons, 0))
    binding_context = dict(provenance=provenance, original_group_start=start,
                           group_count=count, group_key_bytes=KEY_BYTES,
                           partition='ascending-original-group-index-256')
    fixed = [MAGIC, VERSION, count, Q_WORDS, H_WORDS, INPUT_ROW_BYTES,
             OUTPUT_ROW_BYTES, SCALE, LIMBS, FLAGS, MAX_ROWS, 0]
    header = struct.pack('<12Q', *fixed) + b''.join([
        hashlib.sha256(qslots).digest(),
        hashlib.sha256(body).digest(),
        hashlib.sha256(canonical(binding_context)).digest(),
        bytes.fromhex(semantic_sha256),
        bytes.fromhex(preparation_protocol_sha256),
    ])
    need(len(header) == HEADER_BYTES and len(body) == count*INPUT_ROW_BYTES, 'complete frame')
    wire = header + qslots + body
    expected = bytearray(output_bytes(count))
    fields = [DONE, VERSION, count, SCALE, LIMBS, OUTPUT_ROW_BYTES,
              int(unsafe == 0), count, Q_WORDS, count*H_WORDS, count*2,
              count*Q_WORDS, count*Q_WORDS*2, total_comparisons, unsafe, count]
    struct.pack_into('<16Q', expected, 0, *fields)
    expected[256:512] = header
    for local, meta in enumerate(metadata):
        at = OUTPUT_HEADER_BYTES + local*OUTPUT_ROW_BYTES
        struct.pack_into('<8Q', expected, at, *meta)
        group = start + local
        saved = scores[group*SAVED_SCORE_BYTES:(group+1)*SAVED_SCORE_BYTES]
        expected[at+SCORE_AT:at+OUTPUT_ROW_BYTES] = saved
    return dict(wire=wire, expected_header=header, expected_output=bytes(expected),
                binding_context=binding_context, rows=count, group_start=start,
                unsafe_groups=unsafe, comparisons=total_comparisons)


def admit_actual_batch(wire, expected_header, original, batch, preparation_sha):
    rebuilt = make_actual_batch(
        original['Q147'], original['GROUP_KEYS'], original['GROUP_ALLOWED'],
        original['SAVED_SCORES'], original['SAVED_ACTIONS'],
        batch['group_start'], batch['rows'], original['provenance'],
        original['semantic_sha256'], preparation_sha)
    need(wire == rebuilt['wire'] and expected_header == rebuilt['expected_header'],
         'whole wire causally bound to original Q/H/terminal/mask/group slice')
    return rebuilt
