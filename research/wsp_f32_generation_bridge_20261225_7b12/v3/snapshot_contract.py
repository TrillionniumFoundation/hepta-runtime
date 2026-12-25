# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact six-factor F32 snapshot/patch adapter; no file I/O or model execution.

Full pins and allowed coordinates are supplied by a trusted owner. These checks
establish byte/layout relations, not model quality, authorization or a budget.
The actual transform is delegated to the unchanged P321 native primitive.
"""
from dataclasses import dataclass
import hashlib
import json
import struct

MAX_FILE_BYTES = 16384
WORDS = 2379
SHAPES = {
    'model.act_head.2.A': (1, 64),
    'model.act_head.2.B': (2, 1),
    'model.scorer.1.A': (2, 768),
    'model.scorer.1.B': (4, 2),
    'model.scorer.3.A': (1, 768),
    'model.scorer.3.B': (1, 1),
}


class SnapshotRejected(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise SnapshotRejected(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def verify_pin(raw, expected):
    need(type(raw) is bytes and type(expected) is dict
         and set(expected) == {'bytes', 'sha256'}
         and type(expected['bytes']) is int and 0 < expected['bytes'] <= MAX_FILE_BYTES
         and type(expected['sha256']) is str and len(expected['sha256']) == 64
         and all(c in '0123456789abcdef' for c in expected['sha256'])
         and expected == pin(raw), 'complete expected immutable file identity required')


def _object(pairs):
    value = {}
    for key, item in pairs:
        need(key not in value, 'duplicate JSON key')
        value[key] = item
    return value


def _bad_constant(value):
    raise SnapshotRejected('nonfinite JSON constant: ' + value)


@dataclass(frozen=True)
class TensorSpan:
    name: str
    shape: tuple
    begin: int
    end: int
    sha256: str


@dataclass(frozen=True)
class Snapshot:
    raw: bytes
    header: bytes
    payload: bytes
    tensors: tuple

    def identity(self):
        return {'schema': 'hepta.pocket-six-f32-snapshot.v1', 'file': pin(self.raw),
                'header': pin(self.header), 'payload': pin(self.payload),
                'word_count': WORDS,
                'tensors': [{'name': t.name, 'shape': list(t.shape), 'dtype': 'F32',
                             'data_offsets': [t.begin, t.end], 'sha256': t.sha256}
                            for t in self.tensors]}


def parse_snapshot(raw, expected):
    verify_pin(raw, expected)
    need(10 <= len(raw) <= MAX_FILE_BYTES, 'bounded complete safetensors file required')
    length, = struct.unpack_from('<Q', raw)
    start = 8 + length
    need(2 <= length <= MAX_FILE_BYTES - 8 and start < len(raw), 'header extent')
    try:
        header = json.loads(raw[8:start].decode('utf-8'), object_pairs_hook=_object,
                            parse_constant=_bad_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SnapshotRejected('header encoding') from error
    need(type(header) is dict and set(header) - {'__metadata__'} == set(SHAPES),
         'exact original six factor names required')
    if '__metadata__' in header:
        meta = header['__metadata__']
        need(type(meta) is dict and all(type(k) is str and type(v) is str for k, v in meta.items()),
             'metadata must map strings to strings')
    spans = []
    payload = raw[start:]
    need(len(payload) == WORDS * 4, 'complete 2379-word payload required')
    for name, shape in SHAPES.items():
        item = header[name]
        need(type(item) is dict and set(item) == {'dtype', 'shape', 'data_offsets'},
             'exact tensor descriptor fields required')
        need(item['dtype'] == 'F32' and type(item['shape']) is list
             and all(type(x) is int for x in item['shape']) and tuple(item['shape']) == shape,
             'original F32 tensor geometry required')
        offsets = item['data_offsets']
        need(type(offsets) is list and len(offsets) == 2 and all(type(x) is int for x in offsets),
             'exact integer offsets required')
        a, b = offsets
        need(0 <= a < b <= len(payload) and a % 4 == 0 and b - a == 4 * shape[0] * shape[1],
             'tensor extent differs')
        spans.append(TensorSpan(name, shape, a, b, hashlib.sha256(payload[a:b]).hexdigest()))
    spans.sort(key=lambda item: item.begin)
    end = 0
    for span in spans:
        need(span.begin == end, 'overlapping or incomplete tensor layout')
        end = span.end
    need(end == len(payload), 'trailing or missing tensor words')
    need(all(word & 0x7f800000 != 0x7f800000 for (word,) in struct.iter_unpack('<I', payload)),
         'all six tensors must have finite F32 words')
    return Snapshot(raw, raw[:start], payload, tuple(spans))


@dataclass(frozen=True)
class PatchPlan:
    parent: Snapshot
    candidate: Snapshot
    records: tuple
    forward: bytes
    inverse: bytes
    allowed_words: tuple

    def identity(self):
        return {'schema': 'hepta.pocket-six-f32-patch-plan.v1',
                'parent': self.parent.identity(), 'candidate': self.candidate.identity(),
                'changed_word_count': len(self.records),
                'forward': pin(self.forward), 'inverse': pin(self.inverse),
                'allowed_support': pin(b''.join(struct.pack('<I', i) for i in self.allowed_words)),
                'quality_or_budget_authority': False}


def pack_patch(records):
    return b'P321' + struct.pack('<II', len(records), WORDS) + b''.join(
        struct.pack('<III', *record) for record in records)


def make_patch_plan(parent_raw, candidate_raw, parent_pin, candidate_pin, allowed_words):
    parent = parse_snapshot(parent_raw, parent_pin)
    candidate = parse_snapshot(candidate_raw, candidate_pin)
    need(parent.header == candidate.header, 'candidate must preserve original complete header bytes')
    need(type(allowed_words) is tuple and len(allowed_words) <= WORDS
         and all(type(i) is int and 0 <= i < WORDS for i in allowed_words)
         and tuple(sorted(set(allowed_words))) == allowed_words,
         'frozen strictly increasing exact coordinate support required')
    allowed = set(allowed_words)
    before = [x[0] for x in struct.iter_unpack('<I', parent.payload)]
    after = [x[0] for x in struct.iter_unpack('<I', candidate.payload)]
    records = tuple((i, old, new) for i, (old, new) in enumerate(zip(before, after)) if old != new)
    need(all(i in allowed for i, _, _ in records), 'candidate changes a protected coordinate')
    inverse = tuple((i, new, old) for i, old, new in records)
    return PatchPlan(parent, candidate, records, pack_patch(records), pack_patch(inverse), allowed_words)


def verify_native_output(plan, patch_bytes, payload_bytes, *, inverse=False):
    need(type(plan) is PatchPlan and type(patch_bytes) is bytes and type(payload_bytes) is bytes
         and type(inverse) is bool, 'closed native output adapter types required')
    expected_patch = plan.inverse if inverse else plan.forward
    wanted = plan.parent if inverse else plan.candidate
    need(patch_bytes == expected_patch, 'read-only patch bytes changed')
    need(payload_bytes == wanted.payload, 'native output is not the exact complete expected payload')
    result = plan.parent.header + payload_bytes
    need(result == wanted.raw, 'native output does not recover the exact complete file')
    return result
