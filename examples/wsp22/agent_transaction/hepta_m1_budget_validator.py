"""Actual serialized A3 budget measurement against the pinned configured parent.

No quality dataset is consumed. Untouched effective matrices come from the pinned
Torch capture; the edited rank-one output merge is recomputed in ordinary F32.
The source merge must first match that capture bit-for-bit. This supports only
the original six-tensor adapter and changes inside model.scorer.3.A.
"""

from hashlib import sha256
import io
import json
import struct

import numpy as np

SOURCE = '94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'
PINS = {
    'source': SOURCE,
    'parent': '52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73',
    'base': '9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204',
    'model_source': '64bfa801f4d98c795f64d76fedea70c377b5b9225a26d73c426893e5338be29d',
    'resident_source': '5d4c0dc65fd5b765f4f01e949220854a352ef5cb2e984e5551d2470ec4f34cdb',
}
SHAPES = {'base_output': (1, 768), 'base_output_bias': (1,),
          'parent_scorer_1': (768, 768), 'source_scorer_1': (768, 768),
          'parent_scorer_3': (1, 768), 'source_scorer_3': (1, 768),
          'parent_act_head_2': (2, 256), 'source_act_head_2': (2, 256)}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(body):
    return sha256(body).hexdigest()


def tensor(body, name):
    size = struct.unpack('<Q', body[:8])[0]
    row = json.loads(body[8:8 + size])[name]
    require(row['dtype'] == 'F32', 'fixed source tensor dtype')
    begin, end = row['data_offsets']
    return np.frombuffer(body[8 + size + begin:8 + size + end], dtype='<f4').reshape(row['shape'])


def words(array):
    for raw in np.ascontiguousarray(array, dtype='<f4').view('<u4').ravel():
        raw = int(raw)
        exponent, fraction = (raw >> 23) & 255, raw & ((1 << 23) - 1)
        require(exponent < 255, 'nonfinite effective weight')
        integer = fraction if exponent == 0 else ((1 << 23) | fraction) << (exponent - 1)
        yield -integer if raw >> 31 else integer


def norms(parent, candidate):
    require(parent.shape == candidate.shape, 'effective weight shape differs')
    denominator = numerator = 0
    for before, after in zip(words(parent), words(candidate), strict=True):
        denominator += before * before
        numerator += (after - before) ** 2
    return {'parent_squared_scaled': str(denominator), 'delta_squared_scaled': str(numerator)}


def measure_budget(snapshot, context):
    source = context['source_bytes']
    require(digest(source) == SOURCE and len(source) == len(snapshot) == 9988, 'fixed source identity/extent')
    metadata = json.loads(context['inputs']['profile_capture'])
    profile_bytes = context['inputs']['profile_snapshot']
    require(metadata['schema'] == 'hepta.wsp.actual-parent-profile-capture.v1'
            and metadata['pins'] == PINS and metadata['actual_pinned_norm_report'] is True,
            'actual configured-parent capture identity')
    require(digest(profile_bytes) == metadata['snapshot_sha256']
            and len(profile_bytes) == metadata['snapshot_bytes'], 'capture snapshot binding')
    require(context['budget']['norm_scale_power'] == 298
            and set(context['budget']['layers']) == {'scorer.1', 'scorer.3', 'act_head.2'}
            and context['budget']['layer_denominator'] == 200
            and context['budget']['global_denominator'] == 400,
            'actual configured-parent norm semantics')
    header_size = struct.unpack('<Q', source[:8])[0]
    header = json.loads(source[8:8 + header_size])
    begin, end = header['model.scorer.3.A']['data_offsets']
    begin, end = begin + 8 + header_size, end + 8 + header_size
    require(source[:begin] == snapshot[:begin] and source[end:] == snapshot[end:], 'edited a protected tensor/header')
    with np.load(io.BytesIO(profile_bytes), allow_pickle=False) as archive:
        require(set(archive.files) == set(SHAPES) == set(metadata['arrays']), 'capture array set')
        arrays = {}
        for name, shape in SHAPES.items():
            value = archive[name]
            require(value.dtype == np.dtype('<f4') and value.shape == shape
                    and np.isfinite(value).all(), 'capture F32 shape/finiteness')
            require(metadata['arrays'][name]['shape'] == list(shape)
                    and digest(value.tobytes()) == metadata['arrays'][name]['sha256'], 'capture array commitment')
            arrays[name] = value
    base = arrays['base_output']
    source_a = tensor(source, 'model.scorer.3.A')
    a = tensor(snapshot, 'model.scorer.3.A')
    b = tensor(source, 'model.scorer.3.B')
    require(source_a.shape == a.shape == (1, 768) and b.shape == (1, 1), 'fixed rank-one output map')
    def merged(value):
        product = np.multiply(b[0, 0], value, dtype=np.float32)
        return np.add(base, product, dtype=np.float32)
    require(np.array_equal(merged(source_a).view('<u4'), arrays['source_scorer_3'].view('<u4')),
            'F32 merge does not match actual Torch source capture')
    current = {'scorer.1': arrays['source_scorer_1'], 'scorer.3': merged(a),
               'act_head.2': arrays['source_act_head_2']}
    result = {name: norms(arrays['parent_' + name.replace('.', '_')], value)
              for name, value in current.items()}
    return {'schema': 'hepta.wsp22.budget-measurement.v1', 'source_sha256': SOURCE,
            'candidate_sha256': digest(snapshot), 'input_sha256': dict(context['input_sha256']),
            'budget_kind': context['budget']['kind'], 'norm_scale_power': 298, 'norms': result,
            'diagnostics': {'actual_configured_parent': True, 'all_three_effective_layers_measured': True,
                            'source_merge_matches_torch_capture_bitwise': True,
                            'edited_merge': 'separate ordinary F32 multiplication then F32 addition',
                            'untouched_layers': 'pinned actual Torch full-effective source matrices',
                            'quality_data_consumed': False, 'model_forward_executed': False}}


def measure_quality(snapshot, context):
    raise RuntimeError('This budget adapter has no approved end-to-end quality dataset or evaluator')
