"""Recompute the actual private candidate's output forward and necessary norm.

No labels, global norm or quality score are evaluated. All returns are partial
necessary-constraint evidence and therefore can never authorize a proposal.
"""
from hashlib import sha256
import io
import json
import math
import struct

import numpy as np

SOURCE = '94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'
PARENT = '52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73'
SNAPSHOT = '5488195934446041204128ac980b75dbe1a17e8a3133065b531cfc71674c9331'
BASE3 = 'd2379f15c1115b3c3b61def259e4f643982805204a08e215868ba7bc002a54da'
AUDIT = 'b4a2972df203a8e0154be43440f951772d34c273bfc54e8296a9d14d5dd26341'
BASE = '9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204'


def digest(body):
    return sha256(body).hexdigest()


def require(value, message):
    if not value:
        raise ValueError(message)


def tensor(body, name, shape):
    size = struct.unpack('<Q', body[:8])[0]
    header = json.loads(body[8:8 + size])
    row = header[name]
    begin, end = row['data_offsets']
    require(row['dtype'] == 'F32' and row['shape'] == shape, 'factor dtype/shape differs')
    require(begin % 4 == end % 4 == 0 and end - begin == math.prod(shape) * 4
            and 8 + size + end <= len(body), 'factor extent differs')
    value = np.frombuffer(body[8 + size + begin:8 + size + end], dtype='<f4').reshape(shape).copy()
    require(bool(np.isfinite(value).all()), 'nonfinite factor')
    return value


def lanes(hidden, row):
    partial = np.cumsum(hidden.reshape(-1, 96, 8) * row.reshape(1, 96, 8), axis=1, dtype=np.float32)[:, -1]
    return ((partial[:, 0] + partial[:, 1]) + (partial[:, 2] + partial[:, 3])) + ((partial[:, 4] + partial[:, 5]) + (partial[:, 6] + partial[:, 7]))


def exact_integers(array):
    for word in np.ascontiguousarray(array, dtype='<f4').view('<u4').ravel():
        word = int(word)
        exponent, mantissa = (word >> 23) & 255, word & ((1 << 23) - 1)
        require(exponent < 255, 'nonfinite effective row')
        value = mantissa if exponent == 0 else ((1 << 23) | mantissa) << (exponent - 1)
        yield -value if word >> 31 else value


def evaluate(snapshot, context):
    source = context['source_bytes']
    inputs = context['inputs']
    require(digest(source) == SOURCE, 'source identity differs')
    require(digest(inputs['parent']) == PARENT and digest(inputs['training_snapshot']) == SNAPSHOT
            and digest(inputs['activation_audit']) == AUDIT, 'reference identity differs')
    provenance = json.loads(inputs['activation_audit'])
    require(provenance['snapshot_sha256'] == SNAPSHOT and provenance['pins']['base'] == BASE
            and provenance['pins']['source'] == SOURCE and provenance['pins']['parent'] == PARENT
            and provenance['head_base_tensors_match_live_base_exact']
            and provenance['saved_parent_factors_match_actual_parent_exact'], 'base/parent provenance differs')
    with np.load(io.BytesIO(inputs['training_snapshot']), allow_pickle=False) as archive:
        base = archive['base_output_weight'].copy()
        bias = archive['base_output_bias'].copy()
        hidden = archive['parent_hidden'].copy()
        first4 = archive['source_hidden_first4'].copy()
        source_logits = archive['source_logits'].copy()
    require(base.dtype == np.float32 and base.shape == (1, 768) and digest(base.astype('<f4').tobytes()) == BASE3, 'actual base3 identity differs')
    require(bias.shape == (1,) and hidden.shape == (4, 7, 768) and first4.shape == (4, 7, 4)
            and source_logits.shape == (4, 7), 'actual activation extent differs')
    require(all(a.dtype == np.float32 and bool(np.isfinite(a).all()) for a in (base, bias, hidden, first4, source_logits)), 'activation dtype/number differs')
    hidden[:, :, :4] = first4
    source_a, source_b = tensor(source, 'model.scorer.3.A', [1, 768]), tensor(source, 'model.scorer.3.B', [1, 1])
    candidate_a, candidate_b = tensor(snapshot, 'model.scorer.3.A', [1, 768]), tensor(snapshot, 'model.scorer.3.B', [1, 1])
    parent_a, parent_b = tensor(inputs['parent'], 'model.scorer.3.A', [1, 768]), tensor(inputs['parent'], 'model.scorer.3.B', [1, 1])
    require(candidate_b.tobytes() == source_b.tobytes(), 'protected B factor changed')
    fixed = (lanes(hidden, base.ravel()) + bias[0]).astype(np.float32)
    forward = lambda a, b: (fixed + lanes(hidden, a.ravel()) * b[0, 0]).reshape(4, 7)
    replay = forward(source_a, source_b)
    parity = float(np.max(np.abs(replay.astype(float) - source_logits.astype(float))))
    require(parity <= 5e-5, 'fixed source forward does not reproduce the pinned snapshot tolerance')
    candidate_logits = forward(candidate_a, candidate_b)
    require(bool(np.isfinite(candidate_logits).all()), 'candidate head forward nonfinite')
    # Scalar rank-one BA: separate F32 multiply then merge-add, as the profile.
    parent_row = np.add(base, np.multiply(parent_b, parent_a, dtype=np.float32), dtype=np.float32)
    candidate_row = np.add(base, np.multiply(candidate_b, candidate_a, dtype=np.float32), dtype=np.float32)
    pairs = list(zip(exact_integers(parent_row), exact_integers(candidate_row), strict=True))
    denominator = sum(p * p for p, c in pairs)
    numerator = sum((c - p) ** 2 for p, c in pairs)
    require(denominator > 0, 'zero configured-parent output norm')
    return {'schema': 'hepta.wsp21.agent-validator-necessary-rejection.v1',
            'candidate_sha256': digest(snapshot), 'source_sha256': SOURCE,
            'input_sha256': {name: digest(body) for name, body in inputs.items()},
            'budget_kind': 'configured_parent_effective_f32', 'norm_scale_power': 298,
            'norms': {'scorer.3': {'parent_squared_scaled': str(denominator), 'delta_squared_scaled': str(numerator)}},
            'diagnostics': {'computed_from_current_private_snapshot': True,
                            'base_model_provenance_sha256': BASE, 'base3_tensor_sha256': BASE3,
                            'parent_effective_row_sha256': digest(parent_row.astype('<f4').tobytes()),
                            'candidate_effective_row_sha256': digest(candidate_row.astype('<f4').tobytes()),
                            'relative_l2_display': math.sqrt(numerator / denominator),
                            'forward': {'scope': 'Final head on four authenticated, already-used source hidden states; no encoder/LayerNorm rerun or labels.',
                                        'implementation': 'CPU NumPy FP32 eight-lane unmerged base + B(Ah)',
                                        'rows': 4, 'classes': 7, 'source_max_abs_parity': parity,
                                        'candidate_logits_sha256': digest(candidate_logits.astype('<f4').tobytes()),
                                        'candidate_logits_finite': True},
                            'global_norm_evaluated': False, 'quality_evaluated': False}}
