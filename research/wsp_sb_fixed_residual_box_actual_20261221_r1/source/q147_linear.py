"""Physical Q147 comparisons and stored-F64 checks. No execution on import."""
from array import array
from dataclasses import dataclass
from fractions import Fraction as F
import copy
import gzip
import json
import math
import struct
from saved_bytes_io import need, canonical, rational

UNIT = 1 << 1074
Q = 147
DIMENSION = 148
GAMMA = F(1, 1 << 20)
STORED_MARGIN = F(1, 1 << 21)
BOX = F(1, 8)
CONTINUATIONS = (1, 2, 3)
TERMINALS = (0, 4, 5)


def word_units(word):
    need(type(word) is bytes and len(word) == 8, 'one binary64 word')
    bits = int.from_bytes(word, 'little')
    exponent, mantissa = (bits >> 52) & 2047, bits & ((1 << 52) - 1)
    need(exponent != 2047, 'finite stored word')
    value = mantissa if exponent == 0 else ((1 << 52) | mantissa) << (exponent - 1)
    return -value if bits >> 63 else value


def words(raw):
    need(type(raw) is bytes and len(raw) % 8 == 0, 'complete binary64 words')
    return tuple(word_units(raw[i:i + 8]) for i in range(0, len(raw), 8))


def model_q_bytes(model):
    net = model['network']
    return b''.join(struct.pack('<d', float(x)) for a in range(3)
                    for x in net['w2'][a] + [net['b2'][a]])


def nonq_canonical(model):
    need(model.get('schema') == 'joint-policy-v1' and model.get('public_dimensions') == 43
         and model.get('head_dimensions') == [85, 48, 4], 'original typed model schema')
    out = copy.deepcopy(model)
    net = out['network']
    need(len(net['w1']) == len(net['b1']) == 48 and all(len(x) == 85 for x in net['w1']), 'fixed upstream')
    need(len(net['w2']) == len(net['b2']) == 4 and all(len(x) == 48 for x in net['w2']), 'head extent')
    net['w2'][:3] = [[0] * 48 for _ in range(3)]
    net['b2'][:3] = [0] * 3
    return canonical(out)


def inward_box(center_raw):
    center = [F(x) for x in struct.unpack('<147d', center_raw)]
    limits = []
    for c in center:
        lower, upper = c - BOX, c + BOX
        lo, hi = float(lower), float(upper)
        if F(lo) < lower:
            lo = math.nextafter(lo, math.inf)
        if F(hi) > upper:
            hi = math.nextafter(hi, -math.inf)
        need(lower <= F(lo) <= c <= F(hi) <= upper, 'finite inward coordinate box')
        limits.append([lo, hi])
    return limits


@dataclass(frozen=True)
class Row:
    group: int
    desired: int
    other: int
    terms: tuple
    constant: int
    strict: bool


def comparison(group, desired, other, hidden_raw, fixed_raw):
    hidden = words(hidden_raw)
    need(len(hidden) == 49 and hidden[-1] == UNIT and desired != other, 'comparison coordinates')
    fixed = words(fixed_raw)
    need(len(fixed) == 5, 'logit/belief/q0/q4/q5 words')
    scores = {0: fixed[2], 4: fixed[3], 5: fixed[4]}
    terms = []
    if desired in CONTINUATIONS:
        terms.extend((49 * (desired - 1) + j, -v) for j, v in enumerate(hidden) if v)
    if other in CONTINUATIONS:
        terms.extend((49 * (other - 1) + j, v) for j, v in enumerate(hidden) if v)
    constant = scores.get(other, 0) - scores.get(desired, 0)
    return Row(group, desired, other, tuple(sorted(terms)), constant, other < desired)


def iter_rows(system, witnesses, forced):
    for gi, group in enumerate(system.groups):
        desired = forced.get(gi, witnesses[gi])
        others = [a for a in group['legal'] if a != desired and
                  (gi in forced or a not in group['safe'])]
        hraw = system.group_hidden(gi)
        for other in others:
            yield comparison(gi, desired, other, hraw, group['fixed'])


def compile_matrix(system, witnesses, forced, writer, counts, budget):
    need(array('d').itemsize == 8 and array('i').itemsize == 4, 'frozen CSR buffer ABI')
    data, indices, indptr, rhs = array('d'), array('i'), array('i', [0]), array('d')
    gamma_units = UNIT >> 20
    center_raw = model_q_bytes(system.models['r3'])
    center = words(center_raw)

    def add(terms, right):
        biggest = max([abs(right)] + [abs(value) for _, value in terms])
        bits = biggest.bit_length() if biggest else 1074
        denominator = 1 << bits
        for column, coefficient in terms:
            value = coefficient / denominator
            need(math.isfinite(value), 'finite scaled coefficient')
            counts['nonzero_coefficients_numerically_zero'] += int(value == 0.)
            data.append(value)
            indices.append(column)
        rhs.append(right / denominator)
        indptr.append(len(data))
        return 1074 - bits

    def records():
        for row in iter_rows(system, witnesses, forced):
            counts['fixed_branch_comparison_rows'] += 1
            counts['strict_first_index_comparisons'] += int(row.strict)
            if not row.terms:
                gap = -row.constant
                passed = gap > 0 if row.strict else gap >= 0
                if not passed:
                    failure = {'group': row.group, 'desired': row.desired, 'other': row.other,
                               'strict_tie': row.strict, 'gap': rational(F(gap, UNIT)),
                               'constant_only': True, 'numeric_solver_calls': 0}
                    writer.write('MATRIX_CONSTANT_ROW_REJECTED.private.json', failure)
                    raise ValueError('unrepairable terminal-only comparison: ' + str(failure))
                counts['constant_rows_exactly_passed'] += 1
                scale = None
            else:
                scale = add(row.terms, -row.constant - gamma_units)
                counts['variable_rows_compiled'] += 1
            if counts['fixed_branch_comparison_rows'] % 1024 == 0:
                budget()
            yield {'group': row.group, 'desired': row.desired, 'other': row.other,
                   'original_strict_tie': row.strict, 'positive_row_scale_exponent': scale,
                   'variable_terms': len(row.terms), 'constant_row_exact_only': not row.terms}
        for j in range(Q):
            add(((j, UNIT), (Q, -UNIT)), center[j])
            add(((j, -UNIT), (Q, -UNIT)), -center[j])
            counts['epigraph_rows_compiled'] += 2
            yield {'epigraph_coordinate': j, 'two_rows': True}

    order = writer.jsonlines('matrix/ROW_ORDER.private.jsonl', records())
    need(counts['fixed_branch_comparison_rows'] <= 179197 and len(rhs) <= 179491
         and counts['epigraph_rows_compiled'] == 294 and len(data) <= 17561894,
         'fixed row/nonzero upper bound')
    blobs = {}
    for name, values, dtype in [('data', data, '<f8'), ('indices', indices, '<i4'),
                                ('indptr', indptr, '<i4'), ('rhs', rhs, '<f8')]:
        path = 'matrix/' + name + '.raw'
        blobs[name] = {'path': path, 'dtype': dtype, 'elements': len(values),
                       **writer.raw_write(path, values.tobytes())}
    counts['matrix_nonzeros'] = len(data)
    budget()
    return {'schema': 'wsp.sb-fixed-witness.physical-Q147-matrix.v1', 'shape': [len(rhs), DIMENSION],
            'format': 'little-endian CSR', 'blobs': blobs, 'row_order': order,
            'bounds': inward_box(center_raw) + [[0., .125]],
            'objective_coordinate': 147, 'objective_direction': 'minimize',
            'physical_variable_margin': rational(GAMMA),
            'numeric_matrix_is_not_an_exact_feasibility_proof': True}


def exact_check_stored(system, witnesses, forced, candidate_q_raw, counts, budget):
    q = words(candidate_q_raw)
    center = words(model_q_bytes(system.models['r3']))
    need(len(q) == 147 and all(abs(a - b) <= UNIT // 8 for a, b in zip(q, center)),
         'stored Q147 exact R3 coordinate box')
    minimum = None
    for row in iter_rows(system, witnesses, forced):
        # Products are integers on the binary64-product grid 2**-2148.
        gap = -(row.constant * UNIT + sum(a * q[j] for j, a in row.terms))
        if row.terms:
            passed = gap >= (UNIT * UNIT >> 21)
            minimum = gap if minimum is None else min(minimum, gap)
        else:
            passed = gap > 0 if row.strict else gap >= 0
        counts['stored_point_exact_rows_checked'] += 1
        if not passed:
            return {'passed': False, 'first_failure': {'group': row.group, 'desired': row.desired,
                    'other': row.other, 'strict_tie': row.strict, 'gap': rational(F(gap, UNIT * UNIT)),
                    'required_margin': rational(STORED_MARGIN) if row.terms else None}}
        if counts['stored_point_exact_rows_checked'] % 1024 == 0:
            budget()
    return {'passed': True, 'minimum_variable_gap': None if minimum is None else rational(F(minimum, UNIT * UNIT)),
            'actual_F64_parameter_words_checked': 147, 'native_or_F32_qualification': False}


def freeze_candidate(system, q_raw, writer):
    need(len(q_raw) == 1176, 'complete unique Q147 stored point')
    values = struct.unpack('<147d', q_raw)
    need(all(math.isfinite(v) for v in values), 'finite unique candidate Q')
    candidate = copy.deepcopy(system.models['r3'])
    for a in range(3):
        candidate['network']['w2'][a] = list(values[49 * a:49 * a + 48])
        candidate['network']['b2'][a] = values[49 * a + 48]
    need(nonq_canonical(candidate) == system.nonq and model_q_bytes(candidate) == q_raw,
         'only Q147 changes; Belief49/full non-Q identity')
    raw = gzip.compress(canonical(candidate), compresslevel=6, mtime=0)
    pin = writer.raw_write('CANDIDATE_MODEL.private.json.gz', raw)
    reloaded = json.loads(gzip.decompress(raw))
    need(model_q_bytes(reloaded) == q_raw and nonq_canonical(reloaded) == system.nonq,
         'gzip JSON reload preserves all parameter/non-Q words')
    return reloaded, pin

