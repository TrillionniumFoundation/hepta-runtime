"""Stream the pinned saved-H action system; no forward, DP or optimization.

Every coefficient is an integer on the exact 2**-1074 binary64 grid. Only one
state's 49 integers and one sparse row are live during compilation. The full
matrix stores binary64/32-bit index buffers, never millions of Fractions.
"""
from array import array
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
import copy
import gzip
import json
import math
import struct

from saved_bytes_io import need, pinned, canonical, sha, npz, finite_words, actions_from_bytes
import concat_exact_math as exact

UNIT = 1 << 1074
CONTINUATIONS = (1, 2, 3)
TERMINALS = (0, 4, 5)


def word_units(word):
    need(type(word) is bytes and len(word) == 8, 'one binary64 word')
    bits = int.from_bytes(word, 'little')
    exponent = (bits >> 52) & 2047
    mantissa = bits & ((1 << 52) - 1)
    need(exponent != 2047, 'finite original word')
    value = mantissa if exponent == 0 else ((1 << 52) | mantissa) << (exponent - 1)
    return -value if bits >> 63 else value


def all_word_units(raw, size):
    need(len(raw) == size * 8, 'complete exact word extent')
    return tuple(word_units(raw[i:i + 8]) for i in range(0, len(raw), 8))


def non_q_canonical(model):
    need(model.get('schema') == 'joint-policy-v1' and model.get('public_dimensions') == 43
         and model.get('head_dimensions') == [85, 48, 4], 'original typed model')
    out = copy.deepcopy(model)
    net = out['network']
    need(len(net['w1']) == len(net['b1']) == 48 and all(len(row) == 85 for row in net['w1']), 'fixed upstream')
    need(len(net['w2']) == len(net['b2']) == 4 and all(len(row) == 48 for row in net['w2']), 'original head')
    net['w2'][:3] = [[0] * 48 for _ in range(3)]
    net['b2'][:3] = [0] * 3
    return canonical(out)


@dataclass(frozen=True)
class DyadicRow:
    row_id: str
    terms: tuple
    rhs: int
    descriptor: tuple


def comparison_row(world, state, desired, other, hidden, scores):
    need(desired != other and len(hidden) == 49 and hidden[48] == UNIT, 'exact comparison shape')
    terms = []
    if desired in CONTINUATIONS:
        terms.extend((49 * (desired - 1) + j, -x) for j, x in enumerate(hidden) if x)
    if other in CONTINUATIONS:
        terms.extend((49 * (other - 1) + j, x) for j, x in enumerate(hidden) if x)
    constant = (scores[other] if other in TERMINALS else 0) - (scores[desired] if desired in TERMINALS else 0)
    if constant:
        terms.append((exact.T, constant))
    if other < desired:
        terms.append((exact.ETA, UNIT))
    return DyadicRow(f'comparison.w{world:03d}.s{state}.a{desired}.j{other}',
                     tuple(sorted(terms)), 0, (world, state, desired, other))


def normalization():
    rows = []
    for index, row in enumerate(exact.normalization_rows()):
        values = [(j, coefficient * UNIT) for j, coefficient in row.terms]
        rhs = row.rhs * UNIT
        need(all(value.denominator == 1 for _, value in values) and rhs.denominator == 1, 'dyadic normalization')
        rows.append(DyadicRow(row.row_id, tuple((j, value.numerator) for j, value in values), rhs.numerator,
                              (-1, index, -1, -1)))
    need(len(rows) == 299, 'all explicit normalization rows')
    return rows


class SavedSystem:
    def __init__(self, event_root, protocol, counts):
        self.protocol = protocol
        self.counts = counts
        self.input_root = Path(protocol['input_root'])
        self.catalog = json.loads(pinned(event_root, protocol['catalog']))
        self.manifest = json.loads(pinned(event_root, protocol['input_manifest']))
        self.pins = self.manifest['files']
        need(len(self.pins) == 548, 'original B input closure')
        for item in self.pins.values():
            pinned(self.input_root, item)
            counts['input_pin_checks_before'] += 1
        previous = json.loads(pinned(event_root, protocol['prior_B_result']))
        need(previous['status'] == 'COMPLETE' and previous['baseline_Bellman_equalities_all_exact'] is True
             and previous['alias_saved_numerical_identity_qualified'] is True
             and previous['counts']['states_assigned_to_alias'] == 76522
             and previous['counts']['legal_advantage_checks'] == 573302,
             'retained completed B input and value qualification')
        need(previous['protocol_sha256'] == protocol['prior_B_protocol_sha256'], 'prior B protocol binding')
        nonq = {}
        for name in ('r3', 'candidate_939b', 'f32_576'):
            raw = pinned(self.input_root, self.pins['model/' + name])
            model = json.loads(gzip.decompress(raw))
            nonq[name] = non_q_canonical(model)
            need(sha(raw) == previous['baseline_model_sha256'][name], 'same completed B baseline model')
        need(nonq['r3'] == nonq['candidate_939b'] == nonq['f32_576'], 'all non-Q artifact values fixed')
        self.nonq_sha256 = sha(nonq['r3'])
        need(self.nonq_sha256 == previous['fixed_non_Q_canonical_sha256'], 'original non-Q identity')
        self.hidden = {}
        for name, spec in self.catalog['hidden_sources'].items():
            wanted = {spec['H_member']: ((spec['rows'], 49), '<f8'), 'masks': ((spec['rows'], 6), '|b1')}
            if spec['world_offsets_count']:
                wanted['world_offsets'] = ((spec['world_offsets_count'],), '<i8')
            saved = npz(pinned(self.input_root, self.pins[spec['role']]), wanted, spec['members'])
            raw = saved[spec['H_member']]
            finite_words(raw, spec['rows'] * 49)
            need(all(raw[i * 392 + 384:(i + 1) * 392] == struct.pack('<d', 1.) for i in range(spec['rows'])), 'H49 exact unit column')
            offsets = None if not spec['world_offsets_count'] else struct.unpack('<' + str(spec['world_offsets_count']) + 'q', saved['world_offsets'])
            self.hidden[name] = {'H': raw, 'masks': saved['masks'], 'offsets': offsets}
        state_map = json.loads(gzip.decompress(pinned(self.input_root, self.pins['mapping/old33_states'])))
        need(len(state_map) == 13452, 'original state map extent')
        self.worlds = []
        need(len(self.catalog['worlds']) == 177, 'fixed 177 worlds')
        for wi, item in enumerate(self.catalog['worlds']):
            need(item['world'] == wi and item['baseline'] == ('candidate_939b' if wi < 49 else 'f32_576'), 'fixed B assignment')
            n = item['states']
            world = json.loads(gzip.decompress(pinned(self.input_root, self.pins[item['world_role']])))
            masks = world['masks']
            need(len(world['states']) == len(masks) == n and world['root'] == item['root'], 'original world cardinality')
            need(all(len(row) == 6 and all(type(x) is bool for x in row) for row in masks), 'literal original legal masks')
            mask_bytes = bytes(x for row in masks for x in row)
            saved = npz(pinned(self.input_root, self.pins[item['forward_role']]), {
                'q': ((n, 6), '<f8'), 'belief': ((n,), '<f8'), 'logit': ((n,), '<f8'),
                'actions': ((n,), '<i8'), 'legal_masks': ((n, 6), '|b1')},
                ['q.npy', 'belief.npy', 'logit.npy', 'mass.npy', 'bank.npy', 'actions.npy', 'legal_masks.npy'])
            need(saved['legal_masks'] == mask_bytes, 'saved baseline/task masks equal')
            for name, width in (('q', 6), ('belief', 1), ('logit', 1)):
                finite_words(saved[name], n * width)
            actions = actions_from_bytes(saved['actions'], masks)
            h = self.hidden[item['hidden_source']]
            lo, hi = item['hidden_start'], item['hidden_start'] + n
            need(h['masks'][lo * 6:hi * 6] == mask_bytes, 'H49 mask identity')
            if item['hidden_source'] == 'old33':
                need(all(x['world'] == wi and x['state'] == si for si, x in enumerate(state_map[lo:hi])), 'old33 H49 mapping')
            else:
                oi = item['hidden_world_index']
                need(h['offsets'][oi:oi + 2] == (lo, hi), 'world offsets')
            for si, a in enumerate(actions):
                scores = struct.unpack_from('<6d', saved['q'], si * 48)
                for j, legal in enumerate(masks[si]):
                    if legal and j != a:
                        need(scores[a] > scores[j] if j < a else scores[a] >= scores[j], 'saved first-index action consistency')
                        counts['saved_score_pair_consistency_checks'] += 1
            self.worlds.append({'item': item, 'masks': masks, 'q': saved['q'], 'actions': actions})
            counts['worlds_loaded'] += 1
            counts['states_loaded'] += n
        need(counts['states_loaded'] == 76522 and counts['saved_score_pair_consistency_checks'] == 210129,
             'complete saved action system cardinality')
        self.normalization = normalization()
        self.descriptors = array('i')

    def state_words(self, wi, si):
        world = self.worlds[wi]
        item = world['item']
        need(0 <= si < item['states'], 'original state index')
        offset = (item['hidden_start'] + si) * 392
        hidden = all_word_units(self.hidden[item['hidden_source']]['H'][offset:offset + 392], 49)
        scores = all_word_units(world['q'][si * 48:(si + 1) * 48], 6)
        return hidden, scores

    def rows(self):
        for wi, world in enumerate(self.worlds):
            for si, a in enumerate(world['actions']):
                hidden, scores = self.state_words(wi, si)
                for j, legal in enumerate(world['masks'][si]):
                    if legal and j != a:
                        yield comparison_row(wi, si, a, j, hidden, scores)
        yield from self.normalization

    def row_at(self, index):
        need(0 <= index < len(self.descriptors) // 4, 'compiled original row index')
        wi, si, a, j = self.descriptors[4 * index:4 * index + 4]
        if wi == -1:
            return self.normalization[si]
        world = self.worlds[wi]
        need(world['actions'][si] == a and world['masks'][si][j], 'descriptor binding')
        hidden, scores = self.state_words(wi, si)
        return comparison_row(wi, si, a, j, hidden, scores)

    def exact_halfspace(self, index):
        row = self.row_at(index)
        wi, si, a, j = row.descriptor
        if wi == -1:
            original = exact.normalization_rows()[si]
        else:
            hidden, scores = self.state_words(wi, si)
            original, _ = exact.comparison(row.row_id, a, j, self.worlds[wi]['masks'][si],
                                          [Fraction(x, UNIT) for x in hidden], [Fraction(x, UNIT) for x in scores])
        need(original.terms == tuple((k, Fraction(x, UNIT)) for k, x in row.terms)
             and original.rhs == Fraction(row.rhs, UNIT), 'independent original Fraction row identity')
        return original

    def check_inputs_after(self):
        for pin in self.pins.values():
            pinned(self.input_root, pin)
            self.counts['input_pin_checks_after'] += 1


def compile_matrix(system, writer, counts, budget_check):
    need(array('i').itemsize == 4 and array('d').itemsize == 8 and array('h').itemsize == 2, 'fixed binary array ABI')
    data, indices, indptr, rhs, scales = array('d'), array('i'), array('i', [0]), array('d'), array('h')
    def stream():
        for index, row in enumerate(system.rows()):
            biggest = max([abs(row.rhs)] + [abs(x) for _, x in row.terms])
            bits = biggest.bit_length() if biggest else 1074
            denominator = 1 << bits
            exponent = 1074 - bits
            need(-32768 <= exponent <= 32767, 'bounded positive dyadic row scale')
            for column, coefficient in row.terms:
                value = coefficient / denominator
                need(math.isfinite(value), 'finite scaled numeric coefficient')
                if value == 0.:
                    counts['nonzero_exact_coefficients_rounded_to_zero'] += 1
                data.append(value)
                indices.append(column)
            indptr.append(len(data))
            rhs.append(row.rhs / denominator)
            scales.append(exponent)
            system.descriptors.extend(row.descriptor)
            counts['comparison_rows_compiled' if row.descriptor[0] >= 0 else 'normalization_rows_compiled'] += 1
            if row.descriptor[0] >= 0 and row.descriptor[3] < row.descriptor[2]:
                counts['strict_comparison_rows'] += 1
            if index % 1024 == 0:
                budget_check()
            yield {'index': index, 'row_id': row.row_id, 'descriptor': list(row.descriptor),
                   'positive_row_scale_power_of_two': exponent, 'exact_grid_denominator_power_of_two': 1074,
                   'nonzeros_before_numeric_rounding': len(row.terms)}
    order = writer.jsonlines('matrix/ROW_ORDER.private.jsonl', stream())
    need(counts['comparison_rows_compiled'] == 210129 and counts['normalization_rows_compiled'] == 299
         and len(rhs) == 210428 and len(data) <= 20803071, 'complete frozen row/nonzero upper bounds')
    blobs = {}
    for name, buffer, dtype in [('data', data, '<f8'), ('indices', indices, '<i4'), ('indptr', indptr, '<i4'),
                                ('rhs', rhs, '<f8'), ('scales', scales, '<i2'), ('descriptors', system.descriptors, '<i4')]:
        path = 'matrix/' + name + '.raw'
        blobs[name] = {'path': path, 'dtype': dtype, 'elements': len(buffer), **writer.raw_write(path, buffer.tobytes())}
    budget_check()
    counts['numeric_matrix_nonzeros'] = len(data)
    return {'shape': [210428, 149], 'format': 'little-endian CSR raw buffers', 'blobs': blobs, 'row_order': order,
            'rounding_is_not_exact_feasibility': True, 'all_299_normalization_rows_explicit': True,
            'solver_variable_bounds': 'all variables unbounded; normalization is in the rows'}
