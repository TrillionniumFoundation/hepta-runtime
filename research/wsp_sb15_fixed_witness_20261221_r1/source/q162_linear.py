"""Expanded physical comparisons on every original state; no analysis on import."""
from array import array
from dataclasses import dataclass
from fractions import Fraction as F
import math
from saved_bytes_io import need, rational
from q147_linear import UNIT, words, comparison
from extension_layout import (WEIGHTS, DIMENSION, GAMMA, STORED_MARGIN, centers,
                              inward_box, extension_column, CHANNEL_ACTIONS)


@dataclass(frozen=True)
class StateRow:
    world: int
    state: int
    group: int
    desired: int
    other: int
    terms: tuple
    constant: int
    strict: bool


def iter_rows(system, witnesses, forced, features, budget):
    for wi in range(177):
        world = system.world(wi)
        phi = features.world(wi, world['item']['states'])
        for si, gi in enumerate(world['groups']):
            group = system.groups[gi]
            desired = forced.get(gi, witnesses[gi])
            others = [a for a in group['legal'] if a != desired and
                      (gi in forced or a not in group['safe'])]
            f = words(phi[si*40:(si+1)*40])
            need(len(f) == 5, 'complete five-observable row')
            for other in others:
                old = comparison(gi, desired, other, world['H'][si*392:(si+1)*392], group['fixed'])
                terms = list(old.terms)
                for action, sign in ((desired, -1), (other, 1)):
                    if action in CHANNEL_ACTIONS:
                        terms.extend((extension_column(action, j), sign*v)
                                     for j, v in enumerate(f) if v)
                yield StateRow(wi, si, gi, desired, other, tuple(sorted(terms)), old.constant, old.strict)
            if si % 256 == 0:
                budget()
        budget()


def compile_matrix(system, witnesses, forced, features, writer, counts, budget):
    need(array('d').itemsize == 8 and array('i').itemsize == 4, 'original CSR ABI')
    data, indices, indptr, rhs = array('d'), array('i'), array('i', [0]), array('d')
    center = words(centers(system))
    def add(terms, right):
        biggest = max([abs(right)] + [abs(x) for _, x in terms])
        bits = biggest.bit_length() if biggest else 1074
        denominator = 1 << bits
        for column, coefficient in terms:
            value = coefficient / denominator
            need(math.isfinite(value), 'finite positively scaled coefficient')
            counts['nonzero_coefficients_numerically_zero'] += int(value == 0.)
            data.append(value); indices.append(column)
        rhs.append(right / denominator); indptr.append(len(data))
        return 1074 - bits
    def records():
        for row in iter_rows(system, witnesses, forced, features, budget):
            counts['fixed_branch_state_comparison_rows'] += 1
            counts['strict_first_index_comparisons'] += int(row.strict)
            if row.terms:
                scale = add(row.terms, -row.constant - (UNIT >> 20))
                counts['variable_rows_compiled'] += 1
            else:
                gap = -row.constant
                passed = gap > 0 if row.strict else gap >= 0
                if not passed:
                    failure = {'world': row.world, 'state': row.state, 'group': row.group,
                        'desired': row.desired, 'other': row.other, 'strict_tie': row.strict,
                        'gap': rational(F(gap, UNIT)), 'numeric_solver_calls': 0}
                    writer.write('MATRIX_CONSTANT_ROW_REJECTED.private.json', failure)
                    raise ValueError('fixed terminal comparison rejected: ' + str(failure))
                counts['constant_rows_exactly_passed'] += 1
                scale = None
            if counts['fixed_branch_state_comparison_rows'] % 1024 == 0:
                budget()
            yield {'world': row.world, 'state': row.state, 'group': row.group,
                'desired': row.desired, 'other': row.other, 'original_strict_tie': row.strict,
                'positive_row_scale_exponent': scale, 'variable_terms': len(row.terms),
                'constant_row_exact_only': not row.terms}
        for j in range(WEIGHTS):
            add(((j, UNIT), (WEIGHTS, -UNIT)), center[j])
            add(((j, -UNIT), (WEIGHTS, -UNIT)), -center[j])
            counts['epigraph_rows_compiled'] += 2
            yield {'epigraph_coordinate': j, 'two_rows': True}
    order = writer.jsonlines('matrix/ROW_ORDER.private.jsonl', records())
    need(counts['fixed_branch_state_comparison_rows'] == 179222
         and counts['variable_rows_compiled'] == 56555
         and counts['constant_rows_exactly_passed'] == 122667
         and counts['epigraph_rows_compiled'] == 324
         and len(rhs) == 56879 and len(data) <= 6108588, 'metadata-derived expanded extent')
    blobs = {}
    for name, values, dtype in [('data', data, '<f8'), ('indices', indices, '<i4'),
                                ('indptr', indptr, '<i4'), ('rhs', rhs, '<f8')]:
        path = 'matrix/' + name + '.raw'
        blobs[name] = {'path': path, 'dtype': dtype, 'elements': len(values),
                      **writer.raw_write(path, values.tobytes())}
    counts['matrix_nonzeros'] = len(data)
    budget()
    return {'schema': 'wsp.sb15.physical-Q162-matrix.v1', 'shape': [56879, DIMENSION],
        'format': 'little-endian CSR', 'blobs': blobs, 'row_order': order,
        'bounds': inward_box(centers(system)) + [[0., .125]],
        'objective_coordinate': WEIGHTS, 'objective_direction': 'minimize',
        'physical_variable_margin': rational(GAMMA), 'new_features': 5,
        'new_parameters': 15, 'original_group_witnesses_and_target_unchanged': True,
        'row_deduplication': False, 'numeric_matrix_is_not_an_exact_feasibility_proof': True}


def exact_check_stored(system, witnesses, forced, features, raw, counts, budget):
    q, center = words(raw), words(centers(system))
    need(len(q) == WEIGHTS and all(abs(a-b) <= UNIT//8 for a, b in zip(q, center)),
         'stored Q147 plus15 common exact box')
    minimum = None
    for row in iter_rows(system, witnesses, forced, features, budget):
        gap = -(row.constant * UNIT + sum(a*q[j] for j, a in row.terms))
        if row.terms:
            passed = gap >= (UNIT*UNIT >> 21)
            minimum = gap if minimum is None else min(minimum, gap)
        else:
            passed = gap > 0 if row.strict else gap >= 0
        counts['stored_point_exact_rows_checked'] += 1
        if not passed:
            return {'passed': False, 'first_failure': {'world': row.world, 'state': row.state,
                'group': row.group, 'desired': row.desired, 'other': row.other,
                'strict_tie': row.strict, 'gap': rational(F(gap, UNIT*UNIT)),
                'required_margin': rational(STORED_MARGIN) if row.terms else None}}
        if counts['stored_point_exact_rows_checked'] % 1024 == 0:
            budget()
    need(counts['stored_point_exact_rows_checked'] == 179222, 'all physical comparisons checked')
    return {'passed': True, 'minimum_variable_gap': rational(F(minimum, UNIT*UNIT)),
        'actual_F64_parameter_words_checked': WEIGHTS,
        'full_native_or_F32_or_unseen_world_qualification': False}
