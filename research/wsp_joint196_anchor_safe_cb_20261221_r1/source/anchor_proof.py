"""Independent exact acceptance of one returned numerical LP result.

No optimization, support search, tolerance acceptance, model write or value
evaluation. A failed returned point/support remains unknown.
"""
from fractions import Fraction
import math
import struct
import time

from saved_bytes_io import need, rational
from concat_saved_system import UNIT, all_word_units
import concat_exact_math as exact


def positive_point(raw, system, counts, budget_check):
    need(type(raw) is bytes and len(raw) == 149 * 8, 'unique full returned point')
    point = all_word_units(raw, 149)
    normalized = (all(-UNIT <= x <= UNIT for x in point[:147])
                  and 0 <= point[148] <= point[147] <= UNIT)
    if not normalized or point[147] <= 0 or point[148] <= 0:
        return {'passed': False, 'reason': 'returned_point_not_strict_positive_normalized',
                'eta': rational(Fraction(point[148], UNIT)), 't': rational(Fraction(point[147], UNIT)),
                'exact_comparison_rows_checked': 0}
    minimum = None
    minimum_row = None
    checked = 0
    for index, row in enumerate(system.rows()):
        slack = row.rhs * UNIT - sum(coefficient * point[j] for j, coefficient in row.terms)
        checked += 1
        counts['exact_primal_rows_checked'] += 1
        if minimum is None or slack < minimum:
            minimum, minimum_row = slack, row.row_id
        if slack < 0:
            original = system.exact_halfspace(index)
            independently = original.rhs - sum((a * Fraction(point[j], UNIT) for j, a in original.terms), Fraction(0))
            need(independently == Fraction(slack, UNIT * UNIT), 'first failure original Fraction cross-check')
            return {'passed': False, 'reason': 'original_exact_halfspace_failed',
                    'first_failure_row': row.row_id, 'row_index': index, 'slack': rational(independently),
                    'exact_rows_checked': checked, 'no_tolerance_applied': True}
        if index % 1024 == 0:
            budget_check()
    need(checked == system.total_rows, 'all C_B comparisons and normalization checked')
    normalized_fraction = [Fraction(x, UNIT) for x in point]
    cross = exact.check_homogeneous_point(normalized_fraction, exact.normalization_rows())
    need(cross['passed'] is True, 'independent Fraction normalization check')
    return {'passed': True, 'exact_rows_checked': checked,
            'minimum_slack': rational(Fraction(minimum, UNIT * UNIT)), 'minimum_row': minimum_row,
            'eta': rational(Fraction(point[148], UNIT)), 't': rational(Fraction(point[147], UNIT)),
            'ideal_Q147': [rational(Fraction(x, point[147])) for x in point[:147]],
            'parameter_storage_qualified': False, 'original_floating_policy_qualified': False,
            'parent_radius_checked': False, 'model_artifact_written': False, 'quality_admission': False}


def reconstruct_dual_once(raw, system, protocol, counts, budget_check):
    limits = protocol['dual_reconstruction']
    need(len(raw) == system.total_rows * 8, 'complete C_B numerical dual array')
    support = []
    for index, (value,) in enumerate(struct.iter_unpack('<d', raw)):
        need(math.isfinite(value), 'finite returned marginals')
        if value != 0.:
            support.append(index)
    outcome = {'attempted': False, 'passed': False, 'support_indices': support,
               'support_rule': 'all and only nonzero raw binary64 inequality marginals, in original row order; no threshold',
               'support_size': len(support), 'no_alternative_support_or_solver': True}
    if not 1 <= len(support) <= 149:
        outcome['reason'] = 'fixed_returned_support_empty_or_exceeds_149'
        return outcome
    counts['dual_reconstruction_attempts'] += 1
    outcome['attempted'] = True
    start, cpu = time.monotonic(), time.process_time()
    operations = 0
    largest_bits = 0
    rows = []
    try:
        for index in support:
            row = system.exact_halfspace(index)
            exact.valid_row(row)
            rows.append(row)
        # Equation k is sum_j D_support[j,k] * y_j = 1[k == eta].
        width = len(rows)
        matrix = [[Fraction(0) for _ in range(width + 1)] for _ in range(149)]
        matrix[exact.ETA][-1] = Fraction(1)
        for j, row in enumerate(rows):
            for coordinate, value in row.terms:
                matrix[coordinate][j] = value

        def guard(value=None):
            nonlocal largest_bits
            if value is not None:
                bits = max(abs(value.numerator).bit_length(), value.denominator.bit_length())
                largest_bits = max(largest_bits, bits)
                need(bits <= limits['maximum_integer_bits'], 'dual exact arithmetic bit budget')
            need(operations <= limits['maximum_elimination_updates'], 'dual exact operation budget')
            need(time.monotonic() - start <= limits['wall_seconds'], 'dual reconstruction wall budget')
            budget_check()

        pivot_rows = []
        next_row = 0
        for column in range(width):
            guard()
            pivot = next((i for i in range(next_row, 149) if matrix[i][column] != 0), None)
            need(pivot is not None, 'returned support has no unique exact coefficient solution')
            matrix[next_row], matrix[pivot] = matrix[pivot], matrix[next_row]
            divisor = matrix[next_row][column]
            for k in range(column, width + 1):
                matrix[next_row][k] /= divisor
                guard(matrix[next_row][k])
            for i in range(149):
                if i == next_row or matrix[i][column] == 0:
                    continue
                factor = matrix[i][column]
                for k in range(column, width + 1):
                    matrix[i][k] -= factor * matrix[next_row][k]
                    operations += 1
                    guard(matrix[i][k])
            pivot_rows.append(next_row)
            next_row += 1
        need(all(all(x == 0 for x in row[:-1]) and row[-1] == 0 for row in matrix[next_row:]),
             'returned support exact equations inconsistent')
        weights = tuple((row.row_id, matrix[pivot_rows[j]][-1]) for j, row in enumerate(rows))
        outcome['weighted_rows'] = [{'row_index': index, 'row_id': row.row_id, 'multiplier': rational(weight),
                                     'terms': [[j, rational(value)] for j, value in row.terms], 'rhs': rational(row.rhs)}
                                    for index, row, (_, weight) in zip(support, rows, weights)]
        verified = exact.verify_exact_dual({row.row_id: row for row in rows}, weights)
        counts['exact_dual_coefficient_identities_checked'] = 149
        outcome.update(verified)
        outcome['objective_upper_bound'] = rational(verified['objective_upper_bound'])
        outcome['reason'] = 'exact_original_dual_verified' if verified['passed'] else 'returned_support_not_an_exact_exclusion'
    except BaseException as error:
        outcome.update(passed=False, reason='fixed_support_reconstruction_did_not_prove_exclusion', error=repr(error))
    finally:
        outcome.update(wall_seconds=time.monotonic() - start, CPU_seconds=time.process_time() - cpu,
                       elimination_updates=operations, largest_observed_integer_bits=largest_bits,
                       ideal_baseline_anchor_CB_inner_system_only=True,
                       safe_action_union_infeasible_claimed=False, root_value_impossibility_claimed=False,
                       original_floating_policy_impossibility_claimed=False)
    return outcome
