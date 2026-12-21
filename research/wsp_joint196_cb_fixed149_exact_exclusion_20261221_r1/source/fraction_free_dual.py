"""Fixed-column fraction-free linear algebra, without data or optimizer imports.

The only accepted claim comes from the independently retained Fraction
inequality checker. Singular matrices, failed exact division or a budget
limit remain unknown; this module never searches another support.
"""
from fractions import Fraction
from math import gcd


def need(ok, message):
    if not ok:
        raise ValueError(message)


def primitive_columns(rows, dimension, limits, stats):
    """M[:,j] = scale[j] * D[j,:], with a strictly positive rational scale."""
    need(1 <= len(rows) <= dimension <= 149, 'fixed small exact system')
    matrix = [[0 for _ in rows] for _ in range(dimension)]
    scales = []
    maximum = 0
    for column, row in enumerate(rows):
        denominator = 1
        seen = set()
        for coordinate, value in row.terms:
            need(type(coordinate) is int and 0 <= coordinate < dimension
                 and coordinate not in seen and type(value) is Fraction and value,
                 'canonical original exact coefficient')
            seen.add(coordinate)
            d = value.denominator
            need(d > 0 and d & (d - 1) == 0 and d.bit_length() <= 1075,
                 'original dyadic binary64 coefficient denominator')
            denominator = max(denominator, d)
        integers = [(k, a.numerator * (denominator // a.denominator))
                    for k, a in row.terms]
        content = 0
        for _, value in integers:
            content = gcd(content, abs(value))
        need(content > 0, 'zero fixed support column is not invertible')
        scale = Fraction(denominator, content)
        need(scale > 0, 'strictly positive row rescaling')
        for coordinate, value in integers:
            quotient, remainder = divmod(value, content)
            need(remainder == 0, 'primitive integer content division')
            matrix[coordinate][column] = quotient
            maximum = max(maximum, abs(quotient).bit_length())
            stats['primitive_coefficients'] += 1
        scales.append(scale)
    need(maximum <= limits['maximum_initial_integer_bits'], 'initial integer size gate')
    stats['initial_maximum_integer_bits'] = maximum
    # sqrt(149) < 16. Every k-minor is bounded by 2**(k*(B+4)).
    stats['hadamard_stored_minor_bits'] = dimension * (maximum + 4) + 4
    stats['hadamard_transient_bits'] = 2 * stats['hadamard_stored_minor_bits'] + 2
    need(stats['hadamard_transient_bits'] <= limits['maximum_integer_bits'],
         'fixed whole-elimination bit envelope')
    return matrix, tuple(scales)


def bareiss_unique(matrix, target, limits, stats, budget):
    """One square system, first nonzero remaining equation pivot, no column search."""
    n = len(matrix)
    need(1 <= n <= 149 and len(target) == n
         and all(len(row) == n for row in matrix), 'one square fixed-support system')
    need(all(type(x) is int for row in matrix for x in row)
         and all(type(x) is int for x in target), 'integer augmented equations')
    a = [list(row) + [target[i]] for i, row in enumerate(matrix)]
    initial_bits = max([1] + [abs(x).bit_length() for row in a for x in row])
    need(initial_bits <= limits['maximum_initial_integer_bits'], 'integer input ceiling')
    minor_bits = n * (initial_bits + 4) + 4
    transient_bits = 2 * minor_bits + 2
    need(transient_bits <= limits['maximum_integer_bits'], 'Hadamard bit envelope')
    previous = 1
    stats['bareiss_solve_attempted'] += 1

    def integer_guard(value, bound):
        bits = abs(value).bit_length()
        stats['largest_observed_integer_bits'] = max(stats['largest_observed_integer_bits'], bits)
        need(bits <= bound and bits <= limits['maximum_integer_bits'],
             'fixed integer growth budget')

    for k in range(n - 1):
        budget()
        pivot_row = next((i for i in range(k, n) if a[i][k] != 0), None)
        need(pivot_row is not None, 'fixed support singular; no alternative support')
        if pivot_row != k:
            a[k], a[pivot_row] = a[pivot_row], a[k]
            stats['equation_row_swaps'] += 1
        pivot = a[k][k]
        need(pivot != 0 and previous != 0, 'nonzero exact pivots')
        integer_guard(pivot, minor_bits)
        for i in range(k + 1, n):
            factor = a[i][k]
            for j in range(k + 1, n + 1):
                numerator = pivot * a[i][j] - factor * a[k][j]
                integer_guard(numerator, transient_bits)
                value, remainder = divmod(numerator, previous)
                need(remainder == 0, 'Bareiss exact integer division')
                integer_guard(value, minor_bits)
                a[i][j] = value
                stats['elimination_updates'] += 1
                need(stats['elimination_updates'] <= limits['maximum_elimination_updates'],
                     'fixed integer operation budget')
                if stats['elimination_updates'] % 1024 == 0:
                    budget()
            a[i][k] = 0
        previous = pivot
        stats['completed_elimination_columns'] += 1
    need(a[-1][-2] != 0, 'fixed support singular at final equation')
    solution = [Fraction(0) for _ in range(n)]

    def fraction_guard(value):
        integer_guard(value.numerator, limits['maximum_integer_bits'])
        integer_guard(value.denominator, limits['maximum_integer_bits'])

    for i in range(n - 1, -1, -1):
        budget()
        value = Fraction(a[i][-1])
        for j in range(i + 1, n):
            value -= a[i][j] * solution[j]
            stats['back_substitution_updates'] += 1
            need(stats['back_substitution_updates'] <= limits['maximum_back_substitution_updates'],
                 'fixed back-substitution operation budget')
            fraction_guard(value)
        need(a[i][i] != 0, 'unique triangular solution')
        solution[i] = value / a[i][i]
        fraction_guard(solution[i])
    # A separate direct equality check uses the original integer equations.
    for i, row in enumerate(matrix):
        budget()
        total = sum((c * solution[j] for j, c in enumerate(row)), Fraction(0))
        need(total == target[i], 'original integer equation exact identity')
        stats['integer_equation_identities_checked'] += 1
    stats['bareiss_solve_completed'] += 1
    return tuple(solution)


def new_stats():
    return {
        'primitive_coefficients': 0,
        'initial_maximum_integer_bits': 0,
        'hadamard_stored_minor_bits': 0,
        'hadamard_transient_bits': 0,
        'bareiss_solve_attempted': 0,
        'bareiss_solve_completed': 0,
        'equation_row_swaps': 0,
        'elimination_updates': 0,
        'completed_elimination_columns': 0,
        'back_substitution_updates': 0,
        'integer_equation_identities_checked': 0,
        'largest_observed_integer_bits': 0,
    }
