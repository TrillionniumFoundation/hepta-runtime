"""Small algebraic tie/interval fixtures only; no saved scientific data or model imports."""
from fractions import Fraction as F
from interval_core import UNIT, need, interval, contains, union, complement, intersect, winner_regions

def run():
    c = {}
    checked = []
    def q(xs): return tuple(map(F, xs)) + (F(0),) * (6 - len(xs))
    x = winner_regions(q([1, 0]), q([0, 1]), [0, 1], c)
    need(x == {0: interval(F(0), F(1, 2)), 1: interval(F(1, 2), F(1), False, True)}, 'lower index owns crossing tie')
    checked.append('lower_index_crossing_tie')
    x = winner_regions(q([0, 1]), q([1, 0]), [0, 1], c)
    need(x == {0: interval(F(1, 2), F(1)), 1: interval(F(0), F(1, 2), True, False)}, 'reverse crossing tie')
    checked.append('reverse_crossing_tie')
    x = winner_regions(q([1, 1, 1]), q([1, 1, 1]), [0, 1, 2], c)
    need(x == {0: UNIT}, 'constant tie picks first legal')
    checked.append('identical_parallel_scores')
    x = winner_regions(q([1, 0, F(3, 4)]), q([0, 1, F(3, 4)]), [0, 1, 2], c)
    need(x == {0: interval(F(0), F(1, 4)), 1: interval(F(3, 4), F(1)), 2: interval(F(1, 4), F(3, 4), False, False)}, 'intermediate winner retained')
    checked.append('intermediate_third_action')
    x = winner_regions(q([F(1, 2), 1, 0]), q([F(1, 2), 0, 1]), [0, 1, 2], c)
    need(x == {0: interval(F(1, 2), F(1, 2)), 1: interval(F(0), F(1, 2), True, False), 2: interval(F(1, 2), F(1), False, True)}, 'isolated tie action retained')
    checked.append('isolated_singleton_winner')
    need(complement([interval(F(0), F(1), False, False)]) == [interval(F(0), F(0)), interval(F(1), F(1))], 'open unsafe leaves endpoint singletons')
    checked.append('complement_open_unit')
    holes = [interval(F(0), F(1, 2), True, False), interval(F(1, 2), F(1), False, True)]
    need(len(union(holes)) == 2 and complement(holes) == [interval(F(1, 2), F(1, 2))], 'missing contact point preserved')
    checked.append('open_contact_singleton_gap')
    need(union(holes + [interval(F(1, 2), F(1, 2))]) == [UNIT], 'owned contact point joins intervals')
    checked.append('closed_singleton_bridge')
    need(complement([UNIT]) == [] and complement([]) == [UNIT] and intersect(holes[0], holes[1]) is None, 'empty/full identities')
    checked.append('empty_full_disjoint_identities')
    x = winner_regions(q([9, 1, 1]), q([9, 1, 1]), [1, 2], c)
    need(x == {1: UNIT}, 'illegal larger score excluded')
    checked.append('legality_and_nonzero_first_index')
    return {'status': 'PASS_EXACT_ALGEBRA_FIXTURES', 'checks': checked, 'counts': c, 'saved_scientific_inputs_read': 0, 'model_Actor_DP_optimizer_RNG_calls': 0}

if __name__ == '__main__':
    import json
    print(json.dumps(run(), sort_keys=True))
