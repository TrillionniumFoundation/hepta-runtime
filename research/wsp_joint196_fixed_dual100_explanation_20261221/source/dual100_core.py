"""Exact explanation of one retained support. No support search or optimizer."""
from fractions import Fraction
import hashlib
import json

DIM = 149
ETA = 148


def need(ok, message):
    if not ok:
        raise ValueError(message)


def fraction(pair):
    need(isinstance(pair, list) and len(pair) == 2 and all(isinstance(x, str) for x in pair), 'original fraction pair')
    need(all(len(x) <= 4098 for x in pair), 'bounded original integer encoding')
    n, d = int(pair[0], 16), int(pair[1], 16)
    need(d > 0, 'positive denominator')
    x = Fraction(n, d)
    need([hex(x.numerator), hex(x.denominator)] == pair, 'canonical original rational')
    return x


def encoded(x):
    return [hex(x.numerator), hex(x.denominator)]


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def sparse(vector):
    return [[i, encoded(x)] for i, x in enumerate(vector) if x]


def add_to(target, source, counts):
    for i, x in source.items():
        target[i] += x
        counts['exact_group_component_additions'] += 1


def explain(entries, counts, budget):
    """Entries retain all 100 original rows, including any exact zero multiplier."""
    need(len(entries) == 100 and len({e['row_index'] for e in entries}) == 100, 'one unchanged 100-row support')
    weighted = {}
    total = [Fraction(0) for _ in range(DIM)]
    upper = Fraction(0)
    for e in entries:
        budget()
        y = e['multiplier']
        need(y >= 0, 'original exact multiplier nonnegative')
        products = {}
        for i, a in e['terms']:
            products[i] = y * a
            counts['weighted_coefficient_products'] += 1
        weighted[e['row_index']] = (products, y * e['rhs'])
        for i, a in products.items():
            total[i] += a
        upper += y * e['rhs']
    expected = [Fraction(0) for _ in range(DIM)]
    expected[ETA] = Fraction(1)
    need(total == expected and upper == 0, 'same original exact dual identity, without reconstruction')
    counts['global_coefficient_identities_checked'] += DIM
    partitions = {
        'domain': lambda e: e['domain'],
        'world': lambda e: ('world:%03d' % e['world']) if e['world'] >= 0 else 'normalization',
        'state': lambda e: ('world:%03d/state:%d' % (e['world'], e['state'])) if e['world'] >= 0 else 'normalization',
        'ordered_action_pair': lambda e: ('desired:%d/competitor:%d' % (e['desired'], e['other'])) if e['world'] >= 0 else 'normalization',
        'tie_direction': lambda e: ('strict_smaller_competitor' if e['other'] < e['desired'] else 'weak_larger_competitor') if e['world'] >= 0 else 'normalization',
    }
    groups, summaries = [], {}
    for partition, key in partitions.items():
        buckets = {}
        for e in entries:
            buckets.setdefault(key(e), []).append(e)
        recombined = [Fraction(0) for _ in range(DIM)]
        recombined_upper = Fraction(0)
        single_group_witnesses = []
        for name, members in sorted(buckets.items()):
            budget()
            v = [Fraction(0) for _ in range(DIM)]
            rhs = Fraction(0)
            for e in members:
                products, r = weighted[e['row_index']]
                add_to(v, products, counts)
                rhs += r
            for i, value in enumerate(v):
                recombined[i] += value
            recombined_upper += rhs
            nonzero = [i for i, value in enumerate(v) if value]
            independent = nonzero == [ETA] and v[ETA] > 0 and rhs <= 0
            if independent:
                single_group_witnesses.append(name)
            vector = {'dimension': DIM, 'terms': sparse(v)}
            row = {
                'partition': partition, 'group': name,
                'original_row_indices': [e['row_index'] for e in members],
                'original_row_ids': [e['row_id'] for e in members],
                'exact_representation': 'sum of these original proof rows with their unchanged original multipliers',
                'exact_sparse_vector_sha256': hashlib.sha256(canonical(vector)).hexdigest(),
                'nonzero_coordinates': nonzero, 'eta_coefficient': encoded(v[ETA]),
                'rhs': encoded(rhs), 'is_independent_witness_with_these_original_weights': independent,
                'Q_blocks_nonzero_coordinates': {
                    'WAIT': [i for i in range(49) if v[i]],
                    'READ': [i - 49 for i in range(49, 98) if v[i]],
                    'REPAIR': [i - 98 for i in range(98, 147) if v[i]],
                },
                'hidden_coordinate_names_are_not_causal_interpretations': True,
            }
            # Only domain vectors are expanded; all other exact vectors remain
            # losslessly specified by original row indices plus original y.
            if partition == 'domain':
                row['expanded_exact_vector'] = vector
            groups.append(row)
        need(recombined == total and recombined_upper == upper, 'complete unchanged partition recombination')
        counts['partition_coefficient_identities_checked'] += DIM
        summaries[partition] = {'groups': len(buckets), 'original_rows': sum(map(len, buckets.values())),
                                'independent_groups_using_original_y_only': single_group_witnesses,
                                'no_independent_group_does_not_exclude_other_witnesses': True}
    representatives = {}
    for e in sorted(entries, key=lambda x: x['row_id']):
        if e['world'] >= 0 and e['multiplier'] > 0 and e['terms']:
            key = '%d->%d' % (e['desired'], e['other'])
            representatives.setdefault(key, {'row_id': e['row_id'], 'row_index': e['row_index']})
    return {'partitions': summaries, 'groups': groups, 'representatives_descriptive_only': representatives,
            'complete_support_preserved': 100, 'minimum_unsatisfiable_core_claimed': False,
            'global_vector': {'dimension': DIM, 'terms': sparse(total)}, 'global_rhs': encoded(upper),
            'all_later_action_sets_or_root_values_not_evaluated': True}
