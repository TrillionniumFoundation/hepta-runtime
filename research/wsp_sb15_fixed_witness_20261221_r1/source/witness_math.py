"""Fixed saved-data witness/path rule. Import performs no analysis."""
from collections import deque
from fractions import Fraction as F
from saved_bytes_io import need, rational

LAWS = ('learned', 'independent')
TERMINALS = (0, 4, 5)


def exact_hex(pair, bit_cap=16384):
    need(type(pair) is list and len(pair) == 2 and all(type(x) is str for x in pair),
         'saved canonical rational pair')
    num, den = (int(x, 16) for x in pair)
    need(hex(num) == pair[0] and hex(den) == pair[1] and den > 0,
         'canonical signed numerator and positive denominator')
    need(max(abs(num).bit_length(), den.bit_length()) <= bit_cap, 'saved rational bit cap')
    value = F(num, den)
    need(value.numerator == num and value.denominator == den, 'reduced saved rational')
    return value


def bounded(value, bit_cap=16384):
    need(type(value) is F and max(abs(value.numerator).bit_length(),
         value.denominator.bit_length()) <= bit_cap, 'retained exact path/advantage bit cap')
    return value


def common_positive_tree(laws, actions, root, counts):
    """One canonical BFS, child indices sorted, first discovery fixes each path.

    Original laws retain zero-probability edges. Duplicate child probabilities
    are summed only for reachability. Fees do not multiply path probability.
    """
    n = len(actions)
    need(type(root) is int and 0 <= root < n and set(laws) == set(LAWS), 'complete graph')
    parent, depth = [-1] * n, [-1] * n
    probability = {name: [None] * n for name in LAWS}
    incoming = {name: [None] * n for name in LAWS}
    depth[root] = 0
    for name in LAWS:
        probability[name][root] = F(1)
    queue = deque([root])
    while queue:
        i = queue.popleft()
        action = actions[i]
        if action in TERMINALS:
            continue
        child_mass = {}
        for name in LAWS:
            row = laws[name]['edges'][i][action]
            need(row is not None, 'legal original baseline continuation')
            aggregate = {}
            for prob, child, _fee in row:
                aggregate[child] = bounded(aggregate.get(child, F(0)) + prob)
                counts['baseline_transition_entries_examined'] += 1
                counts['zero_probability_transition_entries_retained'] += int(prob == 0)
            child_mass[name] = aggregate
        for child in sorted(set(child_mass[LAWS[0]]) | set(child_mass[LAWS[1]])):
            masses = [child_mass[name].get(child, F(0)) for name in LAWS]
            if not all(p > 0 for p in masses):
                counts['edges_ineligible_for_common_positive_path'] += 1
                continue
            if depth[child] >= 0:
                continue
            need(depth[i] < 6, 'original six-tick path bound')
            parent[child], depth[child] = i, depth[i] + 1
            for name, prob in zip(LAWS, masses):
                incoming[name][child] = prob
                probability[name][child] = bounded(probability[name][i] * prob)
                counts['exact_path_probability_products'] += 1
            queue.append(child)
    counts['common_positive_BFS_worlds'] += 1
    counts['common_positive_reachable_states'] += sum(d >= 0 for d in depth)
    return {'root': root, 'parent': parent, 'depth': depth,
            'probability': probability, 'incoming': incoming}


def first_group_entry(tree, groups, state):
    parent = tree['parent'][state]
    while parent != -1:
        if groups[parent] == groups[state]:
            return False
        parent = tree['parent'][parent]
    return True


def path_to(tree, groups, actions, state):
    need(tree['depth'][state] >= 0, 'selected state has a common-positive path')
    edges = []
    child = state
    while tree['parent'][child] != -1:
        parent = tree['parent'][child]
        edges.append({'state': parent, 'group': groups[parent], 'action': actions[parent],
                      'child': child, 'probability': {
                          name: rational(tree['incoming'][name][child]) for name in LAWS}})
        child = parent
    need(child == tree['root'] and len(edges) <= 6, 'complete original root path')
    edges.reverse()
    return edges


def default_witness(common_actions, minima):
    need(common_actions and all(type(a) is int and type(minima[a]) is F
                               and minima[a] >= 0 for a in common_actions),
         'complete exact two-law group minima')
    return min(common_actions, key=lambda a: (-minima[a], a))


def target_candidate(world, state, action, tree, advantages, group):
    values = {name: advantages[name][action] for name in LAWS}
    need(all(type(v) is F and v > 0 for v in values.values()), 'both-law strict advantage')
    lower = {name: bounded(tree['probability'][name][state] * values[name]) for name in LAWS}
    return {'world': world, 'state': state, 'group': group, 'action': action,
            'score_exact': min(lower.values()), 'advantage_exact': values,
            'probability_exact': {name: tree['probability'][name][state] for name in LAWS},
            'root_lower_bound_exact': lower}


def better_target(candidate, current):
    if current is None or candidate['score_exact'] > current['score_exact']:
        return True
    if candidate['score_exact'] < current['score_exact']:
        return False
    return tuple(candidate[k] for k in ('world', 'state', 'action')) < tuple(
        current[k] for k in ('world', 'state', 'action'))


def target_record(target):
    out = {k: target[k] for k in ('world', 'state', 'group', 'action', 'path')}
    out['score'] = rational(target['score_exact'])
    for name in ('advantage', 'probability', 'root_lower_bound'):
        out[name] = {law: rational(v) for law, v in target[name + '_exact'].items()}
    return out


def forced_witnesses(target, groups):
    forced = {}
    for item in target['path'] + [target]:
        group, action = item['group'], item['action']
        need(action in groups[group]['eligible'], 'forced action in whole-group fixed-B common-safe set')
        need(group not in forced or forced[group] == action, 'path/target same-group consistency')
        forced[group] = action
    need(len(forced) <= 7, 'at most six ancestor groups plus target')
    return forced

