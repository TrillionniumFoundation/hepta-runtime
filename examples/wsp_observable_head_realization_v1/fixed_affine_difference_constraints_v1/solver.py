"""Exact fixed-affine bias feasibility; no model calls or gradient computation.
Edge (u,v,c) means delta[v]-delta[u] <= c; node 0 is the fixed reference.
This reference is rational/integer algebra, not an F64 Hepta forward kernel.
"""
from fractions import Fraction as F


def solve(n, edges, lower, upper):
    if type(n) is not int or not 1 <= n <= 32:
        raise ValueError('bias count must be in 1..32')
    lo, hi = tuple(map(F, lower)), tuple(map(F, upper))
    if len(lo) != n or len(hi) != n:
        raise ValueError('bound dimensions')
    es = []
    for u, v, c in edges:
        if type(u) is not int or type(v) is not int or not 0 <= u <= n or not 0 <= v <= n:
            raise ValueError('node outside bounded graph')
        es.append((u, v, F(c)))
        if len(es) > 100000:
            raise ValueError('edge budget')
    for i, (a, b) in enumerate(zip(lo, hi), 1):
        es.extend(((0, i, b), (i, 0, -a)))
    d, pred = [F(0)]*(n+1), [None]*(n+1)
    for _ in range(n+1):
        last = None
        for i, (u, v, c) in enumerate(es):
            if d[v] > d[u]+c:
                d[v], pred[v], last = d[u]+c, i, v
        if last is None:
            delta = tuple(x-d[0] for x in d)
            assert all(delta[v]-delta[u] <= c for u, v, c in es)
            return {'feasible': True, 'delta': delta}
    vertex = last
    for _ in range(n+1):
        assert pred[vertex] is not None
        vertex = es[pred[vertex]][0]
    start, reverse = vertex, []
    while True:
        edge = es[pred[vertex]]
        reverse.append(edge)
        vertex = edge[0]
        if vertex == start:
            break
        assert len(reverse) <= n+1
    cycle = tuple(reversed(reverse))
    assert sum(e[2] for e in cycle) < 0
    assert all(cycle[i][1] == cycle[(i+1) % len(cycle)][0] for i in range(len(cycle)))
    return {'feasible': False, 'negative_cycle': cycle}


def minimum_integer_radius(n, edges, lower, upper, maximum):
    if type(maximum) is not int or maximum < 0:
        raise ValueError('nonnegative integer radius required')
    es = tuple((u, v, F(c)) for u, v, c in edges)
    lo, hi = tuple(map(F, lower)), tuple(map(F, upper))
    if any(x.denominator != 1 for x in (*lo, *hi, *(e[2] for e in es))):
        raise ValueError('integer coefficient profile required')
    def at(r):
        return solve(n, es, (max(x, -r) for x in lo), (min(x, r) for x in hi))
    best = at(maximum)
    if not best['feasible']:
        return {'status': 'infeasible_within_maximum', 'result': best, 'queries': 1}
    low, high, queries = 0, maximum, 1
    while low < high:
        mid = (low+high)//2
        candidate = at(mid)
        queries += 1
        if candidate['feasible']:
            high, best = mid, candidate
        else:
            low = mid+1
    assert max(map(abs, best['delta'])) <= high
    return {'status': 'minimum_integer_radius', 'radius': high, 'result': best, 'queries': queries}


def action_constraints(rows, nodes, margin=0):
    """Zero margin gives weak dominance only; it does not resolve argmax ties."""
    margin = F(margin)
    if margin < 0:
        raise ValueError('nonnegative margin required')
    out = []
    for scores, target in rows:
        scores = tuple(map(F, scores))
        if len(scores) != len(nodes) or type(target) is not int or not 0 <= target < len(nodes):
            raise ValueError('score/target dimensions')
        out.extend((nodes[target], nodes[b], scores[target]-scores[b]-margin)
                   for b in range(len(nodes)) if b != target)
    return tuple(out)
