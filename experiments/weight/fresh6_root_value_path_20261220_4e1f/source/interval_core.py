"""Exact first-index argmax regions of finite affine score paths on [0,1]."""
from fractions import Fraction as F

def need(v, message):
    if not v:
        raise ValueError(message)

def interval(lo, hi, left=True, right=True):
    need(type(lo) is F and type(hi) is F, 'rational interval endpoints')
    need(type(left) is bool and type(right) is bool, 'Boolean endpoint flags')
    if lo > hi or (lo == hi and not (left and right)):
        return None
    return (lo, hi, left, right)

UNIT = interval(F(0), F(1))

def contains(x, t):
    return x is not None and (t > x[0] or (t == x[0] and x[2])) and (t < x[1] or (t == x[1] and x[3]))

def intersect(a, b):
    if a is None or b is None:
        return None
    lo, hi = max(a[0], b[0]), min(a[1], b[1])
    left = (a[2] if lo == a[0] else True) and (b[2] if lo == b[0] else True)
    right = (a[3] if hi == a[1] else True) and (b[3] if hi == b[1] else True)
    return interval(lo, hi, left, right)

def clip_constraint(current, constant, slope, strict):
    """Intersect with constant+slope*alpha > 0 (strict) or >= 0."""
    if current is None:
        return None
    if slope == 0:
        return current if (constant > 0 if strict else constant >= 0) else None
    root = -constant / slope
    if slope > 0:
        return intersect(current, interval(root, max(root, F(1)), not strict, True))
    return intersect(current, interval(min(F(0), root), root, True, not strict))

def union(regions):
    """Canonical union; touching open endpoints remain separate if neither owns the point."""
    xs = sorted((x for x in regions if x is not None), key=lambda x: (x[0], not x[2], x[1], not x[3]))
    out = []
    for x in xs:
        if not out:
            out.append(x)
            continue
        a = out[-1]
        connected = x[0] < a[1] or (x[0] == a[1] and (a[3] or x[2]))
        if not connected:
            out.append(x)
            continue
        lo, left = a[0], a[2] or (x[0] == a[0] and x[2])
        hi = max(a[1], x[1])
        right = (a[3] if hi == a[1] else False) or (x[3] if hi == x[1] else False)
        out[-1] = interval(lo, hi, left, right)
    return out

def complement(regions):
    bad = union(intersect(x, UNIT) for x in regions)
    out = []
    cursor, closed = F(0), True
    for x in bad:
        gap = interval(cursor, x[0], closed, not x[2])
        if gap is not None:
            out.append(gap)
        cursor, closed = x[1], not x[3]
    tail = interval(cursor, F(1), closed, True)
    if tail is not None:
        out.append(tail)
    return out

def intersection_union(a, b):
    return union(intersect(x, y) for x in a for y in b)

def first_argmax(q0, q1, legal, alpha):
    return max(legal, key=lambda a: q0[a] + alpha * (q1[a] - q0[a]))

def winner_regions(q0, q1, legal, counters):
    need(len(q0) == len(q1) == 6 and legal == sorted(set(legal)) and legal, 'ordered legal actions')
    result = {}
    for a in legal:
        region = UNIT
        for b in legal:
            if b == a:
                continue
            c = q0[a] - q0[b]
            m = (q1[a] - q1[b]) - c
            # A lower-index opponent wins ties; against it a must win strictly.
            region = clip_constraint(region, c, m, b < a)
            counters['affine_pair_constraints'] = counters.get('affine_pair_constraints', 0) + 1
        if region is not None:
            result[a] = region
    need(union(result.values()) == [UNIT], 'winner regions cover every alpha including isolated ties')
    for a, x in result.items():
        for b, y in result.items():
            if a < b:
                need(intersect(x, y) is None, 'first-index winner regions are disjoint')
                counters['pairwise_region_disjointness_checks'] = counters.get('pairwise_region_disjointness_checks', 0) + 1
        probes = {(x[0] + x[1]) / 2}
        if x[2]: probes.add(x[0])
        if x[3]: probes.add(x[1])
        for alpha in probes:
            need(contains(x, alpha) and first_argmax(q0, q1, legal, alpha) == a, 'exact representative/end-point winner')
            counters['region_probe_argmax_checks'] = counters.get('region_probe_argmax_checks', 0) + 1
    counters['changed_state_envelopes'] = counters.get('changed_state_envelopes', 0) + 1
    counters['nonempty_action_regions'] = counters.get('nonempty_action_regions', 0) + len(result)
    return result

def representative(regions):
    """Rightmost canonical component midpoint, or its singleton; never approximate a boundary."""
    if not regions:
        return None
    x = regions[-1]
    t = (x[0] + x[1]) / 2
    need(contains(x, t), 'component representative belongs to exact region')
    return t
