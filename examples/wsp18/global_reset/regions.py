"""Exact two-dimensional continuous-domain comparison with a terminal oracle.

The independent oracle enumerates bounded terminal payments and admissible
actions. It does not use normalized preference updates or utility prefixes.
The common refinement splits convex polygons at every ReLU hyperplane, then
compares affine coefficients in every positive-area cell.
"""
from fractions import Fraction as F
from pathlib import Path
import argparse
import hashlib
import json

ZERO = (F(0), F(0), F(0))


class Graph:
    def __init__(self):
        self.nodes = [('input', 0), ('input', 1)]
        self.memo = {n: i for i, n in enumerate(self.nodes)}

    def append(self, spec):
        if spec not in self.memo:
            self.memo[spec] = len(self.nodes)
            self.nodes.append(spec)
        return self.memo[spec]

    def add(self, terms, bias=0):
        merged = {}
        for node, weight in terms:
            merged[node] = merged.get(node, F(0)) + weight
        terms = tuple((i, F(w)) for i, w in sorted(merged.items()) if w)
        if not terms:
            return self.append(('constant', F(bias)))
        if not bias and len(terms) == 1 and terms[0][1] == 1:
            return terms[0][0]
        return self.append(('affine', F(bias), terms))

    def extrema(self, x, y, maximum):
        if x == y:
            return x
        difference = self.add([(x, 1), (y, -1)])
        relu = self.append(('relu', difference))
        return self.add([(y, 1), (relu, 1)]) if maximum else self.add([(x, 1), (relu, -1)])

    def target(self, terminal_utility):
        constant = self.add([], terminal_utility)
        upper = self.extrema(1, constant, False)
        return self.extrema(0, upper, True)


def terminal_oracle(second=False, eight=False):
    graph = Graph()
    K, gamma = F(4), F(15, 16)
    clip = lambda x: min(K, max(-K, x))
    first = [F(-2), F(0), F(4)]
    final = [(F(2, 25), F(399, 100), F(1, 100)),
             (F(23, 25), F(-3, 10), F(1, 100))]
    actions = (0, 1, -1)
    payment = lambda side, gross, cost: F(0) if side == 0 else side * gross - cost
    scores = []
    if second:
        for side in actions:
            terms = [(graph.target(clip(payment(side, g, k))), p) for p, g, k in final]
            scores.append((side, graph.add(terms)))
    else:
        for side in actions:
            terms = []
            for gross in first:
                reward = payment(side, gross, F(0))
                choices = []
                for next_side in actions:
                    outcomes = []
                    for probability, g, k in final:
                        utility = clip(reward + gamma * clip(payment(next_side, g, k)))
                        if eight:
                            utility *= gamma ** 3
                        outcomes.append((graph.target(utility), probability))
                    choices.append(graph.add(outcomes))
                best = choices[0]
                for choice in choices[1:]:
                    best = graph.extrema(best, choice, True)
                terms.append((best, F(1, 3)))
            scores.append((side, graph.add(terms)))
    root = scores[0][1]
    for _, candidate in scores[1:]:
        root = graph.extrema(root, candidate, True)
    # In the eight-slot shape, only waiting is available at t=0. Selection of
    # the first trade occurs at t=3; the global value still optimizes that trade.
    if eight:
        scores = [(0, root)]
    return graph.nodes, dict(value=root, scores=scores)


def parse_nodes(network):
    nodes = []
    for n in network['nodes']:
        if n[0] == 'constant':
            nodes.append(('constant', F(n[1])))
        elif n[0] == 'affine':
            nodes.append(('affine', F(n[1]), tuple((i, F(w)) for i, w in n[2])))
        else:
            nodes.append(tuple(n))
    return nodes


def evaluate(form, point):
    return form[0] * point[0] + form[1] * point[1] + form[2]


def area(polygon):
    return abs(sum(a[0] * b[1] - a[1] * b[0]
                   for a, b in zip(polygon, polygon[1:] + polygon[:1]))) / 2


def half(polygon, form, positive):
    output = []
    for previous, current in zip(polygon[-1:] + polygon[:-1], polygon):
        a, b = evaluate(form, previous), evaluate(form, current)
        if not positive:
            a, b = -a, -b
        if (a >= 0) != (b >= 0):
            ratio = a / (a - b)
            output.append(tuple(p + ratio * (q - p) for p, q in zip(previous, current)))
        if b >= 0:
            output.append(current)
    clean = []
    for point in output:
        if not clean or point != clean[-1]:
            clean.append(point)
    if len(clean) > 1 and clean[0] == clean[-1]:
        clean.pop()
    return clean


def refine(nodes, domain=9, max_cells=20000):
    D = F(domain)
    assert D > 0
    cells = [([(-D, -D), (D, D), (-D, D)], [])]
    split_count = 0
    for index, node in enumerate(nodes):
        changed = []
        for polygon, forms in cells:
            kind = node[0]
            if kind == 'input':
                value = (F(1), F(0), F(0)) if node[1] == 0 else (F(0), F(1), F(0))
            elif kind == 'constant':
                value = (F(0), F(0), node[1])
            elif kind == 'affine':
                assert all(i < index for i, _ in node[2])
                value = tuple((node[1] if axis == 2 else F(0)) +
                              sum(weight * forms[i][axis] for i, weight in node[2])
                              for axis in range(3))
            elif kind == 'relu':
                assert 0 <= node[1] < index
                source = forms[node[1]]
                signs = [evaluate(source, point) for point in polygon]
                if min(signs) >= 0:
                    value = source
                elif max(signs) <= 0:
                    value = ZERO
                else:
                    a, b = half(polygon, source, True), half(polygon, source, False)
                    assert len(a) >= 3 and len(b) >= 3 and area(a) > 0 and area(b) > 0
                    assert area(a) + area(b) == area(polygon)
                    changed += [(a, forms + [source]), (b, forms + [ZERO])]
                    split_count += 1
                    continue
            else:
                raise ValueError(kind)
            changed.append((polygon, forms + [value]))
        cells = changed
        assert len(cells) <= max_cells, ('explicit region budget exceeded', index, len(cells))
    assert sum(area(p) for p, _ in cells) == 2 * D * D
    return cells, split_count


def verify(network, second=False, eight=False, domain=9):
    original = parse_nodes(network)
    assert original[:2] == [('input', 0), ('input', 1)]
    assert not (second and eight)
    independent, outputs = terminal_oracle(second, eight)
    mapping = {0: 0, 1: 1}
    combined = list(original)
    for i, n in enumerate(independent[2:], 2):
        if n[0] == 'relu':
            n = (n[0], mapping[n[1]])
        elif n[0] == 'affine':
            n = (n[0], n[1], tuple((mapping[j], weight) for j, weight in n[2]))
        mapping[i] = len(combined)
        combined.append(n)
    compare = [(network['outputs']['value'], mapping[outputs['value']])]
    assert [a for a, _ in network['outputs']['scores']] == [a for a, _ in outputs['scores']]
    compare += [(i, mapping[j]) for (_, i), (_, j) in zip(network['outputs']['scores'], outputs['scores'])]
    cells, splits = refine(combined, domain)
    pieces = []
    for polygon, forms in cells:
        for a, b in compare:
            assert forms[a] == forms[b], (a, b, polygon, forms[a], forms[b])
        pieces.append(dict(vertices=[[str(x), str(y)] for x, y in polygon],
                           affine_outputs=[[str(x) for x in forms[a]] for a, _ in compare]))
    raw = json.dumps(pieces, sort_keys=True, separators=(',', ':')).encode()
    result = dict(schema='hepta.wsp.global-domain-comparison.v1', domain=f'-{domain} <= alpha <= beta <= {domain}',
                  canonical_network_sha256=hashlib.sha256(json.dumps(network, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
                  network_nodes=len(original), independent_oracle_nodes=len(independent),
                  common_refinement_nodes=len(combined), nondegenerate_convex_regions=len(cells),
                  exact_total_area=str(2 * F(domain)**2), splitting_operations=splits,
                  compared_affine_outputs_per_region=len(compare), all_coefficients_equal=True,
                  includes_boundaries_by_continuity=True,
                  region_table_sha256=hashlib.sha256(raw).hexdigest(),
                  oracle='Enumerated terminal nested utilities and nonanticipative second actions; no prefix or normalized-preference recurrence')
    return result, raw


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('network', type=Path)
    p.add_argument('--second', action='store_true')
    p.add_argument('--eight', action='store_true')
    p.add_argument('--domain', type=int, default=9)
    args = p.parse_args()
    result, raw = verify(json.loads(args.network.read_bytes()), args.second, args.eight, args.domain)
    args.network.with_suffix('.regions.json').write_bytes(raw)
    args.network.with_suffix('.verified.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
