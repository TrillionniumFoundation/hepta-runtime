"""Exhaustive synthetic algebra validation, not Hepta quality measurement."""
import hashlib
import itertools
import json
import pathlib
import resource
import time
from fractions import Fraction as F
from solver import action_constraints, minimum_integer_radius, solve


def main():
    started = time.monotonic()
    resource.setrlimit(resource.RLIMIT_CPU, (45, 46))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    pairs = ((1,2),(2,1),(1,3),(3,1),(2,3),(3,2))
    grid = [(0,*x) for x in itertools.product(range(-2,3), repeat=3)]
    counts = dict(cases=0, feasible=0, infeasible=0,
                  feasible_point_checks=0, negative_cycle_checks=0, minimum_radius_checks=0)
    for costs in itertools.product(range(-2,3), repeat=6):
        edges = tuple((u,v,c) for (u,v),c in zip(pairs,costs))
        brute = [p for p in grid if all(p[v]-p[u] <= c for u,v,c in edges)]
        result = solve(3,edges,[-2]*3,[2]*3)
        assert result['feasible'] == bool(brute)
        counts['cases'] += 1
        if result['feasible']:
            assert all(x.denominator == 1 for x in result['delta'])
            assert result['delta'] in brute
            counts['feasible'] += 1
            counts['feasible_point_checks'] += 1
        else:
            allowed = set(edges)
            allowed.update((0,i,2) for i in range(1,4))
            allowed.update((i,0,2) for i in range(1,4))
            cycle = result['negative_cycle']
            assert all(e in allowed for e in cycle)
            assert sum(e[2] for e in cycle) < 0
            assert all(cycle[i][1] == cycle[(i+1) % len(cycle)][0] for i in range(len(cycle)))
            counts['infeasible'] += 1
            counts['negative_cycle_checks'] += 1
        optimum = minimum_integer_radius(3,edges,[-2]*3,[2]*3,2)
        if brute:
            expected = min(max(map(abs,p)) for p in brute)
            assert optimum['status'] == 'minimum_integer_radius'
            assert optimum['radius'] == expected
            assert optimum['result']['delta'] in brute
            assert max(map(abs,optimum['result']['delta'])) <= expected
        else:
            assert optimum['status'] == 'infeasible_within_maximum'
        counts['minimum_radius_checks'] += 1

    cases = []
    tie = action_constraints([([0,0],1)], [0,1], 0)
    assert solve(1,tie,[0],[0])['feasible'];cases.append('weak_tie_is_feasible_only')
    strict = action_constraints([([0,0],1)], [0,1], 1)
    assert not solve(1,strict,[0],[0])['feasible'];cases.append('strict_margin_rejects_zero_bias')
    assert solve(1,strict,[0],[2])['delta'] == (0,1);cases.append('margin_constructs_bias_one')
    conflict = action_constraints([([0,1],0)], [0,0], 0)
    assert not solve(1,conflict,[-2],[2])['feasible'];cases.append('fixed_action_conflict')
    rational = solve(1,[(0,1,F(1,3)),(1,0,F(-1,3))],[-1],[1])
    assert rational['delta'] == (0,F(1,3));cases.append('exact_rational_equality')
    assert not solve(1,[],[2],[1])['feasible'];cases.append('empty_box_negative_cycle')
    pins = []
    for name in ('solver.py','check_exact.py'):
        raw = pathlib.Path(__file__).with_name(name).read_bytes()
        pins.append(dict(path=name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()))
    return dict(schema='wsp.fixed-affine-difference-constraints.algebraic-check.v1',
                status='PASS',source=pins,**counts,specific_edge_cases=cases,
                wall_seconds=time.monotonic()-started,new_model_calls=0,new_dp_calls=0,
                new_optimizer_calls=0,new_seeds=0,hepta_floating_equivalence_tested=False,
                quality_or_risk_optimum_claimed=False)


if __name__ == '__main__':
    result = main()
    with pathlib.Path(__file__).with_name('ACTUAL_ALGEBRA_CHECK.json').open('x') as stream:
        json.dump(result,stream,indent=2,sort_keys=True,allow_nan=False)
        stream.write('\n')
    print(json.dumps(result,sort_keys=True))
