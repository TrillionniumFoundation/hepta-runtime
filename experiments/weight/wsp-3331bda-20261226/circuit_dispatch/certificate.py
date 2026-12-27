"""Sufficient separation certificate plus a local per-unit boundary census."""
import itertools
import json
import math
from pathlib import Path
import sys

from oracle import (Golden, MASK, PRIOR, bits, decode, dispatch, ensure, logical, real,
                    reference, relation, route)
from run import PIN, check, choices, decision, digest, fixture, materialize


def certificate(raw):
    """Input is the anonymized byte stream, with no tensor names supplied separately."""
    _, units, head, _ = logical(Golden, decode(raw))
    vectors = [tuple(map(real, v)) for v in units]
    h = len(units)
    pairs = [sum(a != sign*b for a, b in zip(u[:86], v[:86]))
             for u, v in itertools.combinations(vectors, 2) for sign in (1, -1)]
    distance = min(pairs, default=86)
    incoming = min(sum(x != 0. for x in u[:85]) for u in vectors)
    outgoing = min(sum(x != 0. for x in u[86:]) for u in vectors)
    full = min(sum(x != 0. for x in u) for u in vectors)
    sep = min((sum(a != sign*b for a, b in zip(u, v))
               for u, v in itertools.combinations(vectors, 2) for sign in (1, -1)), default=91)
    orbit = min(full, 2*sep)
    certified = distance >= 2 and min(incoming, outgoing) >= 2 and full >= 3
    return dict(hidden=h, coefficients=90*h+len(head), oriented_pairs=len(pairs),
                minimum_signed_incoming_distance=distance, minimum_input_support=incoming,
                minimum_output_support=outgoing, minimum_full_support=full, sufficient=certified,
                minimum_signed_full_distance=sep, signed_orbit_distance=orbit)


def boundary(model):
    """Counterexample on the actual public E6 coefficients, in Python memory only."""
    first, _, source = materialize(model, 61, set())
    # Flip signs of the first unit, except the last few nonzero coordinates.
    block = [(0, i) for i in range(85)] + [(1, 0)] + [(2, k*48) for k in range(4)]
    nonzero = [(r, i) for r, i in block if model[r][i]]
    check(len(nonzero) == 89, "support")
    results = {}
    for n in (2, 44, 45, 87, 88, 89):
        z = [x[:] for x in model]
        for role, index in nonzero[:n]:
            z[role][index] *= -1
        second, _, dest = materialize(z, 62, {2})
        result, _ = decision(dispatch, Golden, first, second, PRIOR)
        check(decision(reference, first, second, PRIOR)[0] == result, "reference")
        if n <= 87:
            check(result is None, "accepted multiple changes")
            results[str(n)] = "refused"
        else:
            last = nonzero[-1]
            expected = None if n == 89 else (source[last], dest[last], -1)
            check(result[2][0] == -1 and result[-1] == expected, "boundary")
            results[str(n)] = "exact_by_sign" if n == 89 else "single_at_unchanged_output"
    return results


def census(raw):
    """Fix the other h-1 matches by the certificate. Exercise both signed local routes."""
    cert = certificate(raw)
    ensure(cert["sufficient"], "no_certificate")
    _, units, head, _ = logical(Golden, decode(raw))
    h = len(units)
    groups = [0]*4
    tiny = 0
    tests = []
    for unit, row in enumerate([*units, head]):
        is_head = unit == h
        for sign in ((1,) if is_head else (1, -1)):
            for i, old in enumerate(row):
                changed = [bits(sign*real(x)) for x in row]
                if old & MASK:
                    changed[i] = bits(-0.)
                else:
                    changed[i] = bits(math.ulp(0.))
                    tiny += 1
                code = relation(Golden, row, changed)
                if is_head:
                    answer = Golden.decide(h, h, 0, code)
                    expected = i+91
                else:
                    answer = Golden.decide(h, h-1, code, 1)
                    expected = sign*(i+1)
                check(answer == expected, "census")
                role, _ = route(abs(answer)-1)
                groups[role-1] += 1
                tests.append(answer)
    return dict(certificate=cert, raw_sha256=digest(raw), slots_by_role=groups, tiny=tiny,
                local_witnesses=len(tests), route_sha256=digest(json.dumps(tests).encode()),
                python_only=True, repeated_global_search=False, fixture=PIN)


if __name__ == "__main__":
    model = fixture(Path(sys.argv[1]))
    _, raw, *_ = next(choices(model, False))
    print(json.dumps(dict(census(raw), observed_sign_flips=boundary(model)), sort_keys=True))
