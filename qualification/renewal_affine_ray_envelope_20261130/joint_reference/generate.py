"""One public reference generation; never reads checkpoint, H cache or graph data."""
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import struct
import time


def sha(data):
    return hashlib.sha256(data).hexdigest()


def word(value):
    return struct.pack('<d', value).hex()


def dyadic(value):
    n, d = value.numerator, value.denominator
    if d & (d - 1):
        raise ValueError('native reference coefficients must be genuinely dyadic')
    if not n:
        return dict(coefficient_hex='0', exponent2=0)
    exponent = 1 - d.bit_length()
    while not n % 2:
        n //= 2
        exponent += 1
    return dict(coefficient_hex=('-' if n < 0 else '') + format(abs(n), 'x'), exponent2=exponent)


def main():
    started_cpu, started_wall = time.process_time(), time.monotonic()
    here = Path(__file__).resolve().parent
    expected = {
        'affine_envelope.py': 'e4040999743dd7aa5d30438c2c7f09e921651c75fd7e2d0dc618f29744669ad1',
        'pairwise_alpha.py': '2e81cce0b350d3774381b73ccd01cc7f6a679d06fdac20f00944e38525a3651d',
    }
    for name, digest in expected.items():
        if sha((here / name).read_bytes()) != digest:
            raise ValueError('complete public reference source')
    import affine_envelope as A
    import pairwise_alpha as P
    cases = []

    def make(name):
        h, parent, endpoint = [0.] * 49, [[0.] * 49 for _ in range(3)], [[0.] * 49 for _ in range(3)]
        h[48] = 1.
        return dict(name=name, h=h, parent=parent, endpoint=endpoint, fixed=[-10., -10., -10.],
                    legal=[False, True, True, True, False, False], domains=[(0., 1.)])

    c = make('joint_impossibility_from_complete_public_rows')
    c['parent'][0][48], c['endpoint'][0][48] = -.375, .625
    c['parent'][1][48], c['endpoint'][1][48] = .625, -.375
    c['domains'] += [(.375, .625), (.5, .5)]
    cases.append(c)
    c = make('public_mutable_tie_with_fixed_terminal')
    c['parent'][0][48], c['endpoint'][0][48] = -.5, .5
    c['fixed'][0], c['legal'] = 0., [True, True, False, False, False, False]
    c['domains'] += [(.5, .5), (.5, struct.unpack('<d', struct.pack('<Q', P.key(.5) + 1))[0])]
    cases.append(c)
    c = make('fixed_terminals_and_canonical_zero_domain')
    c['fixed'], c['legal'] = [-0., 0., -0.], [True, False, False, False, True, True]
    eta = float.fromhex('0x0.0000000000001p-1022')
    c['domains'] += [(-0., 0.), (eta, 2 * eta)]
    cases.append(c)
    c = make('subnormal_endpoint_words')
    c['h'][0], c['parent'][0][0], c['endpoint'][0][0] = .5, eta, -eta
    c['parent'][1][48], c['endpoint'][1][48] = 2 * eta, 3 * eta
    c['parent'][2][48], c['endpoint'][2][48] = -eta, 4 * eta
    c['fixed'], c['legal'] = [0., eta, -eta], [True] * 6
    c['domains'] = [(0., eta), (eta, 2 * eta), (1., 1.)]
    cases.append(c)
    c = make('cancellation_envelope_not_score_monotonicity')
    c['h'][0] = c['h'][1] = 1.
    c['parent'][0][0], c['endpoint'][0][0], c['endpoint'][0][1] = 1., 1.25, -.25
    c['fixed'][0], c['legal'] = 1., [True, True, False, False, False, False]
    c['domains'] += [(3 * 2. ** -53, 5 * 2. ** -53)]
    cases.append(c)
    work = {}
    answer = []
    for c in cases:
        envelopes = [A.build(c['h'], p, q) for p, q in zip(c['parent'], c['endpoint'])]
        triples = [(Fraction(c['fixed'][0]), Fraction(), Fraction())]
        triples += [(v.intercept, v.slope, v.error) for v in envelopes]
        triples += [(Fraction(x), Fraction(), Fraction()) for x in c['fixed'][1:]]
        queries = []
        for lo, hi in c['domains']:
            for action, legal in enumerate(c['legal']):
                if legal:
                    result = P.candidate_window(triples, c['legal'], action, P.key(lo), P.key(hi), work)
                    queries.append(dict(action=action, domain_f64_le_hex=[word(lo), word(hi)],
                                        window_f64_le_hex=None if result is None else [word(P.word(k)) for k in result]))
        answer.append(dict(name=c['name'], hidden=list(map(word, c['h'])),
                           parent=[list(map(word, row)) for row in c['parent']],
                           endpoint=[list(map(word, row)) for row in c['endpoint']],
                           fixed_terminals=list(map(word, c['fixed'])), legal=c['legal'],
                           fields=[{n: dyadic(getattr(e, n)) for n in ('intercept', 'slope', 'error')} for e in envelopes],
                           queries=queries))
    raw = (json.dumps(dict(schema='hepta-public-common-alpha-reference-v1',
                           source_sha256=expected, cases=answer), sort_keys=True, indent=2) + '\n').encode()
    with (here.parent / 'JOINT_PUBLIC_REFERENCE.json').open('xb') as stream:
        stream.write(raw)
    receipt = dict(source_sha256=expected, reference=dict(bytes=len(raw), sha256=sha(raw)),
                   public_envelope_builds=3 * len(cases), public_candidate_queries=sum(len(c['queries']) for c in answer),
                   work=work, cpu_seconds=time.process_time() - started_cpu,
                   wall_seconds=time.monotonic() - started_wall, model_forwards=0, hidden_forwards=0,
                   head_forwards=0, policy_DPs=0, original_inputs_read=0,
                   native_controls_executed=False)
    with (here.parent / 'JOINT_REFERENCE_GENERATION.json').open('xb') as stream:
        stream.write((json.dumps(receipt, sort_keys=True, indent=2) + '\n').encode())
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
