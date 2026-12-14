"""Plan query precision and i64 bounds on the three frozen synthetic graphs.

This is a static integerization calculation. It does not emit new machine code
or extend the executed 1/15-lattice evidence. The regret formula assumes exact
carried utility state and nearest query rounding, as stated in the theory proof.
"""
from fractions import Fraction as F
from pathlib import Path
import argparse
import hashlib
import json

from compile import canonical, integerize
from reproduce import rational_network


def plan(fixture):
    protocol = json.loads((fixture / 'protocol.json').read_bytes())
    raw = (fixture / 'oracle.json').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == protocol['oracle_sha256']
    oracle = json.loads(raw)
    gamma = F(protocol['gamma'])
    assert gamma == F(15, 16)
    rows = []
    for head in protocol['heads']:
        network = rational_network(oracle['networks'][head['oracle_name']])
        network_sha = hashlib.sha256(canonical(network)).hexdigest()
        assert network_sha == head['network_sha256']
        for scale in [15, 240, 2400, 160000]:
            bound = protocol['domain'] * scale
            row = dict(name=head['name'], input_scale=scale,
                       input_integer_min=-bound, input_integer_max=bound,
                       input_order='A <= B; alpha=A/q, beta=B/q',
                       infinite_discounted_query_regret_bound=str(1 / ((1-gamma)*scale)),
                       network_sha256=network_sha)
            try:
                integer = integerize(network, scale, protocol['domain'])
                peak = F(integer['all_intermediates_absolute_bound'])
                assert peak.denominator == 1
                row.update(checked_integer_plan=True,
                           all_intermediate_absolute_bound=str(peak),
                           magnitude_bits=peak.numerator.bit_length(),
                           maximum_scale=max(n['scale'] for n in integer['nodes']),
                           largest_absolute_coefficient=max(
                               [abs(c) for n in integer['nodes'] for _, c in n.get('terms', [])] or [0]))
            except AssertionError as error:
                row.update(checked_integer_plan=False, error=str(error))
            rows.append(row)
    return dict(schema='hepta.wsp.query-scale-planning.v1',
                scope='Compile-time exact signed interval planning only on three fixed synthetic rational graphs. No new machine execution or finite-lattice sweep; mathematical regret assumes exact carried prefix and query-only monotone nearest rounding.',
                oracle_sha256=protocol['oracle_sha256'],
                compiler_script_sha256=hashlib.sha256((fixture / 'compile.py').read_bytes()).hexdigest(),
                planning_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                rows=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = plan(args.fixture)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(rows=len(result['rows']),
                          all_integer_plans_within_i64=all(r['checked_integer_plan'] for r in result['rows']),
                          result_sha256=hashlib.sha256(args.output.read_bytes()).hexdigest()), indent=2))
