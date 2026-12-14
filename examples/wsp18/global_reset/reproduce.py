"""Rebuild and verify the declared synthetic cross-reset HIA fixture.

The source is the pinned theory artifact's exact integer graph. Positive node
scales recover its rational graph without approximation. The native compiler
then independently computes scales, signed intermediate bounds and HIA code.
"""
from fractions import Fraction as F
from pathlib import Path
import argparse
import hashlib
import json

from compile import build, canonical
from regions import verify as verify_regions
from verify_machine import verify as verify_machine


def rational_network(integer):
    result = []
    nodes = integer['nodes']
    for index, node in enumerate(nodes):
        op, scale = node['op'], node['scale']
        assert isinstance(scale, int) and scale > 0
        if op == 'input':
            value = ['input', node['input']]
        elif op == 'constant':
            value = ['constant', str(F(node['value'], scale))]
        elif op == 'relu':
            parent = node['source']
            assert 0 <= parent < index and nodes[parent]['scale'] == scale
            value = ['relu', parent]
        elif op == 'affine':
            assert all(0 <= i < index for i, _ in node['terms'])
            value = ['affine', str(F(node['bias'], scale)),
                     [[i, str(F(c * nodes[i]['scale'], scale))] for i, c in node['terms']]]
        else:
            raise ValueError(op)
        result.append(value)
    return dict(arithmetic='exact rational affine plus ReLU', inputs=['alpha', 'beta'],
                nodes=result, outputs=integer['outputs'])


def reproduce(fixture, compiler, pins, output):
    fixture = fixture.resolve(strict=True)
    protocol = json.loads((fixture / 'protocol.json').read_bytes())
    oracle_path = fixture / 'oracle.json'
    raw = oracle_path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == protocol['oracle_sha256']
    oracle = json.loads(raw)
    pin = json.loads(pins.read_bytes())
    assert pin['repo'] == protocol['compiler']['repository']
    assert pin['commit'] == protocol['compiler']['commit']
    output.mkdir(parents=True, exist_ok=True)
    helpers = (fixture / 'io.hepta').read_text()
    assert hashlib.sha256(helpers.encode()).hexdigest() == protocol['helpers_sha256']
    reports = []
    for head in protocol['heads']:
        network = rational_network(oracle['networks'][head['oracle_name']])
        assert hashlib.sha256(canonical(network)).hexdigest() == head['network_sha256']
        result, regions = verify_regions(network, second=head['second'], eight=head['eight'],
                                         domain=protocol['domain'])
        assert result['region_table_sha256'] == head['region_table_sha256']
        assert result['nondegenerate_convex_regions'] == head['continuous_regions']
        (output / (head['name'] + '.regions.json')).write_bytes(regions)
        (output / (head['name'] + '.verified.json')).write_text(json.dumps(result, indent=2) + '\n')
        built = build(network, compiler, pins, helpers, output, head['name'],
                      protocol['input_scale'], protocol['domain'])
        for key in ['hia_source_sha256', 'integer_plan_sha256', 'object_sha256']:
            assert built[key] == head[key], (head['name'], key)
        reports.append(dict(name=head['name'], network_sha256=head['network_sha256'],
                            continuous_regions=result['nondegenerate_convex_regions'],
                            region_table_sha256=result['region_table_sha256'],
                            artifact_sha256=built['artifact_sha256']))
    machine = verify_machine(output, oracle_path)
    (output / 'verification.json').write_text(json.dumps(machine, indent=2) + '\n')
    report = dict(schema='hepta.wsp.global-reproduction.v1', synthetic=True,
                  oracle_sha256=protocol['oracle_sha256'], compiler=protocol['compiler'],
                  complete_lattice_pairs=machine['complete_preference_pairs'], heads=reports,
                  all_continuous_outputs_equal=True, all_native_nodes_equal=True,
                  scope=machine['scope'])
    (output / 'reproduction.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--pins', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(reproduce(args.fixture, args.compiler, args.pins, args.output), indent=2))
