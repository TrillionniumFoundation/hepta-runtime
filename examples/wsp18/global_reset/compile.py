"""Compile a rational two-input ReLU DAG to checked integer HIA machine code.

Each node has its own positive scale. No division or coefficient rounding occurs
in the generated evaluator. An exact interval calculation bounds every native
multiply and partial sum before compilation. This is a synthetic research
fixture, independent of the frozen real-checkpoint controller menu.
"""
from fractions import Fraction as F
from pathlib import Path
from hashlib import sha1, sha256
import argparse
import json
import math
import sys


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def integerize(network, input_scale=15, domain=9):
    assert isinstance(input_scale, int) and input_scale > 0
    assert domain > 0
    assert network['nodes'][:2] == [['input', 0], ['input', 1]]
    scales, intervals, nodes = [], [], []
    maximum = 0
    for index, node in enumerate(network['nodes']):
        kind = node[0]
        if kind == 'input':
            assert node[1] in (0, 1)
            scale = input_scale
            lo, hi = F(-domain), F(domain)
            spec = dict(kind=kind, input=node[1])
            peak = domain * scale
        elif kind == 'constant':
            lo = hi = F(node[1])
            scale = lo.denominator
            spec = dict(kind=kind, bias=lo.numerator)
            peak = abs(lo.numerator)
        elif kind == 'relu':
            parent = node[1]
            assert 0 <= parent < index
            scale = scales[parent]
            lo, hi = [max(F(0), v) for v in intervals[parent]]
            spec = dict(kind=kind, parent=parent)
            peak = max(abs(lo), abs(hi)) * scale
        elif kind == 'affine':
            bias = F(node[1])
            terms = [(int(i), F(w)) for i, w in node[2]]
            assert all(0 <= i < index for i, _ in terms)
            scale = math.lcm(bias.denominator,
                             *((w / scales[i]).denominator for i, w in terms))
            assert (bias * scale).denominator == 1
            integer_terms = []
            lo = hi = bias
            peak = abs(bias * scale)
            for i, weight in terms:
                coefficient = weight * scale / scales[i]
                assert coefficient.denominator == 1
                assert -(2**63) <= coefficient.numerator < 2**63
                integer_terms.append([i, coefficient.numerator])
                low, high = sorted(weight * x for x in intervals[i])
                peak = max(peak, max(abs(low), abs(high)) * scale)
                lo += low
                hi += high
                peak = max(peak, max(abs(lo), abs(hi)) * scale)
            spec = dict(kind=kind, bias=int(bias * scale), terms=integer_terms)
        else:
            raise ValueError(kind)
        assert scale > 0 and peak < 2**63, (index, scale, peak)
        if 'bias' in spec:
            assert -(2**63) <= spec['bias'] < 2**63
        maximum = max(maximum, peak)
        spec.update(scale=scale, lower=str(lo), upper=str(hi),
                    maximum_intermediate=str(peak))
        nodes.append(spec)
        scales.append(scale)
        intervals.append((lo, hi))
    scores = network['outputs']['scores']
    common = math.lcm(*(scales[i] for _, i in scores))
    for _, i in scores:
        assert 0 <= i < len(nodes)
        assert 0 <= common // scales[i] < 2**63
        peak = max(abs(x) for x in intervals[i]) * common
        assert peak < 2**63
        maximum = max(maximum, peak)
    return dict(schema='hepta.wsp.integer-relu-dag.v1', input_scale=input_scale,
                domain=str(domain), network_sha256=sha256(canonical(network)).hexdigest(),
                nodes=nodes, outputs=network['outputs'], action_common_scale=common,
                all_intermediates_absolute_bound=str(maximum),
                exactness='Exact rational DAG on the declared input lattice; no fixed-point rounding.')


class Emitter:
    def __init__(self):
        self.number = 0
        self.lines = []

    def fresh(self):
        self.number += 1
        return 'r' + str(self.number)

    def op(self, kind, operation, values=(), attributes=None):
        name = self.fresh()
        suffix = '' if attributes is None else ' ' + json.dumps(attributes, separators=(',', ':'))
        self.lines.append(f'  {name}:{kind} = {operation}({",".join(values)}){suffix}')
        return name

    def constant(self, value, kind='i64'):
        return self.op(kind, 'const', attributes=dict(value=int(value)))

    def put(self, out, index, value):
        at = self.constant(index)
        self.lines.append(f'  _ = call({out},{at},{value}) {{"function":"put64"}}')


def hia_source(plan, helpers, name):
    e = Emitter()
    source, output = e.fresh(), e.fresh()
    signature = f'{source}:readbuf,{output}:mutbuf'
    e.lines += [f'fn {name}({signature}) -> (u32) effects(read,write,trap) entry(entry)',
                f'block entry({signature})']
    in_size = e.op('usize', 'buffer.len', [source])
    out_size = e.op('usize', 'buffer.len', [output])
    a = e.op('bool', 'compare.ne', [in_size, e.constant(16, 'usize')])
    b = e.op('bool', 'compare.ne', [out_size, e.constant((len(plan['nodes']) + 2) * 8, 'usize')])
    bad = e.op('bool', 'bool.or', [a, b])
    e.lines.append(f'  branch {bad} bad() read({source},{output})')
    source, output = e.fresh(), e.fresh()
    e.lines.append(f'block read({source}:readbuf,{output}:mutbuf)')
    alpha = e.op('i64', 'call', [source, e.constant(0)], dict(function='get64'))
    beta = e.op('i64', 'call', [source, e.constant(1)], dict(function='get64'))
    bound = F(plan['domain']) * plan['input_scale']
    assert bound.denominator == 1
    low, high = e.constant(-bound), e.constant(bound)
    bad = e.op('bool', 'compare.gt', [alpha, beta])
    for value in (alpha, beta):
        for comparison, limit in [('compare.lt', low), ('compare.gt', high)]:
            invalid = e.op('bool', comparison, [value, limit])
            bad = e.op('bool', 'bool.or', [bad, invalid])
    e.lines.append(f'  branch {bad} bad() calculate({output},{alpha},{beta})')
    output, alpha, beta = e.fresh(), e.fresh(), e.fresh()
    e.lines.append(f'block calculate({output}:mutbuf,{alpha}:i64,{beta}:i64)')
    zero = e.constant(0)
    values = []
    for i, node in enumerate(plan['nodes']):
        kind = node['kind']
        if kind == 'input':
            value = (alpha, beta)[node['input']]
        elif kind == 'constant':
            value = e.constant(node['bias'])
        elif kind == 'relu':
            parent = values[node['parent']]
            positive = e.op('bool', 'compare.gt', [parent, zero])
            value = e.op('i64', 'select', [positive, parent, zero])
        else:
            value = e.constant(node['bias'])
            for parent, coefficient in node['terms']:
                term = e.op('i64', 'int.mul.checked', [values[parent], e.constant(coefficient)])
                value = e.op('i64', 'int.add.checked', [value, term])
        values.append(value)
        e.put(output, i, value)
    best, action = None, None
    for side, index in plan['outputs']['scores']:
        ratio = plan['action_common_scale'] // plan['nodes'][index]['scale']
        score = e.op('i64', 'int.mul.checked', [values[index], e.constant(ratio)])
        side_value = e.constant(side)
        if best is None:
            best, action = score, side_value
        else:
            better = e.op('bool', 'compare.gt', [score, best])
            best = e.op('i64', 'select', [better, score, best])
            action = e.op('i64', 'select', [better, side_value, action])
    e.put(output, len(values), action)
    e.put(output, len(values) + 1, best)
    ok = e.constant(0, 'u32')
    e.lines += [f'  ret({ok})', 'block bad()']
    failure = e.constant(1, 'u32')
    e.lines += [f'  ret({failure})', 'end']
    return ('hia-asm.v1 hepta.hia.program.v8 ' + name + '\n' + helpers +
            '\n'.join(e.lines) + '\n').encode()


def build(network, compiler, pins, helpers, output, name, input_scale=15, domain=9):
    pin = json.loads(pins.read_bytes())
    compiler = compiler.resolve(strict=True)
    for path, expected in pin['blobs'].items():
        b = (compiler / path).read_bytes()
        assert sha1(b'blob ' + str(len(b)).encode() + b'\0' + b).hexdigest() == expected, path
    plan = integerize(network, input_scale, domain)
    source = hia_source(plan, helpers, name)
    output.mkdir(parents=True, exist_ok=True)
    (output / f'{name}.hepta').write_bytes(source)
    (output / f'{name}.network.json').write_bytes(canonical(network))
    (output / f'{name}.plan.json').write_text(json.dumps(plan, indent=2) + '\n')
    sys.path.insert(0, str(compiler))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import build_program_machine
    result = build_program_machine(assemble_program(source), output / f'{name}.so',
                                   foreign_buffer_exports=((name, 1 << 20),))
    assert result['claims']['direct_machine_code'] and not result['claims']['fallback_used']
    result.update(network_sha256=plan['network_sha256'], hia_source_sha256=sha256(source).hexdigest(),
                  integer_plan_sha256=sha256(canonical(plan)).hexdigest(),
                  compiler_commit=pin['commit'], compiler_blobs_verified=len(pin['blobs']),
                  nodes=len(plan['nodes']), relus=sum(n['kind'] == 'relu' for n in plan['nodes']),
                  input_scale=input_scale, input_domain=str(domain),
                  all_intermediates_absolute_bound=plan['all_intermediates_absolute_bound'])
    (output / f'{name}.build.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('network', type=Path)
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--pins', type=Path, required=True)
    parser.add_argument('--helpers', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--name', default='wsp18_global')
    parser.add_argument('--input-scale', type=int, default=15)
    parser.add_argument('--domain', type=int, default=9)
    args = parser.parse_args()
    result = build(json.loads(args.network.read_bytes()), args.compiler, args.pins,
                   args.helpers.read_text(), args.output, args.name, args.input_scale, args.domain)
    print(json.dumps({k: result[k] for k in ['artifact_sha256', 'compiler_commit', 'nodes', 'relus',
                                            'all_intermediates_absolute_bound']}, indent=2))
