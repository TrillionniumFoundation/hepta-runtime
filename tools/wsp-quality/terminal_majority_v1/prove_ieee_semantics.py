"""Relate the retained scalar HIA Core to IEEE-754 binary64 decisions.

This proof checks the actual Core file, not a transcription of its outputs.
It relies on the explicitly identified Z3 and the small interpreter below.
The separate HIA lowering proof binds this same Core to the retained ELF.
"""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import sys
import time
import z3

CORE_SHA = 'ccad7143de5da67d7049c47f6d753bcb2f390a891ff034823ca746b323824fc0'
NATIVE_SHA = '3539835eccac3b854d042e3fd8ca47a00205a12d42aacdb9581b075678e1a420'

def pin(path):
    raw = Path(path).read_bytes()
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def interpret(core, action, probability):
    assert core['schema'] == 'hepta.hia.program.v8'
    assert core['exports'] == ['wsp_terminal_majority']
    assert len(core['functions']) == 1
    fn = core['functions'][0]
    assert fn['effects'] == [] and fn['returns'] == ['u64']
    assert fn['params'] == [{'name': 'parent_action', 'type': 'u64'},
                            {'name': 'probability_bits', 'type': 'u64'}]
    assert len(fn['blocks']) == 1
    block = fn['blocks'][0]
    assert fn['entry'] == block['id'] == 'entry'
    assert block['params'] == fn['params']
    assert len(block['ops']) == 18
    env = {'parent_action': action, 'probability_bits': probability}
    for op in block['ops']:
        assert len(op['out']) == 1
        output = op['out'][0]
        assert output['name'] not in env
        args = [env[name] for name in op['args']]
        name = op['op']
        if name == 'const':
            assert not args and output['type'] == 'u64'
            value = op['attrs']['value']
            assert type(value) is int and 0 <= value < 2**64
            expression = z3.BitVecVal(value, 64)
        else:
            assert op['attrs'] == {}
            if name == 'compare.le': expression = z3.ULE(*args)
            elif name == 'compare.ge': expression = z3.UGE(*args)
            elif name == 'compare.gt': expression = z3.UGT(*args)
            elif name == 'compare.eq': expression = args[0] == args[1]
            elif name == 'bool.and': expression = z3.And(*args)
            elif name == 'bool.or': expression = z3.Or(*args)
            elif name == 'select': expression = z3.If(*args)
            else: raise ValueError('unsupported Core operation: ' + name)
        if output['type'] == 'u64': assert z3.is_bv(expression) and expression.size() == 64
        elif output['type'] == 'bool': assert z3.is_bool(expression)
        else: raise ValueError('unsupported Core type')
        env[output['name']] = expression
    assert block['term']['op'] == 'ret' and len(block['term']['values']) == 1
    return env[block['term']['values'][0]], env

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    start, cpu = time.monotonic(), time.process_time()
    core_pin = pin(args.core)
    assert core_pin['sha256'] == CORE_SHA
    core = json.loads(args.core.read_bytes())
    action, word = z3.BitVecs('parent_action probability_bits', 64)
    actual, env = interpret(core, action, word)
    probability = z3.fpBVToFP(word, z3.Float64())
    zero = z3.FPVal(0, z3.Float64())
    one = z3.FPVal(1, z3.Float64())
    half = z3.FPVal(0.5, z3.Float64())
    valid = z3.And(z3.Not(z3.fpIsNaN(probability)), z3.Not(z3.fpIsInf(probability)),
                   z3.fpGEQ(probability, zero), z3.fpLEQ(probability, one))
    u = lambda n: z3.BitVecVal(n, 64)
    reference = z3.If(z3.UGT(action, u(5)), u(7),
        z3.If(z3.Not(valid), u(6),
            z3.If(z3.ULT(action, u(4)), action,
                z3.If(z3.fpGT(probability, half), u(5), u(4)))))
    queries = [
        ('all_words_reference_counterexample', actual != reference, 'unsat'),
        ('probability_validity_counterexample', env['probability_valid'] != valid, 'unsat'),
        ('valid_nonterminal_preservation_counterexample',
         z3.And(valid, z3.ULE(action, u(3)), actual != action), 'unsat'),
        ('valid_terminal_nonempty', z3.And(valid, action == u(4)), 'sat'),
        ('invalid_probability_nonempty', z3.And(z3.Not(valid), action == u(5)), 'sat'),
        ('strict_majority_nonempty', z3.And(valid, z3.fpGT(probability, half), action == u(4)), 'sat'),
    ]
    checks = []
    for name, formula, expected in queries:
        solver = z3.Solver()
        solver.set(timeout=10000)
        solver.add(formula)
        query_file = args.out / (name + '.smt2')
        query_file.write_text(solver.to_smt2())
        qcpu, qwall = time.process_time(), time.monotonic()
        status = str(solver.check())
        check = {'name': name, 'expected': expected, 'status': status,
                 'query': pin(query_file), 'CPU_seconds': time.process_time() - qcpu,
                 'wall_seconds': time.monotonic() - qwall}
        if status == 'sat':
            model = solver.model()
            check['witness_u64_hex'] = {
                'parent_action': f'{model.eval(action, model_completion=True).as_long():016x}',
                'probability_bits': f'{model.eval(word, model_completion=True).as_long():016x}'}
        if status == 'unknown': check['reason_unknown'] = solver.reason_unknown()
        checks.append(check)
        (args.out / 'CHECKS.private.json').write_text(json.dumps(checks, indent=2, sort_keys=True) + '\n')
        assert status == expected, (name, status, expected)
    libraries = sorted({line.split()[-1] for line in Path('/proc/self/maps').read_text().splitlines()
                        if 'libz3' in line and '/' in line})
    assert len(libraries) == 1
    result = {
        'schema': 'hepta.wsp.terminal-ieee-core-proof.v1', 'proved': True,
        'domain': 'all 2^128 pairs of u64 action and IEEE-754 binary64 bit words',
        'core': core_pin, 'source': pin(__file__), 'native_sha256_for_separate_lowering_proof': NATIVE_SHA,
        'checker': {'name': 'Z3', 'version': z3.get_version_string(),
                    'python': platform.python_version(), 'binding': pin(z3.__file__),
                    'library': pin(libraries[0])},
        'checks': checks, 'new_native_calls': 0, 'new_Actor_calls': 0, 'new_worlds': 0,
        'CPU_seconds': time.process_time() - cpu, 'wall_seconds': time.monotonic() - start,
        'semantics': {
            'invalid_action': 'action > 5 returns 7, before probability validation',
            'invalid_probability': 'otherwise NaN, infinity or outside [0,1] returns 6',
            'valid_nonterminal': 'actions 0..3 unchanged',
            'valid_terminal': 'actions 4/5 map to 5 iff probability > 0.5, otherwise 4',
            'signed_zero': 'both zero signs are valid and select side 0 at terminal decisions'},
        'assumptions': [
            'The pinned small Core interpreter implements the admitted unsigned scalar operations faithfully.',
            'The identified Python runtime and Z3 bit-vector/floating-point semantics are trusted.',
            'The independent machine proof separately binds this exact Core to the retained ELF under its explicit ABI/loader assumptions.'],
        'unproved': [
            'No posterior accuracy, calibration, trajectory quality, market profit or global NDU claim.',
            'No kernel-checked proof of Z3, Python or complete hardware floating-point behavior.',
            'No rollout or holdout is added by this semantic verification.']}
    (args.out / 'RESULT.public.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'proved': True, 'queries': len(checks), 'CPU_seconds': result['CPU_seconds']}))

if __name__ == '__main__':
    main()
