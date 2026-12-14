"""Exhaust every legal synthetic preference pair on the actual HIA shared ELF.

Native node integers must equal an independently evaluated integer graph. Final
scores are additionally bound to the separate terminal-payoff oracle digests.
The complete lattice and continuous-domain proof have different stated scopes.
"""
from pathlib import Path
from fractions import Fraction as F
import argparse
import ctypes
import hashlib
import json
import platform
import sys
import time


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


class Machine:
    def __init__(self, root, name):
        self.plan = json.loads((root / f'{name}.plan.json').read_bytes())
        self.build = json.loads((root / f'{name}.build.json').read_bytes())
        network = json.loads((root / f'{name}.network.json').read_bytes())
        assert hashlib.sha256(canonical(self.plan)).hexdigest() == self.build['integer_plan_sha256']
        network_sha = hashlib.sha256(canonical(network)).hexdigest()
        assert network_sha == self.plan['network_sha256'] == self.build['network_sha256']
        source = (root / f'{name}.hepta').read_bytes()
        assert hashlib.sha256(source).hexdigest() == self.build['hia_source_sha256']
        binary = root / f'{name}.so'
        assert hashlib.sha256(binary.read_bytes()).hexdigest() == self.build['artifact_sha256']
        self.library = ctypes.CDLL(str(binary.resolve()))
        self.function = getattr(self.library, name)
        self.function.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
        self.function.restype = ctypes.c_uint32
        self.output = (ctypes.c_int64 * (len(self.plan['nodes']) + 2))()
        self.input = (ctypes.c_int64 * 2)()
        self.bytes = ctypes.sizeof(self.output)
        self.digest = hashlib.sha256()

    def native(self, alpha, beta):
        self.input[0], self.input[1] = alpha, beta
        assert self.function(self.input, 16, self.output, self.bytes) == 0
        values = list(self.output)
        self.digest.update(ctypes.string_at(self.output, self.bytes))
        return values

    def integer_reference(self, alpha, beta):
        values = []
        for node in self.plan['nodes']:
            op = node['kind']
            if op == 'input':
                value = (alpha, beta)[node['input']]
            elif op == 'constant':
                value = node['bias']
            elif op == 'relu':
                value = max(0, values[node['parent']])
            else:
                value = node['bias'] + sum(c * values[i] for i, c in node['terms'])
            values.append(value)
        scores = [(a, values[i] * (self.plan['action_common_scale'] // self.plan['nodes'][i]['scale']))
                  for a, i in self.plan['outputs']['scores']]
        action, best = max(scores, key=lambda item: item[1])
        return values + [action, best]

    def scores(self, values, scale):
        out = []
        for _, index in self.plan['outputs']['scores']:
            numerator, denominator = values[index] * scale, self.plan['nodes'][index]['scale']
            assert numerator % denominator == 0
            out.append(numerator // denominator)
        return out

    def refusals(self):
        self.input[0], self.input[1] = -60, 60
        cases = []
        for label, a, b, input_bytes, output_bytes in [
            ('input_extent', -60, 60, 15, self.bytes),
            ('output_extent', -60, 60, 16, self.bytes - 8),
            ('reversed_thresholds', 1, 0, 16, self.bytes),
            ('below_declared_domain', -136, 0, 16, self.bytes),
            ('above_declared_domain', 0, 136, 16, self.bytes),
        ]:
            ctypes.memset(self.output, 0xA5, self.bytes)
            before = ctypes.string_at(self.output, self.bytes)
            self.input[0], self.input[1] = a, b
            assert self.function(self.input, input_bytes, self.output, output_bytes) == 1
            assert ctypes.string_at(self.output, self.bytes) == before
            cases.append(label)
        return cases


def verify(root, theory):
    assert sys.byteorder == 'little' and platform.machine() == 'x86_64'
    original = theory.read_bytes()
    oracle = json.loads(original)
    assert hashlib.sha256(original).hexdigest() == '6305cc6fece7ac2cf7e5197cb97b21e3031c4249979471a406853426b3cc15b8'
    machines = [Machine(root, name) for name in ['wsp18_global', 'wsp18_second', 'wsp18_eight']]
    pair_digest, eight_digest = hashlib.sha256(), hashlib.sha256()
    table = oracle['independent_terminal_oracle']
    eight_table = oracle['eight_slot_oracle']
    total = 0
    start = time.perf_counter()
    for alpha in range(-135, 136):
        for beta in range(alpha, 136):
            values = []
            for machine in machines:
                native = machine.native(alpha, beta)
                assert native == machine.integer_reference(alpha, beta), (alpha, beta)
                values.append(native)
            row = [alpha, beta] + machines[0].scores(values[0], table['root_score_scale'])
            row += machines[1].scores(values[1], table['second_score_scale'])
            pair_digest.update((','.join(map(str, row)) + '\n').encode())
            eight = machines[2].scores(values[2], eight_table['root_score_scale'])
            assert len(eight) == 1
            eight_digest.update(f'{alpha},{beta},{eight[0]}\n'.encode())
            total += 1
    assert total == oracle['full_lattice']['pairs_checked'] == 36856
    assert pair_digest.hexdigest() == oracle['full_lattice']['oracle_sha256']
    assert eight_digest.hexdigest() == oracle['eight_slot_verification']['exact_oracle_sha256']
    elapsed = time.perf_counter() - start
    carried = []
    for row in oracle['carried_prefix_cases']:
        a, b = row['alpha_beta_integer']
        values = machines[1].native(a, b)
        assert values[-2] == row['expected_action']
        for (_, i), (action, expected) in zip(machines[1].plan['outputs']['scores'], row['scores']):
            assert F(values[i], machines[1].plan['nodes'][i]['scale']) == F(expected), action
        carried.append(dict(first_settled_instant=row['settled_instant'], alpha_beta_integer=[a, b],
                            action=values[-2], rights_after_reset=1))
    native = machines[0].native(-60, 60)
    index = machines[0].plan['outputs']['value']
    optimum = F(native[index], machines[0].plan['nodes'][index]['scale'])
    assert optimum == F(1697, 2400) and native[-2] == 1
    result = dict(schema='hepta.wsp.global-hia-machine.v1', synthetic=True,
                  input_scale=15, complete_preference_pairs=total, native_heads=3,
                  all_native_nodes_equal_integer_reference=True,
                  coefficient_or_input_rounding=False, pair_oracle_sha256=pair_digest.hexdigest(),
                  eight_oracle_sha256=eight_digest.hexdigest(),
                  independent_oracle_artifact_sha256=hashlib.sha256(original).hexdigest(),
                  exact_global_root_value=str(optimum), first_action=native[-2], carried_prefix=carried,
                  exact_episode_local_global_value='14359/24000',
                  exact_global_advantage=str(optimum - F(14359, 24000)),
                  lattice_seconds=elapsed, backend=platform.platform(),
                  heads=[dict(name=name, artifact_sha256=m.build['artifact_sha256'],
                              hia_source_sha256=m.build['hia_source_sha256'],
                              canonical_network_sha256=m.build['network_sha256'],
                              integer_plan_sha256=m.build['integer_plan_sha256'],
                              node_count=len(m.plan['nodes']),
                              successful_invocation_output_bytes_sha256=m.digest.hexdigest(),
                              refusal_cases=m.refusals(),
                              all_intermediates_absolute_bound=m.plan['all_intermediates_absolute_bound'])
                         for name, m in zip(['global_root', 'after_reset', 'four_slot_two_right_simplified'], machines)],
                  scope='Synthetic bounded-instant NDU across reset. Complete declared finite lattice, separately paired with exact continuous-domain region proof. No real cross-hour law, economic acceptance or production activation.')
    return result


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build', type=Path, required=True)
    p.add_argument('--theory', type=Path, required=True)
    a = p.parse_args()
    result = verify(a.build, a.theory)
    (a.build / 'verification.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
