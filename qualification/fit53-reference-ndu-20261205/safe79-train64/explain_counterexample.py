"""Explain the predeclared first NDU failure from sealed audit words; no forward."""
from fractions import Fraction as Q
from functools import lru_cache
from pathlib import Path
import hashlib
import json
import struct
import sys
import time
import traceback
import types

HERE = Path(__file__).resolve().parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def main():
    started = time.monotonic()
    deadline = started + 45
    plan_raw = (HERE / 'PLAN.json').read_bytes()
    assert len(sys.argv) == 2 and sha(plan_raw) == sys.argv[1]
    plan = json.loads(plan_raw)
    pins = {x['path']: x for x in plan['inputs']}
    report = {'status': 'RUNNING', 'model_forwards': 0, 'optimizer_calls': 0,
              'new_draws': 0, 'plan_sha256': sha(plan_raw), 'world_ordinal': 28,
              'native_state_index': 57, 'cumulative_cost_raw': 0}

    def read(path):
        path = Path(path)
        before = path.stat()
        assert not path.is_symlink() and path.is_file()
        raw = path.read_bytes()
        after = path.stat()
        assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        pin = pins[str(path)]
        assert len(raw) == pin['bytes'] and sha(raw) == pin['sha256']
        return raw

    try:
        for path in pins:
            read(path)
        helper = types.ModuleType('sealed_independent_ndu')
        helper.__file__ = plan['helper_path']
        exec(compile(read(plan['helper_path']), plan['helper_path'], 'exec'), helper.__dict__)
        request_raw = read(plan['prior_request_path'])
        request = json.loads(request_raw)
        previous = json.loads(read(plan['prior_response_path']))
        native = json.loads(read(plan['ndu_response_path']))
        complete_result = json.loads(read(plan['complete_result_path']))
        assert complete_result['aggregate']['first_bad_world_ordinal'] == 28
        selected_pair = complete_result['cases']['pair_14']
        assert selected_pair['ordinals'] == [28, 29]
        assert selected_pair['response_sha256'] == pins[plan['ndu_response_path']]['sha256']
        assert previous['request_sha256'] == sha(request_raw)
        audit = previous['worlds'][0]
        quality = native['quality']['worlds'][0]
        assert audit['public_sha256'] == quality['public_sha256'] == request['worlds'][0]['expected_public_sha256']
        assert previous['original_sha256'] == request['expected_original_sha256'] == plan['original_sha256']
        assert previous['candidate_sha256'] == request['expected_candidate_sha256'] == plan['candidate_sha256']
        assert native['original_sha256'] == plan['original_sha256'] and native['candidate_sha256'] == plan['candidate_sha256']
        assert sha(request['original_json'].encode()) == plan['original_sha256']
        assert sha(request['candidate_json'].encode()) == plan['candidate_sha256']
        assert sha(request['worlds'][0]['public_json'].encode()) == audit['public_sha256']
        assert sha(request['environment_reference_json'].encode()) == native['environment_reference_sha256']
        # Revalidate graph, score/action binding, the entire augmented closure,
        # all three exact value tables and their native digest for this world.
        complete, _ = helper.evaluate(audit, quality, deadline)
        report['world_complete_recheck'] = complete
        rows = audit['rows']
        selected = rows[57]
        witness = quality['first_counterexample_or_unresolved']
        assert witness['native_state_index'] == 57 and witness['cumulative_cost_raw'] == 0
        assert selected['state_sha256'] == witness['state_sha256'] == plan['state_sha256']
        assert (selected['baseline_action'], selected['candidate_action']) == (3, 4)
        contract = json.loads(read(plan['target_contract_path']))
        actions = contract['actions']
        assert actions == ['STOP', 'WAIT', 'READ', 'REPAIR', 'SUBMIT0', 'SUBMIT1']
        endpoints = [helper.probability(row['reference_endpoint_f64_le_hex']) for row in rows]

        def band(value):
            return {'exact': [str(x) for x in value], 'approx_display': [float(x) for x in value]}

        def add(a, b):
            return a[0] + b[0], a[1] + b[1]

        def scaled(probability, value):
            a, b = (x * value for x in probability)
            return min(a, b), max(a, b)

        def branches(i, action):
            result = []
            for e in rows[i]['branches']:
                if e['action'] != action:
                    continue
                target = e['next_native_state_index']
                assert rows[i]['state']['tick'] < rows[target]['state']['tick'] <= 6
                fee, = helper.words(e['fee_f64_le_hex'], 1)
                result.append((target, helper.probability(e['normalized_probability_f64_le_hex']),
                               fee, helper.round_fee(fee), e['fee_f64_le_hex']))
            assert result
            helper.vertices(tuple(x[1] for x in result))
            return result

        def policy_action(i, which):
            return rows[i][which + '_action']

        @lru_cache(maxsize=20000)
        def linear(i, which, use_q32):
            assert time.monotonic() < deadline
            action = policy_action(i, which)
            if action in helper.TERMINAL:
                return helper.terminal_value(endpoints[i], action, 0)
            values, masses = [], []
            for nxt, probability, fee, qfee, _ in branches(i, action):
                value = linear(nxt, which, use_q32)
                exact_fee = Q(qfee, helper.S) if use_q32 else fee
                values.append((value[0] - exact_fee, value[1] - exact_fee)); masses.append(probability)
            return helper.expectation(masses, values)

        @lru_cache(maxsize=20000)
        def clipped(i, cost, which):
            assert time.monotonic() < deadline and cost <= 6 * helper.S
            action = policy_action(i, which)
            if action in helper.TERMINAL:
                return helper.terminal_value(endpoints[i], action, cost)
            group = branches(i, action)
            return helper.expectation([x[1] for x in group],
                                      [clipped(x[0], cost + x[3], which) for x in group])

        def atoms(which):
            result = []
            frontier = [(57, [], [], Q(1), Q(1), Q(0), 0)]
            while frontier:
                assert time.monotonic() < deadline and len(frontier) + len(result) <= 4096
                i, path, fees, plo, phi, fsum, qsum = frontier.pop()
                action = policy_action(i, which)
                path = path + [{'native_state_index': i, 'state_sha256': rows[i]['state_sha256'],
                                'action': action, 'action_name': actions[action]}]
                if action not in helper.TERMINAL:
                    for nxt, probability, fee, qfee, word in branches(i, action):
                        edge = {'source': i, 'target': nxt, 'probability': band(probability),
                                'fee_f64_le_hex': word, 'fee_f64_exact': str(fee),
                                'fee_q32_raw': qfee, 'rounding_error_exact': str(Q(qfee, helper.S) - fee)}
                        frontier.append((nxt, path, fees + [edge], plo * probability[0], phi * probability[1],
                                         fsum + fee, qsum + qfee))
                    continue
                truth = [(None, (Q(1), Q(1)))] if action == 0 else [
                    (0, (1 - endpoints[i][1], 1 - endpoints[i][0])), (1, endpoints[i])]
                for bit, terminal_probability in truth:
                    probability = plo * terminal_probability[0], phi * terminal_probability[1]
                    payoff = Q(0) if bit is None else Q(1 if (action == 5) == bool(bit) else -1)
                    linear_f64 = payoff - fsum
                    linear_q32 = payoff - Q(qsum, helper.S)
                    ndu = max(Q(-1), linear_q32)
                    credit = ndu - linear_q32
                    assert credit >= 0 and abs(Q(qsum, helper.S) - fsum) <= Q(len(fees), 2 * helper.S)
                    result.append({'path': path, 'edges': fees, 'terminal_bit': bit,
                                   'terminal_payoff_exact': str(payoff), 'path_probability_enclosure': band(probability),
                                   'future_f64_cost_exact': str(fsum), 'future_q32_cost_raw': qsum,
                                   'linear_f64_path_payoff_exact': str(linear_f64),
                                   'linear_q32_path_payoff_exact': str(linear_q32),
                                   'ndu_path_payoff_exact': str(ndu), 'clipping_credit_exact': str(credit),
                                   'contributions': {name: band(scaled(probability, value)) for name, value in
                                       [('linear_f64', linear_f64), ('linear_q32', linear_q32), ('ndu', ndu), ('clipping_credit', credit)]}})
            return result

        summaries = {}
        for which in ('baseline', 'candidate'):
            raw_linear = linear(57, which, False)
            quantized_linear = linear(57, which, True)
            ndu = clipped(57, 0, which)
            assert ndu == helper.exact_band(witness[which + '_value'])
            path_atoms = atoms(which)
            sums = {}
            for name in ('linear_f64', 'linear_q32', 'ndu', 'clipping_credit'):
                values = [tuple(Q(x) for x in atom['contributions'][name]['exact']) for atom in path_atoms]
                sums[name] = (sum(v[0] for v in values), sum(v[1] for v in values))
            for name, dynamic in [('linear_f64', raw_linear), ('linear_q32', quantized_linear), ('ndu', ndu)]:
                assert sums[name][0] <= dynamic[0] <= dynamic[1] <= sums[name][1]
            summaries[which] = {'action': selected[which + '_action'],
                                'action_name': actions[selected[which + '_action']],
                                'linear_f64_value': band(raw_linear), 'linear_q32_value': band(quantized_linear),
                                'ndu_value': band(ndu), 'path_atoms': path_atoms,
                                'path_contribution_sum_enclosures': {k: band(v) for k, v in sums.items()}}
        linear_gain = helper.sub(linear(57, 'candidate', False), linear(57, 'baseline', False))
        quantized_gain = helper.sub(linear(57, 'candidate', True), linear(57, 'baseline', True))
        ndu_gain = helper.sub(clipped(57, 0, 'candidate'), clipped(57, 0, 'baseline'))
        assert ndu_gain == helper.exact_band(witness['joint_delta'])
        assert linear_gain[0] >= 0 and ndu_gain[1] < 0
        report.update(status='EXACT_COUNTEREXAMPLE_VERIFIED', policies=summaries,
                      public_schedule=json.loads(request['worlds'][0]['public_json']),
                      public_sha256=audit['public_sha256'], state=selected['state'],
                      state_sha256=selected['state_sha256'], legal=selected['legal'],
                      source_row=selected, native_ndu_witness=witness,
                      decoded_scores={which: {'f64_le_hex': selected[which + '_scores_f64_le_hex'],
                          'exact': [str(x) for x in helper.words(selected[which + '_scores_f64_le_hex'], 6)],
                          'approx_display': list(struct.unpack('<6d', bytes.fromhex(selected[which + '_scores_f64_le_hex'])))}
                          for which in ('baseline', 'candidate')},
                      linear_f64_advantage=band(linear_gain), linear_q32_advantage=band(quantized_gain),
                      clipped_ndu_delta=band(ndu_gain),
                      atom_identity='For every path, clipped_Q32_payoff = linear_Q32_payoff + clipping_credit. Probabilities are unchanged by clipping; path contribution boxes are conservative, not independently selectable outcomes.',
                      scope='Original state charges remain in policy features; C=0 is the declared additional cost context. REPAIR changes the sensor only. Fixed stored normalized reference law and unit-discount nonnegative-fee Q32 utility; no market or general NDU claim.')
        for path in pins:
            read(path)
        report['inputs_unchanged'] = True
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), traceback=traceback.format_exc())
    finally:
        report['wall_seconds'] = time.monotonic() - started
        raw = encoded(report)
        assert len(raw) <= 4 * 1024 ** 2
        with (HERE / 'RESULT.json').open('xb') as f:
            f.write(raw)
        print(json.dumps({'status': report['status'], 'result_sha256': sha(raw), 'bytes': len(raw),
                          'wall_seconds': report['wall_seconds'], 'error': report.get('error')}))
    return 0 if report['status'] == 'EXACT_COUNTEREXAMPLE_VERIFIED' else 1


if __name__ == '__main__':
    sys.exit(main())
