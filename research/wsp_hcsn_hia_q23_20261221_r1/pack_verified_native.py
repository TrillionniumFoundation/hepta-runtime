"""Pack the fixed head from retained native returns; no new model/native run."""
from pathlib import Path
from fractions import Fraction
import hashlib
import json
import math
import os
import resource
import struct
import time

ROOT = Path('/home/agent/wsp_hcsn_hia_q23_fold_20261221_v1')


def need(value, message):
    if not value:
        raise ValueError(message)


def read_pinned(relative, sha256):
    data = (ROOT / relative).read_bytes()
    need(hashlib.sha256(data).hexdigest() == sha256, 'SHA: ' + relative)
    return data


def save(path, data):
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    return {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def fraction(record):
    return Fraction(int(record['numerator']), int(record['denominator']))


def main():
    began, cpu = time.monotonic(), time.process_time()
    protocol = json.loads(read_pinned('NATIVE_PROTOCOL_FROZEN.private.json',
        '3dfe8869bbad15c2b96b1067b875a02c87f32fd6c06179d825617ff8611432ba'))
    for row in protocol['source_and_input_files']:
        need(len(read_pinned(row['path'], row['sha256'])) == row['bytes'], 'source size')
    m = json.loads(read_pinned('receipts/MEASUREMENTS.private.json',
        'be9bd550442705615780fdfab53192044172e3ddb34b8f52e5aa7f1f84d4f8da'))
    ev = json.loads(read_pinned('receipts/EVALUATION_RECEIPT.json',
        '3ab7d9838820c0989d8e3a61624131b8db9500c7eaf883fdecf3f2545e7f807a'))
    cost = json.loads(read_pinned('receipts/FULL_COST_LEDGER.private.json',
        '51b6ac530154346c24758490cb6e026f938b75fd1b3924762a5914e1ead76a3b'))
    need(all(ev[k] is True for k in ['planned_workload_complete','report_complete','termination_confirmed'])
         and ev['adopted'] is False and ev['outcome'] == 'unchanged', 'complete evaluation')
    need(m['planned_workload_complete'] is True and m['planned_cases'] == 115
         and m['outcome'] == 'unchanged', 'complete measurement')
    need(m['baseline_artifact'] == m['candidate_artifact']
         and m['candidate_artifact']['sha256'] == '3d2ab02fa291fa6cfee9c555dd761c521c8f6b595bd02f9ef56a2cb823583ce4',
         'one fixed ELF')
    workload = json.loads((ROOT / 'prepared/ACTUAL_WORKLOAD.private.json').read_bytes())
    expected = json.loads((ROOT / 'prepared/EXPECTED_WEIGHTS_AND_BOUNDS.private.json').read_bytes())
    observations = m['observations']
    need(len(expected) == 90 and len(workload['cases']) == len(observations) == 115
         and workload['repetitions'] == 1 and workload['warmup_iterations'] == 0, 'frozen counts')
    for i, (case, obs) in enumerate(zip(workload['cases'], observations)):
        need(obs['index'] == i and obs['function'] == case['function']
             and obs['arguments'] == case['arguments'], 'exact arguments: ' + str(i))
        wanted = case['expected']
        for name in ['baseline_native','candidate_native','baseline_vm','candidate_vm']:
            actual = obs[name]
            need(actual['status'] == wanted['status'], 'status: ' + str(i) + '/' + name)
            if wanted['status'] == 'returned':
                need(actual['values'] == wanted['values'], 'value: ' + str(i) + '/' + name)
                if name.endswith('_native'):
                    need(actual['mismatch'] is False, 'native mismatch')
            else:
                need(i in [113, 114], 'only predefined overflow cases')
                need(actual['returncode'] == -6 if name.endswith('_native')
                     else actual['trap_code'] == 'overflow', 'trap boundary')
    need(set(m['native_runs']) == {'baseline','candidate'}, 'two fixed roles')
    for run in m['native_runs'].values():
        normal, report = run['normal'], run['normal']['report']
        # The retained runner reports status=returned, not an RPC status.
        need(normal['status'] == 'returned' and normal['returncode'] == 0
             and normal['started'] is True and normal['termination_confirmed'] is True
             and report['complete'] is True and report['warmup'] == 0 and report['repetitions'] == 1
             and report['completed_cases'] == report['measured_calls'] == report['planned_cases'] == 113,
             'normal execution complete')
        need(len(run['traps']) == 2, 'two traps per role')
        for trap, index in zip(run['traps'], [113, 114]):
            need(trap['index'] == index and trap['status'] == 'trapped'
                 and trap['started'] is True and trap['returncode'] == -6
                 and trap['termination_confirmed'] is True, 'isolated trap complete')
    raw = (ROOT / 'inputs/raw.hcsnq').read_bytes()
    old_file = (ROOT / 'inputs/primary.hcsnq').read_bytes()
    need(len(raw) == len(old_file) == 1526 and raw[:806] == old_file[:806], 'raw body unchanged')
    old_weights = struct.unpack('<90d', old_file[806:])
    weights, rows = [], []
    for i, record in enumerate(expected):
        need((record['row'],record['column']) == divmod(i, 10), 'row major coordinate')
        integer = observations[i]['candidate_native']['values'][0]
        exponent = record['binary_scale_exponent']
        need(type(integer) is int and abs(integer) < 2**50
             and integer == record['integer_dot'], 'actual native integer')
        need(type(exponent) is int and -400 <= exponent <= 400, 'binary exponent')
        exact = Fraction(integer) * Fraction(2) ** exponent
        value = math.ldexp(float(integer), exponent)
        need(math.isfinite(value) and Fraction(value) == exact
             and value.hex() == record['expected_F64_hex'], 'exact binary64 representation')
        need(old_weights[i].hex() == record['old_F64_hex'], 'old coordinate')
        error = abs(Fraction(value) - Fraction(old_weights[i]))
        bound = fraction(record['actual_file_error_bound'])
        need(error == fraction(record['actual_file_absolute_error']) and error <= bound,
             'exact frozen error bound')
        weights.append(value)
        rows.append({'index':i,'native_integer':integer,'binary_exponent':exponent,
                     'F64_hex':value.hex(),'absolute_error':float(error),'absolute_error_bound':float(bound)})
    candidate = raw[:806] + struct.pack('<90d', *weights)
    need(len(candidate) == 1526 and candidate[:806] == raw[:806], 'actual model prefix')
    out = ROOT / 'materialized'
    out.mkdir()
    candidate_pin = save(out / 'all_fit_stitch_ols_q23_hia.hcsnq', candidate)
    mapping_pin = save(out / 'NATIVE_RETURN_TO_F64.private.json',
        (json.dumps(rows,sort_keys=True,indent=2,allow_nan=False)+'\n').encode())
    for row in protocol['source_and_input_files']:
        read_pinned(row['path'], row['sha256'])
    result = {
        'schema':'hepta.hcsn.q23.native-materialization.v1','status':'COMPLETE',
        'candidate':candidate_pin,'native_return_mapping':mapping_pin,
        'source_checks':len(protocol['source_and_input_files']),'workload_cases_verified':115,
        'actual_weight_values_consumed':90,'unchanged_prefix_bytes':806,
        'head_words_changed_vs_float_OLS':sum(a.hex()!=b.hex() for a,b in zip(weights,old_weights)),
        'maximum_weight_absolute_error':max(r['absolute_error'] for r in rows),
        'maximum_weight_absolute_error_bound':max(r['absolute_error_bound'] for r in rows),
        'prior_event_native_return_calls':226,'prior_event_native_trap_calls':4,
        'prior_event_VM_cases':230,'prior_event_native_child_processes':6,
        'this_event_native_calls':0,'this_event_model_forwards':0,'this_event_gradient_steps':0,
        'this_event_test_rows_read':0,'quality_admission':False,'independent_ISA_refinement_proved':False,
        'full_search_cost_complete':cost['full_search_cost_complete'],
        'CPU_seconds':time.process_time()-cpu,'wall_seconds':time.monotonic()-began,
        'max_RSS_bytes_linux':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024,
        'timing_scope':'pack and complete inputs/retained results check; excludes final result serialization',
    }
    save(out / 'MATERIALIZATION_RESULT.json',
         (json.dumps(result,sort_keys=True,indent=2,allow_nan=False)+'\n').encode())
    print(json.dumps(result,sort_keys=True,allow_nan=False))


if __name__ == '__main__':
    main()
