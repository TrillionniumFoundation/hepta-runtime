"""One frozen candidate, complete 64 TRAIN schedules, exact cost-only NDU.

This is a new objective evaluation of pre-existing immutable requests, not a
weight search, fresh draw, independent holdout, full Runtime owner or adoption.
"""
from fractions import Fraction as Q
from pathlib import Path
import hashlib
import gzip
import json
import os
import re
import resource
import shutil
import signal
import struct
import subprocess
import sys
import time
import traceback
import types

TASK = Path('/home/qian-qi/work/wsp-fit53-reference-ndu-20261205-v3')
HERE = Path(__file__).resolve().parent
PROFILE = 'hepta.joint-renewal.fit53-fixed-reference-cost-only-ndu-guard.v1'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def load_module(path, pin, name):
    raw = path.read_bytes()
    assert sha(raw) == pin
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def main():
    os.umask(0o077)
    started = time.monotonic()
    deadline = started + 540
    plan_raw = (HERE / 'PLAN.json').read_bytes()
    assert len(sys.argv) == 2 and sha(plan_raw) == sys.argv[1]
    plan = json.loads(plan_raw)
    pins = {p['path']: p for p in plan['inputs'] + plan['sources']}
    assert len(pins) == len(plan['inputs']) + len(plan['sources'])
    output = HERE / 'output'
    output.mkdir(mode=0o700, exist_ok=False)
    report = {'schema': 'hepta.fit53-safe79-train64-cost-only-ndu.v1', 'status': 'RUNNING',
              'plan_sha256': sha(plan_raw), 'phase': 'preflight', 'cases': {},
              'native_invocations': 0, 'optimizer_calls': 0, 'new_draws': 0,
              'gpu_used': False, 'full_runtime_owner_qualified': False,
              'production_eligible': False, 'incumbent_adoption': False,
              'probabilities': {}, 'fresh64_accessed': False,
              'train_world_count': 64, 'weight_edit_count': 79, 'new_model_fitting': False}
    def save():
        used = sum(p.stat().st_size for p in output.iterdir()
                   if p.is_file() and p.name != 'RESULT.json')
        report['other_output_bytes'] = used
        payload = encoded(report)
        if used + len(payload) > plan['expected_new_output_bytes_upper']:
            report.update(status='FAIL', error='final receipt exceeds reserved output budget')
            payload = encoded({k: report.get(k) for k in
                ('schema', 'status', 'error', 'phase', 'plan_sha256', 'native_invocations',
                 'wall_seconds', 'other_output_bytes')})
        assert used + len(payload) <= plan['expected_new_output_bytes_upper']
        (output / 'RESULT.json').write_bytes(payload)
    def read(path):
        path = Path(path)
        expected = pins[str(path)]
        stat = path.stat()
        assert path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        after = path.stat()
        assert (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns) == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        assert sha(raw) == expected['sha256'] and len(raw) == expected['bytes'], str(path)
        return raw
    save()
    try:
        for path in pins:
            read(path)
        report['disk_free_before'] = shutil.disk_usage(TASK).free
        assert report['disk_free_before'] >= 512 * 1024 ** 2
        resource.setrlimit(resource.RLIMIT_AS, (2 * 1024 ** 3,) * 2)
        resource.setrlimit(resource.RLIMIT_CPU, (520, 525))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError('qualification wall budget')))
        signal.setitimer(signal.ITIMER_REAL, 550)
        source_manifest = json.loads(read(TASK / 'COMPILED_SOURCE_MANIFEST_V3.json'))
        for path, pin in source_manifest.items():
            raw = (TASK / path).read_bytes()
            assert sha(raw) == pin['sha256'] and len(raw) == pin['bytes']
        source = read(TASK / 'qualification/fit53-reference-ndu-20261205/reader/src/source_identity.rs').decode()
        names = re.findall(r'\(\s*"([^\"]+)",\s*include_bytes!\(', source)
        assert len(names) == 13
        digest = hashlib.sha256(b'hepta.fit53-reference-ndu-reader-source.v1\0')
        for name in names:
            raw = (TASK / name).read_bytes()
            digest.update(struct.pack('<Q', len(name.encode()))); digest.update(name.encode())
            digest.update(struct.pack('<Q', len(raw))); digest.update(raw)
        assert digest.hexdigest() == plan['implementation_sha256']
        binary = Path(plan['binary_path'])
        read(binary)
        checker = load_module(HERE / 'independent_ndu.py', pins[str(HERE / 'independent_ndu.py')]['sha256'], 'exact_ndu_independent')
        decimal = load_module(HERE / 'normalized_readback_original.py', pins[str(HERE / 'normalized_readback_original.py')]['sha256'], 'decimal_reference_pin')
        probability = load_module(HERE / 'reference_readback.py', pins[str(HERE / 'reference_readback.py')]['sha256'], 'independent_probability_pin')
        probability.d = decimal
        packet_raw = read(plan['packet_path'])
        packet = json.loads(packet_raw)
        baseline = read(plan['baseline_path'])
        fixed_candidate = read(plan['candidate_path'])
        assert sha(fixed_candidate) == plan['candidate_sha256']
        assert [c['ordinals'] for c in plan['cases']] == [[i, i + 1] for i in range(0, 64, 2)]
        assert len(plan['cases']) == 32
        prior_result = json.loads(read(plan['prior_native_result_path']))
        assert prior_result['status'] == 'COMPARISON_COMPLETED'
        assert prior_result['candidate_sha256'] == sha(fixed_candidate)
        assert prior_result['original_sha256'] == sha(baseline)
        assert prior_result['native_model_calls'] == 32
        assert len(prior_result['calls']) == 32
        for case, call in zip(plan['cases'], prior_result['calls']):
            assert case['ordinals'] == call['ordinals']
            for name in ('request', 'response'):
                assert case['prior_' + name + '_path'] == call[name]['path']
                assert pins[call[name]['path']]['sha256'] == call[name]['sha256']
                assert pins[call[name]['path']]['bytes'] == call[name]['bytes']
        all_checks, all_gains, seen_worlds = [], [], set()
        report['phase'] = 'inputs_bound'
        report['source_manifest_sha256'] = pins[str(TASK / 'COMPILED_SOURCE_MANIFEST_V3.json')]['sha256']
        report['binary_sha256'] = pins[str(binary)]['sha256']
        report['implementation_sha256'] = digest.hexdigest()
        def invoke(label, request, expected_success):
            raw = encoded(request)
            assert len(raw) <= 4 * 1024 ** 2 and time.monotonic() < deadline
            compressed = gzip.compress(raw, compresslevel=1, mtime=0)
            used = sum(p.stat().st_size for p in output.iterdir() if p.is_file())
            reserve = len(compressed) + 8 * 1024 ** 2 + 64 * 1024 + 16 * 1024 ** 2
            assert used + reserve <= plan['expected_new_output_bytes_upper'], 'per-call output reserve'
            assert shutil.disk_usage(HERE).free >= reserve + 64 * 1024 ** 2, 'final disk reserve'
            (output / (label + '.request.json.gz')).write_bytes(compressed)
            report['native_invocations'] += 1
            report['phase'] = 'native:' + label
            save()
            t = time.monotonic()
            p = subprocess.run([str(binary)], input=raw, capture_output=True,
                               timeout=min(40, max(1, deadline - time.monotonic())), cwd=TASK)
            assert len(p.stdout) <= 8 * 1024 ** 2 and len(p.stderr) <= 64 * 1024
            (output / (label + '.response.json')).write_bytes(p.stdout)
            (output / (label + '.stderr')).write_bytes(p.stderr)
            receipt = {'exit_code': p.returncode, 'wall_seconds': time.monotonic() - t,
                       'request_sha256': sha(raw), 'request_bytes': len(raw),
                       'request_gzip_sha256': sha(compressed), 'request_gzip_bytes': len(compressed),
                       'response_sha256': sha(p.stdout),
                       'response_bytes': len(p.stdout), 'stderr_sha256': sha(p.stderr)}
            if not expected_success:
                assert p.returncode != 0 and not p.stdout
                receipt['expected_rejection'] = True
                receipt['error'] = p.stderr.decode()
                return receipt, None
            assert p.returncode == 0, (label, p.stderr.decode())
            value = json.loads(p.stdout)
            assert value['request_sha256'] == sha(raw) and value['original_sha256'] == request['expected_original_sha256']
            assert value['candidate_sha256'] == request['expected_candidate_sha256']
            assert value['environment_reference_sha256'] == request['expected_environment_reference_sha256']
            assert value['profile'] == PROFILE and value['source_identity']['implementation_sha256'] == plan['implementation_sha256']
            assert not any(value[k] for k in ('production_eligible', 'effect_authorized', 'incumbent_adoption', 'actual_priced_net_claimed'))
            return receipt, value
        for case in plan['cases']:
            label = case['label']
            audit = json.loads(read(case['prior_response_path']))
            if case.get('prior_request_path'):
                previous_raw = read(case['prior_request_path'])
                previous_request = json.loads(previous_raw)
                assert audit['request_sha256'] == sha(previous_raw)
                assert audit['profile'] == previous_request['profile']
                assert audit['source_identity']['implementation_sha256'] == previous_request['expected_implementation_sha256']
                candidate = previous_request['candidate_json'].encode()
                assert candidate == fixed_candidate
                assert previous_request['original_json'].encode() == baseline
                assert previous_request['environment_reference_json'].encode() == packet_raw
                worlds = previous_request['worlds']
            else:
                candidate = read(case['candidate_path'])
                worlds = [{'public_json': read(p).decode(), 'expected_public_sha256': pins[p]['sha256']} for p in case['world_paths']]
            assert sha(candidate) == case['candidate_sha256'] == audit['candidate_sha256']
            assert audit['original_sha256'] == sha(baseline)
            assert len(worlds) == len(audit['worlds']) == 2
            for ordinal, world, old in zip(case['ordinals'], worlds, audit['worlds']):
                pin = sha(world['public_json'].encode())
                assert pin == world['expected_public_sha256'] == old['public_sha256']
                assert pin == case['expected_public_sha256'][ordinal - case['ordinals'][0]]
                assert pin not in seen_worlds
                seen_worlds.add(pin)
                if pin not in report['probabilities']:
                    verified = probability.probabilities(packet, json.loads(world['public_json']), old, deadline)
                    report['probabilities'][pin] = {'ordinal': ordinal, 'states': len(verified['states']), 'branch_count': verified['branch_count'],
                                                   'independent_full_bfs_and_outward_decimal_pass': True,
                                                   'environment_graph_sha256': old['environment_graph_sha256']}
            request = {'profile': PROFILE, 'expected_implementation_sha256': plan['implementation_sha256'],
                       'original_json': baseline.decode(), 'expected_original_sha256': sha(baseline),
                       'candidate_json': candidate.decode(), 'expected_candidate_sha256': sha(candidate),
                       'environment_reference_json': packet_raw.decode(),
                       'expected_environment_reference_sha256': sha(packet_raw), 'worlds': worlds}
            row, value = invoke(label, request, True)
            row['ordinals'] = case['ordinals']
            row['prior_request_sha256'] = pins[case['prior_request_path']]['sha256']
            row['prior_response_sha256'] = pins[case['prior_response_path']]['sha256']
            quality = value['quality']
            assert quality['worlds_checked'] == quality['worlds_requested'] == 2
            assert quality['complete_requested_cohort_evaluated']
            row['quality'] = quality
            report['cases'][label] = row
            save()
            report['phase'] = 'independent:' + label
            checks, gains = [], []
            for old, new in zip(audit['worlds'], quality['worlds']):
                assert old['public_sha256'] == new['public_sha256']
                checked, gain = checker.evaluate(old, new, deadline)
                checks.append(checked); gains.append(gain)
            mean = tuple(sum(g[k] for g in gains) / 2 for k in (0, 1))
            all_states = all(c['all_augmented_states']['all_nonnegative'] for c in checks)
            assert checker.exact_band(quality['uniform_cohort_mean_cost_only_ndu_gain']) == mean
            assert checker.exact_band(quality['uniform_cohort_mean_net_gain']) == mean
            assert quality['all_augmented_state_cost_only_ndu_noninferiority'] == all_states
            assert quality['accepted'] == quality['full_requested_cohort_qualified'] == (all_states and mean[0] > 0)
            assert quality['states_enumerated'] == sum(c['native_states'] for c in checks)
            assert quality['augmented_states_checked'] == sum(c['augmented_states'] for c in checks)
            row['independent'] = {'status': 'PASS', 'worlds': checks, 'mean_gain_exact': [str(v) for v in mean],
                                  'simplex_method': 'exact Fraction vertex enumeration; no greedy allocation',
                                  'new_model_forwards': 0}
            all_checks.extend(checks); all_gains.extend(gains)
            save()
        assert report['native_invocations'] == 32
        assert len(all_checks) == len(all_gains) == len(seen_worlds) == 64
        assert sum(c['native_states'] for c in all_checks) == 29215
        mean = tuple(sum(g[k] for g in all_gains) / 64 for k in (0, 1))
        def total_counts(key):
            count = {k: sum(c[key][k] for c in all_checks)
                     for k in all_checks[0][key] if k != 'all_nonnegative'}
            count['all_nonnegative'] = count['nonnegative'] == count['total']
            return count
        all_states = total_counts('all_augmented_states')
        report['aggregate'] = {
            'native_states': sum(c['native_states'] for c in all_checks),
            'augmented_states': sum(c['augmented_states'] for c in all_checks),
            'world_count': 64, 'all_augmented_states': all_states,
            'zero_cost_states': total_counts('zero_cost_states'),
            'uniform_train64_root_mean_gain_exact': [str(v) for v in mean],
            'uniform_train64_root_mean_gain_approx_display': [float(v) for v in mean],
            'all_states_noninferior': all_states['all_nonnegative'],
            'strict_positive_mean': mean[0] > 0,
            'cost_only_ndu_qualified': all_states['all_nonnegative'] and mean[0] > 0,
            'worlds_with_certified_negative': sum(c['all_augmented_states']['strict_negative'] > 0 for c in all_checks),
            'worlds_with_unresolved': sum(c['all_augmented_states']['unresolved'] > 0 for c in all_checks),
            'first_bad_world_ordinal': next((i for i,c in enumerate(all_checks)
                if not c['all_augmented_states']['all_nonnegative']), None),
            'scope': 'Complete pre-existing TRAIN64, stored normalized reference law, unit discount and clipped realized terminal outcome minus individually Q32-rounded nonnegative fees; no production NDU claim.'}
        for path in pins:
            read(path)
        for path, pin in source_manifest.items():
            assert sha((TASK / path).read_bytes()) == pin['sha256']
        report.update(status='PASS', phase='completed', inputs_and_compiled_sources_unchanged=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error), traceback=traceback.format_exc())
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        report['wall_seconds'] = time.monotonic() - started
        report['self_cpu_seconds'] = time.process_time()
        r = resource.getrusage(resource.RUSAGE_CHILDREN)
        report['children_rusage'] = {'user': r.ru_utime, 'system': r.ru_stime, 'maxrss_kib': r.ru_maxrss}
        save()
        print(json.dumps({'status': report['status'], 'phase': report['phase'],
                          'native_invocations': report['native_invocations'], 'wall_seconds': report['wall_seconds'],
                          'result_sha256': sha((output / 'RESULT.json').read_bytes()), 'error': report.get('error')}, sort_keys=True))
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
