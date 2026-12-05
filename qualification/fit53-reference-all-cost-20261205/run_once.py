"""Frozen single-candidate all64 TRAIN all-cost qualification; no effects or fit."""
from pathlib import Path
import hashlib
import json
import os
import resource
import shutil
import subprocess
import sys
import time
import traceback
from types import SimpleNamespace

import independent_all_cost as independent
from owned_cleanup import cleanup_owned


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def main():
    os.umask(0o077)
    root = Path(__file__).resolve().parents[3]
    raw_plan = (root / 'EXECUTION_PLAN.json').read_bytes()
    assert len(sys.argv) == 2 and sha(raw_plan) == sys.argv[1]
    plan = json.loads(raw_plan)
    out = root / 'evaluation'
    out.mkdir(mode=0o700, exist_ok=False)
    start = time.monotonic()
    deadline = start + 160
    result = {'schema': 'hepta.fit53-joint91-all-cost-qualified-reader.v1', 'status': 'RUNNING',
              'plan_sha256': sha(raw_plan), 'calls': [], 'worlds': [], 'actual_checkpoint_quality_calls': 0,
              'checkpoint_quality_call_attempts': 0, 'checkpoint_quality_processes_started': 0,
              'new_draws': 0, 'optimizer_calls': 0, 'artifact_effects': 0, 'production_adoption': False,
              'full_runtime_owner_qualified': False, 'fresh64_accessed': False, 'blind_accessed': False}
    pins = {}
    primary = None
    receipt_reserve = 4 * 1024 * 1024

    def read(pin, max_bytes=8 * 1024 * 1024):
        p = Path(pin['path'])
        before = p.stat()
        assert p.is_file() and not p.is_symlink() and before.st_nlink == 1 and before.st_size <= max_bytes
        raw = p.read_bytes()
        after = p.stat()
        key = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        assert key(before) == key(after) and len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], str(p)
        pins[str(p)] = pin
        return raw

    def used():
        return sum(p.stat().st_size for p in out.iterdir() if p.is_file() and p.name != 'RESULT.json')

    def save(final=False):
        raw = encoded(result)
        assert len(raw) <= receipt_reserve
        assert used() + len(raw) <= plan['maximum_output_bytes']
        (out / 'RESULT.json').write_bytes(raw)

    def invoke(label, request, accepted_transport, error_text=None):
        # RLIMIT_FSIZE independently bounds both stdout and stderr to 8MiB;
        # reserve that full failure envelope before starting any process.
        raw = wire(request)
        assert len(raw) <= 4 * 1024 * 1024
        reserve = len(raw) + 16 * 1024 * 1024 + receipt_reserve
        assert used() + reserve <= plan['maximum_output_bytes']
        assert shutil.disk_usage(out).free >= reserve
        assert time.monotonic() + 45 < deadline
        inp, stdout, stderr = [out / (label + suffix) for suffix in ('.request.json', '.response.json', '.stderr')]
        inp.write_bytes(raw)
        child = None
        entry = {'label': label, 'request': {'path': str(inp), 'bytes': len(raw), 'sha256': sha(raw)}}
        began = time.monotonic()
        error = None

        def limits():
            resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3,) * 2)
            resource.setrlimit(resource.RLIMIT_CPU, (40, 40))
            resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2,) * 2)

        with inp.open('rb') as stdin, stdout.open('xb') as o, stderr.open('xb') as e:
            try:
                child = subprocess.Popen([plan['binary']['path']], cwd=root, stdin=stdin, stdout=o, stderr=e,
                                         env=dict(os.environ, RAYON_NUM_THREADS='1'), preexec_fn=limits)
                if accepted_transport:
                    result['checkpoint_quality_processes_started'] += 1
                code = child.wait(timeout=40 if accepted_transport else 10)
            except BaseException as exc:
                error = repr(exc)
                raise
            finally:
                entry['cleanup'] = cleanup_owned(SimpleNamespace(process=child)) if child is not None else {'started': False, 'reaped': False}
                entry['first_error'] = error
                entry['returncode'] = child.returncode if child is not None else None
                entry['wall_seconds'] = time.monotonic() - began
                result['calls'].append(entry)
        for key, p, cap in [('response', stdout, 8 * 1024**2), ('stderr', stderr, 64 * 1024)]:
            b = p.read_bytes()
            entry[key] = {'path': str(p), 'bytes': len(b), 'sha256': sha(b)}
            assert len(b) <= cap
        assert entry['cleanup']['reaped'] and not entry['cleanup'].get('errors')
        if not accepted_transport:
            assert code != 0 and not stdout.read_bytes() and error_text in stderr.read_text()
            entry['admission_refused_before_quality'] = True
            save()
            return None
        assert code == 0, stderr.read_text()[:4096]
        response = json.loads(stdout.read_bytes())
        assert response['request_sha256'] == sha(raw)
        assert response['source_identity']['implementation_sha256'] == plan['implementation_sha256']
        assert response['source_identity']['named_source_count'] == 16
        for key in ['original_sha256', 'candidate_sha256', 'environment_reference_sha256']:
            assert response[key] == plan[key]
        assert response['profile'] == plan['profile'] and response['effect_authorized'] is False
        assert response['artifacts_published'] is False and response['production_eligible'] is False
        result['actual_checkpoint_quality_calls'] += 1
        save()
        return response

    try:
        assert shutil.disk_usage(out).free >= plan['minimum_disk_free_bytes']
        mem = {r.split(':')[0]: int(r.split()[1]) * 1024 for r in Path('/proc/meminfo').read_text().splitlines()}
        assert mem['MemAvailable'] >= plan['minimum_mem_available_bytes']
        result['mem_available_before'] = mem['MemAvailable']
        result['disk_free_before'] = shutil.disk_usage(out).free
        for pin in plan['execution_sources'].values():
            read(pin)
        build = json.loads(read(plan['build_receipt']))
        assert build['status'] == 'PASS' and build['binary'] == plan['binary']
        assert build['reader_identity']['implementation_sha256'] == plan['implementation_sha256']
        assert build['compiled_source_manifest_sha256'] == plan['compiled_source_manifest']['sha256']
        manifest = json.loads(read(plan['compiled_source_manifest']))
        for rel, pin in manifest.items():
            read(dict(pin, path=str(Path(plan['compiled_source_root']) / rel)))
        read(plan['binary'])
        protocol = json.loads(read(plan['science_protocol']))
        assert protocol['profile'] == plan['profile']
        for key in ('candidate_sha256', 'original_sha256', 'environment_reference_sha256'):
            assert protocol[key] == plan[key]
        prior = json.loads(read(protocol['prior_result']))
        assert prior['joint_finite_TRAIN_reference_qualified'] is True
        assert prior['original_sha256'] == plan['original_sha256'] and prior['candidate_sha256'] == plan['candidate_sha256']
        schedules = []
        model_inputs = None
        for call in protocol['old_graph_calls']:
            previous = json.loads(read(call['request']))
            current = tuple(previous[k] for k in ('original_json', 'candidate_json', 'environment_reference_json'))
            if model_inputs is None:
                model_inputs = current
            assert current == model_inputs
            assert len(previous['worlds']) == 2
            for ordinal, world in zip(call['ordinals'], previous['worlds']):
                assert ordinal == len(schedules)
                assert sha(world['public_json'].encode()) == world['expected_public_sha256'] == protocol['worlds'][ordinal]['public_sha256']
                schedules.append(world)
        assert len(schedules) == 64 and len({w['expected_public_sha256'] for w in schedules}) == 64
        original, candidate, reference = model_inputs
        for raw, name in zip(model_inputs, ('original_sha256', 'candidate_sha256', 'environment_reference_sha256')):
            assert sha(raw.encode()) == plan[name]
        request = {'profile': plan['profile'], 'expected_implementation_sha256': plan['implementation_sha256'],
                   'original_json': original, 'expected_original_sha256': plan['original_sha256'],
                   'candidate_json': candidate, 'expected_candidate_sha256': plan['candidate_sha256'],
                   'environment_reference_json': reference, 'expected_environment_reference_sha256': plan['environment_reference_sha256'],
                   'worlds': schedules}
        invoke('bad_profile', dict(request, profile='hepta.joint-renewal.fit53-fixed-reference-cost-only-ndu-guard.v1'), False,
               'reference reader profile or compiled source identity')
        invoke('bad_reference', dict(request, expected_environment_reference_sha256='0' * 64), False,
               'fixed reference packet differs from the source-pinned historical asset')
        result['checkpoint_quality_call_attempts'] += 1
        native = invoke('all64', request, True)
        quality = native['quality']
        assert quality['profile'] == plan['profile'] and quality['worlds_requested'] == quality['worlds_checked'] == 64
        assert quality['complete_requested_cohort_evaluated'] is True
        check_end = min(deadline - 10, time.monotonic() + protocol['independent_seconds'])
        total, native_count, query_count, knot_count = [independent.Q(0), independent.Q(0)], 0, 0, 0
        all_nonnegative = True
        for call in protocol['old_graph_calls']:
            old = json.loads(read(call['response']))
            assert old['request_sha256'] == call['request']['sha256']
            for ordinal, audit in zip(call['ordinals'], old['worlds']):
                row = quality['worlds'][ordinal]
                expected = protocol['worlds'][ordinal]
                assert audit['public_sha256'] == row['public_sha256'] == expected['public_sha256']
                checked, gain = independent.evaluate(audit, row, check_end, remaining=131072-query_count)
                assert checked['native_states'] == expected['native_states']
                assert checked['comparison_knots'] == expected['expected_all_cost_knots']
                assert checked['evaluation_queries'] == expected['expected_all_cost_queries']
                prior_row = prior['worlds'][ordinal]['ndu_native_quality']
                for field in ('root_baseline_value', 'root_candidate_value', 'root_cost_only_ndu_gain'):
                    assert independent.f.exact_band(row[field]) == independent.f.exact_band(prior_row[field])
                all_nonnegative &= checked['all_comparison_knots']['all_nonnegative']
                native_count += checked['native_states']; query_count += checked['evaluation_queries']; knot_count += checked['comparison_knots']
                total = [a+b for a,b in zip(total, gain)]
                result['worlds'].append(dict(checked, ordinal=ordinal, public_sha256=expected['public_sha256']))
            save()
        assert (native_count, query_count, knot_count) == (29215, 104513, 70908)
        mean = tuple(x / 64 for x in total)
        assert quality['states_enumerated'] == native_count and quality['evaluation_queries_checked'] == query_count
        assert quality['comparison_knots_checked'] == knot_count
        for field in ('uniform_cohort_mean_cost_only_ndu_gain', 'uniform_cohort_mean_net_gain'):
            assert independent.f.exact_band(quality[field]) == mean
        assert quality['declared_edit_cost'] == quality['minimum_net_gain'] == 0
        accepted = all_nonnegative and mean[0] > 0
        assert quality['all_native_states_all_nonnegative_costs_proved'] == all_nonnegative
        assert quality['accepted'] == quality['full_requested_cohort_qualified'] == accepted
        assert quality['verdict'] == ('ALL_COST_NDU_NOT_QUALIFIED' if not all_nonnegative else
            'FIXED_COHORT_ALL_COST_NDU_GAIN_QUALIFIED' if accepted else 'NO_STRICT_ALL_COST_ROOT_GAIN')
        assert quality['max_total_evaluation_queries'] == 131072 and quality['max_world_evaluation_queries'] == 65536
        assert quality['objective']['discount_raw'] == independent.S
        assert quality['objective']['terminal_realized_raw'] == [-independent.S, 0, independent.S]
        assert quality['strict_gain_at_every_cost_claimed'] is False and quality['old_finite_closure_profile_changed'] is False
        result.update(status='COMPARISON_COMPLETED', all_cost_qualified=accepted,
            all_native_states_all_costs_nonnegative=all_nonnegative, mean_gain_exact=[str(x) for x in mean],
            mean_gain_display=[float(x) for x in mean], native_states=native_count,
            comparison_knots=knot_count, evaluation_queries=query_count,
            negative_knots=sum(w['all_comparison_knots']['strict_negative'] for w in result['worlds']),
            unresolved_knots=sum(w['all_comparison_knots']['unresolved'] for w in result['worlds']),
            all_exact_domains_values_counts_and_roots_checked=True, C0_roots_equal_prior_finite_profile=True,
            new_probability_or_BFS_proof_performed=False, probability_basis='source-bound prior qualified full reference graphs, matched to internally reconstructed native graph words')
    except BaseException as exc:
        primary = repr(exc)
        result.update(status='FAIL', error=primary, traceback=traceback.format_exc())
    finally:
        final_errors = []
        for pin in list(pins.values()):
            try:
                read(pin)
            except BaseException as exc:
                final_errors.append({'path': pin['path'], 'error': repr(exc)})
        try:
            assert (root / 'EXECUTION_PLAN.json').read_bytes() == raw_plan
        except BaseException as exc:
            final_errors.append({'path': 'EXECUTION_PLAN.json', 'error': repr(exc)})
        result['final_identity_errors'] = final_errors
        result['all_inputs_and_sources_unchanged'] = not final_errors
        if final_errors:
            result['status'] = 'FAIL'
        result['source_inputs'] = pins
        result['wall_seconds'] = time.monotonic() - start
        result['primary_failure'] = primary
        save(final=True)
        print(json.dumps({k: result.get(k) for k in ['status', 'all_cost_qualified', 'negative_knots', 'unresolved_knots', 'mean_gain_display', 'wall_seconds', 'error']}, sort_keys=True))
    return 0 if result['status'] == 'COMPARISON_COMPLETED' else 1


if __name__ == '__main__':
    raise SystemExit(main())
