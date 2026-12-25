"""Bounded static/Core/Fraction qualification; no compilation or native calls."""
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time

sys.dont_write_bytecode = True
from core_reference import interpret
from reference import fraction_extrema, general_integer, old_error_gate, valid


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def dumped(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def put(path, value):
    raw = value if isinstance(value, bytes) else dumped(value)
    with path.open('xb') as f:
        f.write(raw); f.flush(); os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def run(root, out):
    out.mkdir(mode=0o700)
    start_cpu, start_wall = time.process_time(), time.monotonic()
    state = {'schema': 'hepta-closed-box-static-qualification-v1', 'completed': False,
             'phase': 'input_verification', 'fixtures_completed': 0, 'active_fixture_bound': [0, 0],
             'static_verifier_calls_completed': 0, 'active_static_verifier_bound': [0, 0],
             'Core_evaluations_completed': 0, 'general_integer_evaluations_completed': 0,
             'Fraction_evaluations_completed': 0, 'old_error_gate_evaluations_completed': 0,
             'negative_Core_evaluations_completed': 0, 'negative_general_integer_evaluations_completed': 0,
             'new_model_DP_gradient_world_native_solver_compile_calls': [0, 0, 0, 0, 0, 0, 0],
             'new_entropy_draws': 0, 'classification_counts': {}, 'strict_upgrade_from_old_abstain': 0,
             'old_certification_preserved': 0, 'Fraction_vertices': 0, 'negative_controls': []}
    sequence = 0

    def save():
        nonlocal sequence
        state['CPU_seconds'] = time.process_time() - start_cpu
        state['wall_seconds'] = time.monotonic() - start_wall
        temporary = out / ('.summary-%04d' % sequence); sequence += 1
        put(temporary, state); os.replace(temporary, out / 'SUMMARY.json')
        fd = os.open(out, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)

    put(out / 'START.json', state); save()
    try:
        freeze = json.loads((root / 'SOURCE_FREEZE.json').read_text())
        for name, expected in freeze['files'].items():
            if pin((root / name).read_bytes()) != expected: raise ValueError('frozen source/input mismatch')
        compiler = Path(freeze['compiler_root'])
        for name, expected in freeze['compiler_files'].items():
            if pin((compiler / name).read_bytes()) != expected: raise ValueError('static verifier source changed')
        if 'HEPTA_HIA_CORE_ADMISSION_MANIFEST' in os.environ:
            raise RuntimeError('native Core admission selected; zero dispatch static-only rejection')
        cache_path = out / 'unused_bytecode_cache'
        if cache_path.exists(): raise RuntimeError('unexpected bytecode cache exists')
        sys.pycache_prefix = str(cache_path)
        sys.path.insert(0, str(compiler))
        from hepta.hia_program import verify_program
        from hepta import hia_native_helpers
        from hepta.hia_producer_scope_state import MODULE_CORE_JSON_INTAKE
        if hia_native_helpers._CORE_ARM64_BINDING is not None or hia_native_helpers._CORE_ARM64_BUILD is not None or MODULE_CORE_JSON_INTAKE.get() is not None:
            raise RuntimeError('native/composed Core admission context present; static task refused')
        cores = {}
        for scale in [2, 4, 8, 65536]:
            raw = (root / ('CORE_%d.json' % scale)).read_bytes()
            state['phase'] = 'static_verifier_%d' % scale
            state['active_static_verifier_bound'] = [0, 1]; save()
            verified = verify_program(raw)
            if verified.canonical_bytes != raw: raise ValueError('canonical verifier bytes differ')
            state['static_verifier_calls_completed'] += 1
            state['active_static_verifier_bound'] = [0, 0]
            core = json.loads(raw)
            if len(core['functions'][0]['blocks'][0]['ops']) != 59: raise ValueError('59-op count changed')
            cores[scale] = core; save()
        fixtures = json.loads((root / 'FIXTURES.json').read_text())
        digest = hashlib.sha256()
        state['phase'] = 'independent_functional_paths'; save()
        with (out / 'DETAILS.jsonl').open('xb') as stream:
            for start in range(0, len(fixtures), 64):
                batch = fixtures[start:start + 64]
                state['active_fixture_bound'] = [0, len(batch)]; save()
                for index, (scale, p, fee, eta, family) in enumerate(batch, start):
                    core_result, env = interpret(cores[scale], p, fee, eta)
                    general = general_integer(p, fee, eta, scale)
                    exact = fraction_extrema(p, fee, eta, scale)
                    previous = old_error_gate(p, fee, eta, scale)
                    if core_result != general or general != exact['action']:
                        raise AssertionError('independent functional paths disagree at fixture ' + str(index))
                    if valid(p, fee, eta, scale):
                        if not 0 <= env['a_min'] <= env['a_max'] <= scale: raise AssertionError('a interval')
                        if not 0 <= env['distance_min'] <= env['distance_max'] <= 2 * scale: raise AssertionError('distance interval')
                        if not 0 <= env['min_score'] <= 27 * scale * scale or not 0 <= env['max_score'] <= 27 * scale * scale: raise AssertionError('nonnegative score bounds')
                        if env['trade_strict'] and env['stop_strict']: raise AssertionError('strict decisions overlap')
                    if previous in (0, 4, 5):
                        if core_result != previous: raise AssertionError('old certified decision lost')
                        state['old_certification_preserved'] += 1
                    if previous == 6 and core_result in (0, 4, 5): state['strict_upgrade_from_old_abstain'] += 1
                    key = family + ':' + str(core_result)
                    state['classification_counts'][key] = state['classification_counts'].get(key, 0) + 1
                    state['Fraction_vertices'] += exact['vertices']
                    record = {'i': index, 'case': [scale, p, fee, eta], 'family': family, 'action': core_result,
                              'old': previous, 'minimum': None if exact['minimum'] is None else str(exact['minimum']),
                              'maximum': None if exact['maximum'] is None else str(exact['maximum'])}
                    raw = (json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode()
                    stream.write(raw); digest.update(raw)
                stream.flush(); os.fsync(stream.fileno())
                state['fixtures_completed'] += len(batch)
                for key in ['Core_evaluations_completed', 'general_integer_evaluations_completed', 'Fraction_evaluations_completed', 'old_error_gate_evaluations_completed']:
                    state[key] += len(batch)
                state['active_fixture_bound'] = [0, 0]; save()
        state['details_sha256'] = digest.hexdigest()
        # Two fixed negative controls; never optimizer/model candidates.
        for name, input_words in [('invalid_return', (65537, 0, 0)), ('omitted_last_cell_clip', (32768, 65537, 131072))]:
            core = json.loads((root / ('NEGATIVE_' + name + '.json')).read_text())
            raw = (root / ('NEGATIVE_' + name + '.json')).read_bytes()
            state['phase'] = 'negative_static_' + name
            state['active_static_verifier_bound'] = [0, 1]; save()
            verify_program(raw)
            state['static_verifier_calls_completed'] += 1; state['active_static_verifier_bound'] = [0, 0]
            state['active_fixture_bound'] = [0, 1]; save()
            bad, _ = interpret(core, *input_words)
            state['negative_Core_evaluations_completed'] += 1
            expected = general_integer(*input_words, 65536)
            state['negative_general_integer_evaluations_completed'] += 1
            if bad == expected: raise AssertionError('frozen negative control did not differ')
            state['negative_controls'].append({'name': name, 'input': list(input_words), 'mutant': bad, 'expected': expected, 'detected': True})
            state['active_fixture_bound'] = [0, 0]; save()
        if state['fixtures_completed'] != len(fixtures): raise AssertionError('incomplete fixed fixture set')
        state['completed'] = True; state['phase'] = 'qualified_static_only'
        state['scope'] = 'Synthetic fixed function qualification and exact cell signs; no native refinement, real model evaluation or live admission.'
    except BaseException as error:
        state['completed'] = False
        state['failure'] = {'type': type(error).__name__, 'message': str(error)[:1000]}
    finally:
        signal.signal(signal.SIGXCPU, signal.SIG_IGN); signal.alarm(0)
        save()
        try: put(out / 'RESULT.json', state)
        except BaseException as error:
            state['completed'] = False; state['result_write_failure'] = type(error).__name__; save()
    return state


def timeout(signum, frame):
    raise TimeoutError('fixed static qualification budget')


if __name__ == '__main__':
    root = Path(__file__).resolve().parent
    resource.setrlimit(resource.RLIMIT_CPU, (18, 20))
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    signal.signal(signal.SIGXCPU, timeout); signal.signal(signal.SIGALRM, timeout); signal.alarm(25)
    result = run(root, root / 'run')
    print(json.dumps({k: result[k] for k in ['completed', 'phase', 'fixtures_completed', 'static_verifier_calls_completed', 'CPU_seconds', 'wall_seconds']}, sort_keys=True))
