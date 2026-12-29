"""Narrow q1 recovery: strip one runtime metadata key; preserve all execution gates."""
import json
from pathlib import Path
import COMMON as C


def normalize_runtime_metadata(env):
    """Mutate only the child mapping after all Hepta key checks pass.

    HEPTA_RUNTIME_JOB_ID is the H process supervisor's durable job identifier.
    Any other HEPTA_ key remains a hard error. No environment value is logged
    except this already-public operation identifier.
    """
    names = sorted(key for key in env if key.startswith('HEPTA_'))
    C.need(set(names) <= {'HEPTA_RUNTIME_JOB_ID'}, 'unexpected Hepta execution override')
    job = env.get('HEPTA_RUNTIME_JOB_ID')
    C.need(job is None or (isinstance(job, str) and 0 < len(job) <= 128 and
        all(c in '0123456789abcdef-' for c in job)), 'runtime job identifier syntax')
    if job is not None:
        del env['HEPTA_RUNTIME_JOB_ID']
    C.need(not any(key.startswith('HEPTA_') for key in env), 'no remaining Hepta override')
    return {'removed_key': 'HEPTA_RUNTIME_JOB_ID' if job is not None else None,
            'durable_runtime_job_id': job, 'other_keys_removed': 0}


def prior_attempt(p):
    """Read the original failed task only; never create a service or request."""
    prior = p['prior_attempt']
    root = Path(prior['root'])
    C.need(root.resolve(strict=True) == root, 'original q1 canonical root')
    raw = C.read(root / 'NATIVE_PROTOCOL.json', prior['protocol'])
    old = json.loads(raw)
    C.need(old['root'] == str(root) and old['operation_key'] == prior['operation_key'],
           'original q1 request binding')
    C.need(old['counts'] == p['counts'], 'unchanged qualification budget')
    for name, identity in old['sources'].items():
        C.need(Path(name).name == name, 'original closed source names')
        C.read(root / name, identity)
    run = root / 'run_q1'
    C.need(run.resolve(strict=True) == run, 'original q1 canonical output')
    C.need(sorted(x.name for x in run.iterdir()) == ['NATIVE_PROTOCOL.json', 'RESULT.json'],
           'original q1 created no service or execution evidence')
    C.need(C.read(run / 'NATIVE_PROTOCOL.json', prior['protocol']) == raw,
           'original q1 protocol copy unchanged')
    result_raw = C.read(run / 'RESULT.json', prior['result'])
    result = json.loads(result_raw)
    C.need(result['passed'] is False and result['phase'] == 'preflight' and
           result['evaluation_started'] is False, 'q1 preflight terminal result')
    C.need(all(result[k] == 0 for k in ('Core_observed', 'native_observed',
        'owned_calls', 'Actor_calls', 'fit_calls')), 'q1 zero execution')
    C.need(len(result['failures']) == 1 and
        result['failures'][0]['message'] == 'no ambient Hepta execution override',
        'only observed q1 metadata guard failure')
    for name in ('Q1_RESULT.json', 'Q1_ZERO_EFFECT.json', 'Q1_TERMINAL.json'):
        C.read(Path(p['root']) / name, p['sources'][name])
    C.need(C.read(Path(p['root']) / 'Q1_RESULT.json') == result_raw,
           'exact q1 source result retained')
    terminal = json.loads(C.read(Path(p['root']) / 'Q1_TERMINAL.json'))
    C.need(terminal['job_id'] == prior['job_id'] and terminal['state'] == 'failed' and
           terminal['exit_code'] == 1 and terminal['output_complete'] is True and
           terminal['output_durable'] is True and terminal['terminal_publication_confirmed'] is True,
           'recorded original authoritative failed terminal')
    zero = json.loads(C.read(Path(p['root']) / 'Q1_ZERO_EFFECT.json'))
    C.need(zero['passed'] is True and zero['root'] == str(root) and
           zero['service_exists'] is False and zero['evaluation_intent_exists'] is False and
           zero['tool_calls_exists'] is False and zero['Core_observed'] == zero['native_observed'] ==
           zero['owned_calls'] == 0, 'recorded independent q1 zero-effect readback')
    return {'root': str(root), 'protocol': C.pin(raw), 'result': C.pin(result_raw),
            'job_id': prior['job_id'], 'all_original_sources_unchanged': True,
            'exact_run_entries': ['NATIVE_PROTOCOL.json', 'RESULT.json'],
            'Core_observed': 0, 'native_observed': 0, 'owned_calls': 0}
