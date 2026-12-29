"""Pure mapping qualification of the narrow runtime metadata fix; no HIA imports."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'payload'))
from recovery_environment import normalize_runtime_metadata


def main():
    rows = []
    for name, original, reject in (
        ('clean_mapping', {'PATH': '/fixed/path'}, False),
        ('only_runtime_metadata', {'PATH': '/fixed/path', 'HEPTA_RUNTIME_JOB_ID': '1a2b2d07944-d253-304cd'}, False),
        ('runtime_plus_execution_override', {'HEPTA_RUNTIME_JOB_ID': '1a2-b3-c4', 'HEPTA_HIA_TEST_OVERRIDE': 'forbidden'}, True),
        ('other_hepta_override', {'HEPTA_OTHER': 'forbidden'}, True),
        ('malformed_job_metadata', {'HEPTA_RUNTIME_JOB_ID': 'invalid/value'}, True),
    ):
        env = dict(original)
        try:
            observation = normalize_runtime_metadata(env)
        except ValueError as error:
            assert reject and env == original
            rows.append({'case': name, 'rejected': True, 'mapping_unchanged': True,
                         'reason': str(error)})
        else:
            assert not reject
            assert env == {key: value for key, value in original.items() if key != 'HEPTA_RUNTIME_JOB_ID'}
            assert observation['other_keys_removed'] == 0
            rows.append({'case': name, 'rejected': False, 'only_known_metadata_removed': True,
                         'observation': observation})
    assert len(rows) == 5 and not any(key == 'hepta' or key.startswith('hepta.') for key in sys.modules)
    sources = {}
    for path in (ROOT / 'payload' / 'recovery_environment.py', Path(__file__)):
        raw = path.read_bytes()
        sources[str(path.relative_to(ROOT))] = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
    result = {'schema': 'hepta.f64-linear-runtime-metadata-functional-qualification.v1',
              'passed': True, 'cases': rows, 'case_count': 5, 'sources': sources,
              'Core_calls': 0, 'native_calls': 0, 'Actor_calls': 0, 'mathematical_cases_executed': 0,
              'external_process_calls': 0, 'actual_environment_mutations': 0}
    with (ROOT / 'ENVIRONMENT_RECOVERY_QUALIFICATION.json').open('x') as stream:
        stream.write(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'passed': True, 'cases': len(rows), 'Core': 0, 'native': 0}))


if __name__ == '__main__':
    main()
