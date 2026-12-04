"""Check only the exact immutable original API bindings; execute no product."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
raw = (ROOT / 'read_r8_continuation_collector.py').read_bytes()
assert len(raw) == 28165 and hashlib.sha256(raw).hexdigest() == '0731e40cdf3c0ad95aacebdbf14d8dd3a6bbcba94013969600608591e814efbf'
spec = importlib.util.spec_from_file_location('fixed_collector_readback', ROOT / 'read_r8_continuation_collector.py')
module = importlib.util.module_from_spec(spec)
exec(compile(raw, str(spec.origin), 'exec', dont_inherit=True), module.__dict__)
data = json.loads((ROOT / 'api-fixtures.json').read_bytes())
passed = []
mutations = [
    ('artifact-id', 'artifact', ('id',), 1),
    ('artifact-name', 'artifact', ('name',), 'other'),
    ('artifact-size', 'artifact', ('size_in_bytes',), 1),
    ('artifact-digest', 'artifact', ('digest',), 'sha256:' + '0' * 64),
    ('artifact-expired', 'artifact', ('expired',), True),
    ('artifact-run', 'artifact', ('workflow_run', 'id'), 1),
    ('artifact-observer-head-not-product', 'artifact', ('workflow_run', 'head_sha'), '6f91f697f1025281f428267b1a871d46bc71fdec'),
    ('artifact-repository', 'artifact', ('workflow_run', 'repository_id'), 1),
    ('artifact-head-repository', 'artifact', ('workflow_run', 'head_repository_id'), 1),
    ('run-id', 'run', ('id',), 1),
    ('run-head', 'run', ('head_sha',), '6f91f697f1025281f428267b1a871d46bc71fdec'),
    ('run-tree', 'run', ('head_commit', 'tree_id'), '0' * 40),
    ('run-repository', 'run', ('repository', 'id'), 1),
    ('run-head-repository', 'run', ('head_repository', 'id'), 1),
    ('run-attempt', 'run', ('run_attempt',), 2),
    ('run-workflow', 'run', ('path',), '.github/workflows/hia-current-native-integration.yml'),
    ('run-status', 'run', ('status',), 'in_progress'),
    ('run-conclusion', 'run', ('conclusion',), 'success'),
    ('job-id', 'job', ('id',), 1),
    ('job-run', 'job', ('run_id',), 1),
    ('job-head', 'job', ('head_sha',), '6f91f697f1025281f428267b1a871d46bc71fdec'),
    ('job-attempt', 'job', ('run_attempt',), 2),
    ('job-status', 'job', ('status',), 'in_progress'),
    ('job-conclusion', 'job', ('conclusion',), 'success'),
]

def reject(values, expected, name):
    try:
        module.verify_api(values['artifact'], values['run'], values['job'], expected)
    except ValueError:
        passed.append(name)
    else:
        raise AssertionError('fixed original guard accepted ' + name)

for expected in module.ARTIFACTS:
    original = next(x for x in data['artifacts'] if x['id'] == expected['id'])
    values = {'artifact': original, 'run': data['run'], 'job': data['job']}
    module.verify_api(original, data['run'], data['job'], expected)
    passed.append(expected['role'] + ':actual-original-accepted')
    for name, domain, path, value in mutations:
        altered = copy.deepcopy(values)
        cursor = altered[domain]
        for part in path[:-1]:
            cursor = cursor[part]
        cursor[path[-1]] = value
        reject(altered, expected, expected['role'] + ':' + name)
    for number in (14, 15, 16, 17, 18, 21, 22):
        for field, value in (('name', 'other'), ('status', 'in_progress'), ('conclusion', 'failure')):
            altered = copy.deepcopy(values)
            target = next(x for x in altered['job']['steps'] if x['number'] == number)
            target[field] = value
            reject(altered, expected, expected['role'] + ':step-' + str(number) + '-' + field)
    altered = copy.deepcopy(values)
    altered['job']['steps'].append(copy.deepcopy(altered['job']['steps'][0]))
    reject(altered, expected, expected['role'] + ':duplicate-step')
assert len(passed) == len(set(passed)) == 94
print(json.dumps({'status': 'PASS', 'actual_original_artifacts': 2, 'controls': len(passed), 'cases': passed,
                  'product_executed': False, 'original_collector_cancelled': True}, sort_keys=True))
