"""Create an explicit publication list, excluding all parameter and input/output buffers."""
from pathlib import Path
import hashlib
import json

ROOT = Path('/workspace/scratch/4f65de059a71')
OUT = ROOT / 'native_projection_r4_owner_deliverables'
SCI = ROOT / 'native_projection_r4_owner_preparation'
PREFIX = 'experiments/weight/native_projection_r4_owner_20261221_4f65'
entries = []


def add(path, relative):
    data = path.read_bytes()
    data.decode('utf-8')
    entries.append({'local_path': str(path), 'path': PREFIX + '/' + relative,
        'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
        'git_blob_sha1': hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()})


for name, destination in [
    ('Hepta_E6_Native_Projection_R4_Owner_Interop_20261221_4f65_ZH.md', 'README_ZH.md'),
    ('SCALAR_SUMMARY.json', 'SCALAR_SUMMARY.json'), ('STATUS_TERMINAL.json', 'STATUS_TERMINAL.json'),
    ('LIBRARY_RETENTION.json', 'LIBRARY_RETENTION.json'), ('PRIVATE_BUNDLE_PLAN.json', 'PRIVATE_BUNDLE_PLAN.json'),
    ('PRIVATE_BUNDLE_RESULT.json', 'PRIVATE_BUNDLE_RESULT.json'),
    ('Hepta_B49_Four_Case_H49_Coverage_Appendix_20261221_4f65_ZH.md', 'b49_later_appendix/REPORT_ZH.md')]:
    add(OUT / name, destination)

for segment, directory, names in [
    ('actual', SCI / 'frozen', ['PROTOCOL_FROZEN.json', 'INDEPENDENT_REVIEW.json',
        'METHOD_FOR_REVIEW_ZH.md', 'actual_worker.py', 'launch_actual_once.py']),
    ('host', SCI / 'host_frozen', ['PROTOCOL_FROZEN.json', 'INDEPENDENT_REVIEW.json',
        'METHOD_ZH.md', 'host_worker.py', 'launch_host_once.py', 'OLD_SYNTHETIC_ORIGINS.json',
        'PREEXECUTION_SOURCE_REVISION.json'])]:
    for name in names:
        add(directory / name, segment + '/' + name)
    for path in sorted((directory / 'source').iterdir()):
        if path.suffix == '.py' or path.name == 'INPUT_PINS.json':
            add(path, segment + '/source/' + path.name)

for name in ['ACTUAL_CONTROLS_FROZEN.json', 'ACTUAL_PREPARATION_FROZEN.json',
    'prepare_actual_inputs_once.py', 'prepare_host_once.py', 'qualify_actual_controls_once.py',
    'qualify_host_controls_once.py', 'qualify_parent_resource_fix_once.py',
    'freeze_actual_package_once.py', 'deploy_actual_frozen_once.py', 'collect_actual_evidence_once.py']:
    add(SCI / name, 'preparation/' + name)

for original, destination in [
    ('actual_received/extracted/execution_v1/LAUNCH_RESULT.json', 'results/ACTUAL_PARENT_RESULT.json'),
    ('actual_received/extracted/execution_v1/worker/RESULT.json', 'results/ACTUAL_WORKER_RESULT.json'),
    ('host_received/host_execution_v1/LAUNCH_RESULT.json', 'results/HOST_PARENT_RESULT.json'),
    ('host_received/host_execution_v1/worker/RESULT.json', 'results/HOST_WORKER_RESULT.json'),
    ('qualification/actual_control_v1/RESULT.json', 'results/PURE_CONTROL_RESULT.json'),
    ('actual_inputs_v1/RESULT.json', 'results/ACTUAL_INPUT_PREPARATION_RESULT.json')]:
    add(SCI / original, destination)

for group in ['pocket4_audit/native_owner_actual4_review', 'pocket4_audit/native_owner_host_review',
              'neuron_audit/actual4_aux_review', 'neuron_audit/cached_e6_quality_binding_aux']:
    base = ROOT / group
    for path in sorted(base.rglob('*')):
        relative = path.relative_to(base)
        if not path.is_file() or '__pycache__' in path.parts or 'source_snapshot' in path.parts or 'reviewed_source' in path.parts:
            continue
        if path.suffix in ('.py', '.md', '.diff') or path.name.startswith('INDEPENDENT_'):
            add(path, 'independent_review/' + base.name + '/' + str(relative))

add(ROOT / 'owner_inputs/native_owner_actual4_root_review/ROOT_ADMISSION.json', 'independent_review/ROOT_ADMISSION.json')
add(ROOT / 'pocket4_audit/b49_four_case_review/review_h_coverage.py', 'b49_later_appendix/review_h_coverage.py')
add(ROOT / 'pocket4_audit/b49_four_case_review/h_coverage_v1/RESULT.json', 'b49_later_appendix/H49_MEMBERSHIP_RESULT.json')
add(OUT / 'prepare_publication_once.py', 'publication/prepare_publication_once.py')
add(OUT / 'prepare_public_whitelist_once.py', 'publication/prepare_public_whitelist_once.py')

if len({entry['path'] for entry in entries}) != len(entries):
    raise ValueError('duplicate destination')
numeric_arrays = []


def inspect(value, trail, path):
    if isinstance(value, list):
        if len(value) >= 8 and all(type(x) in (int, float) for x in value):
            numeric_arrays.append({'path': path, 'trail': trail, 'length': len(value)})
        for i, x in enumerate(value):
            inspect(x, trail + '/' + str(i), path)
    elif isinstance(value, dict):
        for key, x in value.items():
            inspect(x, trail + '/' + str(key), path)


for entry in entries:
    if entry['path'].endswith('.json'):
        inspect(json.loads(Path(entry['local_path']).read_text()), '', entry['path'])
manifest = {'schema': 'hepta.e6-owner.public-whitelist.v1', 'prefix': PREFIX,
    'files': sorted(entries, key=lambda row: row['path']), 'total_files': len(entries),
    'total_bytes': sum(row['bytes'] for row in entries), 'numeric_arrays_length_at_least_8': numeric_arrays,
    'raw_model_parameters_features_or_buffers_included': False,
    'new_scientific_work': 0, 'actual_production_eligible': False,
    'B49_addendum_does_not_replace_original_publication': True}
with (OUT / 'PUBLIC_WHITELIST.json').open('x') as stream:
    json.dump(manifest, stream, ensure_ascii=False, indent=2)
    stream.write('\n')
print(json.dumps({key: manifest[key] for key in ('total_files', 'total_bytes', 'numeric_arrays_length_at_least_8')}))
