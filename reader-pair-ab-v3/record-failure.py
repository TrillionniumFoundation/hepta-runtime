import base64
import hashlib
import json
from pathlib import Path
import zipfile

BASE = Path(__file__).resolve().parent
OUT = BASE / 'actual-ab-v3'

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def save(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + '\n').encode()
    path.write_bytes(raw)
    return pin(raw)

readback = json.loads((OUT / 'readback.json').read_bytes())
archive = (OUT / 'original.zip').read_bytes()
assert len(archive) == 8397896
assert hashlib.sha256(archive).hexdigest() == '84cc927da223070c031a39051eeb10ff071b361a402a337b34e06e4b0c5db76c'
assert readback['member_count'] == 20 and readback['logical_bytes'] == 22137389
assert readback['status'] == 'COMPLETE_ORIGINAL_ZIP_AND_ALL_MEMBERS_READBACK'
assert readback['archived_programs_executed'] is False
assert pin((OUT / 'root-v3-source-review.json').read_bytes())['git_blob'] == '5cb047283e708c0743ad9b5b599200856c5c9ea7'
assert pin((OUT / 'original-full-job.log').read_bytes())['git_blob'] == 'abd708614f609929f0fdbfe5155f1abb2a8e6197'
assert pin((BASE / 'ab-v3-actual-publication.json').read_bytes())['git_blob'] == '5241bd4d2498e64cf04d8ff1aa09d6762addf468'
with zipfile.ZipFile(OUT / 'original.zip') as z:
    def member(suffix):
        names = [n for n in z.namelist() if n.endswith(suffix)]
        assert len(names) == 1, suffix
        raw = z.read(names[0])
        expected = next(r for r in readback['members'] if r['path'] == names[0])
        assert len(raw) == expected['bytes'] and hashlib.sha256(raw).hexdigest() == expected['sha256']
        return names[0], raw, json.loads(raw)
    profile_path, profile_raw, profile = member('/profile.json')
    owner_path, owner_raw, owner = member('/owner.json')
    worker_path, worker_raw, worker = member('/worker-error.json')
    terminal_path, terminal_raw, terminal = member('/readers_serial/terminal.json')
    control_path, control_raw, controls = member('/controls-ci/report.json')
    admission = member('/serial_admission/terminal.json')[2]
    materialization = member('/serial_materialization/terminal.json')[2]
    assert owner['status'] == profile['status'] == terminal['status'] == 'HOLD'
    assert worker['type'] == 'ValueError' and worker['message'] == 'read-only original reader attempted a filesystem mutation'
    assert terminal['error']['statement'] == 120
    assert terminal['entered_statements'][-1] == 120 and terminal['completed_statements'][-1] == 119
    assert terminal['completed_reader_results'] == 60
    assert owner['cleanup']['complete'] is True and owner['cleanup']['observed_echild'] is True
    assert owner['cleanup']['errors'] == [] and owner['cleanup']['remaining_children'] == []
    assert list(owner['exit_codes'].values()) == [1]
    assert owner['cleanup']['elapsed_seconds'] < 3 and owner['cleanup']['cleanup_seconds'] == 3
    analysis = {
        'schema': 'hepta.runtime.original-reader-ab.failure.v3',
        'status': 'ACTUAL_SERIAL_FAILED_PARALLEL_SKIPPED_ORIGINAL_900_OPEN',
        'original_run': 47281199964, 'original_job': 144866945938, 'attempt': 1,
        'head': '39effd0fd8b58ecf5f84ab4e13d95fd79d1ab266',
        'artifact_id': 15816415549, 'artifact': pin(archive),
        'full_zip_members': 20, 'full_zip_logical_bytes': 22137389,
        'original_900_qualified': False, 'parallel_arm_executed': False,
        'source_controls_report': {'path': control_path, **pin(control_raw)},
        'serial_entry_seconds': profile['entry_seconds'],
        'serial_original_outer_limit_seconds': 600,
        'first_error': worker,
        'first_failed_original_statement': 120,
        'first_failed_reader': '120:0 occurrence 1: directory_service_evidence',
        'observed_call_path': ['check_input_pins statement 120', 'directory_service_evidence',
                              'hia_native_service_pipeline.native_evidence', 'inspect_bundle',
                              'hia_native_directory_service_build.verify_bundle',
                              'hia_native_build.NativeBuild.__init__',
                              'self.root.mkdir(parents=True, exist_ok=True, mode=0o700)',
                              'os.mkdir audit event rejected before filesystem call'],
        'cause_scope': 'new selected worker read-only audit encounters an original verifier constructor mkdir; original filesystem outcome was not observed because the audit raised first',
        'not_claimed': ['600 timeout', 'anonymous pipe rejection persists',
                        'mkdir changed the output', 'all transitive worker writes have now been proven absent',
                        'parallel performance or semantic equality', 'original 900 gate success'],
        'serial_admission_completed': admission['completed_statements'],
        'serial_materialization_completed': materialization['completed_statements'],
        'worker_completed_statements': terminal['completed_statements'],
        'worker_completed_reader_results': terminal['completed_reader_results'],
        'owner_cleanup': owner['cleanup'], 'owner_children': owner['children'],
        'owner_exit_codes': owner['exit_codes'], 'owner_events': owner['events'],
        'actual_original_members': {
            profile_path: pin(profile_raw), owner_path: pin(owner_raw),
            worker_path: pin(worker_raw), terminal_path: pin(terminal_raw)},
        'prior_failed_v2_data_head': '223f39f71610d6a779ce82b9964015be9fc692b8',
        'root_v3_review_git': '5cb047283e708c0743ad9b5b599200856c5c9ea7',
        'actual_publication_git': '5241bd4d2498e64cf04d8ff1aa09d6762addf468',
        'next_work': 'Read original transitive verifier construction and all remaining reader call paths, retain filesystem write refusal, submit any minimal group-plan correction and controls for root review before a new diagnostic.'
    }
    analysis_pin = save(OUT / 'failure-analysis.json', analysis)

rows = []
def add(path, repo_path, **extra):
    raw = path.read_bytes()
    rows.append({'path': str(path), 'repository_path': repo_path, 'encoded': pin(raw), **extra})

parts = OUT / 'zip-parts'
parts.mkdir(exist_ok=True)
for number, offset in enumerate(range(0, len(archive), 512 * 1024)):
    raw = archive[offset:offset + 512 * 1024]
    path = parts / ('%04d.base64' % number)
    path.write_bytes(base64.b64encode(raw) + b'\n')
    assert path.stat().st_size <= 700 * 1024
    add(path, 'reader-pair-ab-v3/zip-parts/' + path.name, original_part=pin(raw), offset=offset, encoding='base64')

for name in ['failure-analysis.json', 'readback.json', 'jobs-api.json', 'artifacts-api.json',
             'original-full-job.log', 'root-v3-source-review.json']:
    add(OUT / name, 'reader-pair-ab-v3/' + name)
add(BASE / 'read_ab_v3_original.py', 'reader-pair-ab-v3/readonly-reader.py')
add(BASE / 'record_ab_v3_failure.py', 'reader-pair-ab-v3/record-failure.py')
add(BASE / 'ab-v3-actual-publication.json', 'reader-pair-ab-v3/actual-publication.json')
for name, expected in readback['selected'].items():
    path = Path(expected['local'])
    assert pin(path.read_bytes()) == {k:expected[k] for k in ('bytes','git_blob','sha256')}
    if path.stat().st_size <= 700 * 1024:
        add(path, 'reader-pair-ab-v3/selected/' + name, original_member=name)
    else:
        # The complete original bytes remain in the fully pinned ZIP carriers.
        assert any(r['path'] == name for r in readback['members'])
record = {'schema': 'hepta.runtime.original-ab-v3.custody-inputs.v1',
          'original_run': 47281199964, 'original_job': 144866945938,
          'artifact_id': 15816415549, 'zip': pin(archive), 'rows': rows,
          'original900_qualified': False}
save(OUT / 'custody-inputs.json', record)
print(json.dumps({'analysis': analysis_pin, 'custody_items':len(rows), 'zip_parts':len(list(parts.iterdir())),
                  'completed_worker_statements':len(terminal['completed_statements']),
                  'serial_entry_seconds':profile['entry_seconds'], 'cleanup':owner['cleanup']},sort_keys=True))
