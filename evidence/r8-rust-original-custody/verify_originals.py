"""Read original R8 job logs and complete retained artifact capsules; run no product."""
import base64
import datetime
import hashlib
import json
import pathlib
import re
import time
import zlib

HERE = pathlib.Path(__file__).resolve().parent
LOGS = pathlib.Path('/tmp/hia-r8-observability-resume-20261204-a0c846c577cc-v1')
R8 = '6f91f697f1025281f428267b1a871d46bc71fdec'
MERGE = '9418382cfbabee1fe80501b02d53c8d9cfd4bab3'
TREE = '16636b86ff8632d18444d9ff1b61c54b88cd8726'
START = time.monotonic_ns()

def pin(data):
    return {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()}

def read_json(path):
    return json.loads(path.read_bytes())

original_log_bindings = [
    ('push', 47237816893, 144721306012, R8, 'rust-push-log-full.log', 'bb8a5d660d6f61fd3a0acd09a3f0cf4214027e91'),
    ('pr-exact', 47237870470, 144721521002, R8, 'rust-pr-exact-log-full.log', '37f497665f0e436b0f0f1774bcdd188b7b4d18b3'),
    ('pr-merge', 47237870470, 144721520483, MERGE, 'rust-pr-merge-log-full.log', '3b07313821e86d8dcf5bedb8a57f53db1f1c7e0e'),
]
jobs = []
job_logs = {}
for scope, run_id, job_id, checked_head, filename, expected_blob in original_log_bindings:
    raw = (LOGS / filename).read_bytes()
    assert pin(raw)['git_blob'] == expected_blob
    text = raw.decode()
    run = read_json(HERE / ('push-run.json' if scope == 'push' else 'pr-run.json'))
    job_api = read_json(HERE / ('push-jobs.json' if scope == 'push' else 'pr-jobs.json'))
    assert run['id'] == run_id and run['head_sha'] == R8 and run['status'] == 'completed' and run['conclusion'] == 'success'
    job = next(j for j in job_api['jobs'] if j['id'] == job_id)
    assert job['run_id'] == run_id and job['status'] == 'completed' and job['conclusion'] == 'success'
    assert all(s['status'] == 'completed' and s['conclusion'] == 'success' for s in job['steps'])
    assert checked_head + '^{object}' in text
    assert '##[error]' not in text
    summaries = re.findall(r'Summary \[\s*([0-9.]+)s\] (\d+) tests run: (\d+) passed, (\d+) skipped', text)
    assert len(summaries) == 2
    assert [(int(n), int(p), int(s)) for _, n, p, s in summaries] == [(2754, 2754, 46), (2708, 2708, 34)]
    full_ids = []
    for total in (2754, 2708):
        found = re.findall(r'\bPASS \[\s*[0-9.]+s\] \(\s*(\d+)/' + str(total) + r'\) ([^\r\n]+)', text)
        assert len(found) == total and [int(i) for i, _ in found] == list(range(1, total + 1))
        assert len({name for _, name in found}) == total
        encoded = json.dumps(found, separators=(',', ':')).encode()
        full_ids.append({'tests': total, 'complete_unique_original_ids_checked': True, 'ordered_ids': pin(encoded)})
    commands = [
        'cargo fmt --all -- --check',
        'cargo check --locked --all-targets --all-features',
        'cargo check --locked --all-targets --no-default-features',
        'cargo clippy --locked --all-targets --all-features -- -D warnings',
        'cargo clippy --locked --all-targets --no-default-features -- -D warnings',
        "cargo install --locked --version '=0.9.137' cargo-nextest",
        'cargo nextest run --locked --all-targets --all-features',
        'cargo nextest run --locked --all-targets --no-default-features',
        '--test-threads 1 --retries 0 --no-fail-fast',
        'cargo build --locked --all-features --release --bins --examples',
    ]
    for command in commands:
        assert command in text
    assert 'rustc 1.95.0' in text
    start = datetime.datetime.fromisoformat(job['started_at'].replace('Z', '+00:00'))
    end = datetime.datetime.fromisoformat(job['completed_at'].replace('Z', '+00:00'))
    elapsed = (end - start).total_seconds()
    assert 0 < elapsed < 150 * 60
    jobs.append({'scope': scope, 'run': run_id, 'job': job_id, 'checked_out_commit': checked_head,
                 'original_log': pin(raw), 'api_job': job, 'original_whole_job_limit_seconds': 9000,
                 'api_whole_job_elapsed_seconds': elapsed, 'nextest_summaries': summaries,
                 'actual_pass_ids': full_ids, 'whole_original_commands_present': commands,
                 'original_test_skips_not_promoted_to_pass': [46, 34]})
    job_logs[job_id] = text

items = read_json(HERE / 'items.json')
summary = read_json(HERE / 'reader-summary.json')
assert len(items) == 8 and summary['passed'] is True
assert summary['artifact_code_executed'] is False and summary['native_gate_qualified_by_this_reader'] is False
artifacts = []
images = set()
for item in items:
    capsule_path = HERE / item['label'] / 'complete-capsule.json'
    raw_capsule = capsule_path.read_bytes()
    capsule = json.loads(raw_capsule)
    assert pin(raw_capsule)['sha256'] == summary['capsules'][item['label']]['decoded']['sha256']
    assert len(raw_capsule) == summary['capsules'][item['label']]['decoded']['bytes']
    metadata = capsule['original_metadata']
    artifact = metadata['artifact']
    assert artifact['id'] == item['artifact'] and artifact['name'] == item['original_name']
    assert artifact['digest'] == 'sha256:' + item['sha256'] and artifact['size_in_bytes'] == item['bytes']
    assert metadata['run']['head_sha'] == R8 and metadata['run']['id'] == item['run']
    assert metadata['job']['id'] == item['job'] and metadata['job']['conclusion'] == 'success'
    assert ('Artifact ID is ' + str(item['artifact'])) in job_logs[item['job']]
    inventory = capsule['inventory']
    members = capsule['original_complete_selected_members']
    assert len(inventory) == len(members) == len(capsule['selected'])
    assert {r['name'] for r in inventory} == set(members)
    actual = {}
    for row in inventory:
        name = row['name']
        b = base64.b64decode(members[name]['base64'], validate=True)
        assert len(b) == row['bytes'] == members[name]['pin']['bytes']
        assert hashlib.sha256(b).hexdigest() == row['sha256'] == members[name]['pin']['sha256']
        assert '%08x' % (zlib.crc32(b) & 0xffffffff) == row['crc32']
        assert (HERE / item['label'] / 'selected' / name).read_bytes() == b
        actual[name] = b
    facts = {}
    if 'qualification.json' in actual:
        q = json.loads(actual['qualification.json'])
        assert q['qualified'] is True and q['source_bytes_unchanged'] is True
        assert len(q['gates']) == 4 and all(v is True for v in q['gates'].values())
        assert q['cancellation']['passed'] is True and q['cancellation']['duration_seconds'] < q['cancellation']['window_seconds'] == 5
        assert q['production_worker_deadline_seconds'] == 20
        assert q['cleanup']['manual_worker_sigkill_sent'] is False
        assert q['cleanup']['parent']['owner_reaped'] is True and q['cleanup']['parent']['exit_code'] == 0
        assert q['cleanup']['parent']['reader_errors'] == [] and q['cleanup']['parent']['reader_threads_joined'] is True
        assert q['runtime_copy_sha256_after'] == q['runtime']['sha256']
        for name, expected in q['artifacts'].items():
            assert name in actual and len(actual[name]) == expected['bytes'] and hashlib.sha256(actual[name]).hexdigest() == expected['sha256']
        images.add(q['runtime']['sha256'])
        facts = {k: q[k] for k in ('schema', 'scope', 'qualified', 'gates', 'cancellation', 'cleanup', 'runtime', 'runtime_copy_sha256_after', 'production_worker_deadline_seconds', 'source_bytes_unchanged')}
    elif 'report.json' in actual:
        q = json.loads(actual['report.json'])
        expected_source = MERGE if item['job'] == 144721520483 else R8
        assert q['status'] == 'PASS' and q['source_commit'] == expected_source and q['source_tree'] == TREE
        assert q['tracked_status'] == '' and q['production_modified'] is False and q['whole_release_qualified'] is False
        assert q['all_replies_before_stderr_release'] is True and q['original_error_responses_equal'] is True
        assert [x['trace_enabled'] for x in q['cases']] == [False, True]
        for case in q['cases']:
            root = 'trace-on' if case['trace_enabled'] else 'trace-off'
            assert case['returncode'] == 0 and case['cleanup_signals'] == [] and case['stdout_eof'] is True and case['stderr_eof'] is True
            assert case['response_after_stderr_release'] == case['response_before_stderr_release']
            assert case['dispatch_refused'] and case['audit_refusal_file_unchanged'] and case['stderr_one_byte_write_refused_before_call']
            for stream in ('stdout', 'stderr'):
                b = actual[root + '/' + stream + '.bin']
                assert len(b) == case[stream]['bytes'] and hashlib.sha256(b).hexdigest() == case[stream]['sha256']
        images.add(q['image_sha256'])
        facts = q
    else:
        good = json.loads(actual['observed.json'])
        sign = json.loads(actual['signing-block-structure.json'])
        for q in (good, sign):
            assert q['rea_evidence_compatible'] is False and q['coverage']['status'] == 'partial'
            assert q['normalized_result']['format'] == 'zip'
            assert q['normalized_result']['header_facts']['declared_entries'] == q['normalized_result']['header_facts']['checked_central_and_local_entries'] == 4
        assert sign['normalized_result']['header_facts']['apk_signing_block_structure_present'] is True
        assert sign['normalized_result']['header_facts']['apk_signing_block_id_pairs'] == 1
        for name in ('truncated', 'duplicate', 'bad-apk-signing-block', 'bad-local-crc'):
            assert actual[name + '.out'] == b'' and actual[name + '.err']
        facts = {'static_zip_structure_checks': True, 'rea_evidence_compatible': False,
                 'cryptographic_signature_qualification': False, 'coverage': 'partial',
                 'all_four_invalid_fixtures_have_empty_stdout_and_nonempty_stderr': True}
    artifacts.append({'original': item, 'capsule': pin(raw_capsule), 'inventory': inventory, 'facts': facts})

assert len(images) == 1
report = {'schema': 'hepta.r8.rust-original-complete-evidence-review.v1', 'status': 'PASS',
          'source_head': R8, 'prospective_merge': MERGE, 'common_tree': TREE,
          'jobs': jobs, 'readback': summary, 'artifacts': artifacts,
          'same_actual_release_image_sha256': next(iter(images)),
          'total_original_members': sum(len(x['inventory']) for x in artifacts),
          'total_original_decoded_bytes': sum(x['report']['decoded_bytes'] for x in [json.loads((HERE / i['label'] / 'complete-capsule.json').read_bytes()) for i in items]),
          'complete_readback_log': pin((HERE / 'original-reader-full.log').read_bytes()),
          'original_ci_workflow': pin((HERE / 'original-ci.yml').read_bytes()),
          'product_commands_rerun_by_this_review': False, 'mac_or_native_installed_qualification_inherited': False,
          'elapsed_ns': time.monotonic_ns() - START}
assert report['total_original_members'] == 113 and report['total_original_decoded_bytes'] == 3743137
(HERE / 'independent-rust-review.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
print(json.dumps({'status': report['status'], 'jobs': len(jobs), 'artifacts': len(artifacts),
                  'members': report['total_original_members'], 'decoded_bytes': report['total_original_decoded_bytes'],
                  'image': report['same_actual_release_image_sha256'], 'elapsed_ns': report['elapsed_ns']}))
