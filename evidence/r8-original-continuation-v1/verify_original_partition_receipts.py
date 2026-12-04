"""Bind complete original execution/system success receipts without changing API labels."""
import base64
import hashlib
import json
from pathlib import Path
import zlib

BASE = Path('/tmp/hia-r8-observability-resume-20261204-a0c846c577cc-v1/decoded-partition-originals')
OUT = Path(__file__).resolve().parent
INVOCATION = '47239181793-1'
PREPARED = '2f0350629f5c91a614d5b2c96c3858503a790f386219c84d38c52a47c450b425'

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

capsules = {}
small = {}
groups = {}
for label in ('r8-current-system-owner', 'r8-current-execution-shard', 'r8-current-system-shard'):
    raw = (BASE / label / 'complete-capsule.json').read_bytes()
    capsule = json.loads(raw)
    inventory = {item['name']: item for item in capsule['inventory']}
    assert len(inventory) == len(capsule['inventory'])
    selected = {}
    for name, stored in capsule['original_complete_selected_members'].items():
        value = base64.b64decode(stored['base64'], validate=True)
        p = pin(value)
        assert {key: p[key] for key in ('bytes', 'sha256')} == stored['pin']
        assert p['bytes'] == inventory[name]['bytes'] and p['sha256'] == inventory[name]['sha256']
        assert '%08x' % (zlib.crc32(value) & 0xffffffff) == inventory[name]['crc32']
        selected[name] = value
    capsules[label] = {'capsule': pin(raw), 'original_full_zip_readback': capsule['report'],
                       'independently_checked_selected': len(selected)}
    if label == 'r8-current-system-owner':
        owner = json.loads(selected['process-owner.json'])
        assert owner['status'] == 'OWNED_PARTITION_COMPLETED' and owner['child_returncode'] == 0
        assert owner['interrupted_signal'] is None and owner['error'] is None
        assert owner['quiescent_before_cleanup'] is True
        assert owner['identity'] == owner['terminal_identity']
        assert owner['job_timeout_minutes'] == 15 and owner['additional_qualification_seconds'] == 0
        cleanup = owner['cleanup']
        assert cleanup['complete'] is True and cleanup['observed_echild'] is True
        assert cleanup['cleanup_seconds'] == 3 and cleanup['remaining_children'] == [] and cleanup['errors'] == []
        assert owner['binding'] == {'group': 'system', 'invocation': INVOCATION, 'prepared_sha256': PREPARED}
        for name, value in selected.items():
            small[label + '/' + name] = {'pin': pin(value), 'base64': base64.b64encode(value).decode()}
        continue
    group = 'execution' if 'execution' in label else 'system'
    report_raw = selected['shard-report.json']
    seal_raw = selected['shard.json']
    report = json.loads(report_raw)
    seal = json.loads(seal_raw)
    assert seal['report_sha256'] == pin(report_raw)['sha256']
    assert seal['binding']['group'] == group and seal['binding']['invocation'] == INVOCATION
    assert seal['binding']['prepared_sha256'] == PREPARED
    assert len(seal['binding']['tests']) == {'execution': 15, 'system': 56}[group]
    assert report['status'] == 'NATIVE_SHARD_PASS' and report['phase'] == 'native_shard_complete'
    assert len(report['checks']) == len(seal['binding']['tests']) + 1
    for check in report['checks']:
        assert check['exit_code'] == 0 and check['timed_out'] is False
        assert check['elapsed_seconds'] <= check['timeout_seconds']
    assert report['compiler_commit'] == 'd3e2c90173cf733e42b299d0c4274df4b593a12f'
    assert report['production_activated'] is False and report['whole_runtime_replaced'] is False
    assert report['native_components_status'] == 'PARTIAL' and report['rust_comparison_status'] == 'PENDING'
    groups[group] = {'original_api_job_conclusion': 'cancelled', 'actual_report_status': report['status'],
        'report': pin(report_raw), 'seal': pin(seal_raw), 'binding': seal['binding'],
        'checks': report['checks'], 'shard_elapsed_seconds': report['shard_elapsed_seconds'],
        'prepared_elapsed_seconds': report['prepared_elapsed_seconds'],
        'compiler_commit': report['compiler_commit'], 'compiler_tree': report['compiler_tree'],
        'checkout_head': report['checkout_head'], 'source_identity_authority': report['source_identity_authority'],
        'production_activated': False, 'native_components_status': report['native_components_status'],
        'rust_comparison_status': report['rust_comparison_status']}

report = {'schema': 'hepta.r8.original-completed-partition-independent-review.v1',
    'status': 'COMPLETE_ORIGINAL_RECEIPTS_BOUND_API_CANCELLED_PRESERVED', 'original_run': 47239181793,
    'original_invocation': INVOCATION, 'runtime_source': '6f91f697f1025281f428267b1a871d46bc71fdec',
    'whole_original_readback_run': 47246183876, 'whole_original_readback_job': 144749925676,
    'whole_readback_secondary_artifact': {'id': 15793383381, 'bytes': 9747410,
        'sha256': 'f8b21a5c625675832dba25cf7ed2faeefa89558a3504091f41c51fb77bcd314c'},
    'capsules': capsules, 'groups': groups, 'system_owner_originals': small,
    'original_api_result_reclassified': False, 'new_collector_qualification_assumed': False,
    'current_F16_cold_qualification_from_historical_d3e2': False}
raw = (json.dumps(report, sort_keys=True, indent=2) + '\n').encode()
(OUT / 'original-partitions-review.json').write_bytes(raw)
print(json.dumps({'report': str(OUT / 'original-partitions-review.json'), **pin(raw),
                  'groups': {key: len(value['checks']) for key, value in groups.items()}}))
