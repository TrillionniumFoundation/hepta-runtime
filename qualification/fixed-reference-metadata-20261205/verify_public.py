"""Verify the public projection, not the separately retained private executions."""
import hashlib
import json
from pathlib import Path
import re
import struct


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    scope = Path(__file__).resolve().parent
    root = scope.parent.parent
    manifest = json.loads((scope / 'PUBLIC_FILES.json').read_bytes())
    checks = 0
    paths = []
    for item in manifest['files']:
        name = item['path']
        relative = Path(name)
        assert not relative.is_absolute() and '..' not in relative.parts
        assert name not in paths
        paths.append(name)
        raw = (root / relative).read_bytes()
        assert len(raw) == item['bytes'] and sha(raw) == item['sha256']
        assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == item['git_blob_sha1']
        checks += 4
    summary = json.loads((scope / 'VALIDATION_SUMMARY.json').read_bytes())
    owner_order = manifest['owner_source_order']
    assert len(owner_order) == len(set(owner_order)) == 30
    declaration = (root / 'src/mcp/weight_policy.rs').read_text().split('const SOURCES:', 1)[1].split('\n];', 1)[0]
    declared_order = re.findall(r'"((?:src/|qualification/|Cargo\.lock)[^"\n]*)",\s*include_bytes!', declaration)
    assert declared_order == owner_order
    identity = hashlib.sha256(b'hepta.policy-delta-guard-source.v1\0')
    for name in owner_order:
        raw = (root / name).read_bytes()
        encoded_name = name.encode()
        identity.update(struct.pack('<Q', len(encoded_name)) + encoded_name + struct.pack('<Q', len(raw)) + raw)
    assert identity.hexdigest() == summary['implementation_sha256']
    checks += 3
    packet = summary['packet']
    raw = (root / packet['path']).read_bytes()
    assert sha(raw) == packet['sha256'] and len(raw) == packet['bytes']
    value = json.loads(raw)
    assert value['training_data']['path'] == 'artifact:fit53-training-data'
    assert value['training_model']['path'] == 'artifact:fit53-trained-model'
    words = [*value['coordinates'], *[x for row in value['confusion'] for x in row]]
    for table in value['tables']:
        words.append(table['dt'])
        words.extend(x for row in table['matrix'] for x in row)
    stream = b''.join(struct.pack('<d', x) for x in words)
    assert len(words) == packet['consumed_f64_words'] == 13117
    assert sha(stream) == packet['consumed_f64_le_sha256']
    checks += 5
    assert summary['build']['focused_no_default_tests'] == 113
    assert summary['build']['all_features_tests'] == 32 == summary['build']['all_features_ridge_tests'] + summary['build']['all_features_reference_tests']
    assert summary['build']['external_mcp_tests'] == 2
    assert summary['negative_owner']['native_rejected'] is True
    assert summary['positive_owner']['native_accepted'] is True
    assert summary['negative_owner']['whole_artifact_inverse_verified'] is True
    assert summary['positive_owner']['whole_artifact_inverse_verified'] is True
    assert summary['identity_projection']['allowed_leaves'] == 129
    assert summary['identity_projection']['numerical_tolerance_used'] is False
    assert len(manifest['retained_historical_math_sources']) == 21
    checks += 10
    for field in ['external_restore_rpc', 'active_pointer_changed', 'live_service_deployed', 'incumbent_adopted',
                  'new_global_weight_optimum_claimed', 'native_autonomous_candidate_search_claimed',
                  'future_world_or_financial_gain_claimed', 'reset_subsystem_integrated']:
        assert summary['scope'][field] is False
        checks += 1
    print(json.dumps({'status': 'PASS', 'checks': checks, 'public_files': len(paths),
                      'owner_source_identity': identity.hexdigest(), 'consumed_f64_words': len(words),
                      'rust_calls': 0, 'model_calls': 0, 'owner_calls': 0,
                      'private_evidence_reverified': False}, sort_keys=True))


if __name__ == '__main__':
    main()
