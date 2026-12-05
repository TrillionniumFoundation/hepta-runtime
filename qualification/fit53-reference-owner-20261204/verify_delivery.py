"""Read the pinned package without extraction, execution or new model scoring."""
from pathlib import Path, PurePosixPath
import hashlib
import io
import json
import struct
import tarfile

PACKAGE_SHA = '34438d0d4d02ba1df0839b485a2d6b6ddfe51eccc24ec7bfe5cb0ab3b1c29145'
IMPLEMENTATION = 'c0051b335239e7066629622f60a479b48025c2d32a44da639d9688385c6ad3f8'
PACKET = '776d8403bf00e8ed36c9b9d64a4826818e8f37c455b6f364b40ecdc87edcb6b7'
PROFILE = 'hepta.joint-renewal.fit53-fixed-reference-policy-delta-guard.v1'
PREFIX = '/home/qian-qi/work/wsp-fit53-reference-owner-20261204-v1/'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()


def words(raw):
    model = json.loads(raw)['network']
    values = [x for row in model['w1'] for x in row] + model['b1']
    values += [x for row in model['w2'] for x in row] + model['b2']
    assert len(values) == 4324
    return struct.pack('<4324d',*values)


def verify(root):
    packed = (root/'owner-evidence-v3.tar.xz').read_bytes()
    assert sha(packed) == PACKAGE_SHA
    files = {}
    with tarfile.open(fileobj=io.BytesIO(packed),mode='r:xz') as tar:
        for member in tar.getmembers():
            path = PurePosixPath(member.name)
            assert member.isfile() and not path.is_absolute() and '..' not in path.parts
            assert member.name not in files and member.size <= 16*1024**2
            files[member.name] = tar.extractfile(member).read()
    manifest = json.loads(files.pop('MANIFEST.json'))
    assert len(files) == 93 and set(files) == {r['path'] for r in manifest['files']}
    for row in manifest['files']:
        assert len(files[row['path']]) == row['bytes']
        assert sha(files[row['path']]) == row['sha256']
    original = json.loads(files['ORIGINAL_PACKAGE_MANIFEST.json'])
    for row in original['files']:
        if row['path'] != 'stdio-v1/RPC_TRANSCRIPT.json.gz':
            assert sha(files[row['path']]) == row['sha256']
    report = json.loads(files['stdio-v1/RESULT.json'])
    assert report['status'] == 'PASS' and len(report['checks']) == 55
    assert all(check['passed'] for check in report['checks'])
    transcript_raw = files['stdio-v1/RPC_TRANSCRIPT.json']
    assert sha(transcript_raw) == report['transcript_sha256']
    transcript = json.loads(transcript_raw)
    requests = [r for r in transcript if 'request' in r]
    assert len(requests) == report['rpc_count'] == 9
    for row in requests:
        assert sha(encoded(row['request'])) == row['request_sha256']
        # The tools/list record intentionally retains a compact inventory;
        # its complete selected tool schema is independently retained below.
        if row['request']['method'] != 'tools/list':
            assert sha(encoded(row['response'])) == row['response_sha256']
    calls = [r for r in requests if r['request']['method'] == 'tools/call']
    assert len(calls) == 7
    assert all(r['request']['params']['name'] == 'weight_policy_semantic_roundtrip' for r in calls)
    schema = json.loads(files['stdio-v1/TOOL_SCHEMA.json'])
    assert 'environment_reference' in schema['inputSchema']['properties']
    assert sha(encoded(schema)) == report['tool_schema_sha256']
    assert len(next(r['response']['tool_names'] for r in requests if r['request']['method']=='tools/list')) == 121
    source = files['stdio-v1/fixtures/true-trained.safetensors']
    baseline = files['reference/inputs/trained_q_trained_b.json']
    assert sha(baseline) == '608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937'
    assert source[-34592:] == words(baseline)
    head_size = struct.unpack('<Q',source[:8])[0]
    header = json.loads(source[8:8+head_size])
    assert header['__metadata__']['original_checkpoint_json'].encode() == baseline
    assert header['__metadata__']['original_checkpoint_sha256'] == sha(baseline)
    prior = json.loads(files['reference/actual-v1/RESULT.json'])
    fresh = json.loads(files['sealed-first-pair/batch_00_compiled_q_compiled_b.response.json'])
    cases = [
        ('old_disclosed_pair_positive','compiled_q_compiled_b',True,prior['models']['compiled_q_compiled_b']['quality']),
        ('completed_request_replay','compiled_q_compiled_b',True,prior['models']['compiled_q_compiled_b']['quality']),
        ('positive_mean_local_loss_rejected','derived_q_trained_b',False,prior['models']['derived_q_trained_b']['quality']),
        ('already_sealed_first_new_pair_rejected','compiled_q_compiled_b',False,fresh['quality']),
    ]
    verified = []
    for name,model,accepted,expected_quality in cases:
        raw = files['stdio-v1/'+name+'.json']
        result = json.loads(raw)
        assert sha(raw) == report['roundtrips'][name]['receipt_sha256']
        assert result['accepted'] is accepted and result['restored_original_bytes'] is True
        assert result['current_durable_completion'] is True
        assert encoded(result['quality']) == encoded(expected_quality)
        assert result['implementation_sha256'] == IMPLEMENTATION
        assert result['production_eligible'] is False and result['incumbent_adoption'] is False
        artifact_data = {}
        for role in ['candidate','restoration']:
            receipt = result[role]
            assert receipt['artifact_path'].startswith(PREFIX)
            data = files[receipt['artifact_path'][len(PREFIX):]]
            assert sha(data) == receipt['sha256'] and len(data) == receipt['byte_length']
            artifact_data[role] = data
        candidate = files['reference/inputs/'+model+'.json']
        assert artifact_data['candidate'] == source[:-34592]+words(candidate)
        assert artifact_data['restoration'] == source
        journal = 'stdio-v1/state/weight-guard-journal-v1/'+result['journal_id']+'/'
        intent_raw = files[journal+'intent.json']
        assert sha(intent_raw) == result['intent_sha256']
        intent = json.loads(intent_raw)
        assert intent['profile'] == PROFILE and intent['environment_reference_sha256'] == PACKET
        assert intent['original_complete_checkpoint_sha256'] == sha(baseline)
        assert intent['candidate_complete_checkpoint_sha256'] == sha(candidate)
        assert intent['original_complete_overlay_sha256'] == sha(source)
        assert intent['implementation_sha256'] == IMPLEMENTATION
        assert intent['expected_candidate_sha256'] == sha(artifact_data['candidate'])
        assert sha(files[journal+'completion.json']) == result['completion_sha256']
        verified.append({'case':name,'accepted':accepted,'complete_inverse_sha256':sha(source)})
    assert report['roundtrips']['old_disclosed_pair_positive']['completion_sha256'] == report['roundtrips']['completed_request_replay']['completion_sha256']
    return {'schema':'hepta.fit53-reference-owner-delivery-verification.v1','status':'PASS',
        'package_sha256':PACKAGE_SHA,'verified_file_count':len(files),
        'raw_transcript_sha256':sha(transcript_raw),'rpc_count':9,'native_roundtrips':verified,
        'separate_patch_restore_rpcs':0,'new_model_or_native_execution':False}


if __name__ == '__main__':
    root = Path(__file__).resolve().parent
    result = verify(root)
    (root/'DELIVERY_VERIFICATION.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(result,sort_keys=True))
