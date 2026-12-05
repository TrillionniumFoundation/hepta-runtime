"""Verify archived bytes and identities without model execution or writes."""
from pathlib import Path, PurePosixPath
import argparse
import gzip
import hashlib
import io
import json
import re
import struct
import subprocess
import tarfile


HERE = Path(__file__).resolve().parent
BASE = 'b814acc97ed2f4f2249b5a94dda516652bc5a0d4'
PROFILE = 'hepta.joint-renewal.fit53-fixed-reference-cost-only-ndu-guard.v1'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def archive(name, expected, manifest_name):
    raw = (HERE / 'archives' / name).read_bytes()
    assert sha(raw) == expected, name
    manifest = json.loads((HERE / 'archives' / manifest_name).read_bytes())
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:xz') as bundle:
        for entry in bundle:
            path = PurePosixPath(entry.name)
            assert entry.isfile() and not path.is_absolute() and '..' not in path.parts
            assert entry.name not in files and entry.name in manifest['files']
            pin = manifest['files'][entry.name]
            assert entry.size == pin['bytes'] and entry.size <= 8 * 1024 ** 2
            content = bundle.extractfile(entry).read()
            assert len(content) == pin['bytes'] and sha(content) == pin['sha256']
            files[entry.name] = content
    assert set(files) == set(manifest['files'])
    return files, manifest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--base-repository', type=Path,
                        help='Optional read-only exact-base Git fallback for a sparse source view.')
    args = parser.parse_args()
    checks = 0
    fallback = []
    repo = HERE.parent.parent

    def source(path):
        file = repo / path
        if file.is_file():
            return file.read_bytes()
        assert args.base_repository is not None, path
        result = subprocess.run(['git', '-C', str(args.base_repository), 'show', BASE + ':' + path],
                                check=True, capture_output=True)
        fallback.append(path)
        return result.stdout

    patch = json.loads((HERE / 'PRODUCTION_PATCH_MANIFEST.json').read_bytes())
    assert patch['base_commit'] == BASE and len(patch['files']) == 9
    for pin in patch['files']:
        raw = source(pin['path'])
        assert len(raw) == pin['bytes'] and sha(raw) == pin['sha256']
        checks += 1
    compiler = json.loads((HERE / 'pocket-owner/SOURCE_MANIFEST_V3.json').read_bytes())
    block = source('src/mcp/weight_policy.rs').decode().split('const SOURCES:', 1)[1].split('\n];', 1)[0]
    names = re.findall(r'"((?:src/|qualification/)[^"]+|Cargo\.lock)"', block)
    assert len(names) == len(set(names)) == 27
    identity = hashlib.sha256(b'hepta.policy-delta-guard-source.v1\0')
    for name in names:
        raw, label = source(name), name.encode()
        assert sha(raw) == compiler[name]['sha256'] and len(raw) == compiler[name]['bytes']
        identity.update(struct.pack('<Q', len(label)) + label + struct.pack('<Q', len(raw)) + raw)
        checks += 1
    assert identity.hexdigest() == '85ad412d355ebed5767683da66705bfb1789a807145e5cef4a506ae0c07fe977'
    for name, pin in json.loads((HERE / 'evidence/COMPILED_SOURCE_MANIFEST_V3.json').read_bytes()).items():
        raw = source(name)
        assert len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], name
        checks += 1

    owner, owner_manifest = archive('full-owner-evidence.tar.xz',
        '8d8d7542def541a3da1ca12d1209635c2ab84b5690bd960fdf5b9a81a522d05e', 'full-owner-MANIFEST.json')
    checks += len(owner)
    prefix = 'stdio-qualification-v1/stdio/'
    report = json.loads(owner[prefix + 'RESULT.json'])
    assert owner[prefix + 'RESULT.json'] == (HERE / 'STDIO_RESULT_V1.json').read_bytes()
    assert report['status'] == 'PASS' and report['rpc_count'] == 9 and len(report['checks']) == 82
    assert all(row['passed'] for row in report['checks'])
    assert report['final_source_input_binary_readback']['verified']
    assert report['cleanup']['reaped'] and report['cleanup']['returncode'] == 0
    assert not report['separate_patch_restore_rpcs']
    transcript = owner[prefix + 'RPC_TRANSCRIPT.json.gz']
    assert sha(transcript) == report['compressed_transcript_sha256']
    assert sha(gzip.decompress(transcript)) == report['transcript_sha256']

    def archived_path(path):
        remote_root = owner_manifest['source_root'].rstrip('/') + '/'
        assert path.startswith(remote_root)
        return owner[path[len(remote_root):]]

    original = owner[prefix + 'fixtures/true-trained.safetensors']
    header_size, = struct.unpack('<Q', original[:8])
    metadata = json.loads(original[8:8 + header_size])['__metadata__']
    assert sha(metadata['original_checkpoint_json'].encode()) == metadata['original_checkpoint_sha256']
    assert metadata['original_checkpoint_sha256'] == '608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937'
    cases = [('old_disclosed_pair_positive', 'combined', True),
             ('completed_request_replay', 'combined', True),
             ('positive_mean_local_loss_rejected', 'derived', False),
             ('safe79_first_bad_train_pair_rejected', 'safe79', False)]
    for label, model, accepted in cases:
        receipt = json.loads(owner[prefix + label + '.json'])
        assert receipt['profile'] == PROFILE and receipt['accepted'] is accepted
        assert receipt['restored_original_bytes'] and receipt['restoration_error'] is None
        assert not receipt['source_modified'] and not receipt['incumbent_adoption']
        candidate = owner['stdio-qualification-v1/inputs/' + model + '.json']
        assert sha(candidate) == receipt['candidate_checkpoint_sha256']
        network = json.loads(candidate)['network']
        values = sum(network['w1'], []) + network['b1'] + sum(network['w2'], []) + network['b2']
        assert len(values) == 4324
        actual = archived_path(receipt['candidate']['artifact_path'])
        restored = archived_path(receipt['restoration']['artifact_path'])
        assert actual == original[:8 + header_size] + struct.pack('<4324d', *values)
        assert sha(actual) == receipt['candidate']['sha256']
        assert restored == original and sha(restored) == receipt['source_sha256']
        journal = prefix + 'state/weight-guard-journal-v1/' + receipt['journal_id'] + '/'
        assert sha(owner[journal + 'intent.json']) == receipt['intent_sha256']
        assert sha(owner[journal + 'completion.json']) == receipt['completion_sha256']
        checks += 12

    science, _ = archive('scientific-evidence.tar.xz',
        '5117879acf9523f2016d47131d668095057f96e605fbcdf649e8273fa0b6fe6e', 'scientific-MANIFEST.json')
    checks += len(science)

    def resolve(value):
        if isinstance(value, list):
            return [resolve(item) for item in value]
        if isinstance(value, dict):
            if set(value) == {'blob_sha256', 'bytes'}:
                raw = science['blobs/' + value['blob_sha256']]
                assert sha(raw) == value['blob_sha256'] and len(raw) == value['bytes']
                return raw.decode()
            return {key: resolve(item) for key, item in value.items()}
        return value

    requests = json.loads(science['REQUESTS.json'])
    assert len(requests) == 41
    for row in requests:
        assert row['serialization'] == 'compact_sorted_lf'
        raw = encoded(resolve(row['request_template']))
        assert len(raw) == row['request_bytes'] and sha(raw) == row['request_sha256']
        study = json.loads(science[row['study'] + '/RESULT.json'])
        receipt = dict(study['cases'], **study.get('negative_controls', {}))[row['label']]
        assert receipt['request_sha256'] == sha(raw)
        response = science[row['study'] + '/' + row['label'] + '.response.json']
        assert sha(response) == receipt['response_sha256']
        if response:
            value = json.loads(response)
            assert value['request_sha256'] == sha(raw) and value['quality'] == receipt['quality']
        checks += 4
    safe = json.loads(science['train64/RESULT.json'])
    assert safe['native_invocations'] == 32 and safe['status'] == 'PASS'
    total = safe['aggregate']
    assert total['native_states'] == 29215 and total['augmented_states'] == 199931
    assert total['all_augmented_states']['strict_negative'] == 27
    assert total['zero_cost_states']['strict_negative'] == 8
    assert not total['cost_only_ndu_qualified'] and total['strict_positive_mean']
    print(json.dumps({'status': 'PASS', 'checks': checks, 'archive_files': len(owner) + len(science),
                      'request_byte_reconstructions': len(requests), 'native_artifact_roundtrips': len(cases),
                      'source_files_from_explicit_git_fallback': sorted(set(fallback)),
                      'model_calls': 0, 'new_science': False, 'writes': 0}, sort_keys=True))


if __name__ == '__main__':
    main()
