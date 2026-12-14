"""Independently bind 125 restored physical inputs to the reviewed Git trees."""
from __future__ import annotations

import hashlib
import json
import stat
import types
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = Path('/tmp/hia-runtime-metadata-integrated-20261209-rtp/hia')
MANIFEST = Path('/tmp/hia-runtime-metadata-evidence-20261209-rtp/NATIVE_CONTROL_INPUT_RESTORATION.json')
PREFIX = 'tests/hia_native/historical_public58/'


def pin(raw):
    return {
        'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
        'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(),
    }


def read_regular(name):
    path = SOURCE / name
    info = path.lstat()
    assert path.resolve(strict=True) == path
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o644
    assert info.st_nlink == 1
    return path.read_bytes()


def main():
    original = json.loads((HERE / 'runtime-missing-input-git-comparison.json').read_bytes())
    raw_manifest = MANIFEST.read_bytes()
    manifest = json.loads(raw_manifest)
    expected_rows = {row['name']: row for row in original['records']}
    assert len(expected_rows) == 125 and set(manifest['files']) == set(expected_rows)
    assert manifest['profile'] == original['inode_profile']
    assert manifest['profile_base_commit'] == original['inode_profile_base_commit']
    assert manifest['profile_base_tree'] == original['inode_profile_base_tree']
    assert manifest['donor_commit'] == original['donor_commit']
    for flag in ('claims_origin_2004126_complete_byte_identity', 'current_product_qualified',
                 'historical_pass_relabelled', 'production_activated', 'old_stack_removal_qualified'):
        assert manifest[flag] is False
    profile_raw = read_regular(PREFIX + 'INODE_PROJECTION.json')
    assert pin(profile_raw) == original['inode_profile']
    profile = json.loads(profile_raw)
    captures = {}
    counts = Counter()
    for name, expected in expected_rows.items():
        row = manifest['files'][name]
        raw = read_regular(name)
        actual = pin(raw)
        assert {key: row[key] for key in actual} == actual
        assert actual['git_blob'] == expected['donor']['git_blob']
        assert row['mode'] == expected['donor']['mode'] == '100644'
        if expected['category'] == 'original_profile_declared_base_commit_native':
            assert expected['inode_profile_base'] == expected['donor']
            assert row['source_commit'] == original['inode_profile_base_commit']
            assert row['source_tree'] == original['inode_profile_base_tree']
        else:
            assert row['source_commit'] == original['donor_commit']
            assert row['source_tree'] == original['donor_tree']
        if 'existing_profile_pin' in expected:
            assert {key: expected['existing_profile_pin'][key] for key in actual} == actual
        counts[expected['category']] += 1
        captures[name] = raw
    assert dict(counts) == original['categories']
    reader_name = PREFIX + 'inode_source_projection.py'
    controls_name = PREFIX + 'inode_projection_controls.py'
    assert sorted(manifest['new_donor_authority']) == sorted([reader_name, controls_name])
    reader = types.ModuleType('independent_restored_inode_reader')
    reader.__file__ = str(SOURCE / reader_name)
    exec(compile(captures[reader_name], reader.__file__, 'exec', dont_inherit=True), reader.__dict__)
    assert reader.PROFILE_PIN == original['inode_profile']
    assert hashlib.sha256(captures[controls_name]).hexdigest() == reader.CONTROLS_SHA256
    wrappers = {}
    reader_sha = hashlib.sha256(captures[reader_name]).hexdigest()
    for name, expected in profile['entry_originals'].items():
        prior_name = PREFIX + 'inode_projection_source/' + name
        prior = captures[prior_name]
        assert {**pin(prior), 'mode': 0o644} == expected
        generated = reader.wrapper_bytes(name, prior, reader_sha)
        assert generated == captures[name]
        wrappers[name] = {'original': expected, 'generated': pin(generated), 'complete_equality': True}
    assert len(wrappers) == 3
    for name, raw in captures.items():
        assert read_regular(name) == raw, 'restored source changed during independent review: ' + name
    report = {
        'schema': 'hia.audit.runtime-restored-inputs-physical-review.v1',
        'source': str(SOURCE), 'parent_commit': manifest['parent_commit'],
        'restoration_manifest': pin(raw_manifest), 'categories': dict(counts),
        'physical_files': len(captures), 'physical_bytes': sum(map(len, captures.values())),
        'complete_domain_equal': True, 'all_git_blobs_and_modes_equal': True,
        'all_manifest_bytes_and_sha256_equal': True, 'all_original_fixed_pins_equal': True,
        'all_paths_regular_canonical_and_single_link': True,
        'three_wrapper_derivations': wrappers,
        'explicit_new_donor_authority': [reader_name, controls_name],
        'claims_origin_2004126_complete_byte_identity': False,
        'current_product_qualified': False, 'historical_pass_relabelled': False,
        'production_activated': False, 'old_stack_removal_qualified': False,
        'executed_native_programs': False,
    }
    output = HERE / 'runtime-restored-inputs-physical-review.json'
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'report': str(output), 'physical_files': len(captures),
                      'physical_bytes': report['physical_bytes'], 'categories': dict(counts)}))


if __name__ == '__main__':
    main()
