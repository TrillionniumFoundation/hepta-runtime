"""Read-only provenance review of the 125 omitted native graph inputs.

This records Git tree identities, not execution qualification. Full physical
readback of restored files is deliberately separate from this tree review.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
from collections import Counter
from pathlib import Path


ROOT = Path('/tmp/hia-runtime-metadata-recovery-20261209-rtp')
EVIDENCE = Path('/workspace/scratch/698defb35769/audit-evidence/verifier')
MISSING = EVIDENCE.parent / 'runtime/recovery-local/recovery/missing-original-native-graph-inputs.json'
PROFILE = ROOT / 'hia/tests/hia_native/historical_public58/INODE_PROJECTION.json'
PROFILE_PIN = {
    'bytes': 162623,
    'sha256': '0552a7f6896d6eb65ae6fae89f0a40e2b9a9e47dd2d61c39b93e9abf1d12f139',
    'git_blob': 'e6d392408cea5d5d63bb727a35bcbf6aa6fe5c67',
}
DONOR = '45b28f2bdd87757f03ad1c78db82964402064398'
PREFIX = 'tests/hia_native/historical_public58/'


def identity(raw: bytes) -> dict:
    return {
        'bytes': len(raw),
        'sha256': hashlib.sha256(raw).hexdigest(),
        'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(),
    }


def git(*args: str) -> bytes:
    return subprocess.check_output(['git', '-C', str(ROOT), *args])


def tree(ref: str) -> dict:
    result = {}
    for row in git('ls-tree', '-r', '-z', ref).split(b'\0'):
        if not row:
            continue
        metadata, name = row.split(b'\t', 1)
        mode, kind, digest = metadata.decode().split()
        if kind == 'blob':
            result[name.decode()] = {'mode': mode, 'git_blob': digest}
    return result


def main() -> None:
    raw = PROFILE.read_bytes()
    assert identity(raw) == PROFILE_PIN
    profile = json.loads(raw)
    base = profile['base_commit']
    actual_base_tree = git('show', '-s', '--format=%T', base).decode().strip()
    assert actual_base_tree == profile['base_tree']
    trees = {'inode_profile_base': tree(base), 'donor': tree(DONOR)}
    missing = json.loads(MISSING.read_bytes())
    assert len(missing) == 125
    records = []
    categories = Counter()
    comparisons = Counter()
    for item in missing:
        name = item['name']
        old = trees['inode_profile_base'].get(name)
        donor = trees['donor'].get(name)
        assert donor and donor['mode'] == '100644'
        comparison = 'same' if old == donor else 'donor_only' if old is None else 'different'
        comparisons[comparison] += 1
        record = {
            'name': name,
            'inode_profile_base': old,
            'donor': donor,
            'git_tree_comparison': comparison,
            'in_original_1539_source_binding': item['bound_pin'] is not None,
        }
        assert item['bound_pin'] is None
        if item['ssh'] is not None:
            category = 'existing_exact_ssh_profile'
            assert donor['git_blob'] == item['ssh']['git_blob']
            record['existing_profile_pin'] = item['ssh']
        elif name.startswith(PREFIX + 'inode_projection_source/'):
            category = 'existing_exact_retained_fixture'
            fixture_name = name[len(PREFIX + 'inode_projection_source/'):]
            expected = profile['fixture_files'][fixture_name]
            assert donor['git_blob'] == expected['git_blob'] and expected['mode'] == 0o644
            record['existing_profile_pin'] = expected
        elif name in profile['entry_originals']:
            category = 'wrapped_entry_requiring_exact_derivation'
            expected = profile['entry_originals'][name]
            assert old == {'mode': '100644', 'git_blob': expected['git_blob']}
            assert comparison == 'different'
            record['existing_original_fixture_pin'] = expected
            record['required_relation'] = (
                'wrapper_bytes(name, pinned_original_fixture_bytes, '
                'sha256(explicitly_authorized_reader_bytes)) == current_entry_bytes'
            )
            record['relation_executed_by_this_tree_review'] = False
        elif name.startswith('native/') and name in profile['current_native_sources']:
            category = 'original_profile_declared_base_commit_native'
            assert comparison == 'same'
            record['source_authority'] = {
                'commit': base, 'tree': actual_base_tree,
                'authority_location': 'INODE_PROJECTION.json:base_commit/base_tree',
                'scope': 'Git source identity, not original runtime-origin execution qualification',
            }
        else:
            category = 'requires_explicit_new_donor_source_authority'
            assert name in (PREFIX + 'inode_source_projection.py', PREFIX + 'inode_projection_controls.py')
            assert old is None
            record['scope'] = 'No independent digest found in the current complete hia source.'
        categories[category] += 1
        record['category'] = category
        records.append(record)
    assert categories == {
        'original_profile_declared_base_commit_native': 106,
        'existing_exact_ssh_profile': 5,
        'existing_exact_retained_fixture': 9,
        'wrapped_entry_requiring_exact_derivation': 3,
        'requires_explicit_new_donor_source_authority': 2,
    }
    assert comparisons == {'same': 106, 'donor_only': 16, 'different': 3}
    report = {
        'schema': 'hia.audit.runtime-missing-input-tree-authority-review.v1',
        'candidate_commit': '6723b0868ae3c8d0a684786b97cc38301e4274c0',
        'declared_runtime_origin_commit': '2004126fb6ae534e5dd9478896dcd7a4a5e9e50c',
        'declared_runtime_origin_tree_verified_here': False,
        'inode_profile': PROFILE_PIN,
        'inode_profile_base_commit': base,
        'inode_profile_base_tree': actual_base_tree,
        'donor_commit': DONOR,
        'donor_tree': git('show', '-s', '--format=%T', DONOR).decode().strip(),
        'input_inventory': identity(MISSING.read_bytes()),
        'categories': dict(categories),
        'tree_comparisons': dict(comparisons),
        'full_restored_physical_bytes_checked_by_this_tree_review': False,
        'whole_runtime_qualified': False,
        'production_activated': False,
        'historical_execution_qualification_transferred': False,
        'records': records,
    }
    output = EVIDENCE / 'runtime-missing-input-git-comparison.json'
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'report': str(output), 'categories': dict(categories), 'tree_comparisons': dict(comparisons)}))


if __name__ == '__main__':
    main()
