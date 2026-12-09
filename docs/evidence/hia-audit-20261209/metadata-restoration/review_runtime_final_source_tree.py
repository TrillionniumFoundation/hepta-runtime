"""Read every declared parent and restored source byte against real Git trees."""
from __future__ import annotations

import hashlib
import json
import stat
import subprocess
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = Path('/tmp/hia-runtime-metadata-integrated-20261209-rtp')
MANIFEST = Path('/tmp/hia-runtime-metadata-evidence-20261209-rtp/FINAL_RESTORED_SOURCE_MANIFEST.json')


def git(*args):
    return subprocess.check_output(['git', '-C', str(REPO), *args])


def tree(ref):
    result = {}
    for row in git('ls-tree', '-r', '-z', ref).split(b'\0'):
        if not row:
            continue
        metadata, name = row.split(b'\t', 1)
        mode, kind, digest = metadata.decode().split()
        assert kind == 'blob' and mode in ('100644', '100755')
        result[name.decode()] = {'mode': mode, 'git_blob': digest}
    return result


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def main():
    raw_manifest = MANIFEST.read_bytes()
    manifest = json.loads(raw_manifest)
    parent = manifest['parent_commit']
    assert git('show', '-s', '--format=%T', parent).decode().strip() == manifest['parent_tree']
    old = tree(parent)
    current = tree(manifest['candidate_source_tree'])
    assert len(old) == 8033 and len(current) == 8178
    assert set(current) - set(old) == set(manifest['files']) and not (set(old) - set(current))
    assert len(manifest['files']) == 145
    assert {name: current[name] for name in old} == old
    sizes = Counter()
    checked = {}
    for name, expected in sorted(current.items()):
        path = REPO / name
        info = path.lstat()
        assert stat.S_ISREG(info.st_mode) and path.resolve(strict=True) == path
        assert stat.S_IMODE(info.st_mode) == (0o755 if expected['mode'] == '100755' else 0o644)
        raw = path.read_bytes()
        actual = pin(raw)
        assert actual['git_blob'] == expected['git_blob'], name
        sizes['parent' if name in old else 'restored'] += len(raw)
        if name in manifest['files']:
            row = manifest['files'][name]
            assert {key: row[key] for key in actual} == actual and row['mode'] == expected['mode']
            checked[name] = {**actual, 'mode': expected['mode'], 'group': row['group']}
    assert sizes['restored'] == manifest['added_file_bytes'] == 16196886
    groups = dict(Counter(row['group'] for row in checked.values()))
    assert groups == manifest['group_counts']
    previous = manifest['previous_eleven_fix_files_unchanged']
    assert len(previous) == 11
    for name, expected in previous.items():
        actual = pin((REPO / name).read_bytes())
        assert {key: expected[key] for key in actual} == actual
        assert old[name] == current[name] == {'git_blob': actual['git_blob'], 'mode': expected['mode']}
    for key in ('claims_origin_2004126_complete_byte_identity', 'current_product_qualified',
                'historical_pass_relabelled', 'production_activated',
                'old_stack_removal_qualified', 'whole_author_admission_reexecuted'):
        assert manifest[key] is False
    report = {
        'schema': 'hia.audit.runtime-final-source-tree-physical-review.v1',
        'source': str(REPO), 'restoration_manifest': pin(raw_manifest),
        'parent_commit': parent, 'parent_tree': manifest['parent_tree'],
        'candidate_source_tree': manifest['candidate_source_tree'],
        'original_parent_files_checked': len(old), 'restored_files_checked': len(checked),
        'total_declared_source_files_checked': len(current), 'bytes_checked': dict(sizes),
        'all_parent_bytes_and_modes_equal_real_git': True,
        'all_restored_bytes_and_modes_equal_real_git_tree_and_manifest': True,
        'exact_parent_tree_plus_145_additions': True, 'prior_eleven_fix_files_unchanged': True,
        'groups': groups,
        'claims_origin_2004126_complete_byte_identity': False,
        'current_product_qualified': False, 'historical_pass_relabelled': False,
        'production_activated': False, 'old_stack_removal_qualified': False,
        'whole_author_admission_reexecuted': False,
    }
    output = HERE / 'runtime-final-source-tree-review.json'
    output.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'report': str(output), 'parent_files': len(old), 'restored_files': len(checked),
                      'source_tree': manifest['candidate_source_tree'], 'bytes_checked': dict(sizes)}))


if __name__ == '__main__':
    main()
