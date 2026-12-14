from __future__ import annotations

import collections
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile


ROOT = Path('/tmp/hia-runtime-metadata-integrated-20261209-rtp')
EVIDENCE = Path('/tmp/hia-runtime-metadata-evidence-20261209-rtp')
EARLIER = Path('/workspace/scratch/698defb35769/audit-evidence/runtime/recovery-local/recovery')
PARENT = '29a186c1758d30e110c8a0c5693eade7b770e207'
PARENT_TREE = 'a59c93ae87e5de67ec80b1e365b016ebab96fe0f'
DONOR = '45b28f2bdd87757f03ad1c78db82964402064398'
DONOR_TREE = '8f39d4fba6594f6b6a818e1aef865242d73eaf28'
FIX_PATHS = (
    '.github/scripts/hia_runtime_public_source_relation.json',
    'authoring/current_public_compiler/service_helper_image_composition.json',
    'native/runtime_mcp_sources.json',
    'scripts/hia_native_public_source.py',
    'scripts/public_hia_service_compiler.py',
    'scripts/public_hia_service_external.py',
    'scripts/public_current_member_compiler.py',
    'scripts/public_current_service_helper.py',
    'authoring/source_capture_20261209/RELATION.json',
    'docs/hia-source-capture-20261209.md',
    'tests/test_hia_source_capture.py',
)


def git(*args, **kwargs):
    return subprocess.check_output(['git', *args], cwd=ROOT, **kwargs)


def identity(raw):
    return {
        'bytes': len(raw),
        'sha256': hashlib.sha256(raw).hexdigest(),
        'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest(),
    }


def actual(relative):
    path = ROOT / relative
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode), relative
    assert info.st_nlink == 1 and path.resolve(strict=True) == path, relative
    mode = '100755' if stat.S_IMODE(info.st_mode) == 0o755 else '100644'
    assert stat.S_IMODE(info.st_mode) in (0o644, 0o755), relative
    return {**identity(path.read_bytes()), 'mode': mode}


def check_identity(got, expected):
    for key in ('bytes', 'sha256', 'git_blob'):
        assert got[key] == expected[key], (key, got, expected)


def main():
    assert git('rev-parse', 'HEAD').decode().strip() == PARENT
    assert git('rev-parse', 'HEAD^{tree}').decode().strip() == PARENT_TREE
    parent = {}
    for line in git('ls-tree', '-rz', 'HEAD').split(b'\0'):
        if not line:
            continue
        metadata, name = line.split(b'\t', 1)
        mode, kind, blob = metadata.decode().split()
        assert kind == 'blob' and mode in ('100644', '100755')
        parent[name.decode()] = {'mode': mode, 'git_blob': blob}

    # Check actual source bytes, rather than assuming an empty Git diff proves
    # that every previously published byte remained present and unchanged.
    for name, expected in parent.items():
        observed = actual(name)
        assert observed['mode'] == expected['mode'], name
        assert observed['git_blob'] == expected['git_blob'], name

    six = json.loads((EARLIER / 'RESTORATION.json').read_text())
    fourteen = json.loads((EARLIER / 'CONTROL_INPUT_RESTORATION.json').read_text())
    native = json.loads((EVIDENCE / 'NATIVE_CONTROL_INPUT_RESTORATION.json').read_text())
    regenerated = json.loads((EVIDENCE / 'INTEGRATED_PREPARE_REGENERATION.json').read_text())
    assert regenerated['parent_commit'] == PARENT
    assert regenerated['complete_prepare_inverse_exact']
    assert regenerated['route_registry_documents_match']
    assert not regenerated['whole_author_admission_reexecuted']

    files = {}
    for name, item in six['fixed_original_inputs'].items():
        files[name] = {
            **actual('hia/' + name),
            'group': 'unchanged_fixed_migration_input',
            'source_commit': DONOR,
            'source_tree': DONOR_TREE,
            'source_path': 'hia/' + name,
            'original_fixed_pin': item['expected_retained_pin'],
        }
        check_identity(files[name], item['expected_retained_pin'])
    for name, expected in regenerated['generated'].items():
        files[name] = {
            **actual('hia/' + name),
            'group': 'original_producer_metadata_for_final_tuple',
            'source_commit': PARENT,
            'source_tree': PARENT_TREE,
            'producer': 'hia/authoring/current_compiler_master/author_admission.py',
            'producer_fragment': regenerated['original_stage_fragment'],
            'producer_fragment_lines': regenerated['original_stage_lines'],
            'derivation_receipt': 'INTEGRATED_PREPARE_REGENERATION.json',
        }
        check_identity(files[name], expected)
    for name, expected in fourteen['files'].items():
        files[name] = {
            **actual('hia/' + name),
            'group': ('original_workflow_projection_and_inputs'
                      if name.startswith('.github/workflows/') or name.endswith('hia_native_prepare_projection.json')
                      else 'fixed_catalog_and_rust_fixture_input'),
            'source_commit': DONOR,
            'source_tree': DONOR_TREE,
            'source_path': 'hia/' + name,
            'source_receipt': 'CONTROL_INPUT_RESTORATION.json',
        }
        check_identity(files[name], expected)
    for name, expected in native['files'].items():
        files[name] = {**expected, **actual('hia/' + name), 'source_path': 'hia/' + name}
        check_identity(files[name], expected)
    assert len(files) == 145
    assert not ({'hia/' + name for name in files} & set(parent))
    names = sorted('hia/' + name for name in files)
    actual_untracked = set(filter(None, git('ls-files', '--others', '--exclude-standard', '-z').decode().split('\0')))
    assert actual_untracked == set(names), sorted(actual_untracked ^ set(names))
    expected_groups = {
        'unchanged_fixed_migration_input': 3,
        'original_producer_metadata_for_final_tuple': 3,
        'original_workflow_projection_and_inputs': 10,
        'fixed_catalog_and_rust_fixture_input': 4,
        'original_profile_base_native': 106,
        'unchanged_fixed_ssh_profile': 5,
        'unchanged_fixed_retained_fixture': 9,
        'complete_original_wrapper_derivation': 3,
        'explicit_new_exact_donor_authority': 2,
    }
    assert dict(collections.Counter(item['group'] for item in files.values())) == expected_groups

    # Build an exact candidate tree with an independent temporary index; leave
    # the working checkout's index, HEAD, and existing branch refs untouched.
    with tempfile.TemporaryDirectory(prefix='rtp-restoration-index-') as temporary:
        env = {**os.environ, 'GIT_INDEX_FILE': str(Path(temporary) / 'index')}
        git('read-tree', PARENT, env=env)
        git('add', '--pathspec-from-file=-', '--pathspec-file-nul',
            input=b'\0'.join(name.encode() for name in names) + b'\0', env=env)
        tree = git('write-tree', env=env).decode().strip()
    changed = git('diff-tree', '--no-commit-id', '--name-status', '-r', PARENT_TREE, tree).decode().splitlines()
    assert changed == ['A\t' + name for name in names]
    report = {
        'schema': 'hepta.runtime.omitted-current-control-input-restoration.v1',
        'parent_commit': PARENT,
        'parent_tree': PARENT_TREE,
        'candidate_source_tree': tree,
        'candidate_source_tree_includes_audit_evidence_added_here': False,
        'changed_path_count': len(files),
        'added_file_bytes': sum(item['bytes'] for item in files.values()),
        'unchanged_parent_file_count': len(parent),
        'all_parent_file_bytes_and_modes_unchanged': True,
        'previous_eleven_fix_files_unchanged': {
            'hia/' + name: actual('hia/' + name) for name in FIX_PATHS
        },
        'group_counts': expected_groups,
        'files': {'hia/' + name: files[name] for name in sorted(files)},
        'regenerated_metadata': regenerated['generated'],
        'final_public_profile': regenerated['profile'],
        'complete_current_source_owner_result': regenerated['complete_current_source_owner_result'],
        'original_prepare_inverse_exact': True,
        'original_fixed_pins_and_name_domains_unchanged': True,
        'explicit_new_donor_authority': ['hia/' + name for name in native['new_donor_authority']],
        'claims_origin_2004126_complete_byte_identity': False,
        'whole_author_admission_reexecuted': False,
        'current_product_qualified': False,
        'historical_pass_relabelled': False,
        'production_activated': False,
        'old_stack_removal_qualified': False,
    }
    (EVIDENCE / 'FINAL_RESTORED_SOURCE_MANIFEST.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    (EVIDENCE / 'FINAL_CHANGED_PATHS.tsv').write_text(
        'path\tmode\tbytes\tgit_blob\tsha256\tgroup\n' + ''.join(
            '\t'.join((name, item['mode'], str(item['bytes']), item['git_blob'], item['sha256'], item['group'])) + '\n'
            for name, item in report['files'].items()))
    print(json.dumps({key: report[key] for key in ('parent_commit', 'parent_tree', 'candidate_source_tree',
          'changed_path_count', 'added_file_bytes', 'unchanged_parent_file_count', 'group_counts')}, indent=2))


if __name__ == '__main__':
    main()
