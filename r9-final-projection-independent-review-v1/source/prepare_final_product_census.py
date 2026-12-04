"""Compute exact R9 source domains from full Git trees and reviewed source bytes."""
from pathlib import Path
import ast
import hashlib
import json

HERE = Path(__file__).resolve().parent
WORK = HERE.parent
STAGED = HERE / 'sparse-git-inputs-v1/staged'
BASE = HERE / 'sparse-git-inputs-v1/base'
OUTPUT = HERE / 'final-product-census-v1'


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def assignment(raw, name):
    nodes = [node for node in ast.parse(raw).body if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    assert len(nodes) == 1, name
    return ast.literal_eval(nodes[0].value)


def main():
    assert not OUTPUT.exists()
    metadata_raw = (HERE / 'git-metadata.json').read_bytes()
    metadata = json.loads(metadata_raw)
    trees = metadata['trees']
    for expected, entries in trees.items():
        ordered = sorted(entries, key=lambda row: (row['path'] + ('/' if row['type'] == 'tree' else '')).encode())
        assert len(entries) == len({row['path'] for row in entries})
        raw = b''.join((('40000' if row['type'] == 'tree' else row['mode']) + ' ' + row['path']).encode()
            + b'\0' + bytes.fromhex(row['sha']) for row in ordered)
        actual = hashlib.sha1(b'tree ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
        assert actual == expected, expected
    for expected, value in metadata['raw_commits'].items():
        raw = value.encode()
        assert hashlib.sha1(b'commit ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == expected

    def flatten(tree, prefix=''):
        result = {}
        for row in trees[tree]:
            name = prefix + row['path']
            if row['type'] == 'tree':
                nested = flatten(row['sha'], name + '/')
                assert not result.keys() & nested.keys()
                result.update(nested)
            else:
                assert row['type'] == 'blob' and row['mode'] in ('100644', '100755')
                result[name] = {'git_blob': row['sha'], 'mode': row['mode'], 'bytes': row['size']}
        return result

    base = flatten('0990e794f31d498b961ec57f283923fbbed9caf1')
    native = flatten('8b90da0e6331d50e43175bccceff96da5ce7f915')
    staged = flatten('93ed1f575557276622a57ac23b04490f61d4e611')
    assert (len(base), len(native), len(staged)) == (29896, 29837, 29904)
    handoff = json.loads((WORK / 'runtime-batch-fixture-execution-profile-v1/handoff.json').read_bytes())
    products = {}
    for name, row in handoff['products'].items():
        body = row['after']['text'].encode()
        assert pin(body) == {key: row['after'][key] for key in ('bytes', 'sha256', 'git_blob')}
        products[name] = body
    for name, expected in (
        ('hia_native_view_public_original_profile.py', '050fcc2e5935b8b43bcd334c1b97e87ff2d3763f'),
        ('hia_native_view_public_pipeline_profile.py', 'd011435f980f667c758e8e9639540b3d4db1f03d')):
        raw = (WORK / 'runtime-r9-public-pipeline-product-v1/after' / name).read_bytes()
        assert pin(raw)['git_blob'] == expected
        products['.github/scripts/' + name] = raw
    assert len(products) == 11
    proposed = dict(staged)
    changes = []
    OUTPUT.mkdir(mode=0o700)
    for name, body in sorted(products.items()):
        identity = pin(body)
        assert staged.get(name, {}).get('git_blob') != identity['git_blob'], name
        proposed[name] = {'git_blob': identity['git_blob'], 'mode': '100644', 'bytes': len(body)}
        changes.append({'path': name, 'staged': staged.get(name), 'proposed': identity,
                        'native': native.get(name),
                        'handoff_immediate_preimage': handoff['products'].get(name, {}).get('before', None)})
        target = OUTPUT / 'after' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(body)
        target.chmod(0o644)
    for row in changes:
        prior = row['handoff_immediate_preimage']
        if prior is not None:
            row['handoff_immediate_preimage'] = {key: value for key, value in prior.items() if key != 'text'}

    original_reader = (BASE / '.github/scripts/hia_native_prepare.py').read_bytes()
    original_rows = {}
    index = json.loads((BASE / '.github/scripts/hia_runtime_fusion_source_relation.json').read_bytes())
    for descriptor in index['pages']:
        raw = (BASE / descriptor['path']).read_bytes()
        assert pin(raw)['bytes'] == descriptor['bytes'] and pin(raw)['sha256'] == descriptor['sha256']
        page = json.loads(raw)
        assert len(page['files']) == descriptor['files'] and not original_rows.keys() & page['files'].keys()
        original_rows.update(page['files'])
    assert len(original_rows) == 126
    roots = assignment(original_reader, 'ROOT_FILES')
    directories = assignment(original_reader, 'DIRECTORIES')
    documents = assignment(original_reader, 'FUSION_DOCS')
    derived = {'.github/scripts/hia_runtime_fusion_source_relation.json',
        '.github/scripts/hia_native_prepare.py', '.github/scripts/test_hia_native_prepare.py',
        '.github/scripts/test_hia_native_prepare_transport.py',
        *assignment(original_reader, 'FUSION_RELATION_PAGE_PATHS')}
    differences = [name for name in sorted(set(native) | set(proposed)) if native.get(name) != proposed.get(name)]
    comparison = []
    for name in differences:
        assert name in proposed, ('unexpected deletion', name)
        if name in derived:
            continue
        comparison.append({'path': name, 'status': 'modified' if name in native else 'added',
                           'git_blob': proposed[name]['git_blob'], 'mode': proposed[name]['mode'],
                           'bytes': proposed[name]['bytes'], 'native': native.get(name)})
    names = {row['path'] for row in comparison}
    selected = sorted(name for name in names if name in roots or name.split('/', 1)[0] in directories)
    excluded = sorted(names - set(selected))
    deleted = sorted(name for name in selected if name not in native)
    unchanged = sorted(name for name in names if name in original_rows
        and proposed[name]['git_blob'] == original_rows[name]['current']['git_blob']
        and int(proposed[name]['mode'], 8) & 0o777 == original_rows[name]['current']['mode'])
    overlay = sorted(names - set(unchanged))
    assert excluded == sorted(documents)
    template = json.loads((HERE / 'reference/r9-pending-input-template.json').read_bytes())
    base_names = sorted(set(template['base_names']) | {
        'tests/hia_native/test_batch_edit_params_original_evidence.py',
        'tests/hia_native/test_batch_diff_original_evidence.py'})
    assert all(name in base for name in base_names)
    for name in base_names:
        raw = (BASE / name).read_bytes()
        assert pin(raw)['git_blob'] == base[name]['git_blob']
    full_names = sorted(set(base_names) | set(overlay) | derived)
    new_native_preimages = dict(template['new_native_preimages'])
    for name in names - original_rows.keys():
        if name in native:
            assert name in base_names and base[name] == native[name]
            raw = (BASE / name).read_bytes()
            new_native_preimages[name] = dict(pin(raw), mode=int(native[name]['mode'], 8) & 0o777)
    result = {'schema': 'hepta.runtime.r9.final-product-census.v1',
        'status': 'PASS_EXACT_SOURCE_CENSUS_PENDING_CURRENT_DERIVATION_AND_FINAL_RELATION',
        'metadata': pin(metadata_raw), 'full_canonical_tree_objects_verified': len(trees),
        'raw_git_commits_verified': len(metadata['raw_commits']),
        'staged_commit': '3b623b54cc5326736f6e23a5ca826f0de7c68326',
        'staged_tree': '93ed1f575557276622a57ac23b04490f61d4e611',
        'native_commit': '491884d89956953e6d1cc279d14c2794f6056669',
        'base_commit': template['base_commit'], 'base_tree': template['base_tree'],
        'complete_tree_leaf_counts': {'base': len(base), 'native': len(native),
                                      'staged': len(staged), 'staged_plus_eleven': len(proposed)},
        'changes': changes, 'native_comparison': comparison, 'base_names': base_names,
        'overlay': [{'path': name, 'git_blob': proposed[name]['git_blob']} for name in overlay],
        'unchanged': unchanged, 'selected': selected, 'excluded': excluded,
        'deleted': deleted, 'derived': sorted(derived), 'full_control_names': full_names,
        'new_native_preimages': new_native_preimages,
        'counts': {'paths': len(comparison), 'selected': len(selected), 'deleted': len(deleted),
                   'unchanged': len(unchanged), 'excluded': len(excluded), 'overlay': len(overlay),
                   'base_names': len(base_names), 'full_controls': len(full_names),
                   'sparse_controls': len(set(full_names) - set(excluded))},
        'current_tuple_unchanged_old_F407_Dfc526_not_qualified_as_F29': True,
        'current_F29_D29_tuple_and_final_product_commit': None,
        'native_or_rust_executed': False, 'original_195_controls_executed': False,
        'product_commit_created': False, 'qualification_claimed': False}
    (OUTPUT / 'census.json').write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: result[key] for key in ('status', 'counts', 'complete_tree_leaf_counts',
        'full_canonical_tree_objects_verified', 'raw_git_commits_verified')}, sort_keys=True))


if __name__ == '__main__':
    main()
