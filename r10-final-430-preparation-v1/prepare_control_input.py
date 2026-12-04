"""Assemble data for the final 430 controls. No controller or project is run."""
from pathlib import Path
import argparse
import ast
import gzip
import hashlib
import json
import runpy

HERE = Path(__file__).resolve().parent
ROOT_PREPARATION = Path('/tmp/hia-r10-integration-root-v1/frozen-preparation-payload.json')
RETAINED = '/home/alex/HeptaRuntimeTasks/hia-r10-source-admission-fix-a0c846c577cc-v2/source'
DERIVED = {
    '.github/scripts/hia_native_prepare.py',
    '.github/scripts/hia_runtime_fusion_source_relation.json',
    '.github/scripts/hia_runtime_fusion_source_relation.pages/0000.json',
    '.github/scripts/hia_runtime_fusion_source_relation.pages/0001.json',
    '.github/scripts/test_hia_native_prepare.py',
}

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--final-binding', type=Path)
    args = parser.parse_args()
    proof = json.loads((HERE / 'functional-path-proof.json').read_bytes())
    previous = json.loads((HERE / 'original-retry/input.json').read_bytes())
    root = json.loads(ROOT_PREPARATION.read_bytes())['spec']
    originals = json.loads((HERE / 'fixed-original-inputs.json').read_bytes())['files']
    retained = {row['path']: {'path': row['path'], 'pin': row['pin'], 'mode': row['mode']}
                for row in previous['files']}
    assert len(retained) == 199 and len(proof['files']) == 211
    texts = {row['path']: row['text'] for row in root['complete_source_files'] if 'text' in row}
    texts.update({row['path']: row['content'] for row in originals})
    binding = None
    trees = dict(proof['trees'])
    current = {row['path']: row for row in proof['files']}
    if args.final_binding:
        binding = json.loads(args.final_binding.read_bytes())
        assert set(binding) == {'final_runtime', 'trees', 'derived'}
        assert set(binding['derived']) == DERIVED
        raw = binding['final_runtime']['raw_commit'].encode()
        assert hashlib.sha1(b'commit ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == binding['final_runtime']['commit']
        assert [line.decode() for line in raw.split(b'\n\n', 1)[0].splitlines() if line.startswith(b'parent ')] == [
            'parent ' + proof['functional_runtime']['commit']]
        for name, row in binding['derived'].items():
            raw = row['content'].encode()
            assert pin(raw) == row['pin']
            texts[name] = row['content']
            current[name] = {'path': name, 'mode': '100644', 'bytes': len(raw), 'git_blob': row['pin']['git_blob']}
        for key, value in binding['trees'].items():
            if key in trees:
                assert trees[key] == value
            trees[key] = value
    rows = []
    for name, selected in sorted(current.items()):
        mode = 0o755 if selected['mode'] == '100755' else 0o644
        assert selected['mode'] in ('100644', '100755')
        if name in retained and retained[name]['pin']['git_blob'] == selected['git_blob']:
            assert retained[name]['mode'] == mode
            row = dict(retained[name], copy_from_retained_source=True)
        else:
            raw = texts[name].encode()
            actual = pin(raw)
            assert actual['git_blob'] == selected['git_blob'], name
            assert selected.get('bytes', len(raw)) == len(raw), name
            row = {'path': name, 'pin': actual, 'mode': mode, 'content': raw.decode()}
        rows.append(row)
    assert len(rows) == 211
    old_names, new_names = set(retained), {row['path'] for row in rows}
    added = sorted(new_names - old_names)
    assert len(added) == 12 and old_names <= new_names
    modified = [row['path'] for row in rows if row['path'] in retained and
                (row['pin'] != retained[row['path']]['pin'] or row['mode'] != retained[row['path']]['mode'])]
    spec = {'schema': 'hia.r10.final-430-source-control-input.v1',
            'final_runtime': None if binding is None else binding['final_runtime'],
            'functional_runtime': proof['functional_runtime'], 'trees': trees, 'files': rows,
            'retained_root': RETAINED, 'retained_files': list(retained.values()),
            'prior_actual_382_report': {'git_blob': '7d718ff182c9e5a6c0c72c086b13c6e8e0f92d5d',
                'bytes': 14626, 'sha256': '956cd958f80fc90a1ffece1f713f41109541ff8bcee84bb8f68c2bd34d40bf9d'},
            'native_or_original_business_execution_authorized_by_this_file': False}
    namespace = runpy.run_path(str(HERE / 'run_final_430.py'), run_name='_data_only_source_review')
    validation = dict(spec)
    validation['final_runtime'] = proof['functional_runtime'] if binding is None else binding['final_runtime']
    git_admission = namespace['validate_git'](validation)
    # Resolve the original 14 module commands at one explicit private path.
    old_ast = ast.parse((HERE / 'original-retry/run_controls.py').read_bytes())
    old_commands = next(node.value for node in ast.walk(old_ast) if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == 'commands' for target in node.targets))
    source = Path('/owned-r10-source-controls/source')
    values = eval(compile(ast.Expression(old_commands), '<original-command-data>', 'eval'),
                  {'__builtins__': {}, 'str': str, 'SOURCE': source, 'scripts': source / '.github/scripts'})
    new_commands = [(label, name, [word.format(source=source) for word in tail])
                    for label, name, count, tail in namespace['MODULES'][:14]]
    assert values == new_commands
    prior_report = json.loads((HERE / 'original-retry/actual-382-report.json').read_bytes())
    assert [(row['group'], row['tests']) for row in prior_report['groups']] == [
        (label, count) for label, name, count, tail in namespace['MODULES'][:14]]
    assert sum(row[2] for row in namespace['MODULES']) == 430
    raw = encoded(spec)
    compressed = gzip.compress(raw, mtime=0)
    stem = 'input.pending' if binding is None else 'input'
    for path, content in ((HERE / (stem + '.json'), raw), (HERE / (stem + '.json.gz'), compressed)):
        with path.open('xb') as stream:
            stream.write(content)
    report = {'schema': 'hia.r10.final-430-preparation-review.v1',
        'status': 'PENDING_FINAL_DERIVED_NOT_RUN' if binding is None else 'INPUT_READY_NOT_RUN',
        'controller': pin((HERE / 'run_final_430.py').read_bytes()), 'input': pin(raw), 'gzip': pin(compressed),
        'retained_files': 199, 'protected_projected_files': len(rows), 'additional_files': added,
        'modified_retained_paths': modified, 'final_runtime': spec['final_runtime'],
        'functional_path_proof': git_admission,
        'original_14_complete_commands_equal': True, 'original_382_counts_match_actual_previous_report': True,
        'total_modules': len(namespace['MODULES']), 'total_tests': 430,
        'original_ci_budget_seconds': 900, 'development_absolute_seconds': 300,
        'module_seconds': 60, 'single_cleanup_seconds': 3,
        'actual_source_controls_run': False, 'actual_native_or_rust_run': False,
        'only_data_functions_called': ['validate_git'],
        'pending_derived_paths': sorted(DERIVED) if binding is None else []}
    with (HERE / (stem + '-preparation-report.json')).open('xb') as stream:
        stream.write(encoded(report))
    print(json.dumps(report, indent=2))

if __name__ == '__main__':
    main()
