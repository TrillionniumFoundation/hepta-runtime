"""Read fixed source only; do not import a project module or run a control."""
from pathlib import Path
import ast
import hashlib
import json

ROOT = Path('/workspace/scratch/a0c846c577cc/runtime-aggregate-mutation-profile-v1/candidate/.github/scripts')
EXPECTED = {
    'hia_native_observer_pipeline.py': '038576907c8eca72ed76cf712cdb20820c712ffb',
    'hia_native_aggregate_mutation_profile.py': '4004d326d4a490179c7efaa6a8dfb3813cb13b78',
    'hia_native_view_public_original_profile.py': '050fcc2e5935b8b43bcd334c1b97e87ff2d3763f',
    'hia_native_view_public_pipeline_profile.py': 'd011435f980f667c758e8e9639540b3d4db1f03d',
    'hia_native_batch_fixture_copy_profile.py': '23e3a13246f998d8114e6cecc9f8a2b646b24c9b',
    'hia_native_shell_real_os_profile.py': '77ae40ab5bf0a075fb44123172008b9df8c404f4',
    'hia_native_shell_real_os_pipeline.py': '4dc41140c9e35fa76a1628cafe0dabafb2efdb9a',
    'hia_shell_process_observer_profile.py': '418f35f35783e2a9b3881d0dd4f233ffceb0c329',
    'hia_shell_process_observer_pipeline.py': '715b94d6428e14274fa2ad38f0969114833b8b6e',
    'hia_native_filesystem_hex_profile.py': 'bb489cce7476362a8c999c2c5c1cb777b7ea65f7',
    'hia_native_view_fixture_profile.py': 'f0c14eb1f92dfa561ab63853679bb40a7954023f',
}

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def definition(tree, path):
    node = tree
    for name in path.split('.'):
        matches = [item for item in node.body if isinstance(item, (ast.FunctionDef, ast.ClassDef))
                   and item.name == name]
        assert len(matches) == 1, path
        node = matches[0]
    return node

def literal(tree, name):
    matches = [item.value for item in tree.body if isinstance(item, ast.Assign)
               and any(isinstance(target, ast.Name) and target.id == name for target in item.targets)]
    assert len(matches) == 1, name
    return ast.literal_eval(matches[0])

def main():
    sources = {}
    for name, expected in EXPECTED.items():
        raw = (ROOT / name).read_bytes()
        assert pin(raw)['git_blob'] == expected, name
        sources[name] = (raw.decode(), ast.parse(raw), pin(raw))
    extracted = {}
    requests = {
        'hia_native_observer_pipeline.py': ['main', 'FilesystemBinding.activate', 'FilesystemBinding.__exit__'],
        'hia_native_aggregate_mutation_profile.py': ['Binding.__init__', 'Binding._owner', 'Binding.__enter__', 'Binding.__exit__'],
        'hia_native_view_public_original_profile.py': ['Binding.__init__', 'Binding._owner', 'Binding.__exit__'],
        'hia_native_view_public_pipeline_profile.py': ['Binding._verify_owner', 'Binding.__enter__', 'Binding.__exit__'],
        'hia_native_batch_fixture_copy_profile.py': ['Binding._pipeline', 'Binding._verify_owner', 'Binding.__enter__', 'Binding.__exit__'],
        'hia_native_shell_real_os_profile.py': ['Selection.bind_original', 'Selection.bind'],
        'hia_native_shell_real_os_pipeline.py': ['PipelineBinding.__enter__', 'PipelineBinding.__exit__'],
        'hia_shell_process_observer_profile.py': ['Selection.bind'],
        'hia_shell_process_observer_pipeline.py': ['PipelineBinding.__enter__', 'PipelineBinding.__exit__'],
        'hia_native_filesystem_hex_profile.py': ['Selection.bind'],
        'hia_native_view_fixture_profile.py': ['Selection.bind'],
    }
    for name, names in requests.items():
        text, tree, source_pin = sources[name]
        for qualname in names:
            node = definition(tree, qualname)
            raw = ast.get_source_segment(text, node).encode()
            extracted[name + ':' + qualname] = {
                'source_pin': source_pin, 'first_line': node.lineno, 'last_line': node.end_lineno,
                'complete_definition': raw.decode(), 'definition_pin': pin(raw)}
    stages = literal(sources['hia_native_aggregate_mutation_profile.py'][1], 'STAGES')
    changed = [stage['function'] for stage in stages]
    assert changed == ['run_result_values_controls', 'run_public_registry_controls', 'run_result_storage_controls']
    checks = literal(sources['hia_native_view_fixture_profile.py'][1], 'CHECKS')
    view_aliases = ['record_check', *(value[1] for value in checks.values())]
    old_rust_aliases = ['shell_process_original_commands', *view_aliases]
    assert not (set(changed) & set(old_rust_aliases))
    public_name = literal(sources['hia_native_view_public_pipeline_profile.py'][1], 'MODULE')
    assert public_name == 'hia_native_runtime_mcp_pipeline'
    batch_kinds = literal(sources['hia_native_batch_fixture_copy_profile.py'][1], 'KINDS')
    batch_modules = ['hia_native_' + kind + suffix for kind in batch_kinds
                     for suffix in ('_pipeline', '_qualification')]
    assert 'compare_hia_runtime_rust' not in batch_modules
    checks_text = extracted['hia_native_batch_fixture_copy_profile.py:Binding._pipeline']['complete_definition']
    assert 'self.pipeline.r, self.pipeline.q, self.pipeline.p' in checks_text
    assert 'self.pipeline.r.__dict__' not in checks_text
    owner_text = extracted['hia_native_view_public_original_profile.py:Binding._owner']['complete_definition']
    assert 'module = self.pipeline' in owner_text and 'module.__dict__' in owner_text
    main_text = extracted['hia_native_observer_pipeline.py:main']['complete_definition']
    ordered = ['view_public.Binding(', 'view_original.Binding(', 'batch_fixtures.Binding(',
               'real_os_binding.selection.bind_original(', 'mutation_epochs.Binding(']
    positions = [main_text.index(value) for value in ordered]
    assert positions == sorted(positions)
    report = {
        'schema': 'hia.r10.aggregate-three-wrappers-source-ownership-review.v1',
        'status': 'SOURCE_OWNERSHIP_COMPATIBLE', 'source_only': True,
        'project_modules_imported': False, 'source_controls_or_native_executed': False,
        'exact_sources': {name: row[2] for name, row in sources.items()},
        'new_rust_aliases': changed, 'existing_rust_aliases': old_rust_aliases,
        'alias_sets_disjoint': True,
        'contexts_entered_after_filesystem_view_activation': ordered,
        'contexts_exit_in_reverse_order': True,
        'owner_domains': [
            {'scope': 'public-original', 'complete_namespace': 'hia_native_rust_pipeline',
             'entry_r_dependency': 'same module object; not its attribute namespace',
             'owned_aliases': ['export', 'admit_shard']},
            {'scope': 'public-consumer', 'complete_namespace': public_name,
             'owned_aliases': ['native_binding']},
            {'scope': 'batch-fixtures', 'complete_namespaces': batch_modules,
             'additional_namespaces': 'selected private modules and definition globals',
             'entry_dependencies': ['groups', 'shard_binding', 'r', 'q', 'p'],
             'entry_r_namespace_captured': False},
            {'scope': 'real-os-original', 'owned_aliases': ['shell_process_original_commands'],
             'complete_rust_namespace_captured': False},
            {'scope': 'filesystem/view', 'owned_rust_aliases': view_aliases,
             'complete_rust_namespace_captured': False},
            {'scope': 'aggregate', 'complete_namespace': 'compare_hia_runtime_rust',
             'capture_point': 'after all previous contexts including real-os-original',
             'restore_point': 'before all previous contexts leave', 'owned_aliases': changed},
        ],
        'limits': [
            'This is an exact-source namespace/alias analysis, not execution of aggregate business evidence.',
            'The independent physical source identity checks remain active and can still reject changed files.',
            'A foreign namespace or alias replacement remains a rejection; this review creates no exemption.',
        ],
        'complete_relevant_definitions': extracted,
    }
    destination = Path(__file__).with_name('namespace-ownership-review.json')
    raw = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
    with destination.open('xb') as stream:
        stream.write(raw)
    print(json.dumps({'report': str(destination), **pin(raw)}))

if __name__ == '__main__':
    main()
