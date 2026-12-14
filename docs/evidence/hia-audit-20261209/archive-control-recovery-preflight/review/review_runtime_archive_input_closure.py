"""Independently read the exact source-only archive-control restoration.

Checks actual Git trees, physical bytes/modes, the complete declared conservative
import graph, pinned batch source data and retained import-probe receipts.
Does not execute tests, assign historical qualification, or prove all dynamic
reads reachable during test bodies are present.
"""
import ast
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

BASE = Path('<private-path-019>')
ROOT = Path('<private-path-008>')
EVIDENCE = BASE / 'audit-evidence/runtime/archive-controls-inputs'
OUT = BASE / 'audit-evidence/verifier/runtime-archive-input-closure-review.json'
COMMIT = '4b643a9068eca04bbc34a8b6088c6e4f785cbed4'
TREE = 'a83a3d06c3972018e8947242ca5f23b55229719d'
PARENT = 'a7b23862c0ba25b399dc89c9a03e70f127215eba'
PARENT_TREE = '834a606fc915f087e9bd265275bfc8da626f3fde'
DONOR = '45b28f2bdd87757f03ad1c78db82964402064398'
DONOR_TREE = '8f39d4fba6594f6b6a818e1aef865242d73eaf28'

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def cp(row):
    return {k: row[k] for k in ('bytes', 'sha256')}

def git(*args):
    return subprocess.check_output(['/usr/bin/git', '--no-replace-objects', '-C', str(ROOT), *args],
        env=dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0', GIT_OPTIONAL_LOCKS='0'), timeout=30)

def tree(ref):
    result = {}
    for raw in git('ls-tree', '-rz', ref).split(b'\0'):
        if not raw:
            continue
        meta, path = raw.split(b'\t', 1)
        mode, kind, blob = meta.decode().split()
        assert kind == 'blob' and mode in ('100644', '100755')
        result[path.decode()] = {'mode': mode, 'git_blob': blob}
    return result

def physical(path):
    before = path.lstat()
    stamp = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink,
                       s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
    assert before.st_uid == os.geteuid() and path.resolve(strict=True) == path
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        assert stamp(os.fstat(fd)) == stamp(before)
        digest = hashlib.sha256()
        blob = hashlib.sha1(b'blob ' + str(before.st_size).encode() + b'\0')
        count = 0
        while True:
            block = os.read(fd, min(1048576, before.st_size + 1 - count))
            if not block:
                break
            count += len(block)
            digest.update(block)
            blob.update(block)
            assert count <= before.st_size
        assert stamp(os.fstat(fd)) == stamp(before) == stamp(path.lstat())
        assert count == before.st_size
    finally:
        os.close(fd)
    mode = stat.S_IMODE(before.st_mode)
    assert mode in (0o644, 0o755), (str(path), oct(mode))
    return {'bytes': count, 'sha256': digest.hexdigest(), 'git_blob': blob.hexdigest(),
            'mode': '100755' if mode == 0o755 else '100644'}

def main():
    restored = json.loads((EVIDENCE / 'RESTORED_INPUTS.json').read_bytes())
    closure = json.loads((EVIDENCE / 'STATIC_DEPENDENCY_CANDIDATE.json').read_bytes())
    probes = json.loads((EVIDENCE / 'IMPORT_PROBES.json').read_bytes())
    donor_observation = json.loads((EVIDENCE / 'donor-tree.json').read_bytes())
    assert git('rev-parse', 'HEAD').decode().strip() == COMMIT
    assert git('rev-parse', 'HEAD^{tree}').decode().strip() == TREE
    assert git('rev-parse', 'HEAD^').decode().strip() == PARENT
    assert git('rev-parse', PARENT + '^{tree}').decode().strip() == PARENT_TREE
    assert git('rev-parse', DONOR + '^{tree}').decode().strip() == DONOR_TREE
    assert git('status', '--porcelain=v1', '--untracked-files=all') == b''
    parent, candidate, donor = tree(PARENT), tree(COMMIT), tree(DONOR)
    assert donor == donor_observation['entries']
    assert len(parent) == 8216 and len(candidate) == 8455
    assert set(parent) <= set(candidate)
    assert all(candidate[name] == row for name, row in parent.items())
    additions = {r['path']: r for r in restored['new_files']}
    assert len(additions) == 239 and set(candidate) - set(parent) == set(additions)
    actual = {name: physical(ROOT / name) for name in sorted(candidate)}
    for name, row in candidate.items():
        assert {k: actual[name][k] for k in ('mode', 'git_blob')} == row, name
    parent_bytes = sum(actual[name]['bytes'] for name in parent)
    assert parent_bytes == 312044914
    assert sum(actual[name]['bytes'] for name in additions) == restored['new_file_bytes'] == 6470022
    for name, row in additions.items():
        assert row['donor_commit'] == DONOR
        assert row['explicit_new_donor_source_authority'] is True
        assert row['historical_qualification_transferred'] is False
        assert name == 'hia/' + row['donor_path']
        assert {k: row[k] for k in ('mode', 'git_blob')} == donor[row['donor_path']]
        assert {k: row[k] for k in ('bytes', 'sha256', 'mode', 'git_blob')} == actual[name]
    assert restored['source_binding_or_prepare_metadata_changed'] is False
    assert restored['public_source_domain_still_2612'] is True
    for name in ('hia/native/runtime_mcp_sources.json', 'hia/.github/scripts/hia_native_prepare.py',
                 'hia/scripts/hia_native_public_source.py',
                 'hia/.github/scripts/hia_runtime_public_source_relation.json',
                 'hia/authoring/source_capture_20261209/RELATION.json',
                 'hia/docs/hia-source-capture-20261209.md', 'hia/tests/test_hia_source_capture.py'):
        assert candidate[name] == parent[name]
    binding = json.loads((ROOT / 'hia/native/runtime_mcp_sources.json').read_bytes())
    assert pin((ROOT / 'hia/native/runtime_mcp_sources.json').read_bytes()) == restored['public_owner_verify_current']['current_binding']
    assert pin((ROOT / 'hia/.github/scripts/hia_runtime_public_source_relation.json').read_bytes()) == restored['public_owner_verify_current']['source_relation']

    files = closure['files']
    assert len(files) == 269
    assert Counter(row['existing'] for row in files.values()) == {False: 239, True: 30}
    for name, row in files.items():
        expected_path = 'hia/' + name
        assert {k: row[k] for k in ('bytes', 'sha256', 'mode', 'git_blob')} == actual[expected_path]
        if row['existing']:
            assert row['commit'] == PARENT and expected_path in parent
        else:
            assert row['commit'] == DONOR and expected_path in additions
    assert {'hia/' + n for n, r in files.items() if not r['existing']} == set(additions)
    data = {e['to'] for e in closure['edges'] if e['kind'] == 'fixed-physical-data-input'}
    modules = set(files) - data
    assert len(modules) == 213 and len(data) == 56
    assert all(name.endswith('.py') for name in modules)
    parsed = {name: ast.parse((ROOT / 'hia' / name).read_bytes()) for name in modules}
    universe = set(donor) | {n[4:] for n in parent if n.startswith('hia/')}
    missing = []
    for name, module in parsed.items():
        for node in ast.walk(module):
            imports = ([a.name for a in node.names] if isinstance(node, ast.Import) else
                       [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            for imported in imports:
                relative = imported.replace('.', '/') + '.py'
                choices = {str(Path(name).parent / relative), relative, 'scripts/' + relative,
                           'tests/hia_native/' + relative, '.github/scripts/' + relative}
                existing = choices & universe
                if existing and not existing & set(files):
                    missing.append({'from': name, 'line': node.lineno, 'import': imported,
                                    'candidates': sorted(existing)})
    assert not missing, missing
    import_edges = [e for e in closure['edges'] if e['kind'] == 'python-import']
    assert len(import_edges) == 532
    for edge in import_edges:
        assert edge['from'] in parsed and edge['to'] in files
        nodes = [n for n in ast.walk(parsed[edge['from']])
                 if isinstance(n, (ast.Import, ast.ImportFrom)) and n.lineno == edge['line']]
        names = sum(([a.name for a in n.names] if isinstance(n, ast.Import) else
                     [n.module] if n.module else [] for n in nodes), [])
        assert edge['name'] in names
        assert edge['to'] in edge['candidates'] and all(n in universe for n in edge['candidates'])

    recipe = 'tests/hia_native/historical_public58/batch_recipe_source/'
    recipe_raw = (ROOT / 'hia' / recipe / 'SOURCE.json').read_bytes()
    assert pin(recipe_raw) == {'bytes': 11792, 'sha256': 'ff3d19eeeaee4459d3fa9ed3769a5d9469069a108b82e554f711ee2246df7ff6'}
    recipe_manifest = json.loads(recipe_raw)
    assert len(recipe_manifest['files']) == 52
    for name, row in recipe_manifest['files'].items():
        physical_row = actual['hia/' + recipe + name]
        assert {k: physical_row[k] for k in ('bytes', 'sha256', 'git_blob')} == row
        assert recipe + name in data
    assert sum(row['bytes'] for row in recipe_manifest['files'].values()) == 2261480
    assert {str(p.relative_to(ROOT / 'hia' / recipe)) for p in (ROOT / 'hia' / recipe).rglob('*') if p.is_file()} == {'SOURCE.json', *recipe_manifest['files']}
    loader = (ROOT / 'hia/scripts/hia_native_batch_recipe.py').read_bytes()
    assert pin(loader) == {'bytes': 10975, 'sha256': 'e42165584ff50929a34f7daf8ac5f8c101e10347589b2ca1e49d574d44290637'}

    assert len(probes['records']) == 9 and probes['all_original_suites_loaded'] is True
    assert [r['suite'] for r in probes['records']] == closure['seed_suites']
    for row in probes['records']:
        assert row['returncode'] == 0 and row['observation']['status'] == 'PASS'
        assert row['observation']['tests_executed'] is False
        assert row['observation']['original_suite_body_modified'] is False
        for channel in ('stdout', 'stderr'):
            raw = (EVIDENCE / row[channel]['path']).read_bytes()
            assert pin(raw) == cp(row[channel])
            if channel == 'stderr':
                assert raw == b''
            else:
                assert json.loads(raw) == row['observation']
    for value in (restored, closure, probes):
        assert value['current_product_qualified'] is False
    assert restored['historical_qualification_transferred'] is False
    assert closure['historical_qualification_transferred'] is False
    assert probes['original_test_bodies_executed'] is False
    assert probes['original_inherited_job_budget_executed'] is False
    assert closure['other_dynamic_read_closure_review_complete'] is False
    assert git('status', '--porcelain=v1', '--untracked-files=all') == b''
    result = {
        'schema': 'hia.audit.runtime.archive-input-closure-independent-review.v1',
        'passed': True, 'commit': COMMIT, 'tree': TREE, 'parent': PARENT, 'parent_tree': PARENT_TREE,
        'donor_commit': DONOR, 'donor_tree': DONOR_TREE,
        'all_8455_physical_git_blobs_sha256_modes_regular_single_link_checked': True,
        'unchanged_parent_files': 8216, 'unchanged_parent_bytes': parent_bytes,
        'new_files': 239, 'new_bytes': 6470022,
        'new_files_match_actual_donor_git_tree_and_complete_pins': True,
        'explicit_new_donor_authority_retained': True,
        'seven_fd_fix_files_and_prepare_binding_unchanged_from_parent': True,
        'declared_conservative_input_domain': 269, 'existing_parent_inputs': 30,
        'python_modules_including_function_body_imports': 213,
        'fixed_data_inputs': 56, 'original_source_import_edges_verified_against_actual_ast': 532,
        'uncovered_static_local_imports_under_declared_search_roots': missing,
        'batch_inventory_fixed_pin_and_all_52_actual_byte_pins': True,
        'batch_original_f31_tree_independently_read': False,
        'nine_original_import_probe_logs_complete_sha_checked': True,
        'original_test_bodies_executed_by_review': False,
        'complete_dynamic_test_body_read_closure_proved': False,
        'original_inherited_job_300_second_budget_passed': False,
        'historical_qualification_transferred': False, 'current_product_qualified': False,
        'limits': ['Nine successful import probes do not execute original test bodies.',
                   'Static import coverage includes function bodies but does not prove arbitrary dynamic imports or child/test data reads.',
                   'The current 2612-file source binding and original preparation pins were not expanded or weakened.',
                   'The original complete archive job still requires actual execution within its unchanged 300-second budget.'],
        'evidence': {name: pin((EVIDENCE / name).read_bytes()) for name in
                     ('RESTORED_INPUTS.json', 'STATIC_DEPENDENCY_CANDIDATE.json', 'IMPORT_PROBES.json')},
    }
    OUT.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'passed': True, 'path': str(OUT), **pin(OUT.read_bytes())}))

if __name__ == '__main__':
    main()
