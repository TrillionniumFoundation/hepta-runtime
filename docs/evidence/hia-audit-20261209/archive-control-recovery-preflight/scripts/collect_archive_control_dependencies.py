#!/usr/bin/env python3
"""Read a conservative original-import closure; never alter the candidate tree."""
import ast
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess

REPO = '<private-path-019>/hepta-runtime'
CURRENT = Path('<private-path-008>/hia')
AREA = Path('<private-path-019>/audit-evidence/runtime/archive-controls-inputs')
DONOR = '45b28f2bdd87757f03ad1c78db82964402064398'
PARENT = 'a7b23862c0ba25b399dc89c9a03e70f127215eba'
tree = json.loads((AREA / 'donor-tree.json').read_text())
rows = tree['entries']
edges = []
observed = {}
processed = set()
seeds = [row['path'] for row in json.loads((AREA / 'nine-suite-original-source.json').read_text())['files']]
queue = set(seeds)
assert subprocess.check_output(['git', '-C', str(CURRENT), 'rev-parse', 'HEAD']).decode().strip() == PARENT
parent_entries = {}
for entry in subprocess.check_output(['git', '-C', str(CURRENT.parent), 'ls-tree', '-rz', PARENT, 'hia']).rstrip(b'\0').split(b'\0'):
    info, name = entry.split(b'\t', 1)
    mode, kind, blob = info.decode().split()
    assert kind == 'blob'
    parent_entries[name.decode().removeprefix('hia/')] = {'mode': mode, 'git_blob': blob}

def identity(data):
    return {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()}

def acquire(name):
    path = CURRENT / name
    if name in parent_entries:
        data = path.read_bytes()
        mode = '100755' if path.stat().st_mode & 0o111 else '100644'
        assert identity(data)['git_blob'] == parent_entries[name]['git_blob'], name
        assert mode == parent_entries[name]['mode'], name
        source = {'commit': PARENT, 'path': 'hia/' + name, 'mode': mode, 'existing': True}
    else:
        row = rows[name]
        path = AREA / 'donor' / name
        if path.is_file():
            data = path.read_bytes()
        else:
            data = subprocess.check_output(['git', '-C', REPO, 'cat-file', 'blob', row['git_blob']])
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        assert identity(data)['git_blob'] == row['git_blob'], name
        source = {'commit': DONOR, 'path': name, 'mode': row['mode'], 'existing': False}
    return name, data, {**source, **identity(data)}

def imports(name, data):
    module = ast.parse(data)
    found = set()
    for node in ast.walk(module):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        names = [item.name for item in node.names] if isinstance(node, ast.Import) else [node.module or '']
        for imported in names:
            relative = imported.replace('.', '/') + '.py'
            candidates = [str(Path(name).parent / relative), 'scripts/' + relative,
                          '.github/scripts/' + relative, 'tests/hia_native/' + relative]
            matches = sorted({candidate for candidate in candidates
                              if candidate in rows or (CURRENT / candidate).is_file()})
            if matches:
                # Imports in retained source subtrees are relative to their original
                # scripts directory. Prefer the matching current file's directory.
                selected = candidates[0] if candidates[0] in matches else matches[0]
                edges.append({'from': name, 'line': node.lineno, 'kind': 'python-import',
                              'name': imported, 'to': selected, 'candidates': matches})
                found.add(selected)
    return found

# Actual importlib modules and actual fixture reads in the original nine suites.
explicit = {
    '.github/scripts/test_hia_native_archive.py': ['scripts/hia_native_failure_evidence.py'],
    '.github/scripts/test_hia_native_archive_owner.py': ['.github/scripts/hia_native_archive.py'],
    '.github/scripts/test_hia_native_partition.py': ['.github/scripts/hia_native_partition.py'],
    '.github/scripts/test_hia_native_toolchain.py': ['.github/scripts/hia_native_toolchain.py'],
    '.github/scripts/test_hia_native_prepare.py': ['.github/scripts/hia_native_prepare.py'],
    '.github/scripts/test_hia_native_prepare_transport.py': ['.github/scripts/hia_native_prepare_transport.py'],
    'tests/hia_native/test_ssh_proxy_build.py': ['scripts/hia_native_ssh_proxy_build.py',
                                             'tests/hia_native/qualify_ssh_proxy_build_ownership.py'],
    'tests/hia_native/test_ssh_proxy_stage.py': ['scripts/hia_native_ssh_proxy_stage.py'],
}
for source, names in explicit.items():
    for name in names:
        edges.append({'from': source, 'kind': 'explicit-original-importlib-or-child', 'to': name})
        queue.add(name)

with ThreadPoolExecutor(max_workers=4) as pool:
    while queue:
        selected = sorted(queue - processed)
        queue.clear()
        if not selected:
            break
        assert len(processed) + len(selected) <= 400, 'inspect closure expansion before continuing'
        for name, data, row in pool.map(acquire, selected):
            observed[name] = row
            processed.add(name)
            queue.update(imports(name, data) - processed)
        print(json.dumps({'phase': 'imports', 'processed': len(processed), 'next': len(queue),
                          'missing_inputs_collected': sum(not row['existing'] for row in observed.values())}), flush=True)

    leaves = {
        'native/config_regex_profile.json': 'config qualification module initializer exact profile input',
        'scripts/hia_native_pipeline.py': 'partition fixture exact historical pipeline',
        'tests/hia_native/historical_public58/batch_routing_projection_source/historical_after/scripts/qualify_hia_runtime_native.py':
            'partition fixture exact historical qualification source',
    }
    batch = 'tests/hia_native/historical_public58/batch_recipe_source/'
    batch_names = sorted(name for name in rows if name.startswith(batch))
    assert len(batch_names) == 53, len(batch_names)
    for name in batch_names:
        leaves[name] = 'batch_recipe.value module initialization complete 52-source fixed recipe plus manifest'
    for name, data, row in pool.map(acquire, sorted(set(leaves) - observed.keys())):
        observed[name] = row
        edges.append({'from': 'original-test-or-module-initializer', 'kind': 'fixed-physical-data-input',
                      'reason': leaves[name], 'to': name})

source_name = batch + 'SOURCE.json'
source_raw = (AREA / 'donor' / source_name).read_bytes() if not observed[source_name]['existing'] else (CURRENT / source_name).read_bytes()
assert len(source_raw) == 11792
assert hashlib.sha256(source_raw).hexdigest() == 'ff3d19eeeaee4459d3fa9ed3769a5d9469069a108b82e554f711ee2246df7ff6'
batch_manifest = json.loads(source_raw)
assert set(batch_manifest['files']) == {name.removeprefix(batch) for name in batch_names if name != source_name}
for name, expected in batch_manifest['files'].items():
    actual = observed[batch + name]
    assert all(actual[key] == value for key, value in expected.items()), name

report = {
    'schema': 'hepta.runtime.inherited-archive-static-dependency-candidate.v1',
    'parent_commit': PARENT, 'donor_commit': DONOR, 'donor_tree': tree['tree'],
    'seed_suites': seeds, 'edges': edges, 'files': dict(sorted(observed.items())),
    'conservative_all_python_imports_including_function_bodies': True,
    'batch_original_inventory_and_all_52_full_pins_verified': True,
    'other_dynamic_read_closure_review_complete': False,
    'actual_suite_execution_complete': False,
    'source_extension_restored_into_candidate': False,
    'historical_qualification_transferred': False,
    'current_product_qualified': False,
}
(AREA / 'STATIC_DEPENDENCY_CANDIDATE.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
print(json.dumps({'phase': 'static-candidate-complete', 'total_inputs': len(observed),
                  'new_inputs': sum(not row['existing'] for row in observed.values()),
                  'new_bytes': sum(row['bytes'] for row in observed.values() if not row['existing'])}), flush=True)
