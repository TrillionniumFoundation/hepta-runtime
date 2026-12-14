"""Independent complete source-relation and assertion-log review; no CI credit."""
from hashlib import sha1, sha256
import ast
import json
import os
from pathlib import Path
import stat
import subprocess

ROOT = Path('<private-path-008>')
SOURCE = ROOT / 'hia'
PARENT = '4b643a9068eca04bbc34a8b6088c6e4f785cbed4'
CURRENT = 'fcbcd3d1e19261b029089f9921aa23740604a222'
TREE = 'ed3dc71236bb56a437e05142118c9b14cd260f9b'
EVIDENCE = Path('<private-path-019>/audit-evidence/runtime/metadata-preflight')
OUTPUT = Path('<private-path-019>/audit-evidence/verifier/runtime-metadata-preflight-review.json')


def git(*args):
    return subprocess.check_output(['git', '-C', str(ROOT), '--no-replace-objects', *args],
                                  env=dict(os.environ, GIT_NO_LAZY_FETCH='1'))


def old(name, reference=PARENT):
    return git('show', reference + ':hia/' + name)


def identity(raw):
    return dict(bytes=len(raw), sha256=sha256(raw).hexdigest())


def pin(raw):
    return dict(identity(raw), git_blob=sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest())


def literal(raw, name):
    nodes = [n.value for n in ast.parse(raw).body if isinstance(n, ast.Assign)
             and any(isinstance(t, ast.Name) and t.id == name for t in n.targets)]
    assert len(nodes) == 1, name
    return ast.literal_eval(nodes[0])


def inverse_forward(raw, proof):
    text = raw.decode()
    lines = [line for line in text.splitlines(keepends=True) if line.startswith('MAP_PIN = ')]
    assert len(lines) == 1
    normalized = text.replace(lines[0], proof['prior_map_pin_line'], 1)
    assert identity(normalized.encode()) == proof['corrected_with_prior_map_pin']
    inverse = normalized
    for change in reversed(proof['changes']):
        assert inverse.count(change['after']) == 1
        inverse = inverse.replace(change['after'], change['before'], 1)
    assert inverse.encode() == old(proof['path'], proof['prior_commit'])
    assert identity(inverse.encode()) == proof['prior']
    assert pin(inverse.encode())['git_blob'] == proof['prior_git_blob']
    forward = inverse
    for change in proof['changes']:
        assert forward.count(change['before']) == 1
        forward = forward.replace(change['before'], change['after'], 1)
    assert forward == normalized


def functions(raw):
    text = raw.decode()
    return {n.name: ast.get_source_segment(text, n) for n in ast.parse(raw).body
            if isinstance(n, ast.FunctionDef)}


def test_methods(raw):
    text = raw.decode()
    return {c.name + '.' + n.name: ast.get_source_segment(text, n)
            for c in ast.parse(raw).body if isinstance(c, ast.ClassDef)
            for n in c.body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')}


assert git('rev-parse', 'HEAD').decode().strip() == CURRENT
assert git('rev-parse', 'HEAD^').decode().strip() == PARENT
assert git('rev-parse', 'HEAD^{tree}').decode().strip() == TREE
assert not git('status', '--porcelain', '--untracked-files=no')
expected_changed = sorted('hia/' + n for n in (
    '.github/scripts/hia_native_prepare.py', '.github/scripts/hia_runtime_public_source_relation.json',
    'authoring/source_capture_20261209/RELATION.json', 'docs/hia-source-capture-20261209.md',
    'native/runtime_mcp_sources.json', 'scripts/hia_native_public_source.py', 'tests/test_hia_source_capture.py'))
assert git('diff', '--name-only', PARENT, CURRENT).decode().splitlines() == expected_changed
regeneration = json.loads((EVIDENCE / 'REGENERATION.json').read_bytes())
gates = json.loads((EVIDENCE / 'ASSERTION_GATES.json').read_bytes())
equivalence = json.loads((EVIDENCE / 'EQUIVALENCE.json').read_bytes())
for name, wanted in regeneration['generated'].items():
    path = SOURCE / name
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.resolve(strict=True) == path
    assert pin(path.read_bytes()) == wanted, name

relation_name = 'authoring/source_capture_20261209/RELATION.json'
relation = json.loads((SOURCE / relation_name).read_bytes())
prior_relation = json.loads(old(relation_name))
assert set(relation) == set(prior_relation) | {'metadata_preflight'}
for name, value in prior_relation.items():
    if name != 'public_source_owner':
        assert relation[name] == value, name
owner_name = 'scripts/hia_native_public_source.py'
owner = (SOURCE / owner_name).read_bytes()
inverse_forward(owner, relation['metadata_preflight'])
inverse_forward(owner, relation['public_source_owner'])
assert relation['public_source_owner']['changes'] == (
    prior_relation['public_source_owner']['changes'] + relation['metadata_preflight']['changes'])
prior_functions, current_functions = functions(old(owner_name)), functions(owner)
assert set(current_functions) == set(prior_functions) | {'preflight_source_metadata'}
unchanged_functions = []
for name, previous in prior_functions.items():
    current = current_functions[name]
    if name == 'inspected':
        call = '    preflight_source_metadata(root, mapping, original, modes)\n'
        assert current.count(call) == 1
        current = current.replace(call, '', 1)
    assert current == previous, name
    unchanged_functions.append(name)

tests_name = 'tests/test_hia_source_capture.py'
prior_methods = test_methods(old(tests_name))
current_methods = test_methods((SOURCE / tests_name).read_bytes())
assert len(prior_methods) == 13 and len(current_methods) == 15
assert all(current_methods[k] == value for k, value in prior_methods.items())
assert sorted(set(current_methods) - set(prior_methods)) == equivalence['new_capture_test_methods']
for name, wanted in equivalence['original_controls'].items():
    assert (ROOT / name).read_bytes() == git('show', PARENT + ':' + name)
    assert pin((ROOT / name).read_bytes()) == wanted
assert len(equivalence['original_controls']) == 9
workflow = '.github/workflows/hia-runtime-native.yml'
assert (SOURCE / workflow).read_bytes() == old(workflow)

map_name = '.github/scripts/hia_runtime_public_source_relation.json'
map_raw = (SOURCE / map_name).read_bytes()
mapping, prior_mapping = json.loads(map_raw), json.loads(old(map_name))
assert literal(owner, 'MAP_PIN') == identity(map_raw)
map_updates = {relation_name, 'docs/hia-source-capture-20261209.md', tests_name}
assert set(mapping['additions']) == set(prior_mapping['additions'])
for name in map_updates:
    expected = dict(pin((SOURCE / name).read_bytes()), mode=stat.S_IMODE((SOURCE / name).stat().st_mode))
    assert mapping['additions'][name] == expected
    prior_mapping['additions'][name] = expected
assert mapping == prior_mapping
binding_name = 'native/runtime_mcp_sources.json'
binding, prior_binding = json.loads((SOURCE / binding_name).read_bytes()), json.loads(old(binding_name))
assert set(binding['sources']) == set(prior_binding['sources']) and len(binding['sources']) == 2612
for name in map_updates | {map_name, owner_name}:
    expected = identity((SOURCE / name).read_bytes())
    assert binding['sources'][name] == expected
    prior_binding['sources'][name] = expected
prior_binding['public_hia_service_extension']['source_relation'] = identity(map_raw)
assert binding == prior_binding
assert binding['public_hia_service_extension']['current_product_qualified'] is False

prepare_name = '.github/scripts/hia_native_prepare.py'
prepare = (SOURCE / prepare_name).read_bytes()
before_ast, after_ast = ast.parse(old(prepare_name)), ast.parse(prepare)
for tree in (before_ast, after_ast):
    assignments = [n for n in tree.body if isinstance(n, ast.Assign)
                   and any(isinstance(t, ast.Name) and t.id == 'NATIVE_PUBLIC_PROFILES' for t in n.targets)]
    assert len(assignments) == 1
    values = assignments[0].value
    assert isinstance(values, ast.Dict)
    for index, key in enumerate(values.keys):
        if ast.literal_eval(key) == 'public-host-processes-current-v1':
            values.values[index] = ast.Constant(value='normalized-current-profile')
assert ast.dump(before_ast, include_attributes=False) == ast.dump(after_ast, include_attributes=False)
profile_node = next(n.value for n in ast.parse(prepare).body if isinstance(n, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == 'NATIVE_PUBLIC_PROFILES' for t in n.targets))
profiles = {ast.literal_eval(k): ast.literal_eval(v) for k, v in zip(profile_node.keys, profile_node.values)
            if ast.literal_eval(k) == 'public-host-processes-current-v1'}
for kind, name in (('binding', binding_name), ('helper', owner_name), ('map', map_name)):
    assert profiles['public-host-processes-current-v1'][kind] == pin((SOURCE / name).read_bytes())
inverse = prepare.decode()
for change in reversed(regeneration['prepare_changes']):
    assert inverse.count(change['after']) == change['count'] == 1
    inverse = inverse.replace(change['after'], change['before'], 1)
assert inverse.encode() == (SOURCE / 'authoring/current_compiler_master/retained/.github/scripts/hia_native_prepare.py').read_bytes()
forward = inverse
for change in regeneration['prepare_changes']:
    assert forward.count(change['before']) == 1
    forward = forward.replace(change['before'], change['after'], 1)
assert forward.encode() == prepare
for name in ('native/migration.json', 'native/README.md', 'authoring/current_compiler_master/author_admission.py',
             'authoring/current_compiler_master/BASELINE.json', 'scripts/public_hia_service_compiler.py',
             'scripts/public_hia_service_external.py', 'scripts/public_current_member_compiler.py',
             'scripts/public_current_service_helper.py'):
    assert (SOURCE / name).read_bytes() == old(name), name

assert gates['total_tests'] == sum(g['test_count'] for g in gates['gates']) == 180
assert [g['test_count'] for g in gates['gates']] == [15, 95, 70]
assert gates['source_before'] == gates['source_after']
for row in gates['source_after']:
    assert pin((ROOT / row['path']).read_bytes()) == {k: row[k] for k in ('bytes', 'sha256', 'git_blob')}
for gate in gates['gates']:
    raw = (EVIDENCE / gate['log']).read_bytes()
    assert identity(raw) == dict(bytes=gate['log_bytes'], sha256=gate['log_sha256'])
    assert gate['returncode'] == 0 and gate['terminal_result'] == 'OK'
    assert ('Ran ' + str(gate['test_count']) + ' tests in ').encode() in raw
    assert raw.rstrip().endswith(b'OK')
assert not gates['claims_original_archive_controls_job_executed']
assert not gates['claims_original_archive_controls_job_deadline_passed']
assert not gates['claims_native_cold_validation']
assert not gates['claims_current_public_build_validation']
assert not git('status', '--porcelain', '--untracked-files=no')
report = dict(schema='hia.audit.metadata-preflight-independent-review.v1', passed=True,
              current_commit=CURRENT, current_tree=TREE, parent_commit=PARENT,
              changed_paths=expected_changed, generated=regeneration['generated'],
              complete_inverse_and_forward_to_actual_4b_and_a8_git_bytes=True,
              original_owner_functions_exact_except_single_inspected_call=unchanged_functions,
              original_thirteen_test_method_bodies_exact=True, original_nine_suite_files_exact=True,
              inherited_workflow_deadlines_exact=True, previous_four_reader_and_28_source_relations_exact=True,
              source_domain_2612_exact=True, only_three_map_rows_and_five_binding_pins_changed=True,
              complete_prepare_inverse_forward_exact=True, assertion_gates=gates['gates'],
              original_whole_300_second_job_qualification_claimed=False,
              native_or_installed_runtime_qualification_claimed=False)
with OUTPUT.open('x') as stream:
    json.dump(report, stream, sort_keys=True, indent=2)
    stream.write('\n')
print(json.dumps({k: v for k, v in report.items() if k not in ('generated', 'assertion_gates')}, sort_keys=True))
