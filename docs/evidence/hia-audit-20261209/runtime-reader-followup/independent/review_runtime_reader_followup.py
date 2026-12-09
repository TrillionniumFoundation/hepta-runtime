"""Independent fixed-source review; this does not qualify native execution."""
import ast
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import types
from unittest.mock import patch

ROOT = Path('<fixed-b00-source-worktree>')
HIA = ROOT / 'hia'
HEAD = 'b00c812619d91b5d6c3fd639312311a240d23bb2'
TREE = 'e2b853dc8c7318ff30efff6140aec294f738a54c'
PARENT = '53ce7d73e4e849aea6eeb96d7d0591f6213d626f'
ORIGINAL = '39e1f996e666b732466a0f33ccd184ec3e6d5bf4'
OUT = Path('<audit-workspace>/audit-evidence/verifier/runtime-reader-followup-review.json')
sys.dont_write_bytecode = True
ENV = {**os.environ, 'GIT_NO_LAZY_FETCH': '1', 'GIT_OPTIONAL_LOCKS': '0'}

def git(*args):
    return subprocess.check_output(['git', '-C', str(ROOT), *args], env=ENV)

def at(ref, name):
    return git('show', ref + ':hia/' + name)

def pin(raw):
    return {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}

def full(raw):
    return {**pin(raw), 'git_blob': sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def identity():
    return {'head': git('rev-parse', 'HEAD').decode().strip(),
            'tree': git('rev-parse', 'HEAD^{tree}').decode().strip(),
            'parent': git('rev-parse', 'HEAD^').decode().strip(),
            'status': git('status', '--porcelain', '--untracked-files=all').decode()}

def inverse(raw, row):
    assert pin(raw) == {k: row['current'][k] for k in ('bytes', 'sha256')}
    text = raw.decode()
    for edit in reversed(row['changes']):
        assert type(edit['count']) is int and edit['count'] > 0
        assert edit['before'] != edit['after']
        assert text.count(edit['after']) == edit['count']
        text = text.replace(edit['after'], edit['before'], edit['count'])
    prior = text.encode()
    assert pin(prior) == {k: row['prior'][k] for k in ('bytes', 'sha256')}
    for edit in row['changes']:
        assert text.count(edit['before']) == edit['count']
        text = text.replace(edit['before'], edit['after'], edit['count'])
    assert text.encode() == raw
    return prior

def defs(raw, methods=False):
    lines, tree = raw.splitlines(keepends=True), ast.parse(raw)
    if methods:
        return {cls.name + '.' + n.name: b''.join(lines[n.lineno - 1:n.end_lineno])
                for cls in tree.body if isinstance(cls, ast.ClassDef)
                for n in cls.body if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')}
    return {n.name: b''.join(lines[n.lineno - 1:n.end_lineno]) for n in tree.body
            if isinstance(n, (ast.FunctionDef, ast.ClassDef))}

def load(name, raw=None):
    module = types.ModuleType('independent_' + name.replace('/', '_').replace('.', '_'))
    module.__file__ = str(HIA / name)
    exec(compile((HIA / name).read_bytes() if raw is None else raw, module.__file__, 'exec', dont_inherit=True), module.__dict__)
    return module

before = identity()
assert before == {'head': HEAD, 'tree': TREE, 'parent': PARENT, 'status': ''}
changed = git('diff', '--name-only', PARENT, HEAD).decode().splitlines()
assert len(changed) == 13
captured = {name: (ROOT / name).read_bytes() for name in changed}
provider_name = 'authoring/ssh_master_async/current_compiler_provider.py'
provider = load(provider_name)
relation = json.loads((HIA / provider.CAPTURE_RELATION).read_bytes())
old_relation = json.loads(at(PARENT, provider.CAPTURE_RELATION))
assert relation['files'] == old_relation['files']
for name in ('metadata_preflight', 'public_source_owner', 'parallel_source_convergence', 'source_graph_preservation'):
    assert relation[name] == old_relation[name], name

registry_name = 'scripts/hia_native_route_registry.py'
registry_raw = (HIA / registry_name).read_bytes()
registry_row = relation['registry_source_owner']['files'][registry_name]
assert set(relation['registry_source_owner']['files']) == {registry_name}
assert relation['registry_source_owner']['historical_qualification_transferred'] is False
assert relation['registry_source_owner']['current_product_qualified'] is False
old_registry = inverse(registry_raw, registry_row)
assert old_registry == at(PARENT, registry_name)
assert full(registry_raw) == registry_row['current'] and full(old_registry) == registry_row['prior']
assert provider.registry_source_predecessor(registry_raw) == old_registry
try:
    provider.registry_source_predecessor(bytes([registry_raw[0] ^ 1]) + registry_raw[1:])
except ValueError:
    pass
else:
    raise AssertionError('third registry bytes admitted')

old_defs, new_defs = defs(old_registry), defs(registry_raw)
assert set(old_defs) == set(new_defs)
assert [n for n in old_defs if old_defs[n] != new_defs[n]] == ['read', 'HiaSelector']
old_cls, new_cls = ast.parse(old_defs['HiaSelector']).body[0], ast.parse(new_defs['HiaSelector']).body[0]
old_methods = {n.name: n for n in old_cls.body if isinstance(n, ast.FunctionDef)}
new_methods = {n.name: n for n in new_cls.body if isinstance(n, ast.FunctionDef)}
assert set(old_methods) == set(new_methods)
assert [n for n in old_methods if ast.dump(old_methods[n]) != ast.dump(new_methods[n])] == ['__init__', 'run']
# Strip only the new memo and put the same four pure regex expressions back.
restored = new_defs['HiaSelector'].decode()
field = '        self._instruction_matches = {}\n'
assert restored.count(field) == 1
restored = restored.replace(field, '', 1)
begin = restored.index('                matches = self._instruction_matches.get(line)\n')
end = restored.index('                match = matches[0]\n', begin)
restored = restored[:begin] + restored[end:]
patterns = [r'ret\((.*?)\)', r'jump (b\d+)\((.*?)\)',
            r'branch (v\d+) (b\d+)\((.*?)\) (b\d+)\((.*?)\)',
            r'(?:(v\d+):(\w+)|_) = ([\w.]+)\((.*?)\)(?: (.*))?']
for i, pattern in enumerate(patterns):
    text = '                match = matches[' + str(i) + ']\n'
    assert restored.count(text) == 1
    restored = restored.replace(text, '                match = re.fullmatch(r"' + pattern + '", line)\n', 1)
assert restored.encode() == old_defs['HiaSelector']
assert new_defs['HiaSelector'].count(b'metadata = json.loads(rawmeta) if rawmeta else {}') == 1
assert new_defs['HiaSelector'].index(b'budget[0] -= 1') < new_defs['HiaSelector'].index(b'matches = self._instruction_matches.get(line)')

old_registry_api, registry_api = load(registry_name, old_registry), load(registry_name)
program = b'''hia-asm.v1 hepta.hia.program.v8 independent_memo
fn f0() -> (buffer) effects() entry(b0)
block b0()
v0:buffer = const() {"value":{"nested":[1]}}
ret(v0)
end
fn f1() -> (u8) effects() entry(b0)
block b0()
v0:u8 = call() {"function":"f1"}
ret(v0)
end
fn f2() -> (u8) effects() entry(b0)
block b0()
unsupported deferred syntax
end
'''
memo_outcomes = []
for api in (old_registry_api, registry_api):
    selector = api.HiaSelector(program, 'f9')
    first = selector.run('f0', [])
    first['nested'].append(99)
    assert selector.run('f0', []) == {'nested': [1]}
    results = []
    for available in range(4):
        budget = [available]
        try:
            result = selector.run('f0', [], budget=budget)
        except ValueError as error:
            result = (type(error).__name__, str(error))
        results.append((result, budget[0]))
    for name in ('f1', 'f2'):
        try:
            selector.run(name, [])
        except ValueError as error:
            results.append((type(error).__name__, str(error)))
        else:
            raise AssertionError('budget/lazy negative accepted')
    selector.functions['f0']['blocks']['b0'][1][0] = 'v0:buffer = const() {"value":{"nested":[2]}}'
    assert selector.run('f0', []) == {'nested': [2]}
    assert api.HiaSelector(program, 'f9').run('f0', []) == {'nested': [1]}
    memo_outcomes.append(results)
assert memo_outcomes[0] == memo_outcomes[1]
registry_traces, registry_results = [], []
for api in (old_registry_api, registry_api):
    trace, original_read = [], api.read
    def traced(root, name):
        raw = original_read(root, name)
        trace.append((name, full(raw)))
        return raw
    with patch.object(api, 'read', traced):
        registry_results.append(api.source_registry(HIA))
    assert len(trace) == 49
    registry_traces.append(trace)
assert registry_results[0] == registry_results[1]
assert registry_traces[0] == registry_traces[1]

provider_raw = (HIA / provider_name).read_bytes()
old_provider_raw = at(PARENT, provider_name)
pf, opf = defs(provider_raw), defs(old_provider_raw)
assert set(pf) - set(opf) == {'registry_source_predecessor'}
assert [n for n in opf if pf[n] != opf[n]] == ['physical', 'capture_binding_predecessor']
physical = relation['provider_physical_capture']
assert pf['physical'].decode() == physical['function_change']['after']
assert opf['physical'].decode() == physical['function_change']['before']
assert physical['new_uid_or_mode_policy_added'] is False
assert physical['original_identity_fields'] == ['st_dev', 'st_ino', 'st_mode', 'st_size', 'st_nlink', 'st_mtime_ns', 'st_ctime_ns']

historical_relations = {}
for relation_name in (provider.PROVIDER_RELATION, 'authoring/main_runtime_composition/ADMISSION_PROGRAMS.json'):
    current = json.loads((HIA / relation_name).read_bytes())
    old = json.loads(at(PARENT, relation_name))
    assert set(current['files']) == set(old['files'])
    rows = {}
    for name, row in current['files'].items():
        prior_row = old['files'][name]
        assert row['prior'] == prior_row['prior']
        assert row['changes'][:len(prior_row['changes'])] == prior_row['changes']
        current_raw = (HIA / name).read_bytes()
        prior = inverse(current_raw, row)
        assert prior == inverse(at(PARENT, name), prior_row)
        rows[name] = {'current': full(current_raw), 'prior': full(prior), 'old_changes': len(prior_row['changes']), 'new_changes': len(row['changes'])}
    historical_relations[relation_name] = rows
assert len(historical_relations['authoring/main_runtime_composition/ADMISSION_PROGRAMS.json']) == 7

main_rows = {}
for name, row in relation['main_source_capture']['files'].items():
    old = old_relation['main_source_capture']['files'][name]
    assert row['prior'] == old['prior']
    assert row['changes'][:len(old['changes'])] == old['changes']
    current_raw = (HIA / name).read_bytes()
    original = inverse(current_raw, row)
    assert original == inverse(at(PARENT, name), old) == at(ORIGINAL, name)
    assert provider.main_source_predecessor(name, current_raw) == original
    if not name.endswith('ADMISSION_PROGRAMS.json'):
        assert current_raw == at(PARENT, name) and row == old
    main_rows[name] = {'current': full(current_raw), 'original': full(original)}
assert len(main_rows) == 6

binding_raw = (HIA / 'native/runtime_mcp_sources.json').read_bytes()
binding = json.loads(binding_raw)
prior_binding = json.loads(at(PARENT, 'native/runtime_mcp_sources.json'))
assert set(binding['sources']) == set(prior_binding['sources']) and len(binding['sources']) == 2617
older = provider.capture_binding_predecessor(binding_raw)
oldest = provider.binding_predecessor(binding_raw)
assert pin(older) == provider.CAPTURE_PRIOR_BINDING and len(json.loads(older)['sources']) == 2609
assert pin(oldest) == provider.PRIOR_BINDING and len(json.loads(oldest)['sources']) == 2594
composition = 'native/public_observation_config_validation_composition.json'
assert binding['current_catalog_validator']['composition_identity'] == pin((HIA / composition).read_bytes())
assert json.loads(older)['current_catalog_validator']['composition_identity'] == {k: main_rows[composition]['original'][k] for k in ('bytes', 'sha256')}

fixed = (set(provider.SELECTION_ADDITIONS) | set(provider.NEW_SOURCES) - {provider.SELF}
         | {provider.HERE + '/' + name for name in provider.ORIGINALS})
unchanged = {}
for name in sorted(fixed):
    raw = (HIA / name).read_bytes()
    assert raw == at(PARENT, name)
    unchanged[name] = full(raw)
for name, expected in provider.ORIGINALS.items():
    assert pin((HIA / provider.HERE / name).read_bytes()) == provider.expected(expected)

test_name = 'tests/test_hia_source_capture.py'
tests, old_tests, original_tests = [defs(raw, True) for raw in
    ((HIA / test_name).read_bytes(), at(PARENT, test_name), at(ORIGINAL, test_name))]
assert len(old_tests) == 25 and len(original_tests) == 13 and len(tests) == 39
for name, raw in original_tests.items():
    assert tests[name] == raw
changed_old_tests = [name for name in old_tests if old_tests[name] != tests[name]]
assert changed_old_tests == ['ConvergedProviderCaptureTests.test_real_changed_main_source_cannot_enter_the_preceding_provider_binding']
name = changed_old_tests[0]
assert tests[name].replace(b', api.REGISTRY_CAPTURE_MEMBER}', b'}') == old_tests[name]

workflow_name, projection_name = '.github/workflows/hia-runtime-native.yml', '.github/scripts/hia_native_prepare_projection.json'
workflow, old_workflow = (HIA / workflow_name).read_bytes(), at(PARENT, workflow_name)
assert workflow.replace(b'            docs\n', b'') == old_workflow
assert workflow.count(b'            docs\n') == 5
projection, old_projection = json.loads((HIA / projection_name).read_bytes()), json.loads(at(PARENT, projection_name))
assert set(projection['files']) == set(old_projection['files'])
for name, row in old_projection['files'].items():
    new = projection['files'][name]
    assert new['historical_input'] == row['historical_input']
    if name == workflow_name:
        assert new['edits'][:-1] == row['edits']
        e = new['edits'][-1]
        assert e['count'] == 5 and e['current'] == e['old'] + '            docs\n'
        assert workflow.replace(e['current'].encode(), e['old'].encode()) == old_workflow
    else:
        assert new == row
    text = (HIA / name).read_text()
    for edit in reversed(new['edits']):
        assert text.count(edit['current']) == edit['count']
        text = text.replace(edit['current'], edit['old'], edit['count'])
    original = text.encode()
    assert pin(original) == {k: new['historical_input'][k] for k in ('bytes', 'sha256')}
    for edit in new['edits']:
        assert text.count(edit['old']) == edit['count']
        text = text.replace(edit['old'], edit['current'], edit['count'])
    assert text.encode() == (HIA / name).read_bytes()

source_owner = load('scripts/hia_native_public_source.py')
assert source_owner.verify_current(HIA)
after = identity()
assert after == before and all((ROOT / name).read_bytes() == raw for name, raw in captured.items())
result = {
    'schema': 'hia-audit.runtime-reader-followup-independent-review.v1', 'passed': True,
    'source_before': before, 'source_after': after, 'changed_files': {n: full(b) for n, b in captured.items()},
    'registry': {'current': full(registry_raw), 'actual_parent': full(old_registry),
        'exact_class_inverse': True, 'nested_mutable_json_is_fresh_each_execution': True,
        'budget_recursion_and_lazy_error_outcomes_identical': True, 'dynamic_instruction_replacement_observed': True,
        'source_registry_result_equal': True, 'physical_capture_count_each': 49,
        'complete_physical_read_sequence': registry_traces[1], 'no_source_or_metadata_cache_added': True},
    'provider': {'current': full(provider_raw), 'changed_functions': ['physical', 'capture_binding_predecessor'],
        'added_function': 'registry_source_predecessor', 'physical_previously_independently_reviewed_exact_function': True},
    'historical_relations': historical_relations, 'main_six_exact_original_sources': main_rows,
    'binding_domains': [2617, 2609, 2594], 'binding_pins': [pin(binding_raw), pin(older), pin(oldest)],
    'unchanged_campaign_files_and_native_programs': unchanged, 'original_deadline_seconds': provider.ORIGINAL_LIMIT_SECONDS,
    'original_39_methods_bytes_preserved': 13, 'original_parent_methods': 25,
    'only_changed_parent_test': changed_old_tests[0], 'test_change': 'copy one additional actual registry input into private fixture',
    'current_capture_methods': 39, 'all_five_sparse_changes_exact_inverse': True,
    'all_workflow_commands_and_budgets_unchanged': True, 'all_nine_historical_workflow_pins_and_full_inverses': True,
    'actual_source_owner_verify_current': True, 'original_suite_bodies_rerun': False,
    'native_execution_qualified': False, 'whole_inherited_300_second_job_qualified': False,
    'qualifications_transferred': False,
    'scope': 'Independent fixed current source/old complete inverse/API review and small semantic controls; no native or timed job qualification.'}
raw = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
with OUT.open('xb') as stream:
    stream.write(raw)
print(json.dumps({'passed': True, 'report': str(OUT), **pin(raw)}))
