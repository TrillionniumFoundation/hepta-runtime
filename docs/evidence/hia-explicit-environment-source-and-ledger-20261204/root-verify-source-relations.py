from pathlib import Path
import ast
import hashlib
import json

ROOT = Path(__file__).resolve().parent
SOURCE = Path('/workspace/scratch/b1359c98bba6/runtime-environment-source-map-20261204-b1359-v1/source')
ORIGINAL = ROOT / 'original'
PRODUCT = Path('/home/hia-explicit-env-caller-20261204-b1359-v1')


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def apply(raw, edits, reverse=False):
    for edit in reversed(edits) if reverse else edits:
        old = edit['current' if reverse else 'historical'].encode()
        new = edit['historical' if reverse else 'current'].encode()
        assert old and type(edit['count']) is int and edit['count'] > 0
        assert raw.count(old) == edit['count']
        raw = raw.replace(old, new)
    return raw


def functions(raw):
    text = raw.decode()
    return {node.name: ast.get_source_segment(text, node)
            for node in ast.parse(text).body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}


def methods(raw):
    text = raw.decode()
    result = {}
    for node in ast.parse(text).body:
        if isinstance(node, ast.ClassDef):
            for child in node.body:
                if isinstance(child, ast.FunctionDef) and child.name.startswith('test_'):
                    result[node.name + '.' + child.name] = ast.get_source_segment(text, child)
    return result


relation_path = '.github/scripts/hia_runtime_environment_source_relation.json'
relation_raw = (SOURCE / relation_path).read_bytes()
relation = json.loads(relation_raw)
assert pin(relation_raw) == {'bytes': 49632, 'sha256': 'dcb8f8991af30162d6700f4604d689e82897b63929d83fe1b9c90da7da73f1f3',
                             'git_blob': '8cf0acc934ceb1c48c159d7e623a144b29d400db'}
assert relation['current_product_source_commit'] == '8ae0d76dfcf00b4ca04ec8e00a4b7a028535db1d'
assert relation['historical_input_commit'] == '0a7727ea05da105dc13269b87c437d8f38c682f3'
assert len(relation['files']) == 10 and relation['historical_admission_only'] is True
assert all(relation[k] is False for k in ('current_product_qualified', 'current_workflow_qualified',
                                        'historical_pass_relabelled', 'production_activated'))
product_rows = {}
for name, row in relation['files'].items():
    actual = (SOURCE / name).read_bytes()
    assert actual == (PRODUCT / 'runtime' / name).read_bytes()
    assert {**pin(actual), 'mode': 0o644} == row['current']
    if row['historical_input'] == {'absent': True}:
        assert name == 'src/mcp/runtime/jobs_environment_profile_tests.rs'
        assert not (PRODUCT / 'runtime-original' / name).exists()
        assert row['added_source'].encode() == actual
        product_rows[name] = {'current': pin(actual), 'historical': {'absent': True}, 'complete_forward_and_inverse': True}
    else:
        old = (PRODUCT / 'runtime-original' / name).read_bytes()
        assert {**pin(old), 'mode': 0o644} == row['historical_input']
        assert apply(actual, row['edits'], True) == old
        assert apply(old, row['edits']) == actual
        product_rows[name] = {'current': pin(actual), 'historical': pin(old), 'edits': len(row['edits']),
                              'complete_forward_and_inverse': True}

prepare = '.github/scripts/hia_native_prepare.py'
old_prepare = (PRODUCT / 'runtime-prepare-original.py').read_bytes()
new_prepare = (SOURCE / prepare).read_bytes()
assert pin(old_prepare)['git_blob'] == '715ad252483b51612305d061a29d38859f2538f1'
assert pin(new_prepare)['git_blob'] == '35f5d9f815967e82068a080f4dabc14c31f61153'
old_functions, new_functions = functions(old_prepare), functions(new_prepare)
changed = sorted(name for name, body in old_functions.items() if new_functions[name] != body)
assert changed == ['historical_main_composition', 'historical_products', 'normalize_source', 'verify_source_map']
assert old_functions['Owner'] == new_functions['Owner']
assert set(new_functions) - set(old_functions) == {'_environment_added_content', '_environment_capture',
    'historical_environment_inputs', '_environment_inputs_for_mapping'}
unchanged = sorted(set(old_functions) - set(changed))

build_path = '.github/scripts/hia_native_partition_build_source.json'
old_build = json.loads((ORIGINAL / build_path).read_bytes())
new_build = json.loads((SOURCE / build_path).read_bytes())
assert new_build['schema'] == 'hepta.runtime.native-partition-build-source-relation.v3'
assert new_build['files'] == old_build['files']
changed_keys = {'schema', 'execution_files', 'execution_source_relations'}
for key in set(old_build) - changed_keys:
    assert new_build[key] == old_build[key]
assert set(new_build) - set(old_build) == {'environment_composition_input_profile',
    'environment_composition_input_relation', 'previous_environment_execution_files',
    'previous_environment_execution_source_commit'}
assert new_build['environment_composition_input_relation'] == {'path': relation_path, **pin(relation_raw)}
assert new_build['previous_environment_execution_source_commit'] == relation['historical_input_commit']
execution_rows = {}
for name, old_row in old_build['execution_source_relations'].items():
    new_row = new_build['execution_source_relations'][name]
    assert new_row['historical_input'] == old_row['historical_input']
    assert new_row['edits'][:len(old_row['edits'])] == old_row['edits']
    old = old_prepare if name == prepare else (ORIGINAL / name).read_bytes()
    new = (SOURCE / name).read_bytes()
    assert pin(old) == old_row['current'] == new_build['previous_environment_execution_files'][name]
    assert pin(new) == new_row['current'] == new_build['execution_files'][name]
    appended = new_row['edits'][len(old_row['edits']):]
    assert apply(new, appended, True) == old and apply(old, appended) == new
    historical = apply(new, new_row['edits'], True)
    assert pin(historical) == old_row['historical_input']
    assert apply(historical, new_row['edits']) == new
    if name != prepare:
        assert functions(old) == functions(new)
    execution_rows[name] = {'old': pin(old), 'new': pin(new), 'historical': pin(historical),
                             'appended_edits': len(appended), 'complete_both_directions_checked': True}
assert set(new_build['execution_files']) - set(old_build['execution_files']) == {relation_path}
for name, identity in new_build['execution_files'].items():
    assert pin((SOURCE / name).read_bytes()) == identity

test_rows = {}
for name, count in (('.github/scripts/test_hia_native_prepare.py', 55),
                    ('.github/scripts/test_hia_native_prepare_transport.py', 16)):
    old = (ORIGINAL / name).read_bytes()
    new = (SOURCE / name).read_bytes()
    old_methods, new_methods = methods(old), methods(new)
    assert len(old_methods) == count
    assert all(new_methods[name] == body for name, body in old_methods.items())
    test_rows[name] = {'old': pin(old), 'new': pin(new), 'old_test_method_count': count,
                       'all_original_test_methods_complete_text_equal': True,
                       'added_test_methods': len(new_methods) - count}

paths = [prepare, relation_path, build_path, '.github/scripts/hia_native_partition.py',
         'scripts/hia_native_build_source.py', 'scripts/hia_native_original_current.py', *test_rows]
report = {'schema': 'hepta.runtime.environment-source-relation-independent-review.v1',
    'passed': True, 'complete_product_files': product_rows,
    'modified_original_prepare_functions': changed, 'unchanged_original_prepare_functions_and_classes': unchanged,
    'owner_class_complete_source_unchanged': True, 'execution_relations': execution_rows,
    'original_partition_p_and_q_rows_complete_equal': True,
    'original_test_methods': test_rows, 'source_files': {name: pin((SOURCE / name).read_bytes()) for name in paths},
    'supported_new_complete_product_endpoints': [relation['current_product_source_commit'], relation['historical_input_commit']],
    'arbitrary_earlier_complete_tuples_admitted': False,
    'older_versions_keep_their_own_original_reader': True,
    'original_historical_helper_and_main_relation_endpoints_preserved': True,
    'native_or_rust_executed_by_this_reader': False, 'historical_pass_relabelled': False,
    'whole_current_build_qualified': False, 'installed_mcp_qualified': False}
(ROOT / 'INDEPENDENT-REVIEW.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
print(json.dumps({'passed': True, 'source_files': report['source_files'], 'product_files': len(product_rows),
                  'owner_unchanged': True, 'old_tests_unchanged': sum(row['old_test_method_count'] for row in test_rows.values()),
                  'new_test_methods': sum(row['added_test_methods'] for row in test_rows.values()),
                  'execution_relations': len(execution_rows), 'report': pin((ROOT / 'INDEPENDENT-REVIEW.json').read_bytes())}, sort_keys=True))
