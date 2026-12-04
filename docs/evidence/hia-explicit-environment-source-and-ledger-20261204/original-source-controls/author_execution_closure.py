"""Bind the exact current normalizer in every existing native execution reader."""
from pathlib import Path
import ast
import copy
import difflib
import hashlib
import json

HERE = Path(__file__).resolve().parent
BASE = Path('/workspace/scratch/b1359c98bba6/runtime-native-profile-source-0a-v1')
OUT = HERE / 'source'
PREP = '.github/scripts/hia_native_prepare.py'
ENV_MAP = '.github/scripts/hia_runtime_environment_source_relation.json'
BUILD_MAP = '.github/scripts/hia_native_partition_build_source.json'
CHANGED = (PREP, 'scripts/hia_native_build_source.py', 'scripts/hia_native_original_current.py')


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    path.chmod(0o644)


def once(raw, old, new):
    assert raw.count(old) == 1, (old[:80], raw.count(old))
    return raw.replace(old, new, 1)


def edits_between(old, new):
    left, right = old.decode().splitlines(True), new.decode().splitlines(True)
    edits = []
    for group in difflib.SequenceMatcher(a=left, b=right, autojunk=False).get_grouped_opcodes(8):
        a = ''.join(left[group[0][1]:group[-1][2]])
        b = ''.join(right[group[0][3]:group[-1][4]])
        edits.append({'historical': a, 'current': b, 'count': 1})
    previous, current = new, old
    for edit in reversed(edits):
        a, b = edit['historical'].encode(), edit['current'].encode()
        assert b and previous.count(b) == 1
        previous = previous.replace(b, a)
    for edit in edits:
        a, b = edit['historical'].encode(), edit['current'].encode()
        assert a and current.count(a) == 1
        current = current.replace(a, b)
    assert previous == old and current == new
    return edits


old_prep, new_prep = (BASE / PREP).read_bytes(), (OUT / PREP).read_bytes()
old_pin, new_pin = pin(old_prep), pin(new_prep)
assert old_pin == {'bytes': 57999, 'sha256': '386529ae8578858a57b10b74f2e75a8b52338ed2f05c065500afac6a822d5d3f',
                   'git_blob': '715ad252483b51612305d061a29d38859f2538f1'}
for name in CHANGED[1:]:
    original = (BASE / name).read_text()
    value = original
    for key in ('bytes', 'sha256', 'git_blob'):
        value = once(value, str(old_pin[key]), str(new_pin[key]))
    write(OUT / name, value.encode())
    # Every function/class body in the loader and original-reader dispatcher is unchanged.
    before = {n.name: ast.get_source_segment(original, n) for n in ast.parse(original).body
              if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    after = {n.name: ast.get_source_segment(value, n) for n in ast.parse(value).body
             if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
    assert before == after

original_relation_raw = (BASE / BUILD_MAP).read_bytes()
old_relation = json.loads(original_relation_raw)
relation = copy.deepcopy(old_relation)
relation['schema'] = 'hepta.runtime.native-partition-build-source-relation.v3'
relation['environment_composition_input_profile'] = 'explicit-environment-8ae0d76-historical-inputs-v1'
relation['environment_composition_input_relation'] = {'path': ENV_MAP, **pin((OUT / ENV_MAP).read_bytes())}
relation['previous_environment_execution_source_commit'] = '0a7727ea05da105dc13269b87c437d8f38c682f3'
relation['previous_environment_execution_files'] = {name: pin((BASE / name).read_bytes()) for name in CHANGED}
relation['execution_files'][ENV_MAP] = pin((OUT / ENV_MAP).read_bytes())
added_edits = {}
for name in CHANGED:
    old, new = (BASE / name).read_bytes(), (OUT / name).read_bytes()
    assert pin(old) == old_relation['execution_files'][name] == old_relation['execution_source_relations'][name]['current']
    edits = added_edits[name] = edits_between(old, new)
    row = relation['execution_source_relations'][name]
    row['edits'].extend(edits)
    row['current'] = relation['execution_files'][name] = pin(new)
    # Every old edit and historical endpoint remains exactly intact.
    prior = old_relation['execution_source_relations'][name]
    assert row['historical_input'] == prior['historical_input'] and row['edits'][:-len(edits)] == prior['edits']
    value = new
    for edit in reversed(row['edits']):
        before, after = edit['historical'].encode(), edit['current'].encode()
        assert after and value.count(after) == edit['count']
        value = value.replace(after, before)
    assert pin(value) == row['historical_input']
    for edit in row['edits']:
        before, after = edit['historical'].encode(), edit['current'].encode()
        assert before and value.count(before) == edit['count']
        value = value.replace(before, after)
    assert value == new
relation_raw = (json.dumps(relation, sort_keys=True, indent=2) + '\n').encode()
write(OUT / BUILD_MAP, relation_raw)

name = '.github/scripts/hia_native_partition.py'
original = (BASE / name).read_text()
value = original
for key in ('sha256', 'git_blob'):
    value = once(value, str(old_pin[key]), str(new_pin[key]))
assert value.count('57999') == 2
value = value.replace('57999', str(new_pin['bytes']))
old_map_pin, new_map_pin = pin(original_relation_raw), pin(relation_raw)
for key in ('bytes', 'sha256', 'git_blob'):
    value = once(value, str(old_map_pin[key]), str(new_map_pin[key]))
value = once(value, '".github/scripts/hia_runtime_main_source_relation.json")',
             '".github/scripts/hia_runtime_main_source_relation.json",\n                         ' + repr(ENV_MAP) + ')')
value = once(value, 'value["schema"] == "hepta.runtime.native-partition-build-source-relation.v2"',
             'value["schema"] == "hepta.runtime.native-partition-build-source-relation.v3"')
value = once(value, '        and value["previous_execution_source_commit"] == "b304384adc70cfd61b542732d1d5f886f573deef"',
             '''        and value["environment_composition_input_profile"] == "explicit-environment-8ae0d76-historical-inputs-v1"
        and value["environment_composition_input_relation"] == {"path": preparation.ENVIRONMENT_PRODUCT_MAP,
            **{key: preparation.ENVIRONMENT_PRODUCT_MAP_PIN[key] for key in ("bytes", "sha256", "git_blob")}}
        and value["previous_environment_execution_source_commit"] == "0a7727ea05da105dc13269b87c437d8f38c682f3"
        and value["previous_execution_source_commit"] == "b304384adc70cfd61b542732d1d5f886f573deef"''')
value = once(value, '                "main_composition_input_profile": relation["main_composition_input_profile"],',
             '''                "main_composition_input_profile": relation["main_composition_input_profile"],
                "environment_composition_input_profile": relation["environment_composition_input_profile"],''')
ast.parse(value)
write(OUT / name, value.encode())

# Original invocation transport controls now receive the complete current input
# tuple. Their sixteen test bodies, synthetic gate labels and assertions remain.
transport_test = '.github/scripts/test_hia_native_prepare_transport.py'
transport_old = (BASE / transport_test).read_text()
transport_new = once(transport_old,
    '        names = [self.reader.MAIN_PRODUCT_MAP, *main["files"],',
    '        names = [self.reader.ENVIRONMENT_PRODUCT_MAP, *self.reader.ENVIRONMENT_PRODUCT_FILES,\n                 self.reader.MAIN_PRODUCT_MAP, *main["files"],')
old_methods = {n.name: ast.get_source_segment(transport_old, n) for n in ast.walk(ast.parse(transport_old))
               if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')}
new_methods = {n.name: ast.get_source_segment(transport_new, n) for n in ast.walk(ast.parse(transport_new))
               if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')}
assert old_methods == new_methods and len(old_methods) == 16
write(OUT / transport_test, transport_new.encode())

original_functions = {n.name: ast.get_source_segment(old_prep.decode(), n) for n in ast.parse(old_prep).body
                      if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
current_functions = {n.name: ast.get_source_segment(new_prep.decode(), n) for n in ast.parse(new_prep).body
                     if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
modified = sorted(name for name, body in original_functions.items() if current_functions[name] != body)
assert modified == ['historical_main_composition', 'historical_products', 'normalize_source', 'verify_source_map']
assert original_functions['Owner'] == current_functions['Owner']
report = {'original_preparation': old_pin, 'current_preparation': new_pin,
          'original_build_relation': old_map_pin, 'current_build_relation': new_map_pin,
          'unchanged_normalizer_functions_and_classes': len(original_functions) - len(modified),
          'modified_normalizer_functions': modified, 'owner_class_complete_bytes_identical': True,
          'original_p_and_q_relation_rows_identical': relation['files'] == old_relation['files'],
          'execution_source_relations': {name: {'previous': pin((BASE/name).read_bytes()),
             'current': pin((OUT/name).read_bytes()), 'appended_edits': len(added_edits[name])} for name in CHANGED},
          'current_partition': pin(value.encode()),
          'transport_fixture': pin(transport_new.encode()), 'transport_original_test_methods_identical': len(old_methods),
          'source_identity_only': True, 'native_or_rust_executed': False, 'historical_pass_relabelled': False}
write(HERE / 'EXECUTION-CLOSURE.json', (json.dumps(report, sort_keys=True, indent=2) + '\n').encode())
print(json.dumps(report, sort_keys=True))
