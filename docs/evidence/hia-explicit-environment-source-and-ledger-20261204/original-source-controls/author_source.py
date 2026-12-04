"""Create the reviewed complete source relation and the narrow admission composition."""
from pathlib import Path
import ast
import difflib
import hashlib
import json
import shutil

HERE = Path(__file__).resolve().parent
ROOT = Path('/home/hia-explicit-env-caller-20261204-b1359-v1')
BASE = Path('/workspace/scratch/b1359c98bba6/runtime-native-profile-source-0a-v1')
OUT = HERE / 'source'
MAP = '.github/scripts/hia_runtime_environment_source_relation.json'
ADDED = 'src/mcp/runtime/jobs_environment_profile_tests.rs'


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    path.chmod(0o644)


def replace_once(raw, old, new):
    assert raw.count(old) == 1, (old[:100], raw.count(old))
    return raw.replace(old, new, 1)


rows = json.loads((ROOT / 'RUNTIME-FORMATTED-PINS.json').read_bytes())
original = (ROOT / 'runtime-prepare-original.py').read_text()
assert pin(original.encode())['sha256'] == '386529ae8578858a57b10b74f2e75a8b52338ed2f05c065500afac6a822d5d3f'
module = ast.parse(original)
constants = {}
for node in module.body:
    if isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Name):
                try:
                    constants[target.id] = ast.literal_eval(node.value)
                except ValueError:
                    pass
relation = {
    'schema': 'hepta.runtime.explicit-environment-historical-input-relation.v1',
    'current_product_source_commit': '8ae0d76dfcf00b4ca04ec8e00a4b7a028535db1d',
    'historical_input_commit': '0a7727ea05da105dc13269b87c437d8f38c682f3',
    'frozen_helper_relation': {'path': constants['HELPER_PRODUCT_MAP'], **constants['HELPER_PRODUCT_MAP_PIN']},
    'frozen_main_relation': {'path': constants['MAIN_PRODUCT_MAP'], **constants['MAIN_PRODUCT_MAP_PIN']},
    'historical_admission_only': True, 'current_product_qualified': False,
    'current_workflow_qualified': False, 'historical_pass_relabelled': False,
    'production_activated': False, 'files': {},
}
for identity in rows:
    name = identity['path']
    raw = (ROOT / 'runtime' / name).read_bytes()
    assert pin(raw) == {key: identity[key] for key in ('bytes', 'sha256', 'git_blob')}
    write(OUT / name, raw)
    row = {'current': {**pin(raw), 'mode': 0o644}}
    old_path = ROOT / 'runtime-original' / name
    if name == ADDED:
        assert not old_path.exists()
        row.update(historical_input={'absent': True}, added_source=raw.decode())
    else:
        previous = old_path.read_bytes()
        row['historical_input'] = {**pin(previous), 'mode': 0o644}
        old_lines, new_lines = previous.decode().splitlines(True), raw.decode().splitlines(True)
        groups = list(difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False).get_grouped_opcodes(8))
        edits = []
        for group in groups:
            old = ''.join(old_lines[group[0][1]:group[-1][2]])
            new = ''.join(new_lines[group[0][3]:group[-1][4]])
            edits.append({'historical': old, 'current': new, 'count': 1})
        def replay(value, reverse=False):
            for edit in reversed(edits) if reverse else edits:
                before, after = (edit['current'], edit['historical']) if reverse else (edit['historical'], edit['current'])
                assert before and value.count(before) == 1
                value = value.replace(before, after)
            return value
        try:
            assert replay(previous.decode()) == raw.decode()
            assert replay(raw.decode(), True) == previous.decode()
        except AssertionError:
            edits = [{'historical': previous.decode(), 'current': raw.decode(), 'count': 1}]
            assert replay(previous.decode()) == raw.decode() and replay(raw.decode(), True) == previous.decode()
        row['edits'] = edits
    relation['files'][name] = row
relation_raw = (json.dumps(relation, indent=2, sort_keys=True) + '\n').encode()
write(OUT / MAP, relation_raw)
new_constants = '\n'.join((
    'ENVIRONMENT_PRODUCT_MAP = ' + repr(MAP),
    'ENVIRONMENT_PRODUCT_MAP_PIN = ' + repr({**pin(relation_raw), 'mode': 0o644}),
    'ENVIRONMENT_CURRENT_COMMIT = ' + repr(relation['current_product_source_commit']),
    'ENVIRONMENT_PREVIOUS_COMMIT = ' + repr(relation['historical_input_commit']),
    'ENVIRONMENT_PRODUCT_FILES = ' + repr(tuple(relation['files'])),
    'ENVIRONMENT_ADDED_FILE = ' + repr(ADDED),
    'ENVIRONMENT_CURRENT_PINS = ' + repr({name: row['current'] for name, row in relation['files'].items()}),
    'ENVIRONMENT_PREVIOUS_PINS = ' + repr({name: row['historical_input'] for name, row in relation['files'].items()}),
)) + '\n'
new = replace_once(original, 'CATALOG = "src/mcp/hia_tool_catalog.json"', new_constants + 'CATALOG = "src/mcp/hia_tool_catalog.json"')
new = replace_once(new, '\ndef historical_main_composition(source):\n', '\n' + (HERE / 'environment_relation_functions.py').read_text() + 'def historical_main_composition(source):\n')

# The legacy product inverse keeps all its original checks and source pins.
# Only the exact current tuple supplies a separately identified preimage.
new = replace_once(new,
    '    helper_frozen = all(complete_actual[name] == row["current"] for name, row in helper["files"].items())',
    '''    physical_actual = dict(complete_actual)
    environment_files, environment_relation = ({}, None)
    if complete_actual["src/mcp/runtime/jobs.rs"] == ENVIRONMENT_CURRENT_PINS["src/mcp/runtime/jobs.rs"]:
        environment_files, environment_relation = historical_environment_inputs(source)
        require(environment_relation["source_profile"] == "current-8ae0d76",
                "explicit-environment helper requires the current complete tuple")
        complete_actual["src/mcp/runtime/jobs.rs"] = {
            **pin(environment_files["src/mcp/runtime/jobs.rs"]),
            "mode": complete_actual["src/mcp/runtime/jobs.rs"]["mode"]}
    helper_frozen = all(complete_actual[name] == row["current"] for name, row in helper["files"].items())''')
new = replace_once(new,
    '        current, mode = regular(source, name)\n        require({**pin(current), "mode": mode} == actual[name], "production source changed before inverse")',
    '''        current, mode = regular(source, name)
        require({**pin(current), "mode": mode} == physical_actual[name], "production source changed before inverse")
        current = environment_files.get(name, current)
        require({**pin(current), "mode": mode} == actual[name], "production source changed before inverse")''')
new = replace_once(new, '    return restored, {"relation": pin(raw),', '''    if environment_relation is not None:
        require(historical_environment_inputs(source) == (environment_files, environment_relation),
                "explicit-environment helper source changed at terminal readback")
    return restored, {**({"environment_input_relation": environment_relation,
                         "physical_current_files": physical_actual,
                         "composition_input_files": complete_actual} if environment_relation is not None else {}),
                      "relation": pin(raw),''')

# Physical current files stay distinct from the derived inputs to the old main inverse.
new = replace_once(new, '    actual = {name: captured[name][1] for name in MAIN_PRODUCT_FILES}', '''    environment_files, environment_relation = ({}, None)
    if any(captured[name][1] == ENVIRONMENT_CURRENT_PINS[name]
           for name in ("src/mcp/hia_provider.rs", "src/mcp/hia_provider_tests.rs")):
        environment_files, environment_relation = historical_environment_inputs(source)
        require(environment_relation["source_profile"] == "current-8ae0d76",
                "explicit-environment main requires the current complete tuple")
    main_input = {name: environment_files.get(name, captured[name][0]) for name in MAIN_PRODUCT_FILES}
    actual = {name: {**pin(main_input[name]), "mode": captured[name][1]["mode"]}
              for name in MAIN_PRODUCT_FILES}''')
new = replace_once(new, '        raw, identity, _ = captured[name]\n        previous = raw',
    '        raw, identity = main_input[name], captured[name][1]\n        previous = raw')
new = replace_once(new, '    return restored, {"relation": captured[MAIN_PRODUCT_MAP][1],', '''    if environment_relation is not None:
        require(historical_environment_inputs(source) == (environment_files, environment_relation),
                "explicit-environment main source changed at terminal readback")
    return restored, {**({"environment_input_relation": environment_relation,
                         "physical_current_files": {name: captured[name][1] for name in MAIN_PRODUCT_FILES},
                         "composition_input_files": actual} if environment_relation is not None else {}),
        "relation": captured[MAIN_PRODUCT_MAP][1],''')

assert new.count('    workflows = historical_workflows(source)') == 2
new = new.replace('    workflows = historical_workflows(source)',
    '    environment_files, environment_relation = _environment_inputs_for_mapping(source)\n    workflows = historical_workflows(source)')
assert new.count('    restore = {**workflows, **products, **catalogs, **cwd_files, **main_files}') == 2
new = new.replace('    restore = {**workflows, **products, **catalogs, **cwd_files, **main_files}',
    '    restore = {**environment_files, **workflows, **products, **catalogs, **cwd_files, **main_files}')
for variable in ('before', 'current'):
    old = '    for name, raw in restore.items():\n        expected[name] = {**pin(raw), "mode": ' + variable + '[name]["mode"]}'
    replacement = '''    for name, raw in restore.items():
        if raw is None:
            require(name == ENVIRONMENT_ADDED_FILE and environment_relation is not None,
                    "only the exact added environment control may map to absence")
            expected.pop(name, None)
        else:
            expected[name] = {**pin(raw), "mode": ''' + variable + '''[name]["mode"]}'''
    new = replace_once(new, old, replacement)
new = replace_once(new, '        target = output / name\n        target.parent.mkdir(parents=True, exist_ok=True)',
    '''        if name in restore and restore[name] is None:
            continue
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)''')
new = replace_once(new, '    write_json(evidence / "source-files.json", {"current_files": before, "historical_input_files": expected})',
    '''    require(_environment_inputs_for_mapping(source) == (environment_files, environment_relation),
            "explicit-environment input relation changed at terminal readback")
    write_json(evidence / "source-files.json", {"current_files": before, "historical_input_files": expected})''')
new = replace_once(new, '        "schema": "hepta.runtime.native-preparation-source-map.v6",',
    '''        "schema": ("hepta.runtime.native-preparation-source-map.v7" if environment_relation is not None
                   else "hepta.runtime.native-preparation-source-map.v6"),
        **({"explicit_environment_input_relation": environment_relation} if environment_relation is not None else {}),''')
new = replace_once(new, '    require(receipt["schema"] == "hepta.runtime.native-preparation-source-map.v6"',
    '''    environment_files, environment_relation = _environment_inputs_for_mapping(source)
    expected_schema = ("hepta.runtime.native-preparation-source-map.v7" if environment_relation is not None
                       else "hepta.runtime.native-preparation-source-map.v6")
    require(receipt["schema"] == expected_schema''')
# Avoid an unnecessary duplicate initial admission in verify; keep the terminal one.
verify_start = new.index('def verify_source_map(')
prefix, suffix = new[:verify_start], new[verify_start:]
assert suffix.count('    environment_files, environment_relation = _environment_inputs_for_mapping(source)') == 2
first = suffix.index('    environment_files, environment_relation = _environment_inputs_for_mapping(source)')
second = suffix.index('    environment_files, environment_relation = _environment_inputs_for_mapping(source)', first + 1)
suffix = suffix[:second] + suffix[second:].replace('    environment_files, environment_relation = _environment_inputs_for_mapping(source)\n', '', 1)
new = prefix + suffix
new = replace_once(new, '    return receipt\n\n\ndef proc_table():', '''    require(_environment_inputs_for_mapping(source) == (environment_files, environment_relation),
            "explicit-environment input relation changed at terminal readback")
    require((receipt.get("explicit_environment_input_relation") == environment_relation
             if environment_relation is not None else "explicit_environment_input_relation" not in receipt),
            "source-map explicit-environment identity changed")
    return receipt


def proc_table():''')
ast.parse(new)
write(OUT / constants['SELF'], new.encode())

# Keep the old test bodies and their original fixtures. Only setUp projects the
# new root's two main files to their exact prior endpoint before old controls.
tests = (ROOT / 'runtime-test-prepare-original.py').read_text()
original_tests = tests
tests = replace_once(tests, '        # Keep the existing retained/legacy controls on their original preimages',
    '''        environment_files, _ = prepare.historical_environment_inputs(ROOT)
        for name, previous in environment_files.items():
            if previous is not None and (self.source / name).is_file():
                (self.source / name).write_bytes(previous)
        # Keep the existing retained/legacy controls on their original preimages''')
old_methods = {node.name: ast.get_source_segment(original_tests, node) for node in ast.walk(ast.parse(original_tests))
               if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith('test_')}
new_methods = {node.name: ast.get_source_segment(tests, node) for node in ast.walk(ast.parse(tests))
               if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith('test_')}
assert old_methods == new_methods
template = (HERE / 'environment_controls_template.py').read_text()
addition = template[template.index('class EnvironmentSourceControls'):template.rindex("if __name__ == '__main__':")]
addition = addition.replace('fixture.HistoricalInputControls.setUp(self)', 'HistoricalInputControls.setUp(self)')
addition = addition.replace('source = fixture_path.read_text()', 'source = Path(__file__).read_text()')
addition = addition.replace("node.name.startswith('test_')", 'node.name in ORIGINAL_TEST_METHOD_NAMES')
addition += 'ORIGINAL_TEST_METHOD_NAMES = ' + repr(tuple(sorted(old_methods))) + '\n\n'
tests = replace_once(tests, 'if __name__ == "__main__":\n    unittest.main()\n', addition + 'if __name__ == "__main__":\n    unittest.main()\n')
ast.parse(tests)
assert {node.name: ast.get_source_segment(tests, node) for node in ast.walk(ast.parse(tests))
        if isinstance(node, ast.FunctionDef) and node.name in old_methods} == old_methods
write(OUT / '.github/scripts/test_hia_native_prepare.py', tests.encode())

# The small fixture checkout contains actual original files, not reconstructed
# implementations. Product source fixtures outside the ten changes retain 0a.
needed = set((constants['MAP'], constants['PRODUCT_MAP'], constants['HELPER_PRODUCT_MAP'],
              constants['OPERATOR_CWD_MAP'], constants['MAIN_PRODUCT_MAP'], constants['CATALOG'],
              constants['CATALOG_REFERENCE'], constants['CATALOG_TESTS'], constants['CATALOG_TESTS_REFERENCE'],
              '.github/scripts/hia_native_prepare_transport.py', '.github/scripts/hia_native_partition.py'))
for name in (constants['MAP'], constants['PRODUCT_MAP'], constants['HELPER_PRODUCT_MAP'],
             constants['OPERATOR_CWD_MAP'], constants['MAIN_PRODUCT_MAP']):
    needed.update(json.loads((BASE / name).read_bytes())['files'])
for name in needed:
    if not (OUT / name).exists():
        write(OUT / name, (BASE / name).read_bytes())
report = {'current_commit': relation['current_product_source_commit'], 'previous_commit': relation['historical_input_commit'],
          'relation': pin(relation_raw), 'normalizer': pin(new.encode()), 'original_test_methods_identical': len(old_methods),
          'original_normalizer': pin(original.encode()), 'old_test_module': pin(original_tests.encode()),
          'new_test_module': pin(tests.encode()), 'files': relation['files']}
write(HERE / 'AUTHOR-REPORT.json', (json.dumps(report, sort_keys=True, indent=2) + '\n').encode())
print(json.dumps({k: v for k, v in report.items() if k != 'files'}, sort_keys=True))
