#!/usr/bin/env python3
"""Independent byte/AST/readback review. Product modules are never executed."""
import ast
import difflib
import hashlib
import json
from pathlib import Path
import re
import time

ROOT = Path(__file__).resolve().parent
INPUT = ROOT / 'inputs'
START = time.monotonic_ns()


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def raw(name):
    return (INPUT / name).read_bytes()


def parse(name):
    return ast.parse(raw(name))


def assigned(tree, name):
    nodes = [node.value for node in tree.body if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    assert len(nodes) == 1, name
    return ast.literal_eval(nodes[0])


def functions(tree):
    result = {node.name: node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    assert len(result) == sum(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) for node in tree.body)
    return result


def dump(node):
    return ast.dump(node, include_attributes=False)


pins = {name: pin(path.read_bytes()) for path in sorted(INPUT.iterdir()) if path.is_file()
        for name in [path.name]}
expected = {
    'public.before.py': '853040d996726f67293063adba0774f906343062',
    'public.after.py': 'd011435f980f667c758e8e9639540b3d4db1f03d',
    'original-profile.py': '050fcc2e5935b8b43bcd334c1b97e87ff2d3763f',
    'dispatcher.before.py': '18fb5b4dd3a0ceb05c2e2982eb63c441a583fb2d',
    'dispatcher.after.py': '076ddd544a7150ad6f8ae988fbea7217c5e239c0',
    'tests.after.py': '20a7f65179928aa797f2fc4f3e75e71c7c00800d',
    'rust.original.py': '2e719ae0470debd3d147e9dc86d70f8db5b4b046',
    'public.original.py': '6f47484a542033a0e2e4c5e5bceea800667df4e6',
    'q.historical.py': '5a5a1ec9e479a125c55df99abfb7e08cc267cf4d',
    'q.current.py': '33650a39d63c2ee68124be08f4680d9e7f011041',
    'compare.original.py': 'ece45fb8dc961397c394270e1f3328618e51f328',
    'batch-profile.original.json': '805fe14e5cfd2eac79ab226ac6d16fdcbfb3bf08',
    'view-profile.py': 'f0c14eb1f92dfa561ab63853679bb40a7954023f',
    'filesystem-profile.py': 'bb489cce7476362a8c999c2c5c1cb777b7ea65f7',
}
for name, value in expected.items():
    assert pins[name]['git_blob'] == value, (name, pins[name])

original_public = functions(parse('public.original.py'))
assert len(original_public) == 8
keyword_defaults = {}
for name, node in original_public.items():
    assert node.args.defaults == [], name
    values = {arg.arg: ast.literal_eval(value) for arg, value in zip(node.args.kwonlyargs, node.args.kw_defaults)
              if value is not None}
    keyword_defaults[name] = values or None
new_public = parse('public.after.py')
assert assigned(new_public, 'FUNCTION_KEYWORDS') == keyword_defaults
new_text = raw('public.after.py').decode('utf-8')
assignment = next(node for node in new_public.body if isinstance(node, ast.Assign)
                  and any(isinstance(target, ast.Name) and target.id == 'FUNCTION_KEYWORDS' for target in node.targets))
addition = ast.get_source_segment(new_text, assignment) + '\n'
changes = [addition,
    '                    and function.__name__ == name and function.__module__ == MODULE\n',
    '                    and function.__closure__ is None and function.__defaults__ is None\n',
    '            same(function.__kwdefaults__, FUNCTION_KEYWORDS[name],\n'
    '                 "original pipeline function defaults changed: " + name)\n',
    '            require(set(self._functions) == set(FUNCTION_KEYWORDS),\n'
    '                    "original function signature domain differs")\n',
]
inverse = new_text
for addition in changes:
    assert inverse.count(addition) == 1
    inverse = inverse.replace(addition, '', 1)
assert inverse.encode('utf-8') == raw('public.before.py')
assert pins['public.after.py']['bytes'] - pins['public.before.py']['bytes'] == 818
assert assigned(new_public, 'PIPELINE_PIN') == {
    key: pins['public.original.py'][key] for key in ('bytes', 'sha256')}

original_rust = functions(parse('rust.original.py'))
assert len(original_rust) == 23
rust_defaults = {}
for name, node in original_rust.items():
    assert node.args.defaults == []
    defaults = {arg.arg: ast.literal_eval(value) for arg, value in zip(node.args.kwonlyargs, node.args.kw_defaults)
                if value is not None}
    rust_defaults[name] = defaults or None
assert {name: value for name, value in rust_defaults.items() if value is not None} == {
    'view_original_retirement': {'create': False}}
assert assigned(parse('original-profile.py'), 'SOURCE_PIN') == {
    key: pins['rust.original.py'][key] for key in ('bytes', 'sha256')}

dispatcher = raw('dispatcher.after.py')
dispatcher_additions = [
    b'import hia_native_view_public_pipeline_profile as view_public\n',
    b'import hia_native_view_public_original_profile as view_original\n',
    b'    "hia_native_view_public_pipeline_profile.py",\n',
    b'    "hia_native_view_public_original_profile.py",\n',
    b'                    public_binding = contexts.enter_context(view_public.Binding(fs_binding.view_selection, output))\n',
    b'                    required.append(contexts.enter_context(view_original.Binding(entry, public_binding, arguments)))\n',
]
for addition in dispatcher_additions:
    assert dispatcher.count(addition) == 1
    dispatcher = dispatcher.replace(addition, b'', 1)
assert dispatcher == raw('dispatcher.before.py')

def methods(tree):
    return {(cls.name, node.name): node for cls in tree.body if isinstance(cls, ast.ClassDef)
            for node in cls.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}

old_methods, new_methods = methods(parse('tests.before.py')), methods(parse('tests.after.py'))
assert set(old_methods) <= set(new_methods)
assert all(dump(node) == dump(new_methods[key]) for key, node in old_methods.items())
added = set(new_methods) - set(old_methods)
assert added == {
    ('PublicBindingControls', 'test_each_original_public_positional_default_is_owned'),
    ('PublicBindingControls', 'test_each_original_public_keyword_default_is_owned'),
    ('PublicBindingControls', 'test_default_mutation_is_refused_at_normal_and_exception_exit'),
}
old_test_ids = sorted('.'.join(key) for key in old_methods if key[1].startswith('test_'))
new_test_ids = sorted('.'.join(key) for key in new_methods if key[1].startswith('test_'))
assert len(old_test_ids) == 21 and len(new_test_ids) == 24

# The exact historical qualification source, not the current working source.
assert pins['q.historical.py']['sha256'] == '12c0841eff3743cb8b3a5527e1d5a7a3815fe894bbb21a587a5a36cb6cb3220f'
profile = json.loads(raw('batch-profile.original.json'))
q_row = profile['files']['scripts/qualify_hia_runtime_native.py']
assert q_row['historical_after'] == pins['q.historical.py']
assert q_row['current_after'] == pins['q.current.py']
assert q_row['historical_after_fixture'] == (
    'tests/hia_native/historical_public58/batch_routing_projection_source/'
    'historical_after/scripts/qualify_hia_runtime_native.py')
assert pins['batch-projection.original.py']['sha256'] == '3c83fb522dee2b972086146fbb606735755e2417d6ccc20076686e291be3f88a'
projection_tree = parse('batch-projection.original.py')
assert assigned(projection_tree, 'PROFILE_PIN') == pins['batch-profile.original.json']
q_historical = functions(parse('q.historical.py'))
q_current = functions(parse('q.current.py'))
assert set(q_historical) == set(q_current)
assert all(ast.get_source_segment(raw('q.historical.py').decode(), node) ==
           ast.get_source_segment(raw('q.current.py').decode(), q_current[name])
           for name, node in q_historical.items())

compare = functions(parse('compare.original.py'))['check_input_pins']
matching = [node for node in compare.body if isinstance(node, ast.If)
            and any(isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                    and call.func.id == 'runtime_mcp_fixture_retirement' for call in ast.walk(node.test))]
assert len(matching) == 1
call = next(call for call in ast.walk(matching[0].test) if isinstance(call, ast.Call)
            and isinstance(call.func, ast.Name) and call.func.id == 'runtime_mcp_fixture_retirement')
assert {kw.arg: ast.unparse(kw.value) for kw in call.keywords} == {
    'public': 'public_mcp', 'public_search': 'public_search', 'public_regex_search': 'public_regex_search'}
q_bridge = q_historical['runtime_mcp_fixture_retirement']
assert isinstance(q_bridge.body[-1], ast.Return)
q_call = q_bridge.body[-1].value
assert isinstance(q_call, ast.Call) and isinstance(q_call.func, ast.Name) and q_call.func.id == 'native_fixture_evidence'
assert {kw.arg: ast.unparse(kw.value) for kw in q_call.keywords} == {
    'create': 'create', 'native': 'public', 'literal': 'public_search', 'regex': 'public_regex_search'}
public_bridge = original_public['native_fixture_evidence']
assert any(isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
           and isinstance(node.value.func, ast.Name) and node.value.func.id == 'native_binding'
           for node in public_bridge.body)
chain = {
    'check_input_pins_unconditional_top_level_predicate': ast.get_source_segment(raw('compare.original.py').decode(), matching[0]),
    'historical_q_bridge': ast.get_source_segment(raw('q.historical.py').decode(), q_bridge),
    'original_public_bridge': ast.get_source_segment(raw('public.original.py').decode(), public_bridge),
    'conclusion': 'Every successful original check_input_pins reaches the held native_binding with the precomputed regex, including non-bytes groups; a prior failing predicate remains a failure.'}

# Re-read the root-owned actual source controls; do not rerun them.
actual = ROOT / 'actual-source-controls'
control_report = json.loads((actual / 'report.json').read_bytes())
assert control_report['status'] == 'PASS_SOURCE_CONTROLS'
assert control_report['source_files'] == 46 and control_report['source_before_after_equal'] is True
assert (actual / 'source-before.json').read_bytes() == (actual / 'source-after.json').read_bytes()
source_snapshot_raw = (actual / 'source-before.json').read_bytes()
assert pin(source_snapshot_raw) == control_report['source_before'] == control_report['source_after']
source_snapshot = json.loads(source_snapshot_raw)
assert len(source_snapshot) == 46
for name, path in {
    'public.after.py': 'runtime-r9-public-pipeline-product-v1/after/hia_native_view_public_pipeline_profile.py',
    'original-profile.py': 'runtime-r9-public-pipeline-product-v1/after/hia_native_view_public_original_profile.py',
    'dispatcher.after.py': 'runtime-r9-public-pipeline-product-v1/after/hia_native_observer_pipeline.py',
    'tests.after.py': 'runtime-r9-public-pipeline-product-v1/test_public_original_binding.py',
}.items():
    assert {key: source_snapshot[path][key] for key in ('bytes', 'sha256', 'git_blob')} == pins[name]
control_rows = []
for row, count in zip(control_report['results'], (24, 8, 64)):
    assert row['returncode'] == 0 and row['timed_out'] is False
    assert row['qualification_seconds'] == 60 and row['cleanup_seconds'] == 3
    assert row['elapsed_ns'] < 60 * 10**9 and row['cleanup_elapsed_ns'] <= 3 * 10**9
    assert all(row[flag] is True for flag in ('leader_reaped', 'observed_echild', 'owned_process_group_absent'))
    assert type(row['pid']) is int and row['pid'] > 0 and row['pid_starttime_ticks'].isdigit()
    for stream in ('stdout', 'stderr'):
        assert pin((actual / (row['label'] + '.' + stream)).read_bytes()) == row[stream]
    stderr = (actual / (row['label'] + '.stderr')).read_text()
    assert len(re.findall(r'\.\.\. ok\n', stderr)) == count
    assert re.search(r'\nRan ' + str(count) + r' tests in [0-9.]+s\n\nOK\n\Z', stderr)
    control_rows.append(dict(row, actual_test_count=count))
assert sum(row['actual_test_count'] for row in control_rows) == 96

review = {
    'schema': 'hepta.runtime.r9-public-original-independent-source-review.v1',
    'status': 'SOURCE_REVIEW_GO_WITHIN_DECLARED_SCOPE', 'data_only': True,
    'reviewer_executed_product_modules': False, 'reviewer_reran_tests': False,
    'reviewer_executed_native_or_rust': False, 'input_pins': pins,
    'public_successor_exact_inverse_to_853040': True, 'only_added_public_bytes': 818,
    'independently_derived_eight_original_function_keyword_defaults': keyword_defaults,
    'all_eight_original_positional_defaults_are_none': True,
    'original_shard_23_function_keyword_defaults': rust_defaults,
    'dispatcher_six_added_lines_whole_inverse_to_18fb': True,
    'all_21_prior_test_method_ASTs_unchanged': True,
    'old_test_ids': old_test_ids, 'new_test_ids': new_test_ids,
    'added_three_controls': sorted('.'.join(key) for key in added),
    'historical_qualification_authority': q_row,
    'historical_qualification_all_function_bodies_equal_current': len(q_historical),
    'historical_qualification_current_diff_scope': 'Only MODULES gains native_read_bootstrap and local-service additional_tests gains test_file_info_ready_reap; current 33650 is not substituted for historical 5a5a.',
    'unconditional_original_call_chain': chain,
    'manual_source_review': [
        {'boundary': 'entry and lifetime', 'finding': 'Dispatcher admits the complete original source first; held shell and filesystem/view contexts precede public binding and original shard binding. Prepare/shard/collect retain the original entry and budget; only the public original layer owns export/admit aliases.'},
        {'boundary': 'one receipt per group before sealing', 'finding': 'The shard wrapper requires phase and group, snapshots the complete report, writes one create-only 0400 current-view-public-pipeline-v1/<group>.json, then invokes the original whole export. Returned seal digest, original report bytes, sealed three-field identity and both physical receipt copies are checked afterward.'},
        {'boundary': 'admission ordering', 'finding': 'The original complete admit_shard runs before the new receipt reader. It retains exact original binding, streams, inventory, recipe and workflow-seal checks. New validation then requires precisely that group receipt and independently recomputes the selected native qualified value and complete consumer header.'},
        {'boundary': 'repeated admission and eight groups', 'finding': 'Repeated collection reads may revisit a group only with identical receipt bytes. require_output requires exactly all eight declared groups, original final report PASS, and rereads every collected receipt against the complete current native evidence. A single shard is never promoted to collection PASS.'},
        {'boundary': 'ownership and restoration', 'finding': 'Original 23 functions and public 8 functions now retain complete code-position identity plus name/module/globals/closure/default checks. Entry, normal completion and exceptional exit check ownership. Wrappers are restored only when still owned; a foreign alias is not overwritten; secondary failures annotate the primary exception.'},
        {'boundary': 'resolved concrete finding', 'finding': '853040 did not own mutable defaults for the seven public functions other than native_binding. d011 adds an independently verified exact eight-function signature table and guards; the three new controls preserve original code while mutating defaults and exercise both normal and exceptional exit.'},
        {'boundary': 'selected implementation scope', 'finding': 'No workload, command, process budget, native source, original report schema, original seal schema or original qualification reader body is changed by these additions. The separate receipt carries only explicit current-consumer provenance.'},
    ],
    'root_actual_source_control_report': pin((actual / 'report.json').read_bytes()),
    'root_actual_source_control_streams_verified': control_rows,
    'root_actual_source_snapshot': pin(source_snapshot_raw),
    'root_actual_46_files_nine_stamp_fields_before_after_equal': True,
    'limits': {
        'final_R9_product_frozen': False, 'final_R9_195_projection_inputs_derived': False,
        'ordinary_new_source_eight_group_native_Rust_run_passed': False,
        'original_900_gate_on_future_R9_owner_passed': False,
        'R8_continuation_qualification_transferred': False,
        'default_Runtime_or_live_loaded_image_qualified': False,
        'entire_transitive_mutable_module_namespace_proven': False,
        'scope_is_ordinary_acceptance_pipeline_not_Rust_MCP_product_route': True,
    },
    'elapsed_ns': time.monotonic_ns() - START,
}
for before, after, name in [('public.before.py', 'public.after.py', 'public-defaults.forward.diff'),
                            ('dispatcher.before.py', 'dispatcher.after.py', 'dispatcher.forward.diff')]:
    value = ''.join(difflib.unified_diff(raw(before).decode().splitlines(True), raw(after).decode().splitlines(True),
                                        fromfile=before, tofile=after))
    with (ROOT / name).open('x') as output:
        output.write(value)
with (ROOT / 'independent-source-review.json').open('x') as output:
    output.write(json.dumps(review, sort_keys=True, indent=2) + '\n')
print(json.dumps({'status': review['status'], 'elapsed_ns': review['elapsed_ns'],
                  **pin((ROOT / 'independent-source-review.json').read_bytes())}, sort_keys=True))
