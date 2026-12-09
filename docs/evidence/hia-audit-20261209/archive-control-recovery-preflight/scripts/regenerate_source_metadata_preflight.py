"""Bind necessary-metadata refusal through the unchanged original source producer."""
from pathlib import Path
import hashlib
import json
import re
import subprocess
import types


ROOT = Path('<private-path-008>/hia')
EVIDENCE = Path('<private-path-019>/audit-evidence/runtime/metadata-preflight')
PARENT = '4b643a9068eca04bbc34a8b6088c6e4f785cbed4'
SELF = 'scripts/hia_native_public_source.py'
MAP = '.github/scripts/hia_runtime_public_source_relation.json'
BINDING = 'native/runtime_mcp_sources.json'
RELATION = 'authoring/source_capture_20261209/RELATION.json'
TESTS = 'tests/test_hia_source_capture.py'
DOCS = 'docs/hia-source-capture-20261209.md'


def old(name):
    return subprocess.check_output(['git', 'show', PARENT + ':hia/' + name], cwd=ROOT.parent)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def pin(raw):
    return {**identity(raw), 'git_blob': hashlib.sha1(
        b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def load(path, name):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT.parent).decode().strip() == PARENT
EVIDENCE.mkdir(exist_ok=True)
previous = old(SELF)
assert identity(previous) == {'bytes': 19937, 'sha256': '0c738ab128eabb8ef30d6925aa9383a374345a7fdf5d963dfabdcf2006e5f92b'}
prior_text = previous.decode()
corrected = (ROOT / SELF).read_text()
prior_map_line = next(line for line in prior_text.splitlines(keepends=True) if line.startswith('MAP_PIN = '))
current_map_line = next(line for line in corrected.splitlines(keepends=True) if line.startswith('MAP_PIN = '))
corrected = corrected.replace(current_map_line, prior_map_line, 1)
start = corrected.index('def preflight_source_metadata(root, mapping, original, modes):\n')
end = corrected.index('def inspected(root):\n', start)
inserted_function = corrected[start:end]
changes = [
    {'before': 'def inspected(root):\n',
     'after': inserted_function + 'def inspected(root):\n'},
    {'before': '             for name in original["sources"]}\n    observed = {}\n',
     'after': '             for name in original["sources"]}\n'
              '    preflight_source_metadata(root, mapping, original, modes)\n    observed = {}\n'},
]
forward = prior_text
for change in changes:
    assert forward.count(change['before']) == 1
    forward = forward.replace(change['before'], change['after'], 1)
assert forward == corrected
inverse = corrected
for change in reversed(changes):
    assert inverse.count(change['after']) == 1
    inverse = inverse.replace(change['after'], change['before'], 1)
assert inverse.encode() == previous
relation = json.loads(old(RELATION))
proof = relation['public_source_owner']
proof['changes'] += changes
cumulative = corrected.replace(prior_map_line, proof['prior_map_pin_line'], 1)
proof['corrected_with_prior_map_pin'] = identity(cumulative.encode())
for change in reversed(proof['changes']):
    assert cumulative.count(change['after']) == 1
    cumulative = cumulative.replace(change['after'], change['before'], 1)
a8_original = subprocess.check_output(['git', 'show', proof['prior_commit'] + ':hia/' + SELF], cwd=ROOT.parent)
assert cumulative.encode() == a8_original and identity(a8_original) == proof['prior']
relation['metadata_preflight'] = {
    'path': SELF, 'prior_commit': PARENT, 'prior': identity(previous),
    'prior_git_blob': pin(previous)['git_blob'], 'prior_map_pin_line': prior_map_line,
    'corrected_with_prior_map_pin': identity(corrected.encode()), 'changes': changes,
    'refusal_conditions': ['missing', 'nonregular', 'original_pinned_size_mismatch', 'original_pinned_mode_mismatch'],
    'all_original_capture_calls_and_order_retained': True,
    'second_complete_source_capture_retained': True,
    'source_bytes_or_metadata_reused_for_admission': False,
    'original_uid_and_link_count_policy_preserved': True,
    'stable_hardlinks_remain_admitted': True,
    'concurrent_transient_metadata_may_be_refused_earlier': True,
    'original_inherited_300_second_job_qualified': False,
    'current_product_qualified': False,
}
(ROOT / RELATION).write_bytes(encoded(relation))
mapping = json.loads(old(MAP))
for name in (RELATION, TESTS, DOCS):
    assert name in mapping['additions']
    assert mapping['additions'][name] == {**pin(old(name)), 'mode': 0o644}
    mapping['additions'][name] = {**pin((ROOT / name).read_bytes()), 'mode': 0o644}
map_raw = encoded(mapping)
(ROOT / MAP).write_bytes(map_raw)
new_line = 'MAP_PIN = ' + repr(identity(map_raw)) + '\n'
(ROOT / SELF).write_text(corrected.replace(prior_map_line, new_line, 1))
owner = load(ROOT / SELF, 'corrected_public_source_owner')
bound = owner.bind_sources(ROOT)
prior_binding = json.loads(old(BINDING))
binding = json.loads(bound)
assert set(binding['sources']) == set(prior_binding['sources']) and len(binding['sources']) == 2612
(ROOT / BINDING).write_bytes(bound)
verified = owner.verify_current(ROOT)

author_path = ROOT / 'authoring/current_compiler_master/author_admission.py'
author = load(author_path, 'unchanged_metadata_author_for_public_owner')
baseline_raw = (ROOT / author.HERE / 'BASELINE.json').read_bytes()
assert author.identity(baseline_raw) == author.BASELINE_PIN
baseline = json.loads(baseline_raw)
retained = {}
for name, expected in baseline['files'].items():
    raw = (ROOT / author.HERE / 'retained' / name).read_bytes()
    assert author.identity(raw) == expected, name
    retained[name] = raw
producer = author_path.read_text()
start = producer.index('    prior_migration = json.loads(retained["native/migration.json"])\n')
end = producer.index('    assert owner.verify_current(root)', start)
fragment = '\n'.join(line[4:] for line in producer[start:end].splitlines()) + '\n'
registry = load(ROOT / 'scripts/hia_native_route_registry.py', 'unchanged_public_owner_route_registry')
namespace = {**author.__dict__, 'root': ROOT, 'retained': retained, 'registry': registry,
             'registration': binding['source_registration'], 'manifest': binding, 'bound': bound,
             'helper': (ROOT / SELF).read_text(), 'map_raw': map_raw,
             'main_composition': load(ROOT / 'authoring/main_runtime_composition/compose.py',
                                      'unchanged_public_owner_main_composition')}
exec(compile(fragment, str(author_path) + ':original-metadata-stage', 'exec', dont_inherit=True), namespace)
assert owner.verify_current(ROOT) == verified
assert registry.verify_registry_documents(ROOT) == binding['source_registration']
prepare_changes = [{'before': namespace['anchor'], 'after': namespace['anchor'] + namespace['inserted'], 'count': 1}]
prepare_changes += [{'before': before, 'after': after, 'count': 1} for before, after in namespace['prepare_pairs']]
prepare_changes += namespace['main_prepare_relation']['changes']
current_prepare = (ROOT / author.PREPARE).read_bytes()
prepare_inverse = current_prepare.decode()
for change in reversed(prepare_changes):
    assert prepare_inverse.count(change['after']) == 1
    prepare_inverse = prepare_inverse.replace(change['after'], change['before'], 1)
assert prepare_inverse.encode() == retained[author.PREPARE]
report = {
    'schema': 'hepta.runtime.source-metadata-preflight-regeneration.v1',
    'parent_commit': PARENT, 'public_source_owner': relation['public_source_owner'],
    'metadata_preflight': relation['metadata_preflight'],
    'source_domain_count': len(binding['sources']), 'prior_source_domain_exactly_preserved': True,
    'previous_28_recovered_inputs_unchanged': True,
    'original_metadata_author': pin(author_path.read_bytes()),
    'original_metadata_fragment': pin(fragment.encode()),
    'metadata_stage_lines': [producer[:start].count('\n') + 1, producer[:end].count('\n')],
    'baseline': pin(baseline_raw), 'profile': namespace['profile'],
    'owner_verify_current': verified, 'registry_documents_match': True,
    'complete_prepare_inverse_exact': True, 'prepare_changes': prepare_changes,
    'generated': {name: pin((ROOT / name).read_bytes()) for name in
        (SELF, MAP, BINDING, RELATION, TESTS, DOCS, author.PREPARE, 'native/migration.json', 'native/README.md')},
    'whole_author_admission_reexecuted': False,
    'archive_controls_300_second_budget_qualified': False,
    'current_product_qualified': False, 'historical_pass_relabelled': False,
    'production_activated': False, 'old_stack_removal_qualified': False,
}
for name, expected in relation['source_graph_preservation']['previously_unregistered_inputs'].items():
    assert identity((ROOT / name).read_bytes()) == expected
(EVIDENCE / 'REGENERATION.json').write_bytes(encoded(report))
print(json.dumps({'source_count': len(binding['sources']), 'owner_verified': verified,
                  'generated': report['generated']}, sort_keys=True), flush=True)
