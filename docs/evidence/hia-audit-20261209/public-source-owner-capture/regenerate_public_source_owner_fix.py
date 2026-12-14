"""Bind the isolated descriptor correction through the original source producer."""
from pathlib import Path
import hashlib
import json
import re
import subprocess
import types


ROOT = Path('/tmp/hia-runtime-public-producer-20261209-rtp/hia')
EVIDENCE = Path('/workspace/scratch/698defb35769/audit-evidence/runtime/public-source-owner-fix')
PARENT = 'a8ebc6347bd58747e3c46fe83c5da9da58ce3ec8'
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
assert identity(previous) == {'bytes': 19123, 'sha256': '39fbfeb4d49af4a23a28b17fb7be8cd0e006a09c9fb58968c72a73a995c301dc'}
prior_text = previous.decode()
corrected = (ROOT / SELF).read_text()
prior_map_line = next(line for line in prior_text.splitlines(keepends=True) if line.startswith('MAP_PIN = '))
current_map_line = next(line for line in corrected.splitlines(keepends=True) if line.startswith('MAP_PIN = '))
corrected = corrected.replace(current_map_line, prior_map_line, 1)
start = '    before = path.stat()\n'
end = '    actual_mode = stat.S_IMODE(before.st_mode)\n'
before = prior_text[prior_text.index(start):prior_text.index(end)]
after = corrected[corrected.index('    before = path.lstat()\n'):corrected.index(end)]
changes = [
    {'before': 'import json\nfrom pathlib import Path\n',
     'after': 'import json\nimport os\nfrom pathlib import Path\n'},
    {'before': before, 'after': after},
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
relation['public_source_owner'] = {
    'path': SELF, 'prior_commit': PARENT, 'prior': identity(previous),
    'prior_git_blob': pin(previous)['git_blob'], 'prior_map_pin_line': prior_map_line,
    'corrected_with_prior_map_pin': identity(corrected.encode()), 'changes': changes,
    'map_pin_is_derived_from_final_complete_map': True,
    'original_uid_mode_and_link_count_policy_preserved': True,
    'stable_hardlinks_remain_admitted': True,
    'all_original_capture_passes_retained': True,
    'source_read_cache_added': False,
    'regular_filesystem_io_timeout_claimed': False,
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
    'schema': 'hepta.runtime.public-source-owner-capture-regeneration.v1',
    'parent_commit': PARENT, 'public_source_owner': relation['public_source_owner'],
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
