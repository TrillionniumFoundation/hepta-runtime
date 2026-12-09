#!/usr/bin/env python3
"""Run the original metadata producer stage on the final reviewed source tuple."""
from pathlib import Path
import hashlib
import json
import subprocess
import types

ROOT = Path('/tmp/hia-runtime-metadata-integrated-20261209-rtp/hia')
EVIDENCE = Path(__file__).resolve().parent
PARENT = '29a186c1758d30e110c8a0c5693eade7b770e207'
assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT.parent, text=True).strip() == PARENT

def load(path, name):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), module.__dict__)
    return module

path = ROOT / 'authoring/current_compiler_master/author_admission.py'
author = load(path, 'unchanged_metadata_author')
baseline_raw = (ROOT / author.HERE / 'BASELINE.json').read_bytes()
assert author.identity(baseline_raw) == author.BASELINE_PIN
baseline = json.loads(baseline_raw)
retained = {}
for name, expected in baseline['files'].items():
    raw = (ROOT / author.HERE / 'retained' / name).read_bytes()
    assert author.identity(raw) == expected, name
    retained[name] = raw
bound = (ROOT / author.BINDING).read_bytes()
assert hashlib.sha256(bound).hexdigest() == 'd98126182b229da1ddf54fd9d5cb1dfc77f92739026abc83812d82525b028d4f'
binding = json.loads(bound)
producer = path.read_text()
start = producer.index('    prior_migration = json.loads(retained["native/migration.json"])\n')
end = producer.index('    assert owner.verify_current(root)', start)
fragment = '\n'.join(line[4:] for line in producer[start:end].splitlines()) + '\n'
registry = load(ROOT / 'scripts/hia_native_route_registry.py', 'exact_final_route_registry')
namespace = {**author.__dict__, 'root': ROOT, 'retained': retained, 'registry': registry,
             'registration': binding['source_registration'], 'manifest': binding, 'bound': bound,
             'helper': (ROOT / author.HELPER).read_text(), 'map_raw': (ROOT / author.MAP).read_bytes(),
             'main_composition': load(ROOT / 'authoring/main_runtime_composition/compose.py',
                                      'exact_final_main_composition')}
exec(compile(fragment, str(path) + ':original-metadata-stage', 'exec', dont_inherit=True), namespace)
owner = load(ROOT / author.HELPER, 'complete_final_public_source_owner')
verified = owner.verify_current(ROOT)
assert verified['current_binding'] == author.identity(bound)
assert registry.verify_registry_documents(ROOT) == binding['source_registration']
changes = [{'before': namespace['anchor'], 'after': namespace['anchor'] + namespace['inserted'], 'count': 1}]
changes += [{'before': before, 'after': after, 'count': 1} for before, after in namespace['prepare_pairs']]
changes += namespace['main_prepare_relation']['changes']
current = (ROOT / author.PREPARE).read_bytes()
inverse = current.decode()
for change in reversed(changes):
    assert inverse.count(change['after']) == 1
    inverse = inverse.replace(change['after'], change['before'], 1)
assert inverse.encode() == retained[author.PREPARE]
report = {'schema': 'hepta.runtime.integrated-current-metadata-regeneration.v1',
          'parent_commit': PARENT, 'complete_author_source': author.pin(producer.encode()),
          'original_stage_fragment': author.pin(fragment.encode()),
          'original_stage_lines': [producer[:start].count('\n') + 1, producer[:end].count('\n')],
          'baseline': author.pin(baseline_raw), 'profile': namespace['profile'],
          'complete_current_source_owner_result': verified,
          'route_registry_documents_match': True, 'complete_prepare_inverse_exact': True,
          'prepare_changes': changes,
          'generated': {name: author.pin((ROOT / name).read_bytes()) for name in
                        ('native/migration.json', 'native/README.md', author.PREPARE)},
          'whole_author_admission_reexecuted': False,
          'current_product_qualified': False, 'historical_pass_relabelled': False,
          'production_activated': False, 'old_stack_removal_qualified': False}
(EVIDENCE / 'INTEGRATED_PREPARE_REGENERATION.json').write_bytes(author.encoded(report))
print(json.dumps({'parent': PARENT, 'verify_current': verified, 'generated': report['generated']}, sort_keys=True))
