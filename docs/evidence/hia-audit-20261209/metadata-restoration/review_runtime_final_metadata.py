"""Independently review regenerated metadata on the final repaired source tuple."""
from __future__ import annotations

import hashlib
import json
import subprocess
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = Path('/tmp/hia-runtime-metadata-integrated-20261209-rtp')
ROOT = REPO / 'hia'
RECEIPT = Path('/tmp/hia-runtime-metadata-evidence-20261209-rtp/INTEGRATED_PREPARE_REGENERATION.json')
PARENT = '29a186c1758d30e110c8a0c5693eade7b770e207'


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def load(name, raw, path):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


def original(name):
    return subprocess.check_output(['git', '-C', str(REPO), 'show', PARENT + ':hia/' + name])


def main():
    receipt_raw = RECEIPT.read_bytes()
    receipt = json.loads(receipt_raw)
    assert receipt['parent_commit'] == PARENT
    assert subprocess.check_output(['git', '-C', str(REPO), 'rev-parse', 'HEAD'], text=True).strip() == PARENT
    author_name = 'authoring/current_compiler_master/author_admission.py'
    author_raw = (ROOT / author_name).read_bytes()
    assert author_raw == original(author_name)
    assert pin(author_raw) == receipt['complete_author_source']
    author = load('independent_final_metadata_author', author_raw, ROOT / author_name)
    baseline_name = author.HERE + '/BASELINE.json'
    baseline_raw = (ROOT / baseline_name).read_bytes()
    assert baseline_raw == original(baseline_name)
    assert author.identity(baseline_raw) == author.BASELINE_PIN
    assert pin(baseline_raw) == receipt['baseline']
    baseline = json.loads(baseline_raw)
    retained = {}
    for name, expected in baseline['files'].items():
        path = author.HERE + '/retained/' + name
        raw = (ROOT / path).read_bytes()
        assert raw == original(path)
        assert author.identity(raw) == expected
        retained[name] = raw
    input_names = [author.BINDING, author.HELPER, author.MAP, 'scripts/hia_native_route_registry.py',
                   'authoring/main_runtime_composition/compose.py']
    for name in input_names:
        assert (ROOT / name).read_bytes() == original(name), name
    actual_profile = {
        label: pin((ROOT / name).read_bytes())
        for label, name in [('binding', author.BINDING), ('helper', author.HELPER), ('map', author.MAP)]
    }
    assert actual_profile == receipt['profile']
    bound_raw = (ROOT / author.BINDING).read_bytes()
    bound = json.loads(bound_raw)
    assert len(bound['sources']) == 2612
    registry_name = 'scripts/hia_native_route_registry.py'
    registry = load('independent_final_route_registry', original(registry_name), ROOT / registry_name)
    prior_migration = json.loads(retained['native/migration.json'])
    actual_migration_raw = (ROOT / 'native/migration.json').read_bytes()
    expected_migration = registry.migration_registration(prior_migration, bound['source_registration'])
    assert author.encoded(expected_migration) == actual_migration_raw
    actual_migration = json.loads(actual_migration_raw)

    def obligations(value):
        value = json.loads(json.dumps(value))
        value.pop('current_source_registration', None)
        for row in value['legacy_tool_handlers']:
            row.pop('source_registered', None)
            row.pop('source_registration', None)
        return value

    assert obligations(actual_migration) == obligations(prior_migration)
    assert len(actual_migration['legacy_tool_handlers']) == 125
    assert all(row['status'] == 'not_ported' and row['native_owner'] is None
               for row in actual_migration['legacy_tool_handlers'])
    for key in ('production_activated', 'old_stack_removal_qualified', 'whole_runtime_replaced'):
        assert actual_migration[key] is False
    old_readme = retained['native/README.md'].decode()
    begin, end = old_readme.index(registry.BEGIN), old_readme.index(registry.END) + len(registry.END)
    section = registry.readme_registration(bound['source_registration'], bound['current_layout'], len(bound['sources']))
    assert (old_readme[:begin] + section + old_readme[end:]).encode() == (ROOT / 'native/README.md').read_bytes()
    current_prepare = (ROOT / author.PREPARE).read_bytes()
    inverse = current_prepare.decode()
    for edit in reversed(receipt['prepare_changes']):
        assert edit['count'] == 1 and inverse.count(edit['after']) == 1
        inverse = inverse.replace(edit['after'], edit['before'], 1)
    assert inverse.encode() == retained[author.PREPARE]
    forward = retained[author.PREPARE].decode()
    for edit in receipt['prepare_changes']:
        assert forward.count(edit['before']) == 1
        forward = forward.replace(edit['before'], edit['after'], 1)
    assert forward.encode() == current_prepare
    previous = load('independent_original_prepare', retained[author.PREPARE], ROOT / author.PREPARE)
    current = load('independent_current_prepare', current_prepare, ROOT / author.PREPARE)
    assert set(current.NATIVE_PUBLIC_PROFILES) == set(previous.NATIVE_PUBLIC_PROFILES) | {author.PROFILE}
    assert current.NATIVE_PUBLIC_PROFILES[author.PROFILE] == actual_profile
    assert {key: current.NATIVE_PUBLIC_PROFILES[key] for key in previous.NATIVE_PUBLIC_PROFILES} == previous.NATIVE_PUBLIC_PROFILES
    assert current.MIGRATION_PRIOR_PINS == previous.MIGRATION_PRIOR_PINS
    assert current.MIGRATION_CURRENT_PUBLIC_PINS == {
        'native/migration_target.json': pin((ROOT / 'native/migration_target.json').read_bytes()),
        'native/migration.json': pin(actual_migration_raw),
    }
    assert current.CURRENT_PUBLIC_SOURCE_REGISTRATION == actual_migration['current_source_registration']
    producer = author_raw.decode()
    start = producer.index('    prior_migration = json.loads(retained["native/migration.json"])\n')
    end = producer.index('    assert owner.verify_current(root)', start)
    fragment = '\n'.join(line[4:] for line in producer[start:end].splitlines()) + '\n'
    assert pin(fragment.encode()) == receipt['original_stage_fragment']
    generated = {name: pin((ROOT / name).read_bytes()) for name in
                 ('native/migration.json', 'native/README.md', author.PREPARE)}
    assert generated == receipt['generated']
    owner = load('independent_final_source_owner', original(author.HELPER), ROOT / author.HELPER)
    owner_result = owner.verify_current(ROOT)
    assert owner_result == receipt['complete_current_source_owner_result']
    assert owner_result['current_binding'] == author.identity(bound_raw)
    assert registry.verify_registry_documents(ROOT) == bound['source_registration']
    for key in ('whole_author_admission_reexecuted', 'current_product_qualified',
                'historical_pass_relabelled', 'production_activated', 'old_stack_removal_qualified'):
        assert receipt[key] is False
    report = {
        'schema': 'hia.audit.final-runtime-metadata-independent-review.v1',
        'source': str(ROOT), 'parent_commit': PARENT, 'reviewed_receipt': pin(receipt_raw),
        'producer_and_all_retained_baseline_files_equal_real_parent_git': True,
        'current_binding_helper_map_registry_and_composition_equal_parent_git': True,
        'bound_source_count': len(bound['sources']), 'profile': actual_profile,
        'migration_125_production_obligations_unchanged': True,
        'readme_only_original_registration_section_derived': True,
        'prepare_complete_inverse_and_forward_equal': True,
        'old_prepare_profiles_and_migration_prior_pins_unchanged': True,
        'actual_owner_verify_current_replayed': owner_result,
        'registry_documents_replayed': True,
        'generated': generated,
        'whole_author_admission_reexecuted': False, 'current_product_qualified': False,
        'historical_pass_relabelled': False, 'production_activated': False,
        'old_stack_removal_qualified': False,
    }
    output = HERE / 'runtime-final-metadata-review.json'
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'report': str(output), 'bound_source_count': len(bound['sources']),
                      'retained_files': len(retained), 'generated': generated}))


if __name__ == '__main__':
    main()
