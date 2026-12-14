#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive one explicit rebuilt compiler campaign from the complete 53ce7d73 source.

This author records source admission only. It neither executes nor qualifies
the original 53+9 native cases. The unchanged old campaigns retain their
original cold and process-owner identities. The current public source-profile
key advances, while an explicit retained key keeps the preceding whole tuple.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import types

BASE = '53ce7d73e4e849aea6eeb96d7d0591f6213d626f'
BASE_TREE = '70dee76a39d52469c3248f64c9eddeaefdc8a4d0'
HERE = 'authoring/ssh_master_async'
SELF = HERE + '/author_rebuilt_20261209_campaign.py'
PROVIDER = HERE + '/current_compiler_provider.py'
CONTROL = 'tests/test_hia_source_capture.py'
RELATION = HERE + '/REBUILT_20261209_SOURCE_RELATION.json'
PROFILE = 'native/current_hia_compiler_7dffa867_rebuilt_20261209.json'
ENTRY = HERE + '/qualify_postfork_7dffa867_rebuilt_20261209.py'
READER = HERE + '/read_postfork_7dffa867_rebuilt_20261209.py'
TESTS = HERE + '/test_7dffa867_rebuilt_20261209_compiler_provider.py'
ADDITIONS = (PROFILE, ENTRY, READER, TESTS, SELF, RELATION)
MAP = '.github/scripts/hia_runtime_public_source_relation.json'
OWNER = 'scripts/hia_native_public_source.py'
BINDING = 'native/runtime_mcp_sources.json'
PREPARE = '.github/scripts/hia_native_prepare.py'
README = 'native/README.md'
CURRENT_KEY = 'public-host-processes-current-v1'
RETAINED_KEY = 'public-host-processes-current-53ce7d73-retained-v1'
PRIOR_BINDING = {'bytes': 547807, 'sha256': 'a663cdd74387c53b27137bcf608f7bd942986ce62e6cd8b9d1304a036ee9c1cc'}
PRIOR_MAP = {'bytes': 419256, 'sha256': '1a9d8a18e311b2c9c9d90886816d8e12a0194f80bcf19b876dcef29921e81870'}
PRIOR_OWNER = {'bytes': 21508, 'sha256': '1563337c10c03615c686f885931587e5c20795f620bd5aa4bb12e98bf2096afb'}
PRIOR_PREPARE = {'bytes': 104810, 'sha256': 'ba069856d660f27eb6b0aa7dfd3d560809c0d752bf6fcb4cab8cb5749a28b21d'}
PRIOR_PROVIDER = {'bytes': 37915, 'sha256': 'ef5780fea47884a1d2728cd71b414daeec87fa037259959b0e82f8ba89236cd1'}
PRIOR_CONTROL = {'bytes': 44109, 'sha256': '981fd5202c386093f383095b52e5f7b45d6488625f75d1a87f11c1295892847e'}
PROFILE_AUTHOR_PIN = {'bytes': 34381, 'sha256': 'fdb04d7ff7c1db3a1bba965dba8d4d6facbc4ad34aa6da84f011b95a3137f642'}
TEST_PIN = {'bytes': 18321, 'sha256': '5e5c67a43af12bc55f27148b0eccad3a8541073476164388b9148a8fd2374f20'}
RETAINED = (
    'native/current_hia_compiler_fc5e8e05.json',
    'native/current_hia_compiler_7dffa867.json',
    HERE + '/qualify_postfork_fc5e.py', HERE + '/read_postfork_fc5e.py',
    HERE + '/test_current_compiler_provider.py',
    HERE + '/qualify_postfork_7dffa867.py', HERE + '/read_postfork_7dffa867.py',
    HERE + '/test_7dffa867_compiler_provider.py',
    'authoring/source_capture_20261209/RELATION.json',
    'authoring/source_capture_20261209/PROVIDER_RELATION.json',
    'authoring/main_runtime_composition/read_relation.py',
    'authoring/main_runtime_composition/compose.py',
    'authoring/main_runtime_composition/rust_inputs.json',
    'authoring/main_runtime_composition/ADMISSION_PROGRAMS.json',
    'authoring/public_observation_composition/author_configuration.py',
    'native/public_observation_config_validation_composition.json',
    '.github/scripts/test_hia_native_prepare.py',
    '.github/scripts/test_hia_native_prepare_transport.py',
    'authoring/current_compiler_master/author_admission.py',
    'tests/test_hia_current_authority_images.py',
    'tests/test_hia_current_compiler_profiles.py',
    'tests/test_hia_current_observation_migration.py',
    'tests/test_hia_current_public_build_entry.py',
    'tests/test_hia_current_service_helper.py',
    'tests/test_hia_current_service_helper_graph.py',
    'tests/test_hia_current_service_helper_images.py',
    'authoring/main_runtime_composition/test_source.py',
)

PROVIDER_CONSTANTS = """PROFILE_7D_REBUILT = 'native/current_hia_compiler_7dffa867_rebuilt_20261209.json'
PROFILE_7D_REBUILT_PIN = PROFILE_7D_PIN
REFERENCE_7D_REBUILT_COLD = {'bytes': 263545, 'sha256': '0728aad20de0855a6814f0fddd3a7c60ec869057980fea1c76f4b6cb25c399cf'}
REFERENCE_7D_REBUILT_OWNER = {'bytes': 464, 'sha256': 'f38d32d910d68a232043694b06558eb0fe047e50d329da489b4ab5bb2b9ad6e6'}
REBUILT_RELATION = HERE + '/REBUILT_20261209_SOURCE_RELATION.json'
REBUILT_PRIOR_COMMIT = '53ce7d73e4e849aea6eeb96d7d0591f6213d626f'
REBUILT_PRIOR_BINDING = {'bytes': 547807, 'sha256': 'a663cdd74387c53b27137bcf608f7bd942986ce62e6cd8b9d1304a036ee9c1cc'}
REBUILT_PRIOR_MAP = {'bytes': 419256, 'sha256': '1a9d8a18e311b2c9c9d90886816d8e12a0194f80bcf19b876dcef29921e81870'}
REBUILT_PRIOR_OWNER = {'bytes': 21508, 'sha256': '1563337c10c03615c686f885931587e5c20795f620bd5aa4bb12e98bf2096afb'}
REBUILT_PRIOR_SOURCES = {
    SELF: {'bytes': 37915, 'sha256': 'ef5780fea47884a1d2728cd71b414daeec87fa037259959b0e82f8ba89236cd1'},
    'tests/test_hia_source_capture.py': {'bytes': 44109, 'sha256': '981fd5202c386093f383095b52e5f7b45d6488625f75d1a87f11c1295892847e'},
}
"""

PROVIDER_ADDITIONS = """REBUILT_ADDITIONS = (PROFILE_7D_REBUILT,
    HERE + '/qualify_postfork_7dffa867_rebuilt_20261209.py',
    HERE + '/read_postfork_7dffa867_rebuilt_20261209.py',
    HERE + '/test_7dffa867_rebuilt_20261209_compiler_provider.py',
    HERE + '/author_rebuilt_20261209_campaign.py', REBUILT_RELATION)
SELECTION_ADDITIONS += REBUILT_ADDITIONS
"""

PROVIDER_SELECTION = """    if profile == PROFILE_7D_REBUILT:
        return {'profile': PROFILE_7D_REBUILT, 'profile_pin': PROFILE_7D_REBUILT_PIN,
                'commit': COMMIT_7D, 'tree': TREE_7D, 'image': IMAGE,
                'cold': REFERENCE_7D_REBUILT_COLD, 'owner': REFERENCE_7D_REBUILT_OWNER,
                'relation_schema': 'hepta.runtime.7dffa867_rebuilt_20261209-qualifier-source-relation.v1'}
"""

PROVIDER_HELPERS = '''
def rebuilt_relation():
    root = _EXECUTED_PATH.parents[2]
    value = json.loads(read(root / REBUILT_RELATION), object_pairs_hook=unique)
    require(value.get('schema') == 'hepta.runtime.rebuilt-20261209-source-relation.v1'
            and value.get('predecessor_commit') == REBUILT_PRIOR_COMMIT
            and value.get('predecessor_tree') == '70dee76a39d52469c3248f64c9eddeaefdc8a4d0'
            and value.get('predecessor_binding') == REBUILT_PRIOR_BINDING
            and value.get('predecessor_map') == REBUILT_PRIOR_MAP
            and value.get('predecessor_owner') == REBUILT_PRIOR_OWNER
            and value.get('additions') == list(REBUILT_ADDITIONS)
            and value.get('selection') == compiler_selection(PROFILE_7D_REBUILT)
            and value.get('actual_cold_profile_author') == {
                'bytes': 34381, 'sha256': 'fdb04d7ff7c1db3a1bba965dba8d4d6facbc4ad34aa6da84f011b95a3137f642'}
            and set(value.get('files', {})) == set(REBUILT_PRIOR_SOURCES)
            and all(value.get(key) is False for key in (
                'native_postfork_qualified', 'historical_qualification_transferred',
                'original_limits_changed', 'original_native_cases_changed',
                'current_product_qualified', 'production_activated')),
            'complete rebuilt campaign source relation differs')
    for name, prior in REBUILT_PRIOR_SOURCES.items():
        require(value['files'][name]['prior'] == prior,
                'rebuilt campaign changed a complete preceding source identity')
    return value


def rebuilt_source_predecessor(name, raw):
    require(name in REBUILT_PRIOR_SOURCES, 'unknown rebuilt campaign source predecessor')
    return exact_inverse(raw, rebuilt_relation()['files'][name])


def rebuilt_binding_predecessor(raw):
    """Reconstruct all 2,617 preceding inputs and metadata before the old inverses."""
    root = _EXECUTED_PATH.parents[2]
    relation = rebuilt_relation()
    value = json.loads(raw, object_pairs_hook=unique)
    require(value.get('schema') == 'hepta.runtime.public-source-closure.v2'
            and type(value.get('sources')) is dict
            and len(value['sources']) == 2617 + len(REBUILT_ADDITIONS),
            'complete rebuilt campaign source inventory differs')
    names = set(REBUILT_ADDITIONS) | set(REBUILT_PRIOR_SOURCES) | {CAPTURE_MAP, CAPTURE_OWNER}
    current = {name: read(root / name) for name in sorted(names)}
    for name, body in current.items():
        require(value['sources'].get(name) == pin(body),
                'rebuilt campaign current source is not physically bound: ' + name)
    mapping = json.loads(current[CAPTURE_MAP], object_pairs_hook=unique)
    def record(body):
        return {**pin(body), 'mode': 0o644,
                'git_blob': sha1(b'blob ' + str(len(body)).encode() + b'\\0' + body).hexdigest()}
    for name in (*REBUILT_ADDITIONS, *REBUILT_PRIOR_SOURCES):
        require(mapping['additions'].get(name) == record(current[name]),
                'rebuilt campaign complete current public map member differs')
    previous_sources = {name: exact_inverse(current[name], relation['files'][name])
                        for name in REBUILT_PRIOR_SOURCES}
    for name in REBUILT_ADDITIONS:
        del mapping['additions'][name]
        del value['sources'][name]
    for name, body in previous_sources.items():
        mapping['additions'][name] = record(body)
        value['sources'][name] = pin(body)
    previous_map = encode(mapping)
    require(pin(previous_map) == REBUILT_PRIOR_MAP,
            'complete preceding 53ce7d73 public source map differs')
    owner = current[CAPTURE_OWNER].decode()
    selected = 'MAP_PIN = ' + repr(pin(current[CAPTURE_MAP])) + '\\n'
    previous = 'MAP_PIN = ' + repr(REBUILT_PRIOR_MAP) + '\\n'
    require(owner.count(selected) == 1, 'rebuilt public owner map selection differs')
    previous_owner = owner.replace(selected, previous, 1).encode()
    require(pin(previous_owner) == REBUILT_PRIOR_OWNER,
            'complete preceding 53ce7d73 public owner differs')
    value['sources'][CAPTURE_MAP] = REBUILT_PRIOR_MAP
    value['sources'][CAPTURE_OWNER] = REBUILT_PRIOR_OWNER
    require(value['public_hia_service_extension']['source_relation'] == pin(current[CAPTURE_MAP]),
            'rebuilt campaign public map metadata differs')
    value['public_hia_service_extension']['source_relation'] = REBUILT_PRIOR_MAP
    restored = encode(value)
    require(pin(restored) == REBUILT_PRIOR_BINDING,
            'complete preceding 53ce7d73 binding or metadata differs')
    return restored


'''


def require(ok, why):
    if not ok:
        raise ValueError(why)


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def pin(raw):
    return {**identity(raw), 'git_blob': hashlib.sha1(
        b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def module(path):
    value = types.ModuleType('rebuilt_campaign_' + path.stem)
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), value.__dict__)
    return value


def original(root, name):
    return subprocess.check_output(
        ['git', '--no-replace-objects', '-C', str(root), 'show', BASE + ':hia/' + name],
        timeout=30)


def change(text, before, after, changes):
    require(before != after and text.count(before) == 1, 'unique source author anchor differs')
    result = text.replace(before, after, 1)
    require(result.count(after) == 1, 'unique source author inverse anchor differs')
    changes.append({'before': before, 'after': after, 'count': 1})
    return result


def relation(before, after, changes):
    text = after.decode()
    for row in reversed(changes):
        require(text.count(row['after']) == row['count'] == 1, 'whole source inverse is ambiguous')
        text = text.replace(row['after'], row['before'], 1)
    require(text.encode() == before, 'whole source inverse changed preceding bytes')
    for row in changes:
        require(text.count(row['before']) == 1, 'whole source forward anchor is ambiguous')
        text = text.replace(row['before'], row['after'], 1)
    require(text.encode() == after, 'whole source forward replay differs')
    return {'prior': identity(before), 'current': identity(after), 'changes': changes}


def derive_provider(raw):
    require(identity(raw) == PRIOR_PROVIDER, 'complete 53ce7d73 provider differs')
    text, changes = raw.decode(), []
    text = change(text, 'ORIGINAL_LIMIT_SECONDS = 300\n',
                  PROVIDER_CONSTANTS + 'ORIGINAL_LIMIT_SECONDS = 300\n', changes)
    selection = """SELECTION_ADDITIONS = (PROFILE_7D, HERE + '/qualify_postfork_7dffa867.py',
                       HERE + '/read_postfork_7dffa867.py',
                       HERE + '/test_7dffa867_compiler_provider.py')
"""
    text = change(text, selection, selection + PROVIDER_ADDITIONS, changes)
    text = change(text, 'profile in (PROFILE, PROFILE_7D),',
                  'profile in (PROFILE, PROFILE_7D, PROFILE_7D_REBUILT),', changes)
    anchor = "    return {'profile': PROFILE_7D, 'profile_pin': PROFILE_7D_PIN, 'commit': COMMIT_7D,\n"
    text = change(text, anchor, PROVIDER_SELECTION + anchor, changes)
    anchor = 'def reader_predecessor(name, raw):\n'
    text = change(text, anchor, PROVIDER_HELPERS + anchor, changes)
    anchor = 'def provider_predecessor(name, raw):\n'
    text = change(text, anchor, anchor +
                  '    if name == SELF:\n'
                  '        raw = rebuilt_source_predecessor(name, raw)\n', changes)
    anchor = ("    root = _EXECUTED_PATH.parents[2]\n"
              "    correction = source_capture_relation()\n"
              "    value = json.loads(raw, object_pairs_hook=unique)\n")
    text = change(text, anchor, '    rebuilt_binding_predecessor(raw)\n' + anchor, changes)
    anchor = "            'complete_capture_predecessor': CAPTURE_PRIOR_BINDING,\n"
    text = change(text, anchor, anchor +
                  "            'complete_rebuilt_campaign_predecessor': REBUILT_PRIOR_BINDING,\n"
                  "            'rebuilt_campaign_relation': pin(read(self.root / REBUILT_RELATION)),\n", changes)
    result = text.encode()
    ast.parse(result)
    return result, relation(raw, result, changes)


def derive_capture_controls(raw):
    require(identity(raw) == PRIOR_CONTROL, 'complete 53ce7d73 capture controls differ')
    text, changes = raw.decode(), []
    anchor = '        self.assertEqual(set(provider.SELECTION_ADDITIONS), selection_names)\n'
    extra = '        selection_names.update({\n' + ''.join(
        '            ' + repr(name) + ',\n' for name in ADDITIONS) + '        })\n'
    text = change(text, anchor, extra + anchor, changes)
    result = text.encode()
    def assertions(body):
        return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(body))
                if isinstance(node, (ast.Assert, ast.Raise))
                or isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr.startswith('assert')]
    require(assertions(result) == assertions(raw), 'an original source assertion changed')
    return result, relation(raw, result, changes)


def derive_entry(raw):
    text = raw.decode()
    # Every occurrence is a campaign label; all non-label bytes remain exact.
    records = []
    for before, after in [('7dffa867', '7dffa867_rebuilt_20261209'),
                          ('7DFFA867', '7DFFA867_REBUILT_20261209')]:
        count = text.count(before)
        require(count > 0 and after not in text, 'campaign label derivation differs')
        text = text.replace(before, after)
        records.append({'before': before, 'after': after, 'count': count})
    return text.encode(), records


def derive_reader(raw):
    result, changes = derive_entry(raw)
    text = result.decode()
    before, after = 'api.PROFILE_7D', 'api.PROFILE_7D_REBUILT'
    require(text.count(before) == 1 and after not in text, 'new reader canonical selection differs')
    text = text.replace(before, after, 1)
    changes.append({'before': before, 'after': after, 'count': 1})
    return text.encode(), changes


def profile_entries(raw):
    assignments = {}
    for node in ast.parse(raw).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    require(target.id not in assignments, 'duplicate preparation constant')
                    assignments[target.id] = node.value
    require('NATIVE_PUBLIC_PROFILES' in assignments, 'complete preparation profile table is missing')
    def literal(node, seen=()):
        if isinstance(node, ast.Name):
            require(node.id in assignments and node.id not in seen,
                    'preparation profile constant is unknown or recursive')
            return literal(assignments[node.id], (*seen, node.id))
        if isinstance(node, ast.Dict):
            keys = [literal(key, seen) for key in node.keys]
            require(len(keys) == len(set(keys)), 'preparation profile contains duplicate keys')
            return dict(zip(keys, [literal(value, seen) for value in node.values], strict=True))
        if isinstance(node, (ast.Tuple, ast.List)):
            items = [literal(value, seen) for value in node.elts]
            return tuple(items) if isinstance(node, ast.Tuple) else items
        require(isinstance(node, ast.Constant), 'preparation profile contains executable expressions')
        return node.value
    return literal(assignments['NATIVE_PUBLIC_PROFILES'])


def profile_block(name, value):
    return '    "' + name + '": ' + json.dumps(value, indent=4).replace('\n', '\n    ') + ',\n'


def derive_prepare(raw, profile):
    require(identity(raw) == PRIOR_PREPARE, 'complete preceding preparation source differs')
    entries = profile_entries(raw)
    require(CURRENT_KEY in entries and RETAINED_KEY not in entries, 'preceding public profile selection differs')
    old_block = profile_block(CURRENT_KEY, entries[CURRENT_KEY])
    new_block = profile_block(CURRENT_KEY, profile) + profile_block(RETAINED_KEY, entries[CURRENT_KEY])
    changes = []
    current = change(raw.decode(), old_block, new_block, changes).encode()
    actual = profile_entries(current)
    require(actual[RETAINED_KEY] == entries[CURRENT_KEY] and actual[CURRENT_KEY] == profile,
            'retained and current preparation tuples are not independently exact')
    require({key: value for key, value in actual.items() if key not in (CURRENT_KEY, RETAINED_KEY)}
            == {key: value for key, value in entries.items() if key != CURRENT_KEY},
            'another preceding public preparation tuple changed')
    return current, relation(raw, current, changes)


def generate(root, *, check=False, evidence=None):
    root = Path(root).resolve(strict=True)
    require(Path(__file__).resolve() == root / SELF, 'author must execute from the actual selected source')
    require(subprocess.check_output(
        ['git', '--no-replace-objects', '-C', str(root), 'rev-parse', BASE + '^{tree}'],
        timeout=30).decode().strip() == BASE_TREE, 'complete source predecessor tree differs')
    require(TEST_PIN is not None and identity((root / TESTS).read_bytes()) == TEST_PIN,
            'complete independently fixed rebuilt campaign controls differ')
    before = {name: original(root, name) for name in (
        PROVIDER, CONTROL, MAP, OWNER, BINDING, PREPARE, README, *RETAINED)}
    for name, expected in ((BINDING, PRIOR_BINDING), (MAP, PRIOR_MAP), (OWNER, PRIOR_OWNER)):
        require(identity(before[name]) == expected, 'complete source predecessor differs: ' + name)
    for name in RETAINED:
        require((root / name).read_bytes() == before[name], 'retained complete source changed: ' + name)
    sources = {}
    sources[PROVIDER], provider_proof = derive_provider(before[PROVIDER])
    sources[CONTROL], capture_proof = derive_capture_controls(before[CONTROL])
    sources[PROFILE] = before['native/current_hia_compiler_7dffa867.json']
    sources[ENTRY], entry_changes = derive_entry(before[HERE + '/qualify_postfork_7dffa867.py'])
    sources[READER], reader_changes = derive_reader(before[HERE + '/read_postfork_7dffa867.py'])
    sources[TESTS], sources[SELF] = (root / TESTS).read_bytes(), (root / SELF).read_bytes()
    api = types.ModuleType('reviewed_rebuilt_source_author')
    api.__file__ = str(root / PROVIDER)
    exec(compile(sources[PROVIDER], str(root / PROVIDER), 'exec', dont_inherit=True), api.__dict__)
    if evidence is not None:
        evidence_raw = Path(evidence).read_bytes()
        require(identity(evidence_raw) == PROFILE_AUTHOR_PIN, 'complete actual cold profile-author evidence differs')
        observed = json.loads(evidence_raw)
        selected = api.compiler_selection(api.PROFILE_7D_REBUILT)
        require(observed['status'] == 'COMPLETE_ORIGINAL_COLD_PROFILE_ADMITTED'
                and observed['schema'] == 'hepta.runtime.current-service-compiler-profile-author.v1'
                and observed['complete_original_cold_admission_executed'] is True
                and observed['source_bytes_executed_directly'] is True
                and observed['cold_receipt'] == selected['cold']
                and observed['compiler'] == selected['image']
                and observed['profile'] == identity(sources[PROFILE])
                and observed['source_identity']['commit'] == selected['commit']
                and observed['source_identity']['tree'] == selected['tree']
                and observed['source_identity']['tracked_status'] == ''
                and observed['native_cold'] == {
                    'cleanup_wall_limit_seconds': 3, 'node_count': 479890, 'phase_count': 60,
                    'qualification_wall_limit_seconds': 180, 'source_count': 1911}
                and len(observed['complete_physical_phase_readback']) == 60
                and observed['production_activated'] is False
                and observed['whole_public_runtime_qualified'] is False,
                'actual independently admitted cold campaign or profile differs')
    else:
        require(check, 'source publication requires the complete actual cold profile-author evidence')
    scope = {
        'schema': 'hepta.runtime.rebuilt-20261209-source-relation.v1',
        'predecessor_commit': BASE, 'predecessor_tree': BASE_TREE,
        'predecessor_binding': PRIOR_BINDING, 'predecessor_map': PRIOR_MAP,
        'predecessor_owner': PRIOR_OWNER, 'additions': list(ADDITIONS),
        'selection': api.compiler_selection(api.PROFILE_7D_REBUILT),
        'actual_cold_profile_author': PROFILE_AUTHOR_PIN,
        'files': {PROVIDER: provider_proof, CONTROL: capture_proof},
        'retained_sources': {name: pin(before[name]) for name in RETAINED},
        'entry_derivation': {'prior': identity(before[HERE + '/qualify_postfork_7dffa867.py']),
                             'current': identity(sources[ENTRY]), 'changes': entry_changes},
        'reader_derivation': {'prior': identity(before[HERE + '/read_postfork_7dffa867.py']),
                              'current': identity(sources[READER]), 'changes': reader_changes},
        'preparation': {'prior': PRIOR_PREPARE, 'current_key': CURRENT_KEY,
                        'retained_key': RETAINED_KEY,
                        'old_key_value_preserved_in_place': False,
                        'complete_old_tuple_retained': True},
        'native_postfork_qualified': False, 'historical_qualification_transferred': False,
        'original_limits_changed': False, 'original_native_cases_changed': False,
        'current_product_qualified': False, 'production_activated': False,
    }
    sources[RELATION] = encoded(scope)
    mapping = json.loads(before[MAP])
    for name in (PROVIDER, CONTROL):
        require(mapping['additions'][name] == {**pin(before[name]), 'mode': 0o644},
                'preceding changed source map record differs')
    for name in (*ADDITIONS, PROVIDER, CONTROL):
        if name in ADDITIONS:
            require(name not in mapping['additions'], 'campaign addition replaced a preceding source')
        mapping['additions'][name] = {**pin(sources[name]), 'mode': 0o644}
    sources[MAP] = encoded(mapping)
    old_line = 'MAP_PIN = ' + repr(PRIOR_MAP) + '\n'
    new_line = 'MAP_PIN = ' + repr(identity(sources[MAP])) + '\n'
    owner_changes = []
    sources[OWNER] = change(before[OWNER].decode(), old_line, new_line, owner_changes).encode()
    owner_proof = relation(before[OWNER], sources[OWNER], owner_changes)

    def publish(name, raw):
        path = root / name
        if check:
            require(path.read_bytes() == raw and stat.S_IMODE(path.stat().st_mode) == 0o644,
                    'complete deterministic campaign source replay differs: ' + name)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o644)

    for name, raw in sources.items():
        publish(name, raw)
    owner = module(root / OWNER)
    bound = owner.bind_sources(root)
    manifest = json.loads(bound)
    prior = json.loads(before[BINDING])
    require(len(prior['sources']) == 2617
            and set(manifest['sources']) - set(prior['sources']) == set(ADDITIONS)
            and set(prior['sources']) <= set(manifest['sources']),
            'complete preceding source names or exact campaign extension changed')
    publish(BINDING, bound)
    verified = owner.verify_current(root)
    current_profile = {'binding': pin(bound), 'helper': pin(sources[OWNER]), 'map': pin(sources[MAP])}
    prepare, prepare_proof = derive_prepare(before[PREPARE], current_profile)
    publish(PREPARE, prepare)
    registry = module(root / 'scripts/hia_native_route_registry.py')
    readme = before[README].decode()
    start, end = readme.index(registry.BEGIN), readme.index(registry.END) + len(registry.END)
    new_section = registry.readme_registration(
        manifest['source_registration'], manifest['current_layout'], len(manifest['sources']))
    documentation = (
        '\n\n## Explicit rebuilt 7dffa867 campaign, 2026-12-09\n\n'
        'The separately selected profile is native/current_hia_compiler_7dffa867_rebuilt_20261209.json.\n'
        'It selects the same complete 7dffa867 source and measured compiler image with newly produced\n'
        'cold and process-owner evidence. The preceding fc5e and 7d profiles, entries, readers and\n'
        'case programs remain byte-for-byte intact. These source records do not qualify the new\n'
        'original 53 plus postfork 9 native run, whose complete original 300-second budget remains.\n\n'
        'The generic public-host-processes-current-v1 preparation key selects the new whole source\n'
        'tuple. Its preceding 53ce7d73 tuple is retained exactly under\n'
        'public-host-processes-current-53ce7d73-retained-v1; the old key-value pair is not unchanged\n'
        'in place. The complete new preparation source has an exact inverse to 53ce7d73. No old\n'
        'qualification is transferred to either source-profile selection.\n')
    current_readme = (readme[:start] + new_section + readme[end:] + documentation).encode()
    readme_changes = []
    current_readme_text = change(readme, readme[start:end], new_section, readme_changes)
    current_readme_text = change(current_readme_text, current_readme_text,
                                current_readme_text + documentation, readme_changes)
    require(current_readme_text.encode() == current_readme, 'README source replay differs')
    readme_proof = relation(before[README], current_readme, readme_changes)
    publish(README, current_readme)
    require(registry.verify_registry_documents(root) == manifest['source_registration'],
            'current source registration documents differ')
    actual = module(root / PROVIDER)
    require(actual.pin(actual.rebuilt_binding_predecessor(bound)) == PRIOR_BINDING,
            'complete immediate source predecessor differs')
    capture = actual.capture_binding_predecessor(bound)
    provider = actual.binding_predecessor(bound)
    require(actual.pin(capture) == actual.CAPTURE_PRIOR_BINDING
            and actual.pin(provider) == actual.PRIOR_BINDING,
            'original complete source predecessors differ')
    require(len(json.loads(capture)['sources']) == 2609
            and len(json.loads(provider)['sources']) == 2594,
            'original source domain counts differ')
    for name in RETAINED:
        require((root / name).read_bytes() == before[name], 'retained complete source changed: ' + name)
    return {
        'schema': 'hepta.runtime.rebuilt-20261209-source-author.v1',
        'source_only': True, 'predecessor_commit': BASE, 'predecessor_tree': BASE_TREE,
        'actual_cold_profile_author': PROFILE_AUTHOR_PIN,
        'actual_cold_profile_author_read_this_invocation': evidence is not None,
        'new_source_count': len(manifest['sources']), 'predecessor_source_count': 2617,
        'exact_additions': list(ADDITIONS), 'profile': current_profile,
        'source_relation': identity(sources[RELATION]), 'owner_relation': owner_proof,
        'prepare_relation': prepare_proof, 'readme_relation': readme_proof,
        'retained_sources': scope['retained_sources'], 'owner_verify_current': verified,
        'capture_predecessor': actual.pin(capture), 'provider_predecessor': actual.pin(provider),
        'new_native_postfork_qualified': False, 'historical_qualification_transferred': False,
        'old_preparation_key_value_preserved_in_place': False,
        'complete_old_preparation_tuple_retained': True, 'original_300_seconds_changed': False,
        'all_original_capture_assertions_unchanged': True,
        'generated': {name: pin((root / name).read_bytes())
                      for name in (*sources, BINDING, PREPARE, README)},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--cold-evidence', type=Path)
    args = parser.parse_args()
    result = generate(args.source, check=args.check, evidence=args.cold_evidence)
    if args.report is not None:
        target = args.report.absolute()
        require(not target.is_relative_to(args.source.resolve(strict=True)),
                'source-only author report must stay outside the source tree')
        target.write_bytes(encoded(result))
    print(json.dumps({'source_only': True, 'source_count': result['new_source_count'],
                      'native_postfork_qualified': False, 'profile': result['profile']}, sort_keys=True))


if __name__ == '__main__':
    main()
