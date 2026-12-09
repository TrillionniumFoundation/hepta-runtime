#!/usr/bin/env python3
"""Restore omitted original name-domain inputs without transferring qualification."""
from pathlib import Path
import hashlib
import json
import subprocess
import types

REPO = Path('/tmp/hia-runtime-metadata-integrated-20261209-rtp')
ROOT = REPO / 'hia'
EVIDENCE = Path(__file__).resolve().parent
MANIFEST = json.loads((EVIDENCE / 'MISSING125_GIT_INPUTS.json').read_bytes())
FILES = MANIFEST['files']
assert subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=REPO, text=True).strip() == MANIFEST['parent_commit']

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def load(raw, path, name):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    return module

ids = sorted({row['git_blob'] for row in FILES.values()})
batch = subprocess.check_output(['git', 'cat-file', '--batch'], cwd=REPO,
                                input=('\n'.join(ids) + '\n').encode())
objects, offset = {}, 0
for oid in ids:
    end = batch.index(b'\n', offset)
    actual, kind, size = batch[offset:end].split()
    assert actual.decode() == oid and kind == b'blob'
    size = int(size)
    raw = batch[end + 1:end + 1 + size]
    assert len(raw) == size and batch[end + 1 + size:end + 2 + size] == b'\n'
    assert pin(raw)['git_blob'] == oid
    objects[oid] = raw
    offset = end + size + 2
assert offset == len(batch)
raws = {name: objects[row['git_blob']] for name, row in FILES.items()}
profile_path = ROOT / 'tests/hia_native/historical_public58/INODE_PROJECTION.json'
profile_raw = profile_path.read_bytes()
profile = json.loads(profile_raw)
prefix = 'tests/hia_native/historical_public58/'
reader_name = prefix + 'inode_source_projection.py'
controls_name = prefix + 'inode_projection_controls.py'
reader = load(raws[reader_name], ROOT / reader_name, 'exact_selected_inode_reader')
assert pin(profile_raw) == reader.PROFILE_PIN
assert hashlib.sha256(raws[controls_name]).hexdigest() == reader.CONTROLS_SHA256
prepare_path = ROOT / '.github/scripts/hia_native_prepare.py'
prepare = load(prepare_path.read_bytes(), prepare_path, 'current_exact_prepare')
groups = {}
for name, row in FILES.items():
    path = Path(name)
    assert not path.is_absolute() and '..' not in path.parts and path.as_posix() == name
    assert not (ROOT / name).exists(), name
    assert row['mode'] == '100644', name
    if row['same_in_profile_base_and_donor']:
        assert name in profile['current_native_sources']
        assert row['source_commit'] == profile['base_commit'] and row['source_tree'] == profile['base_tree']
        groups[name] = 'original_profile_base_native'
    elif name in prepare.NATIVE_SSH_PROFILES['e1acd91']:
        assert pin(raws[name]) == prepare.NATIVE_SSH_PROFILES['e1acd91'][name], name
        groups[name] = 'unchanged_fixed_ssh_profile'
    elif name.startswith(prefix + 'inode_projection_source/'):
        relative = name[len(prefix + 'inode_projection_source/'):]
        expected = profile['fixture_files'][relative]
        assert {**pin(raws[name]), 'mode': 0o644} == expected, name
        groups[name] = 'unchanged_fixed_retained_fixture'
    elif name in profile['entry_originals']:
        original = raws[prefix + 'inode_projection_source/' + name]
        assert {**pin(original), 'mode': 0o644} == profile['entry_originals'][name]
        expected = reader.wrapper_bytes(name, original, hashlib.sha256(raws[reader_name]).hexdigest())
        assert raws[name] == expected, name
        groups[name] = 'complete_original_wrapper_derivation'
    else:
        assert name in (reader_name, controls_name), name
        groups[name] = 'explicit_new_exact_donor_authority'
counts = {group: list(groups.values()).count(group) for group in set(groups.values())}
assert counts == {'original_profile_base_native': 106, 'unchanged_fixed_ssh_profile': 5,
                  'unchanged_fixed_retained_fixture': 9, 'complete_original_wrapper_derivation': 3,
                  'explicit_new_exact_donor_authority': 2}
for name, raw in raws.items():
    path = ROOT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(0o644)
    assert path.read_bytes() == raw
report = {'schema': 'hepta.runtime.omitted-native-control-inputs.v1',
    'parent_commit': MANIFEST['parent_commit'], 'profile': pin(profile_raw),
    'profile_base_commit': profile['base_commit'], 'profile_base_tree': profile['base_tree'],
    'donor_commit': MANIFEST['donor_commit'], 'groups': counts,
    'files': {name: {**FILES[name], **pin(raws[name]), 'group': groups[name]} for name in sorted(FILES)},
    'all_original_fixed_pins_unchanged': True, 'all_three_complete_wrapper_derivations_equal': True,
    'original_native_name_domain_unchanged': True,
    'new_donor_authority': [reader_name, controls_name],
    'claims_origin_2004126_complete_byte_identity': False,
    'current_product_qualified': False, 'historical_pass_relabelled': False,
    'production_activated': False, 'old_stack_removal_qualified': False}
(EVIDENCE / 'NATIVE_CONTROL_INPUT_RESTORATION.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
print(json.dumps({'restored': len(FILES), 'groups': counts,
                  'report': str(EVIDENCE / 'NATIVE_CONTROL_INPUT_RESTORATION.json')}, sort_keys=True))
