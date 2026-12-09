#!/usr/bin/env python3
"""Restore the fixed original control-input closure without replacing parent bytes."""
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import tarfile
import types

ROOT = Path('<private-path-008>')
AREA = Path('<private-path-019>/audit-evidence/runtime/archive-controls-inputs')
PARENT = 'a7b23862c0ba25b399dc89c9a03e70f127215eba'
DONOR = '45b28f2bdd87757f03ad1c78db82964402064398'

def git(*args):
    return subprocess.check_output(['git', '-C', str(ROOT), *args])

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

assert git('rev-parse', 'HEAD').decode().strip() == PARENT
assert not git('status', '--porcelain'), 'restore only into this clean published parent'
candidate = json.loads((AREA / 'STATIC_DEPENDENCY_CANDIDATE.json').read_text())
assert candidate['parent_commit'] == PARENT and candidate['donor_commit'] == DONOR
additions = {name: row for name, row in candidate['files'].items() if not row['existing']}
assert len(additions) == 239
parent_files = {}
for item in git('ls-tree', '-rz', PARENT).rstrip(b'\0').split(b'\0'):
    head, name = item.split(b'\t', 1)
    mode, kind, blob = head.decode().split()
    assert kind == 'blob' and mode in ('100644', '100755')
    parent_files[name.decode()] = {'mode': mode, 'git_blob': blob}

def verify_parent():
    total = 0
    for name, expected in parent_files.items():
        path = ROOT / name
        observed = path.lstat()
        assert stat.S_ISREG(observed.st_mode) and observed.st_nlink == 1
        assert path.resolve(strict=True) == path
        mode = '100755' if observed.st_mode & 0o111 else '100644'
        raw = path.read_bytes()
        assert mode == expected['mode'] and pin(raw)['git_blob'] == expected['git_blob'], name
        total += len(raw)
    return {'files': len(parent_files), 'bytes': total, 'all_git_blobs_and_modes_equal_parent': True}

before = verify_parent()
restored = []
for name, expected in sorted(additions.items()):
    source = AREA / 'donor' / name
    raw = source.read_bytes()
    assert all(pin(raw)[key] == expected[key] for key in ('bytes', 'sha256', 'git_blob'))
    path = ROOT / 'hia' / name
    assert not path.exists() and not path.is_symlink()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(int(expected['mode'][-3:], 8))
    value = path.lstat()
    assert stat.S_ISREG(value.st_mode) and value.st_nlink == 1 and path.resolve(strict=True) == path
    assert pin(path.read_bytes()) == pin(raw)
    restored.append({'path': 'hia/' + name, 'donor_path': name, 'donor_commit': DONOR,
                     'mode': expected['mode'], **pin(raw),
                     'explicit_new_donor_source_authority': True,
                     'historical_qualification_transferred': False})

after = verify_parent()
assert after == before
untracked = set(git('ls-files', '--others', '--exclude-standard', '-z').decode().rstrip('\0').split('\0'))
assert untracked == {row['path'] for row in restored}
assert not git('diff', '--name-only') and not git('diff', '--cached', '--name-only')

owner_path = ROOT / 'hia/scripts/hia_native_public_source.py'
owner = types.ModuleType('unchanged_published_public_source_owner')
owner.__file__ = str(owner_path)
exec(compile(owner_path.read_bytes(), str(owner_path), 'exec', dont_inherit=True), owner.__dict__)
verified = owner.verify_current(ROOT / 'hia')
report = {
    'schema': 'hepta.runtime.inherited-archive-control-input-restoration.v1',
    'parent_commit': PARENT, 'parent_tree': git('rev-parse', PARENT + '^{tree}').decode().strip(),
    'donor_commit': DONOR, 'donor_tree': candidate['donor_tree'],
    'parent_preservation_before': before, 'parent_preservation_after': after,
    'new_files': restored, 'new_file_count': len(restored),
    'new_file_bytes': sum(row['bytes'] for row in restored),
    'complete_import_closure_is_conservative_including_function_bodies': True,
    'all_original_source_pins_and_original_tests_preserved': True,
    'public_source_domain_still_2612': True, 'public_owner_verify_current': verified,
    'source_binding_or_prepare_metadata_changed': False,
    'module_import_probes_completed': False, 'original_inherited_job_executed': False,
    'original_inherited_job_300_second_budget_passed': False,
    'current_product_qualified': False, 'historical_qualification_transferred': False,
}
(AREA / 'RESTORED_INPUTS.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
with tarfile.open(AREA / 'restored-source-inputs.tar.gz', 'w:gz') as archive:
    for row in restored:
        archive.add(ROOT / row['path'], arcname=row['path'], recursive=False)
print(json.dumps({'new_files': len(restored), 'new_bytes': report['new_file_bytes'],
                  'unchanged_parent': after, 'public_source_domain': 2612}, sort_keys=True), flush=True)
