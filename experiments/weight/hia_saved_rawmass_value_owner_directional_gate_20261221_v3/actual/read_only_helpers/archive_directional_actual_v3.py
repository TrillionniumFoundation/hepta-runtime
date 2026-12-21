from pathlib import Path
import hashlib
import json
import zipfile

R = Path('/home/agent/wsp601614-hia-reconcile-20261221-v1')
D = R / 'functional_actual_v3'
Z = R / 'Hepta_Typed_Value_Owner_Directional_Functional_20261221_V3_Actual.private.zip'
assert not Z.exists()
files = {}
for p in D.rglob('*'):
    if p.is_file() and 'complete_original_snapshot' not in p.relative_to(D).parts:
        files['actual/' + p.relative_to(D).as_posix()] = p
for n in ['verify_actual_functional_v3_readonly.py', 'archive_directional_actual_v3.py']:
    files['read_only_helpers/' + n] = R / n
for n in ['Hepta_Typed_Value_Owner_Directional_Functional_20261221_V3_Preparation.private.zip', 'Hepta_Typed_Value_Owner_Test_Path_Build_20261221_V5_Actual.private.zip']:
    files['complete_prior_archives/' + n] = R / n
files['preparation/PREPARATION_LIBRARY_RETENTION.json'] = R / 'functional_preparation_v3/PREPARATION_LIBRARY_RETENTION.json'
files['publication/Hepta_Typed_Value_Owner_Directional_Preparation_Git_Readback_20261221.json'] = R / 'directional_functional_publication_v3/Hepta_Typed_Value_Owner_Directional_Preparation_Git_Readback_20261221.json'
rows = []
for name, p in sorted(files.items()):
    assert p.resolve() == p and p.is_file() and p.stat().st_nlink == 1
    b = p.read_bytes()
    rows.append({'path': name, 'bytes': len(b), 'sha256': hashlib.sha256(b).hexdigest()})
manifest = {'schema': 'hepta.real24-owner.directional-functional-actual-archive.v3', 'files': rows,
    'scope': 'Full original 98-member actual snapshot, external terminal/streams/admission, complete same-version transport including 4 failed reads, read-only independent verification, frozen preparation and V5 no-run build small archive.',
    'complete_large_test_ELF_included': False, 'large_ELF_preserved_original_remote': True,
    'new_native_calls': 5, 'old_V2_native_calls': 2, 'cumulative_native_calls': 7,
    'new_model_Actor_DP_reference_training': 0, 'MCP_transport_exercised': False, 'production_eligible': False}
with zipfile.ZipFile(Z, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    for name, p in sorted(files.items()):
        z.writestr(name, p.read_bytes())
    z.writestr('MANIFEST.json', json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2).encode() + b'\n')
with zipfile.ZipFile(Z) as z:
    assert len(z.namelist()) == len(set(z.namelist())) == len(rows) + 1 and z.testzip() is None
    for e in rows:
        b = z.read(e['path'])
        assert len(b) == e['bytes'] and hashlib.sha256(b).hexdigest() == e['sha256']
raw = Z.read_bytes()
pin = {'path': str(Z), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
    'members': len(rows) + 1, 'all_members_full_byte_verified': True,
    'actual_snapshot_members': 98, 'actual_snapshot_bytes': 6699726,
    'actual_snapshot_sha256': '574c10711e45ceb3ca310ae29b4b37b3383b9eb70bd579a6d0a144bf34d676ef',
    'complete_large_test_ELF_included': False}
with (D / 'ACTUAL_ARCHIVE_PIN.json').open('x') as f:
    json.dump(pin, f, sort_keys=True, indent=2); f.write('\n')
print(json.dumps(pin))
