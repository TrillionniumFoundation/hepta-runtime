"""Package saved proof records only; no solver, model, or native invocation."""
from pathlib import Path
import hashlib
import json
import time
import zipfile

ROOT = Path(__file__).resolve().parent
BASE = ROOT.parent
VERSIONS = [BASE / f'terminal_closed59_compositional_v{v}' for v in (1, 2, 3)]
ARCHIVE = ROOT / 'Hepta_Closed59_Compositional_Complete_v1_v2_v3_20261225_7b12.private.zip'

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def write_json(path, value):
    raw = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()
    with path.open('xb') as stream:
        stream.write(raw)
    return {'bytes': len(raw), 'sha256': digest(raw)}

def main():
    start_cpu = time.process_time()
    start_wall = time.monotonic()
    assert not ARCHIVE.exists()
    members = {}
    for folder in VERSIONS:
        for path in sorted(folder.rglob('*')):
            if not path.is_file() or path.suffix == '.zip' or '__pycache__' in path.parts:
                continue
            if folder == ROOT and path.name in {'PUBLICATION_MANIFEST.json', 'COMPLETE_ARCHIVE_RECEIPT.json', 'COMPLETE_LIBRARY_RECEIPT.json'}:
                continue
            members[folder.name + '/' + str(path.relative_to(folder))] = path.read_bytes()
    manifest = {'schema': 'hepta-complete-private-evidence-v1',
                'scope': 'All three versions saved source, inputs, original object/ELF, queries, failures, successful records and reviews; prior zip containers omitted without dropping their members.',
                'files': [{'file': key, 'bytes': len(raw), 'sha256': digest(raw)} for key, raw in sorted(members.items())]}
    members['MANIFEST.json'] = (json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()
    with zipfile.ZipFile(ARCHIVE, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, raw in sorted(members.items()):
            info = zipfile.ZipInfo(name, (2026, 12, 25, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100600 << 16
            archive.writestr(info, raw)
    with zipfile.ZipFile(ARCHIVE) as archive:
        assert set(archive.namelist()) == set(members)
        for name, raw in members.items():
            assert archive.read(name) == raw
    raw = ARCHIVE.read_bytes()
    receipt = {'schema': 'hepta-closed59-complete-archive-receipt-v1', 'archive': {'file': ARCHIVE.name, 'bytes': len(raw), 'sha256': digest(raw)},
               'payload_file_count': len(manifest['files']), 'payload_uncompressed_bytes': sum(x['bytes'] for x in manifest['files']),
               'all_archive_members_verified': True, 'solver_imports_checks_native_compiler_model_DP_worlds': [0] * 7,
               'packaging_CPU_seconds': time.process_time() - start_cpu, 'packaging_wall_seconds': time.monotonic() - start_wall}
    write_json(ROOT / 'COMPLETE_ARCHIVE_RECEIPT.json', receipt)
    files = []
    for folder in VERSIONS:
        for path in sorted(folder.rglob('*')):
            if not path.is_file() or path.suffix not in {'.py', '.md', '.json', '.txt', '.smt2', '.log'}:
                continue
            if '__pycache__' in path.parts or 'LIBRARY_RECEIPT' in path.name or path.name == 'PUBLICATION_MANIFEST.json':
                continue
            raw = path.read_bytes()
            raw.decode('utf-8')
            rel = str(path.relative_to(folder))
            files.append({'source': str(path), 'file': folder.name + '/' + rel,
                          'destination': 'experiments/weight/hia_ndu_owner_20261225_7b12/' + folder.name + '/' + rel,
                          'bytes': len(raw), 'sha256': digest(raw)})
    publication = {'schema': 'hepta-publication-allowlist-v1', 'repository': 'TrillionniumFoundation/hepta-runtime',
                   'scope': 'Three explicitly separated bounded attempts; v1/v2 failures, v3 composite proof and two witnesses. Original direct UNKNOWN and no live/production admission remain.',
                   'file_count': len(files), 'total_bytes': sum(x['bytes'] for x in files), 'files': files,
                   'private_complete_archive': receipt['archive'], 'binary_originals_publication': 'Pinned original published source/object/ELF metadata only; actual .o/.so retained in private archive.',
                   'raw_private_worlds_weights_actions_included': False}
    pin = write_json(ROOT / 'PUBLICATION_MANIFEST.json', publication)
    print(json.dumps({'archive': receipt, 'public_manifest': pin, 'public_files': len(files), 'public_bytes': publication['total_bytes']}, sort_keys=True))

if __name__ == '__main__':
    main()
