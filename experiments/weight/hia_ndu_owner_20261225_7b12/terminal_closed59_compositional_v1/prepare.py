"""Metadata-only closure preparation; never import Z3 or run a proof check."""
from pathlib import Path
import ast
import hashlib
import json
import os
import time
import zipfile

ROOT = Path(__file__).resolve().parent
ORIGINAL = ROOT.parents[1] / 'runtime/terminal_closed_native_v1'
PUBLIC = ORIGINAL / 'publication'
PREFIX = 'experiments/weight/hia_ndu_owner_20261225_7b12/terminal_closed_native_v1/'
CASES = ('positive', 'invalid_return', 'omitted_last_cell_clip')


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def put(name, value):
    raw = value if isinstance(value, bytes) else (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()
    path = ROOT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return pin(raw)


def main():
    start_cpu, start_wall = time.process_time(), time.monotonic()
    if (ROOT / 'RUN_INTENT.json').exists() or (ROOT / 'run').exists() or (ROOT / 'SOURCE_FREEZE.json').exists():
        raise ValueError('preparation is single-use and before execution')
    public_manifest_raw = (PUBLIC / 'PUBLIC_MANIFEST.json').read_bytes()
    public_manifest = json.loads(public_manifest_raw)
    for record in public_manifest['files']:
        if not record['path'].startswith(PREFIX):
            raise ValueError('original published path prefix differs')
        relative = record['path'][len(PREFIX):]
        path = PUBLIC / relative
        if PUBLIC not in path.resolve().parents or path.is_symlink():
            raise ValueError('original published file path is not canonical')
        raw = path.read_bytes()
        if pin(raw) != {'bytes': record['bytes'], 'sha256': record['sha256']}:
            raise ValueError('published original file differs')
        blob = b'blob ' + str(len(raw)).encode() + b'\0' + raw
        if hashlib.sha1(blob).hexdigest() != record['git_blob_sha1']:
            raise ValueError('published Git blob identity differs')
    put('subjects/ORIGINAL_PUBLIC_MANIFEST.json', public_manifest_raw)
    put('subjects/ORIGINAL_AGGREGATE.json', (PUBLIC / 'AGGREGATE.json').read_bytes())
    put('subjects/ORIGINAL_LOADED_SOLVER_IDENTITY.json', (PUBLIC / 'LOADED_SOLVER_IDENTITY.json').read_bytes())
    for source, name, expected in [
        ('MACHINE_OBJECT.hex', 'program.o', '47bb528955876aa9e8a2bbbdbff509f392fac896ccfa75b89e02fad7d43f58a6'),
        ('FINAL_ELF.hex', 'program.so', '0fb33782dcbdddb95c25d887408d759594fb06ceff8cd98317f5e6997f00510b')]:
        raw = bytes.fromhex((PUBLIC / source).read_text())
        if pin(raw)['sha256'] != expected:
            raise ValueError('decoded original object/image bytes differ')
        put('subjects/' + name, raw)
    origins = {}
    for case in CASES:
        core = 'CORE.json' if case == 'positive' else 'NEGATIVE_' + case + '.json'
        core_raw = (PUBLIC / core).read_bytes()
        report_raw = (PUBLIC / ('proof_' + case) / 'PROOF_REPORT.json').read_bytes()
        report = json.loads(report_raw)['validation']
        if report['subject']['core_sha256'] != pin(core_raw)['sha256']:
            raise ValueError('original complete Core/report differs')
        for field, filename in [('object_sha256', 'program.o'), ('final_image_sha256', 'program.so')]:
            if report['subject'][field] != pin((ROOT / 'subjects' / filename).read_bytes())['sha256']:
                raise ValueError('original shared supplied image differs')
        put('subjects/' + case + '.core.json', core_raw)
        put('subjects/' + case + '.result.json', report_raw)
        if [r['result'] for r in report['obligations'][:4]] != ['sat', 'unsat', 'unsat', 'unsat']:
            raise ValueError('original auxiliary obligations are not complete')
        if len(report['obligations']) != 5:
            raise ValueError('original five-obligation report required')
        for obligation in report['obligations']:
            name = obligation['query_file']
            raw = (PUBLIC / ('proof_' + case) / 'queries' / name).read_bytes()
            if pin(raw)['sha256'] != obligation['query_sha256']:
                raise ValueError('original complete query differs')
            put('subjects/' + case + '_queries/' + name, raw)
        origins[case] = {'core': pin(core_raw), 'report': pin(report_raw),
                         'original_final_result': report['obligations'][4]['result'],
                         'final_query_sha256': report['obligations'][4]['query_sha256'],
                         'solver_identity': report['solver']}
    native_freeze_raw = (ORIGINAL / 'SOURCE_FREEZE.json').read_bytes()
    native_freeze = json.loads(native_freeze_raw)
    deps = Path(native_freeze['solver_root'])
    if str(deps) != '/tmp/wsp-terminal-closed59-solver-20261225-7b12/deps':
        raise ValueError('original solver location differs')
    for name, expected in native_freeze['solver_files'].items():
        if pin((deps / name).read_bytes()) != expected:
            raise ValueError('original solver file differs')
    if any(deps.rglob('*.pyc')):
        raise ValueError('unbound solver bytecode present')
    protocol = json.loads((ROOT / 'PROTOCOL_SPEC.json').read_bytes())
    if any(origin['solver_identity'] != protocol['solver_identity'] for origin in origins.values()):
        raise ValueError('new and original solver identity differ')
    protocol['subject_origins'] = origins
    put('PROTOCOL.json', protocol)
    put('SOURCE_MAP.json', {'schema': 'hepta-closed59-original-subject-map-v1',
        'parent_supplied_published_reference': protocol['original_published_reference'],
        'independent_network_fetch_in_this_preparation': False,
        'original_public_manifest': pin(public_manifest_raw),
        'all_original_public_files_checked': len(public_manifest['files']),
        'original_native_source_freeze': pin(native_freeze_raw),
        'original_subjects': origins, 'new_solver_compile_native_model_calls': [0] * 4})
    names = ['ast_tools.py', 'sexpr.py', 'engine.py', 'plan.py', 'run.py', 'run_once.py', 'prepare.py',
             'MATHEMATICS.zh.md', 'PARENT_CONTRACT.zh.md', 'REUSED_METADATA.json',
             'PROTOCOL_SPEC.json', 'PROTOCOL.json', 'SOURCE_MAP.json']
    names += [p.relative_to(ROOT).as_posix() for p in sorted((ROOT / 'subjects').rglob('*')) if p.is_file()]
    for name in names:
        if name.endswith('.py'):
            ast.parse((ROOT / name).read_text())
    freeze = {'schema': 'hepta-closed59-compositional-source-freeze-v1',
              'files': {name: pin((ROOT / name).read_bytes()) for name in names},
              'solver_root': str(deps), 'solver_files': native_freeze['solver_files'],
              'solver_version': '4.15.4', 'actual_Z3_imports_or_solver_checks_during_preparation': 0,
              'new_compiler_native_model_DP_gradient_world_calls': [0] * 6}
    put('SOURCE_FREEZE.json', freeze)
    archive_name = 'Hepta_Closed59_Compositional_Source_v1_20261225_7b12.private.zip'
    with (ROOT / archive_name).open('xb') as stream:
        with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for name in names + ['SOURCE_FREEZE.json']:
                archive.writestr(name, (ROOT / name).read_bytes())
        stream.flush()
        os.fsync(stream.fileno())
    with zipfile.ZipFile(ROOT / archive_name) as archive:
        if len(archive.namelist()) != len(names) + 1:
            raise ValueError('source archive extent differs')
        for name in names + ['SOURCE_FREEZE.json']:
            if archive.read(name) != (ROOT / name).read_bytes():
                raise ValueError('source archive bytes differ')
    receipt = {'schema': 'hepta-closed59-compositional-build-receipt-v1',
               'source_archive': {'file': archive_name, **pin((ROOT / archive_name).read_bytes())},
               'source_freeze': pin((ROOT / 'SOURCE_FREEZE.json').read_bytes()),
               'protocol': pin((ROOT / 'PROTOCOL.json').read_bytes()),
               'frozen_files': len(names), 'original_solver_files_verified': len(native_freeze['solver_files']),
               'preparation_CPU_seconds': time.process_time() - start_cpu,
               'preparation_wall_seconds': time.monotonic() - start_wall,
               'new_solver_compile_native_model_DP_gradient_world_calls': [0] * 7,
               'all_archive_roundtrip_bytes_verified': True}
    put('BUILD_RECEIPT.json', receipt)
    for directory in [*(p for p in sorted((ROOT / 'subjects').iterdir()) if p.is_dir()), ROOT / 'subjects', ROOT]:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
