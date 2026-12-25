# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Quiescent full evidence checkpoint; no native, model or DP execution."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import zipfile
from evidence import BASE, pin
from durable import DurableWriter


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--through', type=int, required=True)
    through = parser.parse_args().through
    assert 4 <= through < 12
    here = Path(__file__).resolve().parent
    frozen = json.loads((here / 'CONTINUATION_FREEZE.json').read_bytes())
    original = json.loads((BASE / 'ACTUAL_FREEZE.json').read_bytes())
    run = Path(frozen['run_root']); slots = []
    out = here / ('checkpoint%02d' % through); out.mkdir(exist_ok=False)
    durable = DurableWriter(out)
    try:
        for index in range(2):
            handle = (run / ('execution-slot-%d.lock' % index)).open('a+b')
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB); slots.append(handle)
        results = []
        for case in range(3, through + 1):
            folder = run / ('case%02d' % case)
            raw = (folder / 'RESULT.json').read_bytes(); result = json.loads(raw)
            assert result['completed'] and result['lease_released']
            assert json.loads((folder / 'START.json').read_bytes())['freeze'] == pin((here / 'CONTINUATION_FREEZE.json').read_bytes())
            results.append({'case': case, 'result': pin(raw), 'segment_native_calls': result['segment_native_calls_range'][0]})
        admissions = [Path(frozen['admission_result_path']).parent, Path(original['admission_result_path']).parent]
        for admission in admissions:
            state = Path(json.loads((admission / 'RESULT.json').read_bytes())['state_root'])
            db = sqlite3.connect('file:' + str(state / 'state.sqlite3') + '?mode=ro', uri=True)
            assert db.execute('PRAGMA integrity_check').fetchone() == ('ok',)
            assert db.execute('SELECT COUNT(*) FROM leases WHERE active=1').fetchone()[0] == 0
            db.close()
        paths = []
        for case in range(5):
            folder = Path(original['run_root']) / ('case%02d' % case)
            paths.extend((p, 'original-cases/case%02d/' % case + p.relative_to(folder).as_posix()) for p in folder.rglob('*') if p.is_file())
        for case in range(3, through + 1):
            folder = run / ('case%02d' % case)
            paths.extend((p, 'continuation-cases/case%02d/' % case + p.relative_to(folder).as_posix()) for p in folder.rglob('*') if p.is_file())
        for index, admission in enumerate(admissions):
            paths.extend((p, 'admission%d/' % index + p.relative_to(admission).as_posix()) for p in admission.rglob('*') if p.is_file())
        for label, folder in (('original-source', BASE), ('continuation-source', here)):
            paths.extend((p, label + '/' + p.name) for p in folder.iterdir() if p.is_file() and p.suffix != '.zip')
        archive = out / ('WSP_20261225_factored_batch_recovery_v1_through%02d_private.zip' % through)
        manifest = {}
        with archive.open('xb') as stream:
            with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as writer:
                for path, name in sorted(paths, key=lambda item: item[1]):
                    data = path.read_bytes(); manifest[name] = pin(data); writer.writestr(name, data)
                writer.writestr('RECOVERY_MANIFEST.json', json.dumps(manifest, sort_keys=True, indent=2) + '\n')
            stream.flush(); os.fsync(stream.fileno())
        report = {'schema': 'hepta.factored-batch.recovery-checkpoint.v1', 'completed': True,
            'through_case': through, 'archive': pin(archive.read_bytes()), 'files': len(manifest),
            'continuation_results': results, 'both_owner_databases_integrity': 'ok', 'active_leases': 0,
            'new_native_or_model_calls': 0, 'original_empty_failure_RESULT_retained': True,
            'restoration_is_not_authority_to_restart_or_clone_an_owner': True}
        durable.release_reserve(); durable.save(out / 'RECEIPT.json', report)
        print(json.dumps({'archive': str(archive), **report}), flush=True)
    finally:
        durable.release_reserve()
        for handle in slots: handle.close()


if __name__ == '__main__': main()
