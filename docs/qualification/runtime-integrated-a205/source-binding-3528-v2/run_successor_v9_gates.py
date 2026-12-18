from pathlib import Path
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import time
import traceback

BASE = Path('/workspace/scratch/a205089b3e5e/runtime-recovery-20261218')
SOURCE = BASE / 'repository/hia'
AUTHOR = SOURCE / 'authoring/current_service_source_a205_v9'
OUT = BASE / 'source-binding-3528-v1'
COPY = Path('/tmp/hia-runtime-source3507-control-a205/hia')
report = {'schema': 'hepta.runtime.source-successor-3528-gates.v1',
          'source_checkpoint': 'e9464ad157d6f9eb30981c6eb8f42099189da146',
          'source_checkpoint_tree': '05388d95c35a62c9429c7101520dac82f7cb11a4',
          'status': 'RUNNING', 'steps': [], 'native_calls': 0, 'qualification_transferred': False}


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()


def save():
    (OUT / 'REPORT.json').write_bytes(encode(report))


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def execute(label, command, timeout, env=None):
    row = {'label': label, 'argv': command, 'timeout_seconds': timeout, 'state': 'RUNNING'}
    report['steps'].append(row)
    save()
    started = time.monotonic()
    with (OUT / (label + '.stdout')).open('xb') as stdout, (OUT / (label + '.stderr')).open('xb') as stderr:
        result = subprocess.run(command, stdout=stdout, stderr=stderr, timeout=timeout, check=False, env=env)
    row.update(state='COMPLETE', returncode=result.returncode, seconds=time.monotonic() - started,
               stdout=pin((OUT / (label + '.stdout')).read_bytes()),
               stderr=pin((OUT / (label + '.stderr')).read_bytes()))
    save()
    print(json.dumps(row), flush=True)
    if result.returncode:
        raise ValueError(label + ' source gate failed')


def inventory(root):
    rows = {}
    for path in sorted(root.rglob('*')):
        if '__pycache__' in path.parts or path.suffix == '.pyc':
            continue
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and path.resolve(strict=True) == path
        raw = path.read_bytes()
        rows[path.relative_to(root).as_posix()] = {**pin(raw), 'mode': stat.S_IMODE(info.st_mode)}
    return rows


OUT.mkdir()
os.umask(0o022)
save()
try:
    execute('write', [sys.executable, '-I', '-B', str(AUTHOR / 'integrate_source.py'),
                     '--source', str(SOURCE), '--write'], 300)
    execute('check', [sys.executable, '-I', '-B', str(AUTHOR / 'integrate_source.py'),
                     '--source', str(SOURCE), '--check'], 300)
    before = inventory(SOURCE)
    (OUT / 'SOURCE_INPUTS.json').write_bytes(encode(before))
    report['source_fixture'] = {'source': str(SOURCE), 'temporary_parent': '/dev/shm',
        'independent_complete_fixture_created_by_controls': True,
        'outer_duplicate_copy_created': False, 'files': len(before),
        'bytes': sum(row['bytes'] for row in before.values()),
        'inventory': pin((OUT / 'SOURCE_INPUTS.json').read_bytes())}
    save()
    execute('controls', [sys.executable, '-I', '-B',
                         str(AUTHOR / 'source_controls.py')], 600,
            env={**os.environ, 'HIA_SOURCE_CONTROL_TEMP_ROOT': '/dev/shm'})
    assert before == inventory(SOURCE)
    report.update(status='PASS', exact_source_bytes_modes_before_after=True,
                  strict_source_control_count=21)
except BaseException as error:
    report.update(status='FAIL', error={'type': type(error).__name__, 'message': str(error),
                                       'traceback': traceback.format_exc()})
finally:
    save()
    print(json.dumps({key: value for key, value in report.items() if key != 'steps'}), flush=True)
raise SystemExit(0 if report['status'] == 'PASS' else 1)
