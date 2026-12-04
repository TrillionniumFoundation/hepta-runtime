import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import signal
import stat
import sys
import time
import traceback
import urllib.request
import zipfile

BASE = Path('/tmp/hia-r8-parallel-reader-a0c846c577cc-v1/actual-ab-v5')
EXPECTED_BYTES = 57483779
EXPECTED_SHA = '3279710d821518576be704de597d553251c401fb707752a3ac25371cdbcbc6bb'
START = time.monotonic()
DEADLINE = START + 60
report = {'schema': 'hepta.runtime.original-ab-readback.v1', 'status': 'HOLD',
          'artifact_id': 15825682990, 'original_run': 47303459504,
          'original_job': 144940483660, 'head': '1227a815d28b1d1cd82e73f4718567d8ac1f96d1',
          'readback_budget_seconds': 60, 'original900_qualified': False,
          'archived_programs_executed': False, 'members': [], 'selected': {}}

def remaining():
    left = DEADLINE - time.monotonic()
    if left <= 0:
        raise TimeoutError('original ZIP readonly readback exceeded absolute 60 seconds')
    return left

def alarm(signum, frame):
    raise TimeoutError('original ZIP readonly readback absolute deadline')

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def git(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()

def pin(raw):
    return {'bytes': len(raw), 'sha256': sha(raw), 'git_blob': git(raw)}

def durable(path, raw):
    with path.open('xb') as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def capability(value):
    if isinstance(value, dict):
        if isinstance(value.get('download_url'), str):
            return value['download_url']
        for nested in value.values():
            found = capability(nested)
            if found:
                return found
    elif isinstance(value, list):
        for nested in value:
            found = capability(nested)
            if found:
                return found
    return None

rc = 1
signal.signal(signal.SIGALRM, alarm)
signal.setitimer(signal.ITIMER_REAL, remaining())
try:
    BASE.mkdir(exist_ok=True)
    private = BASE / 'download-private.json'
    private.chmod(0o600)
    url = capability(json.loads(private.read_bytes()))
    if not url or not url.startswith('https://'):
        raise ValueError('missing authenticated HTTPS capability')
    fd = os.open(BASE / 'original.zip', os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(os.dup(fd), 'wb') as sink:
            digest = hashlib.sha256()
            count = 0
            with urllib.request.urlopen(url, timeout=remaining()) as response:
                while True:
                    remaining()
                    block = response.read(1 << 20)
                    if not block:
                        break
                    count += len(block)
                    if count > EXPECTED_BYTES:
                        raise ValueError('official ZIP exceeds pinned length')
                    digest.update(block)
                    sink.write(block)
            sink.flush()
            os.fsync(sink.fileno())
        if count != EXPECTED_BYTES or digest.hexdigest() != EXPECTED_SHA:
            raise ValueError('official ZIP pin differs')
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError('ZIP held file identity invalid')
        os.lseek(fd, 0, os.SEEK_SET)
        complete = hashlib.sha256()
        while True:
            remaining()
            block = os.read(fd, 1 << 20)
            if not block:
                break
            complete.update(block)
        if complete.hexdigest() != EXPECTED_SHA:
            raise ValueError('ZIP physical full readback mismatch')
        selected = BASE / 'members'
        selected.mkdir(mode=0o700)
        seen = set()
        logical = 0
        with os.fdopen(os.dup(fd), 'rb') as fileobj:
            with zipfile.ZipFile(fileobj) as z:
                for index, info in enumerate(z.infolist()):
                    remaining()
                    path = PurePosixPath(info.filename)
                    if info.filename in seen or path.is_absolute() or '..' in path.parts or '\\' in info.filename:
                        raise ValueError('unexpected or duplicate ZIP member namespace')
                    seen.add(info.filename)
                    h = hashlib.sha256()
                    size = 0
                    parts = [] if info.file_size <= 2 * 1024 * 1024 else None
                    with z.open(info) as member:
                        while True:
                            remaining()
                            block = member.read(1 << 20)
                            if not block:
                                break
                            h.update(block)
                            size += len(block)
                            if parts is not None:
                                parts.append(block)
                    if size != info.file_size:
                        raise ValueError('ZIP decoded size mismatch')
                    logical += size
                    row = {'path': info.filename, 'bytes': size, 'sha256': h.hexdigest(),
                           'crc32': f'{info.CRC:08x}', 'mode': info.external_attr >> 16,
                           'compression': info.compress_type, 'compressed_bytes': info.compress_size,
                           'directory': info.is_dir()}
                    report['members'].append(row)
                    if parts is not None:
                        raw = b''.join(parts)
                        name = f'{index:04d}.raw'
                        durable(selected / name, raw)
                        report['selected'][info.filename] = {'local': str(selected / name), **pin(raw)}
        after = os.fstat(fd)
        named = os.stat(BASE / 'original.zip', follow_symlinks=False)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        if any(getattr(before, key) != getattr(after, key) or getattr(after, key) != getattr(named, key) for key in fields):
            raise ValueError('ZIP identity changed during readback')
        report['zip'] = {'bytes': EXPECTED_BYTES, 'sha256': EXPECTED_SHA, 'local': str(BASE / 'original.zip')}
        report['member_count'] = len(report['members'])
        report['logical_bytes'] = logical
        remaining()
        report['status'] = 'COMPLETE_ORIGINAL_ZIP_AND_ALL_MEMBERS_READBACK'
        rc = 0
    finally:
        os.close(fd)
except BaseException as exc:
    report['first_error'] = {'type': type(exc).__name__, 'message': str(exc), 'traceback': traceback.format_exc()}
    report['status'] = 'HOLD'
    rc = 1
finally:
    report['elapsed_seconds_before_save'] = time.monotonic() - START
    try:
        raw = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode()
        durable(BASE / 'readback.json', raw)
        remaining()
        print(json.dumps({'status': report['status'], 'report': pin(raw), 'member_count': report.get('member_count'),
                          'logical_bytes': report.get('logical_bytes'), 'elapsed_seconds': time.monotonic() - START}), flush=True)
        remaining()
    except BaseException as exc:
        rc = 1
        late = {'status': 'HOLD', 'error': str(exc), 'original_report_preserved': (BASE / 'readback.json').exists(),
                'elapsed_seconds': time.monotonic() - START, 'deadline_reopened': False}
        signal.setitimer(signal.ITIMER_REAL, 0)
        durable(BASE / 'terminal-hold.json', (json.dumps(late, indent=2, sort_keys=True) + '\n').encode())
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
sys.exit(rc)
