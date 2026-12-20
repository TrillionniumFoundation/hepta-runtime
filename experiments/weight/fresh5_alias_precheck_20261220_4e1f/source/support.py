"""Bounded immutable inputs and one frozen release; standard library only."""
from pathlib import Path
import gzip
import hashlib
import io
import json
import os
import stat
import sys


def need(ok, why):
    if not ok:
        raise ValueError(why)


def canonical(x):
    return (json.dumps(x, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def parse(raw):
    def pairs(items):
        d = {}
        for key, value in items:
            need(key not in d, 'duplicate JSON key')
            d[key] = value
        return d
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=lambda s: (_ for _ in ()).throw(ValueError(s)))


def read_pin(pin, cap=16*1024**2):
    need(type(pin['bytes']) is int and 0 <= pin['bytes'] <= cap, 'bounded input size')
    fd = os.open(pin['path'], os.O_RDONLY | os.O_NOFOLLOW)
    try:
        a = os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and a.st_size == pin['bytes'], 'regular single-link pinned input')
        with os.fdopen(fd, 'rb', closefd=False) as f:
            raw = f.read(pin['bytes']+1)
        z = os.fstat(fd)
        fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_mode', 'st_nlink')
        need(all(getattr(a, k) == getattr(z, k) for k in fields), 'stable file version')
    finally:
        os.close(fd)
    need(len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], 'complete file identity')
    return raw


def uncompress(raw, cap=64*1024**2):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
        out = f.read(cap+1)
    need(len(out) <= cap, 'expanded input limit')
    return out


def load_protocol(path, expected_sha):
    raw = Path(path).read_bytes()
    need(len(raw) <= 256*1024 and sha(raw) == expected_sha, 'fixed protocol identity')
    p = parse(raw)
    need(p['status'] == 'FROZEN_APPROVED' and p['automatic_retry'] is False, 'root-approved one-shot protocol')
    release = parse(read_pin(p['root_release_pin']))
    draft = dict(p, status='PREPARED_NOT_RELEASED', root_release_pin=None)
    need(release['status'] == 'APPROVED_ONCE' and release['event_key'] == p['event_key']
         and release['draft_sha256'] == sha(canonical(draft)), 'root binds unchanged draft')
    for pin in p['source_pins'].values():
        read_pin(pin)
    need(parse(read_pin(p['source_manifest_pin'])) == p['source_pins'], 'source manifest exact agreement')
    need(parse(read_pin(p['input_manifest_pin'])) == p['inputs'], 'input manifest exact agreement')
    tests = parse(read_pin(p['artificial_test_pin']))
    need(tests['status'] == 'PASSED' and tests['artificial_cases'] == 4, 'four retained artificial tests')
    return p, raw


def check_profile(p, np):
    profile = parse(read_pin(p['runtime_profile_pin']))
    import fractions
    import zipfile
    import zlib
    import numpy._core._multiarray_umath as multiarray
    need(str(Path(sys.executable).resolve()) == profile['python_executable']
         and sys.version == profile['python_version'] and np.__version__ == profile['numpy_version']
         and sys.byteorder == profile['byteorder'],
         'actual Python and NumPy identity')
    need(str(Path(fractions.__file__).resolve()) == profile['fractions_origin']
         and str(Path(np.__file__).resolve()) == profile['numpy_origin'], 'actual module origins')
    origins = {'numpy_multiarray': multiarray.__file__, 'numpy_npy_format': np.lib.format.__file__,
               'zipfile': zipfile.__file__, 'zlib': zlib.__file__}
    for name, origin in origins.items():
        need(str(Path(origin).resolve()) == profile['files'][name]['path'], 'actual array decoder origin')
    for pin in profile['files'].values():
        read_pin(pin, cap=64*1024**2)
    return {'profile_sha256': p['runtime_profile_pin']['sha256'],
            'files_checked': len(profile['files']),
            'scope': 'Python/Fraction and array-decoding files; no BLAS, model arithmetic or whole-machine attestation'}


class Output:
    def __init__(self, root, cap):
        self.root, self.cap, self.total = Path(root), cap, 0
        self.root.mkdir(mode=0o700)
        self.files = []

    def save(self, name, value, compressed=False):
        need('/' not in name and name not in ('.', '..'), 'flat output name')
        raw = canonical(value)
        need(len(raw) <= self.cap, 'uncompressed output cap')
        if compressed:
            raw = gzip.compress(raw, mtime=0)
        need(self.total+len(raw) <= self.cap, 'total output cap')
        path = self.root/name
        with path.open('xb') as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
        pin = {'path': str(path), 'bytes': len(raw), 'sha256': sha(raw)}
        need(read_pin(pin, cap=self.cap) == raw, 'output full readback')
        self.total += len(raw)
        self.files.append(pin)
        return pin
