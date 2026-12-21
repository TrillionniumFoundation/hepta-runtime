"""Bounded IO and accounting. No model forward, fit or value evaluator."""
from pathlib import Path
from fractions import Fraction as F
from collections import Counter
import ctypes, gzip, hashlib, io, json, math, platform, struct, sys, time

ARMS = ('restricted_raw_ridge', 'restricted_raw_adam',
        'restricted_aligned_ridge', 'restricted_aligned_adam')
MAX_FILE = 16 << 20
MAX_JSON = 64 << 20

def need(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def canonical(obj):
    return (json.dumps(obj, ensure_ascii=False, sort_keys=True,
                       separators=(',', ':'), allow_nan=False)+'\n').encode()

def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate JSON key')
        result[key] = value
    return result

def decode(raw, compressed=False):
    if compressed:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            raw = stream.read(MAX_JSON+1)
    need(len(raw) <= MAX_JSON, 'expanded JSON cap')
    def reject(value):
        raise ValueError('nonfinite JSON '+value)
    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject)

def checked(root, item, counts=None):
    relative = Path(item['relative_path'])
    need(not relative.is_absolute() and '..' not in relative.parts, 'relative path')
    path = (Path(root)/relative).resolve()
    need(path.is_relative_to(Path(root).resolve()), 'pinned root confinement')
    need(path.stat().st_size <= MAX_FILE, 'file byte cap')
    raw = path.read_bytes()
    need(pin(raw) == {k:item[k] for k in ('bytes','sha256')}, 'input/source SHA: '+str(relative))
    if counts is not None:
        counts['input_reads'] += 1
        counts['input_bytes'] += len(raw)
    return raw

def save(path, obj, compressed=False):
    raw = canonical(obj)
    if compressed:
        raw = gzip.compress(raw, compresslevel=6, mtime=0)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    return {'relative_path': path.name, **pin(raw)}

def finite_word(x):
    need(type(x) in (int,float), 'stored numeric word')
    y = float(x)
    need(math.isfinite(y) and (type(x) is not int or int(y)==x), 'finite exact integer/F64')
    return y

def profile():
    libc = ctypes.CDLL(None)
    need(libc.fegetround() == 0, 'FE_TONEAREST required')
    need(float.fromhex('0x0.0000000000001p-1022')*1.0 > 0, 'binary64 subnormals retained')
    need(struct.unpack('<f',struct.pack('<I',1))[0] > 0, 'binary32 subnormals retained')
    import numpy as np
    exe = Path(sys.executable).resolve()
    return {'python': sys.version, 'executable_resolved': str(exe),
            'executable': pin(exe.read_bytes()), 'numpy': np.__version__,
            'numpy_init': pin(Path(np.__file__).read_bytes()),
            'machine': platform.machine(), 'libc': list(platform.libc_ver()),
            'rounding': 'FE_TONEAREST', 'FMA': False,
            'arithmetic': 'separate CPython binary64 subtraction, multiplication, addition; struct F32'}

class Budget:
    def __init__(self):
        self.wall = time.monotonic()
        self.cpu = time.process_time()
    def check(self, *unused):
        need(time.monotonic()-self.wall < 176, 'cooperative wall cap')
        need(time.process_time()-self.cpu < 116, 'cooperative CPU cap')
