"""Bounded standard-library IO for a postfreeze saved-output diagnostic."""
from pathlib import Path
from fractions import Fraction
import gzip, hashlib, io, json, math, re, time

LAWS = ('independent', 'learned')
CONTINUATIONS = (1, 2, 3)
TERMINALS = (0, 4, 5)
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_EXPANDED_BYTES = 64 * 1024 * 1024
MAX_FRACTION_CHARACTERS = 50000

def need(condition, message):
    if not condition:
        raise ValueError(message)

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True,
                       separators=(',', ':'), allow_nan=False)+'\n').encode()

def unique(pairs):
    out = {}
    for key, value in pairs:
        need(key not in out, 'duplicate JSON key')
        out[key] = value
    return out

def decode(raw, compressed=False):
    if compressed:
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode='rb') as stream:
            raw = stream.read(MAX_EXPANDED_BYTES+1)
    need(len(raw) <= MAX_EXPANDED_BYTES, 'expanded JSON byte cap')
    def reject_constant(value):
        raise ValueError('nonfinite JSON constant '+value)
    return json.loads(raw, object_pairs_hook=unique, parse_constant=reject_constant)

def checked(root, item, costs=None):
    relative = Path(item['relative_path'])
    need(not relative.is_absolute() and '..' not in relative.parts, 'relative input scope')
    path = (Path(root)/relative).resolve()
    need(path.is_relative_to(Path(root).resolve()), 'input remains in declared root')
    need(path.stat().st_size <= MAX_FILE_BYTES, 'compressed/file byte cap')
    raw = path.read_bytes()
    need(pin(raw) == {k: item[k] for k in ('bytes', 'sha256')}, 'input pin differs: '+str(relative))
    if costs is not None:
        costs['input_file_reads'] += 1
        costs['input_bytes_read'] += len(raw)
    return raw

def save(path, value, compressed=False):
    raw = canonical(value)
    if compressed:
        raw = gzip.compress(raw, compresslevel=6, mtime=0)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    return {'relative_path': path.name, **pin(raw)}

def stored_word(value):
    need(type(value) in (int, float), 'stored F64 numeric word required')
    converted = float(value)
    need(math.isfinite(converted), 'finite stored F64 word')
    need(type(value) is not int or int(converted) == value, 'exact integer to F64')
    return Fraction(converted)

def exact_text(value):
    need(type(value) is str and 0 < len(value) <= MAX_FRACTION_CHARACTERS,
         'bounded exact rational text')
    need(re.fullmatch(r'-?(0|[1-9][0-9]*)(/[1-9][0-9]*)?', value) is not None,
         'canonical integer/fraction syntax')
    return Fraction(value)

class Budget:
    def __init__(self):
        self.wall = time.monotonic()
        self.cpu = time.process_time()
    def check(self):
        need(time.monotonic()-self.wall < 176, 'wall budget reserves failure-record time within180')
        need(time.process_time()-self.cpu < 116, 'CPU budget reserves failure-record time within120')
