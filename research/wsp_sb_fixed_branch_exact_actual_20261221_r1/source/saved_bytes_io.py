"""Pinned saved-byte I/O and exact encodings; no array library or network evaluation."""
from pathlib import Path
import ast
from fractions import Fraction
import gzip
import hashlib
import io
import json
import math
import os
import struct
import zipfile


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def local(root, relative):
    need(isinstance(relative, str) and relative and not Path(relative).is_absolute(), 'relative owned path')
    path = root / relative
    need('..' not in Path(relative).parts and path.resolve() == path, 'owned path without traversal or symlinks')
    return path


def pinned(root, pin):
    path = local(root, pin['path'])
    raw = path.read_bytes()
    need(len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], 'saved byte pin: ' + pin['path'])
    return raw


def pin_file(path):
    h = hashlib.sha256()
    n = 0
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
            n += len(block)
    return {'bytes': n, 'sha256': h.hexdigest()}


def npy(raw):
    need(raw[:6] == b'\x93NUMPY', 'NPY magic')
    version = tuple(raw[6:8])
    need(version in ((1, 0), (2, 0), (3, 0)), 'original NPY version')
    prefix = 10 if version == (1, 0) else 12
    length = int.from_bytes(raw[8:prefix], 'little')
    need(0 < length <= 4096 and prefix + length <= len(raw), 'bounded NPY header')
    header = ast.literal_eval(raw[prefix:prefix + length].decode('utf-8'))
    need(type(header) is dict and set(header) == {'descr', 'fortran_order', 'shape'}
         and header['fortran_order'] is False, 'original contiguous NPY header')
    need(type(header['shape']) is tuple and all(type(x) is int and x >= 0 for x in header['shape']), 'NPY dimensions')
    width = {'<f8': 8, '<i8': 8, '|b1': 1}
    need(header['descr'] in width, 'original NPY word type')
    body = raw[prefix + length:]
    need(len(body) == math.prod(header['shape']) * width[header['descr']], 'NPY byte extent')
    return header, body


def npz(raw, wanted, expected_members):
    result = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = z.namelist()
        need(len(names) == len(set(names)) and set(names) == set(expected_members), 'complete original NPZ member schema')
        for name, (shape, dtype) in wanted.items():
            info = z.getinfo(name + '.npy')
            need(info.file_size <= 32 * 1024 * 1024, 'bounded original NPZ member')
            header, body = npy(z.read(info))
            need(header['shape'] == tuple(shape) and header['descr'] == dtype, 'NPZ member shape/type: ' + name)
            result[name] = body
    return result


def fractions_old(raw, n):
    need(type(raw) is list and len(raw) == n, 'complete old49 value array')
    values = []
    for value in raw:
        need(type(value) is str, 'original rational string')
        exact = Fraction(value)
        need(str(exact) == value, 'canonical old49 rational')
        values.append(exact)
    return values


def fractions_hex(raw, n):
    need(type(raw) is list and len(raw) == n, 'complete Fresh6 value array')
    values = []
    for value in raw:
        need(type(value) is list and len(value) == 2 and all(type(x) is str for x in value), 'original rational hex pair')
        num, den = int(value[0], 16), int(value[1], 16)
        need(hex(num) == value[0] and hex(den) == value[1] and den > 0, 'canonical signed numerator and positive denominator')
        exact = Fraction(num, den)
        need(exact.numerator == num and exact.denominator == den, 'reduced original rational')
        values.append(exact)
    return values


def rational(value):
    need(type(value) is Fraction, 'exact rational output')
    return [hex(value.numerator), hex(value.denominator)]


def finite_words(raw, count):
    need(len(raw) == count * 8, 'finite binary64 extent')
    for (value,) in struct.iter_unpack('<d', raw):
        need(math.isfinite(value), 'finite saved binary64 word')


def actions_from_bytes(raw, masks):
    actions = [x[0] for x in struct.iter_unpack('<q', raw)]
    need(len(actions) == len(masks), 'complete saved action vector')
    for i, action in enumerate(actions):
        need(0 <= action < 6 and masks[i][action], 'legal original saved action')
    return actions


class Writer:
    """Exclusive, fsynced outputs with a retained prefix on any error."""
    def __init__(self, root, single_limit, total_limit, reserve=1048576):
        self.root = root
        self.single_limit = single_limit
        self.total_limit = total_limit
        self.reserve = reserve
        self.used = 0
        self.artifacts = {}

    def _check(self, size, final=False):
        need(size <= self.single_limit, 'frozen single-output limit')
        need(self.used + size <= self.total_limit - (0 if final else self.reserve), 'frozen total-output limit')

    def raw_write(self, relative, raw, final=False):
        self._check(len(raw), final)
        path = local(self.root, relative)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open('xb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        need(path.read_bytes() == raw, 'output readback')
        pin = {'bytes': len(raw), 'sha256': sha(raw)}
        self.used += len(raw)
        self.artifacts[relative] = pin
        return pin

    def write(self, relative, obj, compressed=False, final=False):
        raw = canonical(obj)
        if compressed:
            raw = gzip.compress(raw, compresslevel=6, mtime=0)
        return self.raw_write(relative, raw, final)

    def jsonlines(self, relative, rows):
        chunks = []
        buffer = bytearray()
        in_chunk = 0
        count = 0
        flush_failed = False
        def flush():
            nonlocal buffer, in_chunk, flush_failed
            if not buffer:
                return
            name = relative + f'.part_{len(chunks):04d}.gz'
            packed = gzip.compress(bytes(buffer), compresslevel=6, mtime=0)
            try:
                pin = self.raw_write(name, packed)
            except BaseException:
                flush_failed = True
                raise
            chunks.append({'path': name, 'records': in_chunk, **pin})
            buffer, in_chunk = bytearray(), 0
        try:
            for row in rows:
                raw = canonical(row)
                need(len(raw) <= 8 * 1024 * 1024, 'bounded complete alias-group record')
                if buffer and len(buffer) + len(raw) > 1024 * 1024:
                    flush()
                buffer.extend(raw)
                in_chunk += 1
                count += 1
        finally:
            if not flush_failed:
                flush()
        return {'format': 'ordered gzip JSONL chunks', 'records': count, 'chunks': chunks}
