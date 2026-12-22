"""Bounded explicit input/output for byte preparation; no model or native imports."""
from pathlib import Path
import hashlib
import json
import os
import resource
import stat
import sys
import time
import types
import zlib


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def identity(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def unique(raw):
    def pairs(items):
        answer = {}
        for key, value in items:
            need(key not in answer, 'duplicate JSON key')
            answer[key] = value
        return answer
    def bad_constant(_):
        raise ValueError('nonfinite JSON')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad_constant)


class State:
    def __init__(self, root, start_ns, protocol_bytes):
        self.root, self.start_ns = Path(root), start_ns
        self.out = self.root / 'prepared_inputs'
        self.out.mkdir(mode=0o700)
        self.counts = dict(metadata_bytes=protocol_bytes, source_bytes=0, expanded_bytes=0,
            source_files=0, states=0, wire_records=0, generator_calls=0,
            reference_calls=0, fixtures_generated=0, compiler_imports=0,
            native_calls=0, model_DP_PMF_calls=0)
        self.reads, self.files, self.written = [], [], 0

    def budget(self):
        need(time.monotonic_ns() - self.start_ns <= 28_000_000_000, 'preparation wall')
        r = resource.getrusage(resource.RUSAGE_SELF)
        need(r.ru_utime + r.ru_stime <= 15, 'preparation CPU acceptance')

    def read(self, pin, kind='source', limit=8 << 20):
        self.budget()
        need(kind in ('source', 'metadata') and type(pin['bytes']) is int and 0 <= pin['bytes'] <= limit, 'bounded full input')
        if kind == 'metadata':
            need(self.counts['metadata_bytes'] + pin['bytes'] <= 2 << 20, 'metadata total')
        else:
            need(self.counts['source_bytes'] + self.counts['expanded_bytes'] + pin['bytes'] <= 256 << 20, 'source total')
        fd = os.open(pin['path'], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            before = os.fstat(fd)
            need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size == pin['bytes'], 'regular exact-sized input')
            raw = bytearray()
            while len(raw) < pin['bytes']:
                part = os.read(fd, min(65536, pin['bytes'] - len(raw)))
                need(part, 'unexpected input EOF')
                self.counts[kind + '_bytes'] += len(part)
                raw.extend(part)
            need(identity(before) == identity(os.fstat(fd)), 'stable input descriptor')
        finally:
            os.close(fd)
        raw = bytes(raw)
        need(sha(raw) == pin['sha256'], 'full input SHA ' + pin['path'])
        self.reads.append(dict(pin, role=kind, observed_inode=list(identity(before))))
        self.counts['source_files'] += kind == 'source'
        return raw

    def expanded(self, raw):
        self.budget()
        remaining = (256 << 20) - self.counts['source_bytes'] - self.counts['expanded_bytes']
        cap = min(8 << 20, remaining)
        need(cap > 0, 'expanded-byte budget')
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        result = d.decompress(raw, cap)
        self.counts['expanded_bytes'] += len(result)
        need(d.eof and not d.unconsumed_tail and not d.unused_data, 'bounded single gzip member')
        return result

    def put(self, name, raw):
        need(type(raw) is bytes and '/' not in name and '\\' not in name, 'flat output')
        need(len(raw) <= 4 << 20 and self.written + len(raw) <= 16 << 20, 'prewrite output budget')
        fd = os.open(self.out / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(raw); f.flush(); os.fsync(f.fileno())
        self.written += len(raw)
        pin = dict(name=name, bytes=len(raw), sha256=sha(raw))
        self.files.append(pin)
        return pin

    def obj(self, name, value):
        return self.put(name, encode(value))

    def load(self, name, pin):
        raw = self.read(pin)
        module = types.ModuleType(name)
        module.__file__, module.__package__ = pin['path'], ''
        sys.modules[name] = module
        # Execute the exact already-read source once; no loader reopens the file.
        exec(compile(raw, pin['path'], 'exec'), module.__dict__)
        return module

    def observe_linker(self):
        self.budget()
        path = Path('/usr/bin/ld').resolve(strict=True)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            s = os.fstat(fd)
            need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and 0 < s.st_size <= 8 << 20, 'existing regular linker')
            need(self.counts['source_bytes'] + self.counts['expanded_bytes'] + s.st_size <= 256 << 20, 'linker read reservation')
            raw = bytearray()
            while len(raw) < s.st_size:
                part = os.read(fd, min(65536, s.st_size - len(raw)))
                need(part, 'linker unexpected EOF')
                self.counts['source_bytes'] += len(part); raw.extend(part)
            need(identity(s) == identity(os.fstat(fd)), 'stable observed linker')
        finally:
            os.close(fd)
        pin = dict(path=str(path), bytes=len(raw), sha256=sha(raw))
        self.reads.append(dict(pin, role='observed_host_linker', observed_inode=list(identity(s))))
        return pin

    def fsync_directories(self):
        for directory in (self.out, self.root, self.root.parent):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
