"""Bounded byte-only source copy and sealed-output archive. No target imports."""
import time
START = time.monotonic()
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import signal
import stat
import sys
import zipfile

ROOT = Path('/home/qian-qi/wsp0b80-hia-b49-scalar-interval-v1')
OLD = Path('/home/qian-qi/wsp0b80-hia-joint-safe-filter-v1/compiler')
OUT = ROOT / 'source_transport_once'
KEY = 'wsp0b80-hia-b49-source-copy-and-prepared-archive-once-v1'
read_bytes = written = 0
read_records, write_records, directories = [], [], set()

def need(value, message):
    if not value:
        raise ValueError(message)

def timed_out(signum, frame):
    raise TimeoutError('bounded transport signal %d' % signum)

def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)

def read_exact(path, pin=None, cap=2 << 20):
    global read_bytes
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
             before.st_uid == os.getuid() and 0 <= before.st_size <= cap,
             'regular owned bounded single-link input')
        need(read_bytes + before.st_size + 1 <= 8 << 20, 'transport read cap')
        read_bytes += before.st_size + 1
        chunks, left = [], before.st_size + 1
        while left:
            part = os.read(fd, min(left, 65536))
            if not part:
                break
            chunks.append(part)
            left -= len(part)
        raw = b''.join(chunks)
        need(len(raw) == before.st_size and identity(before) == identity(os.fstat(fd))
             == identity(Path(path).lstat()), 'stable full read')
        digest = hashlib.sha256(raw).hexdigest()
        if pin is not None:
            need(len(raw) == pin['bytes'] and digest == pin['sha256'], 'exact input identity')
        read_records.append({'path': str(path), 'bytes': len(raw), 'sha256': digest})
        return raw
    finally:
        os.close(fd)

