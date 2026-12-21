"""Owned, bounded stdlib-only analysis primitives; no numerical framework."""
from pathlib import Path
import ctypes
import hashlib
import json
import os
import resource
import signal
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
EVENT = 'wsp4e1f-cb-fixed149-fraction-free-20261221-r1'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def pin(path, identity):
    path = Path(path)
    need(path.is_file() and path.resolve() == path and not path.is_symlink(), 'regular frozen path')
    h, size = hashlib.sha256(), 0
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block); size += len(block)
    need(size == identity['bytes'] and h.hexdigest() == identity['sha256'], 'frozen byte identity: ' + str(path))


def source_checks(p):
    for row in p['source_pins'].values():
        relative = Path(row['path'])
        need(not relative.is_absolute() and '..' not in relative.parts, 'owned source relative path')
        pin(ROOT / relative, row)
    return len(p['source_pins'])


def bootstrap(expected):
    raw = (ROOT / 'preparation/PROTOCOL_FROZEN.private.json').read_bytes()
    need(hashlib.sha256(raw).hexdigest() == expected, 'one frozen analysis protocol')
    p = json.loads(raw)
    need(p['event_key'] == EVENT, 'fixed analysis event')
    release = json.loads((ROOT / 'preparation/ROOT_RELEASE.json').read_bytes())
    need(release['authorized'] is True and release['protocol_sha256'] == expected
         and release['event_key'] == EVENT, 'separate analysis release')
    source_checks(p)
    actual = Path(sys.executable).resolve()
    need(actual == Path(p['runtime_python']['path']).resolve(), 'actual original Python path')
    pin(actual, p['runtime_python'])
    return p


def lower(kind, soft, hard):
    old = resource.getrlimit(kind)
    need(all(a == resource.RLIM_INFINITY or a >= b for a, b in zip(old, (soft, hard))), 'inherited ceiling, never raised')
    resource.setrlimit(kind, (soft, hard))


def child_setup(p):
    parent = int(os.environ['WSP_FIXED149_PARENT_PID'])
    need(os.getppid() == parent, 'original owned parent')
    c = ctypes.CDLL(None, use_errno=True)
    need(c.prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == parent, 'parent-death binding')
    limits = p['resources']
    lower(resource.RLIMIT_CPU, limits['worker_CPU_soft_seconds'], limits['worker_CPU_hard_seconds'])
    lower(resource.RLIMIT_AS, limits['worker_AS_bytes'], limits['worker_AS_bytes'])
    lower(resource.RLIMIT_FSIZE, limits['single_file_bytes'], limits['single_file_bytes'])
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    need(set(p['CPU_affinity']).issubset(os.sched_getaffinity(0)), 'available frozen CPU')
    os.sched_setaffinity(0, p['CPU_affinity'])
    def stop(*_):
        raise TimeoutError('fixed analysis CPU/wall deadline')
    signal.signal(signal.SIGXCPU, stop)
    signal.signal(signal.SIGALRM, stop)
    signal.alarm(limits['worker_wall_seconds'])


class Budget:
    def __init__(self, p, started):
        self.p, self.started, self.next = p, started, 0.

    def __call__(self, final=False):
        now = time.monotonic()
        need(now - self.started < self.p['resources']['worker_wall_seconds'], 'fixed analysis wall acceptance')
        if final or now >= self.next:
            need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024 <= self.p['resources']['worker_RSS_bytes'], 'analysis observed peak RSS acceptance')
            self.next = now + .05
