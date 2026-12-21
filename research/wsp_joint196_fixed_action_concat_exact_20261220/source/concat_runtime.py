"""Frozen bootstrap and owned-child resource primitives, without science imports."""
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
EVENT = 'wsp4e1f-joint196-fixed-action-concat-lp-20261220-r1'


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(path, identity):
    p = Path(path)
    need(p.is_file() and not p.is_symlink(), 'regular frozen input')
    h, size = hashlib.sha256(), 0
    with p.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
            size += len(block)
    need(size == identity['bytes'] and h.hexdigest() == identity['sha256'], 'pin: ' + str(p))


def local_pin(identity):
    relative = Path(identity['path'])
    need(not relative.is_absolute() and '..' not in relative.parts, 'owned relative pin')
    path = ROOT / relative
    need(path.resolve() == path, 'no frozen symlink component')
    pin(path, identity)
    return path


def source_checks(p):
    for identity in p['source_pins'].values():
        local_pin(identity)
    return len(p['source_pins'])


def bootstrap(expected):
    path = ROOT / 'preparation/PROTOCOL_FROZEN.private.json'
    raw = path.read_bytes()
    need(sha(raw) == expected, 'frozen complete protocol')
    p = json.loads(raw)
    need(p['event_key'] == EVENT, 'single fixed event identity')
    release = json.loads((ROOT / 'preparation/ROOT_RELEASE.json').read_bytes())
    need(release['authorized'] is True and release['event_key'] == EVENT
         and release['protocol_sha256'] == expected, 'separate root release')
    source_checks(p)
    py = p['runtime_python']
    need(Path(sys.executable).resolve() == Path(py['path']).resolve(), 'pinned Python path')
    pin('/proc/self/exe', py) if not Path('/proc/self/exe').is_symlink() else pin(Path('/proc/self/exe').resolve(), py)
    return p


def only_lower(kind, soft, hard):
    previous = resource.getrlimit(kind)
    need(all(old == resource.RLIM_INFINITY or old >= new for old, new in zip(previous, (soft, hard))),
         'inherited limit sufficient; do not raise it')
    resource.setrlimit(kind, (soft, hard))


def owned_setup(p, role):
    parent = int(os.environ['WSP_CONCAT_EXPECTED_PARENT_PID'])
    need(os.getppid() == parent, 'original owned parent')
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == parent, 'parent death binding')
    limits = p['resources']
    only_lower(resource.RLIMIT_CPU, limits[role + '_CPU_soft_seconds'], limits[role + '_CPU_hard_seconds'])
    only_lower(resource.RLIMIT_AS, limits[role + '_AS_bytes'], limits[role + '_AS_bytes'])
    only_lower(resource.RLIMIT_FSIZE, limits['single_file_bytes'], limits['single_file_bytes'])
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    need(set(p['cpu_affinity']).issubset(os.sched_getaffinity(0)), 'original available CPU affinity')
    os.sched_setaffinity(0, p['cpu_affinity'])
    def stop(*_):
        raise TimeoutError('fixed owned CPU or wall deadline')
    signal.signal(signal.SIGALRM, stop)
    signal.signal(signal.SIGXCPU, stop)
    signal.alarm(limits[role + '_wall_seconds'])


def runtime_checks(p):
    path = local_pin(p['numeric_runtime_manifest'])
    manifest = json.loads(path.read_bytes())
    need(manifest['numpy_version'] == '2.3.5' and manifest['scipy_version'] == '1.17.0', 'actual pinned numeric distributions')
    for identity in manifest['files']:
        pin(identity['path'], identity)
    return len(manifest['files'])


class Budget:
    def __init__(self, p, role, started):
        self.p, self.role, self.started, self.next_rss = p, role, started, 0.

    def __call__(self):
        now = time.monotonic()
        need(now - self.started < self.p['resources'][self.role + '_wall_seconds'], 'fixed worker wall')
        if now >= self.next_rss:
            need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024 <= self.p['resources'][self.role + '_RSS_bytes'], 'observed peak RSS acceptance')
            self.next_rss = now + 0.05
