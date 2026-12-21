"""Frozen bootstrap and bounded owned processes. No scientific imports."""
from pathlib import Path
import ctypes
import hashlib
import json
import os
import resource
import signal
import sys
import time
from saved_bytes_io import need, sha, pin_file, pinned

ROOT = Path(__file__).resolve().parents[1]
EVENT = 'wsp4e1f-sb15-fixed-witness-20261221-r1'


def source_checks(p):
    for identity in p['source_pins'].values():
        pinned(ROOT, identity)
    return len(p['source_pins'])


def bootstrap(expected):
    raw = (ROOT / 'preparation/PROTOCOL_FROZEN.private.json').read_bytes()
    need(sha(raw) == expected, 'complete frozen protocol SHA')
    p = json.loads(raw)
    need(p['event_key'] == EVENT, 'single event identity')
    release = json.loads((ROOT / 'preparation/ROOT_RELEASE.json').read_bytes())
    need(release['authorized'] is True and release['event_key'] == EVENT
         and release['protocol_sha256'] == expected, 'independent root release')
    source_checks(p)
    py = p['runtime_python']
    need(Path(sys.executable).resolve() == Path(py['path']).resolve(), 'pinned Python executable')
    need(pin_file(Path('/proc/self/exe').resolve()) == {k: py[k] for k in ('bytes', 'sha256')}, 'Python ELF bytes')
    return p


def only_lower(kind, soft, hard):
    old = resource.getrlimit(kind)
    need(all(a == resource.RLIM_INFINITY or a >= b for a, b in zip(old, (soft, hard))),
         'inherited limit sufficient; never raise a hard limit')
    resource.setrlimit(kind, (soft, hard))


def inherited_worker_limits(p):
    r = p['resources']
    for kind, required in ((resource.RLIMIT_CPU, r['worker_CPU_hard_seconds']),
                           (resource.RLIMIT_AS, r['worker_AS_bytes']),
                           (resource.RLIMIT_FSIZE, r['single_file_bytes'])):
        soft, hard = resource.getrlimit(kind)
        need(all(v == resource.RLIM_INFINITY or v >= required for v in (soft, hard)),
             'pre-Popen inherited limits support frozen child budget')


def apply_limits(p, role):
    r = p['resources']
    only_lower(resource.RLIMIT_CPU, r[role + '_CPU_soft_seconds'], r[role + '_CPU_hard_seconds'])
    only_lower(resource.RLIMIT_AS, r[role + '_AS_bytes'], r[role + '_AS_bytes'])
    only_lower(resource.RLIMIT_FSIZE, r['single_file_bytes'], r['single_file_bytes'])
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    need(set(p['cpu_affinity']).issubset(os.sched_getaffinity(0)), 'available fixed affinity')
    os.sched_setaffinity(0, p['cpu_affinity'])
    def stop(*_):
        raise TimeoutError('fixed CPU/wall deadline')
    for sig in (signal.SIGALRM, signal.SIGXCPU, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, stop)
    signal.alarm(r[role + '_wall_seconds'])


def owned_setup(p, role):
    parent = int(os.environ['WSP_SB_EXPECTED_PARENT_PID'])
    need(os.getppid() == parent, 'original owned parent')
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == parent,
         'Linux parent-death binding')
    apply_limits(p, role)


def runtime_checks(p):
    manifest = json.loads(pinned(ROOT, p['numeric_runtime_manifest']))
    for identity in manifest['files']:
        path = Path(identity['path'])
        need(path.is_file() and not path.is_symlink()
             and pin_file(path) == {k: identity[k] for k in ('bytes', 'sha256')}, 'frozen runtime byte identity')
    return len(manifest['files'])


def import_numeric(p, role):
    need(sys.dont_write_bytecode, 'numeric source imports do not write bytecode')
    empty = ROOT / ('never-created-' + role + '-pycache')
    need(not empty.exists(), 'empty bytecode namespace')
    sys.pycache_prefix = str(empty)
    sys.path.insert(0, p['numeric_site_root'])
    for name, value in p['thread_env'].items():
        need(os.environ.get(name) == value, 'fixed numerical thread environment')
    import numpy as np
    need(np.__version__ == '2.3.5' and Path(np.__file__).resolve().is_relative_to(Path(p['numeric_site_root'])),
         'actual pinned NumPy source location/version')
    need(ctypes.CDLL(None).fegetround() == 0, 'active FE_TONEAREST')
    need(sys.byteorder == 'little' and np.dtype(np.float64).itemsize == 8, 'binary64 ABI')
    return np


def numerical_profile(p, np):
    from threadpoolctl import threadpool_info
    original = json.loads(pinned(ROOT, p['original_numeric_profile']))
    observed = threadpool_info()
    expected = {v['image']['sha256']: v for v in original['threadpool_images']}
    need(observed, 'loaded BLAS profile')
    outputs = []
    for value in observed:
        identity = pin_file(Path(value['filepath']))
        need(identity['sha256'] in expected, 'original BLAS image bytes')
        e = expected[identity['sha256']]
        need(value['num_threads'] == 1 and value['architecture'] == e['architecture']
             and value['internal_api'] == e['internal_api'] and value['version'] == e['version'],
             'original BLAS numerical profile')
        outputs.append({'image': identity, 'threads': value['num_threads'],
                        'architecture': value['architecture'], 'version': value['version']})
    need(ctypes.CDLL(None).fegetround() == 0 and sorted(os.sched_getaffinity(0)) == p['cpu_affinity'],
         'final rounding and affinity')
    return outputs


class Budget:
    def __init__(self, p, role, started):
        self.p, self.role, self.started = p, role, started

    def __call__(self):
        r = self.p['resources']
        need(time.monotonic() - self.started < r[self.role + '_wall_seconds'], 'fixed wall acceptance')
        usage = resource.getrusage(resource.RUSAGE_SELF)
        need(usage.ru_utime + usage.ru_stime <= r[self.role + '_CPU_soft_seconds'], 'observed CPU acceptance')
        need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024 <= r[self.role + '_RSS_bytes'],
             'observed peak RSS acceptance')

