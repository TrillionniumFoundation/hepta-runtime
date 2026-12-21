"""Bounded I/O, exact identities and lower-only resource limits for this event."""
import sys
sys.dont_write_bytecode = True
import hashlib
import json
import os
import resource
import stat
import sys
import time
import signal
from pathlib import Path


class ContractFailure(RuntimeError):
    pass


def parent_death_guard():
    """Terminate this child if its real parent disappears; do not daemonize."""
    import ctypes
    parent = os.getppid()
    if parent <= 1:
        raise ContractFailure('REQUIRES_LIVE_PARENT')
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        raise ContractFailure('PARENT_DEATH_BINDING')


def stable_pin(path, max_bytes=536870912):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        a = os.fstat(fd)
        if not stat.S_ISREG(a.st_mode) or a.st_nlink != 1 or a.st_size > max_bytes:
            raise ContractFailure('REGULAR_SINGLE_LINK_OR_BYTE_LIMIT:' + str(path))
        h = hashlib.sha256()
        n = 0
        while True:
            b = os.read(fd, 1048576)
            if not b:
                break
            h.update(b)
            n += len(b)
        z = os.fstat(fd)
        key = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if key(a) != key(z) or n != a.st_size:
            raise ContractFailure('FILE_CHANGED_DURING_READ:' + str(path))
        return {'path': str(path), 'bytes': n, 'sha256': h.hexdigest(),
                'stat': {'dev': a.st_dev, 'inode': a.st_ino, 'mtime_ns': a.st_mtime_ns, 'ctime_ns': a.st_ctime_ns}}
    finally:
        os.close(fd)


def verify_pin(expected, max_bytes=536870912):
    got = stable_pin(expected['path'], max_bytes)
    if any(got[k] != expected[k] for k in ('bytes', 'sha256')):
        raise ContractFailure('PIN_MISMATCH:' + expected['path'])
    return got


def read_json_pin(expected, max_bytes=1048576):
    before = verify_pin(expected, max_bytes)
    data = Path(expected['path']).read_bytes()
    if len(data) != before['bytes'] or hashlib.sha256(data).hexdigest() != before['sha256']:
        raise ContractFailure('JSON_SECOND_READ_CHANGED')
    return json.loads(data)


def put_json(path, obj):
    data = (json.dumps(obj, indent=2, sort_keys=True) + '\n').encode()
    with Path(path).open('xb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    return stable_pin(path)


def lower_limit(which, soft, hard):
    old_soft, old_hard = resource.getrlimit(which)
    if old_soft != resource.RLIM_INFINITY and soft > old_soft:
        raise ContractFailure('WOULD_RAISE_EXISTING_SOFT_LIMIT')
    if old_hard != resource.RLIM_INFINITY and hard > old_hard:
        raise ContractFailure('WOULD_RAISE_EXISTING_HARD_LIMIT')
    resource.setrlimit(which, (soft, hard))


def cpu_total():
    own = resource.getrusage(resource.RUSAGE_SELF)
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    return own.ru_utime + own.ru_stime + children.ru_utime + children.ru_stime


def freeze_environment(root):
    # Do not alter HOME or system interpreter settings. All writable caches and
    # temporary paths are explicitly inside this new task-owned root.
    environment = dict(os.environ)
    for key in ('PYTHONPATH', 'PYTHONHOME', 'PYTHONHASHSEED', 'PIP_INDEX_URL', 'PIP_EXTRA_INDEX_URL', 'PIP_TARGET', 'PIP_PREFIX'):
        environment.pop(key, None)
    environment.update({
        'PYTHONNOUSERSITE': '1', 'PYTHONDONTWRITEBYTECODE': '1',
        'SOURCE_DATE_EPOCH': '1797724800',
        'PIP_NO_INDEX': '1', 'PIP_DISABLE_PIP_VERSION_CHECK': '1',
        'PIP_CONFIG_FILE': os.devnull, 'PIP_NO_CACHE_DIR': '1',
        'TMPDIR': str(root / 'tmp'), 'XDG_CACHE_HOME': str(root / 'cache'),
        'OMP_NUM_THREADS': '1', 'OPENBLAS_NUM_THREADS': '1',
        'MKL_NUM_THREADS': '1', 'NUMEXPR_NUM_THREADS': '1',
        'CUDA_VISIBLE_DEVICES': '', 'HIP_VISIBLE_DEVICES': '', 'ROCR_VISIBLE_DEVICES': '',
        'JAX_PLATFORMS': 'cpu', 'JAX_ENABLE_X64': 'false',
        'JAX_DEFAULT_PRNG_IMPL': 'threefry2x32', 'JAX_DEFAULT_MATMUL_PRECISION': 'highest',
        'XLA_FLAGS': '--xla_cpu_multi_thread_eigen=false intra_op_parallelism_threads=1',
        'SDL_VIDEODRIVER': 'dummy', 'SDL_AUDIODRIVER': 'dummy',
        'PYGAME_HIDE_SUPPORT_PROMPT': '1', 'MPLBACKEND': 'Agg', 'WANDB_MODE': 'disabled',
    })
    return environment


def verify_sources(protocol):
    manifest = read_json_pin(protocol['source_manifest_pin'])
    stage = Path(protocol['stage_root'])
    identities = []
    for entry in manifest['files']:
        relative = Path(entry['relative_path'])
        if relative.is_absolute() or '..' in relative.parts:
            raise ContractFailure('SOURCE_PATH')
        identities.append(verify_pin({'path': str(stage / relative), 'bytes': entry['bytes'], 'sha256': entry['sha256']}, 1048576))
    return identities


def validate_release(protocol, protocol_pin):
    if protocol['status'] != 'APPROVED_ONCE':
        raise ContractFailure('NOT_RELEASED')
    release = read_json_pin(protocol['root_release_pin'])
    if release.get('event_key') != protocol['event_key'] or release.get('decision') != 'APPROVED_ONCE':
        raise ContractFailure('RELEASE_SCOPE')
    draft = read_json_pin(protocol['draft_pin'])
    expected = dict(draft, status='APPROVED_ONCE', root_release_pin=protocol['root_release_pin'], draft_pin=protocol['draft_pin'])
    if expected != protocol or release.get('draft_sha256') != protocol['draft_pin']['sha256']:
        raise ContractFailure('UNAPPROVED_PROTOCOL_CHANGE')
    return {'protocol': protocol_pin, 'release': verify_pin(protocol['root_release_pin'])}


def directory_size(root, maximum):
    total = 0
    for path, dirs, files in os.walk(root, followlinks=False):
        for name in files:
            p = Path(path) / name
            s = p.lstat()
            if stat.S_ISREG(s.st_mode):
                total += s.st_size
                if total > maximum:
                    raise ContractFailure('EVENT_OUTPUT_BYTE_LIMIT')
    return total


def check_no_framework_imports():
    loaded = [n for n in ('jax', 'jaxlib', 'flax', 'numpy', 'torch', 'jax2d', 'kinetix') if n in sys.modules]
    if loaded:
        raise ContractFailure('FRAMEWORK_IMPORT_DURING_INSTALL:' + ','.join(loaded))



def python_runtime_flags():
    record = {name: getattr(sys.flags, name) for name in ('isolated', 'ignore_environment', 'no_user_site', 'dont_write_bytecode', 'hash_randomization')}
    record['sys_dont_write_bytecode'] = sys.dont_write_bytecode
    record['hash_seed_determinism_asserted'] = False
    if any(record[name] != 1 for name in ('isolated', 'ignore_environment', 'no_user_site', 'dont_write_bytecode')) or not sys.dont_write_bytecode:
        raise ContractFailure('REQUIRES_EXPLICIT_ISOLATED_NO_BYTECODE_FLAGS')
    return record
