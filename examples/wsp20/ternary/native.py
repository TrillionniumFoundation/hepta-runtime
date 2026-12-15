"""Borrowed-buffer ABI, finite HIA search, and private reversible controller edits."""
from contextlib import contextmanager
import ctypes as ct
from hashlib import sha256
import json
from pathlib import Path
import time

import numpy as np

ROOT = Path(__file__).resolve().parent
SCALE, MISSING, PAGE = 10**9, -10**15, 1 << 20
RESTRICTIONS = ('full', 'no_first', 'no_reset', 'no_belief', 'constant',
                'call_only', 'put_only', 'require_both')
VARIANTS = [(r, o, e) for r in RESTRICTIONS for o in ('daily', 'hourly')
            for e in ('aggregate', 'delete_one')]
BLANK = sha256(bytes(64)).hexdigest()


def digest(data):
    return sha256(data).hexdigest()


def library():
    record = json.loads((ROOT / 'target' / 'build.json').read_text())
    for filename, key in (('ternary.so', 'shared_sha256'), ('ternary.o', 'object_sha256')):
        if digest((ROOT / 'target' / filename).read_bytes()) != record[key]:
            raise ValueError('native build identity mismatch')
    if digest((ROOT / 'w20_ternary.hepta').read_bytes()) != record['source_sha256']:
        raise ValueError('native source identity mismatch')
    h = ct.CDLL(str(ROOT / 'target' / 'ternary.so'))
    for name, sig in (('eval', 'bbbbiiii'), ('select', 'bbiii'),
                      ('path', 'bbbii'), ('swap', 'bbb')):
        fn = getattr(h, 'w20_ternary_' + name)
        fn.argtypes = [v for a in sig for v in ((ct.c_void_p, ct.c_uint64)
                        if a == 'b' else (ct.c_int64,))]
        # Borrowed-byte ABI packs (ABI error << 32) | Core u32 status.
        # A u32 restype would turn an ABI rejection into apparent success.
        fn.restype = ct.c_uint64
    return h


H = None


def call(name, arrays, *scalars):
    global H
    if H is None:
        H = library()
    addresses = []
    args = []
    mutable = {'eval': (2, 3), 'select': (1,), 'path': (2,), 'swap': (2,)}[name]
    for position, a in enumerate(arrays):
        if (not isinstance(a, np.ndarray) or a.dtype != np.dtype('<i8')
                or not a.flags.c_contiguous or not 0 < a.nbytes <= PAGE):
            raise ValueError('invalid borrowed i64 buffer')
        if position in mutable and not a.flags.writeable:
            raise ValueError('read-only mutable buffer')
        start = a.ctypes.data
        if any(start < end and begin < start + a.nbytes for begin, end in addresses):
            raise ValueError('overlapping borrowed buffers')
        addresses.append((start, start + a.nbytes))
        args.extend((start, a.nbytes))
    if any(not isinstance(x, (int, np.integer)) or not -(1 << 63) <= int(x) < (1 << 63)
           for x in scalars):
        raise ValueError('integer scalar required')
    return getattr(H, 'w20_ternary_' + name)(*args, *map(int, scalars))


def check(status):
    if status:
        raise ValueError('HIA rejected input: ' + str(status))


def evaluate(states, payments, first=0, count=1):
    if states.ndim != 2 or payments.shape != (*states.shape, 12, 2):
        raise ValueError('panel shape')
    days, slots = states.shape
    work = np.zeros(8 + states.size, dtype='<i8')
    out = np.zeros((count, days, 12, 7), dtype='<i8')
    check(call('eval', (states, payments, work, out), first, count, days, slots))
    return out


def search(states, payments, batch=64, keep_metrics=False):
    if not isinstance(batch, int) or not 1 <= batch <= 64:
        raise ValueError('batch size')
    winners = np.zeros((32, 7), dtype='<i8')
    winners[:, 0] = -1
    sha = sha256()
    collected = []
    start = time.monotonic()
    for first in range(0, 6561, batch):
        count = min(batch, 6561 - first)
        scores = evaluate(states, payments, first, count)
        check(call('select', (scores, winners), first, count, states.shape[0]))
        sha.update(scores)
        if keep_metrics:
            collected.append(scores)
    result = {'winners': winners, 'metrics_sha256': sha.hexdigest(),
              'seconds': time.monotonic() - start, 'policies': 6561}
    if keep_metrics:
        result['metrics'] = np.concatenate(collected)
    return result


def image(policy):
    if not isinstance(policy, (int, np.integer)) or not 0 <= policy < 6561:
        raise ValueError('policy id')
    digits = [(int(policy) // (3**k)) % 3 for k in range(8)]
    return np.array([(0, 1, -1)[x] for x in digits], dtype='<i8')


class Preview:
    """Owns a private 64-byte image. Exceptions and success both invert its edit."""
    def __init__(self):
        self._image = np.zeros(8, dtype='<i8')
        self.active = False
        self.applied = self.restored = 0

    def digest(self):
        return digest(self._image)

    @contextmanager
    def apply(self, candidate, trusted_sha):
        if self.active or self.digest() != BLANK:
            raise ValueError('busy or stale preview')
        if (not isinstance(candidate, np.ndarray) or candidate.dtype != np.dtype('<i8')
                or candidate.shape != (8,)):
            raise ValueError('candidate image type')
        candidate = candidate.copy()
        if digest(candidate) != trusted_sha:
            raise ValueError('candidate identity mismatch')
        blank = np.zeros(8, dtype='<i8')
        check(call('swap', (blank, candidate, self._image)))
        self.applied += 1
        try:
            if self.digest() != trusted_sha:
                raise RuntimeError('candidate readback mismatch')
            self.active = True
            yield self
        finally:
            self.active = False
            check(call('swap', (candidate, blank, self._image)))
            self.restored += 1
            if self.digest() != BLANK:
                raise RuntimeError('preview rollback identity mismatch')

    def path(self, states):
        if not self.active or states.ndim != 2:
            raise ValueError('inactive preview or invalid states')
        out = np.zeros_like(states)
        check(call('path', (states, self._image, out), *states.shape))
        return out


def paths(states, policy):
    preview = Preview()
    candidate = image(policy)
    with preview.apply(candidate, digest(candidate)):
        result = preview.path(states)
    return result
