"""Load verified direct HIA bytes and enforce exclusive borrowed-buffer shapes."""

import ctypes as ct
from hashlib import sha256
import json
from pathlib import Path
import tempfile

import numpy as np

ROOT = Path(__file__).resolve().parent
COMPILER = '4eb5d1242f49745f5bceb2134e2db5f189952478'
PAGE = 1 << 20
STATUS = {1: 'extent', 2: 'mask', 3: 'nonfinite', 4: 'stale source', 5: 'unauthorized change'}


def digest(body):
    return sha256(body).hexdigest()


class NativeRejected(ValueError):
    def __init__(self, status):
        self.status = int(status)
        reason = 'borrowed-buffer ABI' if self.status >> 32 else STATUS.get(self.status, 'unknown')
        super().__init__(f'HIA rejected {reason}: {self.status}')


def check(status):
    if status:
        raise NativeRejected(status)


class Native:
    """Own one loaded, hash-verified library snapshot; no mutable-path reload."""

    def __init__(self):
        record_bytes = (ROOT / 'target/build.json').read_bytes()
        record = json.loads(record_bytes)
        if (record['schema'] != 'hepta.wsp21.f32.build.v1'
                or record['compiler_commit'] != COMPILER
                or record['exports'] != ['w21_f32_swap']
                or not record['claims']['direct_machine_code']
                or record['claims']['fallback_used']
                or not record['rebuilds_bit_identical']):
            raise ValueError('unqualified native build record')
        paths = {'w21_f32.hepta': 'source_sha256', 'author.py': 'author_sha256',
                 'kernel.author': 'kernel_author_sha256', 'PROFILE.json': 'profile_sha256',
                 'target/f32.o': 'object_sha256', 'target/f32.so': 'shared_sha256'}
        bodies = {}
        for name, field in paths.items():
            bodies[name] = (ROOT / name).read_bytes()
            if digest(bodies[name]) != record[field]:
                raise ValueError('native build identity differs: ' + name)
        # dlopen caches paths. A private copy loads exactly the verified bytes,
        # including when a later build reuses the original target pathname.
        self._lease = tempfile.TemporaryDirectory(prefix='hepta-f32-native-')
        shared = Path(self._lease.name) / 'f32.so'
        shared.write_bytes(bodies['target/f32.so'])
        shared.chmod(0o500)
        self._handle = ct.CDLL(str(shared))
        self.function = self._handle.w21_f32_swap
        self.function.argtypes = [kind for _ in range(4) for kind in (ct.c_void_p, ct.c_uint64)]
        self.function.restype = ct.c_uint64
        self.identity = {'build_record_sha256': digest(record_bytes),
                         'source_sha256': record['source_sha256'],
                         'object_sha256': record['object_sha256'],
                         'machine_text_sha256': record['machine_text_sha256'],
                         'shared_sha256': record['shared_sha256'], 'compiler_commit': COMPILER}

    def swap(self, expected, candidate, allowed, current):
        arrays = (expected, candidate, allowed, current)
        addresses, args = [], []
        for index, array in enumerate(arrays):
            dtype = np.dtype('u1' if index == 2 else '<u4')
            if (not isinstance(array, np.ndarray) or array.dtype != dtype or array.ndim != 1
                    or not array.flags.c_contiguous or not 0 < array.nbytes <= PAGE):
                raise ValueError('invalid borrowed parameter image')
            if index != 2 and array.ctypes.data % 4:
                raise ValueError('unaligned F32 image')
            if index == 3 and not array.flags.writeable:
                raise ValueError('current image must be writable')
            start = array.ctypes.data
            if any(start < end and begin < start + array.nbytes for begin, end in addresses):
                raise ValueError('overlapping borrowed buffers')
            addresses.append((start, start + array.nbytes))
            args.extend((start, array.nbytes))
        if expected.size != candidate.size or expected.size != current.size or allowed.size != expected.size:
            raise ValueError('parameter and permission extents differ')
        # Value, exact-CAS and permission checks belong to HIA, not Python.
        return int(self.function(*args))
