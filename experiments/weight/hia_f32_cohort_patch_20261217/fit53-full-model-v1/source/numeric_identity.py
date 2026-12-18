"""Pin the actual desktop numerical images without installing dependencies."""
from pathlib import Path
import ctypes
import hashlib
import os
import platform
import struct
import sys

THREAD_KEYS = ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS",
               "NUMEXPR_NUM_THREADS", "VECLIB_MAXIMUM_THREADS", "BLIS_NUM_THREADS")


def image_identity(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    if len(raw) > 64 * 1024 * 1024:
        raise ValueError("NUMERIC_IMAGE_SIZE")
    return {"path": str(path), "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()}


def current(np):
    if any(os.environ.get(k) != "1" for k in THREAD_KEYS):
        raise ValueError("FIXED_THREAD_ENVIRONMENT_REQUIRED")
    if sys.platform != "linux" or sys.float_info.radix != 2 or sys.float_info.mant_dig != 53:
        raise ValueError("LINUX_IEEE_BINARY64_REQUIRED")
    rounding = ctypes.CDLL(None).fegetround
    rounding.argtypes, rounding.restype = [], ctypes.c_int
    if int(rounding()) != 0:
        raise ValueError("ROUND_TO_NEAREST_REQUIRED")
    # Force this probe's BLAS image to be mapped before recording its identity.
    a = np.array([[1., 2.], [3., 4.]], dtype=np.float64)
    if (a @ a).tolist() != [[7., 10.], [15., 22.]]:
        raise ValueError("NUMERIC_PROBE")
    core = np.core._multiarray_umath
    libraries = set()
    for line in Path('/proc/self/maps').read_text().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) != 6 or not fields[5].startswith('/'):
            continue
        path = fields[5]
        if path.endswith(' (deleted)'):
            raise ValueError("MAPPED_IMAGE_DELETED")
        if any(tag in Path(path).name.lower() for tag in (
                'blas', 'lapack', 'gfortran', 'quadmath', 'libm.so',
                'libc.so', 'ld-linux', 'libgcc_s')):
            libraries.add(path)
    if not libraries:
        raise ValueError("BLAS_IMAGE_NOT_OBSERVED")
    threads = next(int(line.split(':', 1)[1]) for line in
                   Path('/proc/self/status').read_text().splitlines()
                   if line.startswith('Threads:'))
    if threads != 1:
        raise ValueError("NUMERIC_PROCESS_NOT_SINGLE_THREADED")
    return {"schema": "hepta.fit53.desktop-numeric-images.v1",
            "python": list(sys.version_info[:3]), "numpy": np.__version__,
            "python_image": image_identity(sys.executable),
            "numpy_init": image_identity(np.__file__),
            "numpy_core": image_identity(core.__file__),
            "numerical_libraries": [image_identity(p) for p in sorted(libraries)],
            "machine": platform.machine(), "byteorder": sys.byteorder,
            "pointer_bits": struct.calcsize('P') * 8,
            "float_mant_dig": sys.float_info.mant_dig, "fegetround": 0,
            "affinity": sorted(os.sched_getaffinity(0)),
            "threads_observed": threads,
            "thread_environment": {k: os.environ[k] for k in THREAD_KEYS},
            "numpy_cpu_features": dict(core.__cpu_features__),
            "claim": "Observed exact images and single-thread process; distinct from the earlier local scientific profile"}
