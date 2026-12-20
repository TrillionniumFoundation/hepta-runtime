"""Prepared read-only metadata probe. Does not import numerical frameworks.

The result is NOT a head/physics qualification or a complete numeric profile.
No package is installed, no registry is queried and no GPU API is called.
"""
import hashlib
import importlib.metadata as metadata
import json
import os
from pathlib import Path
import platform
import resource
import sys
import sysconfig
import time

PACKAGES = (
    'jax', 'jaxlib', 'flax', 'numpy', 'chex', 'distrax', 'gymnax', 'jax2d',
    'jaxgl', 'omegaconf', 'Pillow', 'imageio', 'wandb', 'grain', 'zarr',
    'safetensors', 'optax', 'orbax-checkpoint', 'numcodecs', 'scipy',
)

def bounded_text(path, limit=1048576):
    path = Path(path)
    before = path.stat()
    if not path.is_file() or before.st_size > limit:
        raise RuntimeError('METADATA_FILE_BOUND')
    with path.open('rb') as f:
        value = f.read(limit + 1)
    after = path.stat()
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if identity(before) != identity(after) or len(value) != before.st_size:
        raise RuntimeError('METADATA_FILE_CHANGED')
    return value, {'path': str(path.resolve()), 'bytes': len(value),
                   'sha256': hashlib.sha256(value).hexdigest(), 'stat': identity(after)}

def inspect_distribution(name):
    try:
        dist = metadata.distribution(name)
    except metadata.PackageNotFoundError:
        return {'status': 'NOT_INSTALLED'}
    files = list(dist.files or ())
    if len(files) > 20000:
        raise RuntimeError('DISTRIBUTION_FILE_COUNT_BOUND')
    named_metadata = [f for f in files if str(f).endswith(('.dist-info/METADATA', '.egg-info/PKG-INFO'))]
    record = {
        'status': 'METADATA_FOUND_NOT_IMPORTED',
        'distribution_version': dist.version,
        'requires_python': dist.metadata.get('Requires-Python'),
        'requires_dist': dist.metadata.get_all('Requires-Dist') or [],
        'metadata_files': [], 'distribution_file_count': len(files),
    }
    for item in named_metadata:
        _, receipt = bounded_text(dist.locate_file(item))
        record['metadata_files'].append(receipt)
    record['metadata_file_pin_complete'] = len(record['metadata_files']) == 1
    if not record['metadata_file_pin_complete']:
        record['status'] = 'VERSION_ONLY_METADATA_CONTAINER_NOT_PINNED'
        record['not_qualified'] = True
    return record

def main(output):
    entry = time.perf_counter()
    before_modules = sorted(sys.modules)
    result = {
        'status': 'READ_ONLY_METADATA_ONLY',
        'python_version': sys.version,
        'python_executable': str(Path(sys.executable).resolve()),
        'python_implementation': platform.python_implementation(),
        'SOABI': sysconfig.get_config_var('SOABI'),
        'platform': sysconfig.get_platform(),
        'machine': platform.machine(),
        'packages': {name: inspect_distribution(name) for name in PACKAGES},
        'resource_limits': {name: list(resource.getrlimit(getattr(resource, name)))
                            for name in ('RLIMIT_CPU', 'RLIMIT_AS', 'RLIMIT_FSIZE')},
        'affinity': sorted(os.sched_getaffinity(0)),
        'no_framework_or_GPU_api_requested': True,
        'framework_module_names_already_loaded_at_entry': [m for m in before_modules
            if m.split('.')[0] in ('jax', 'jaxlib', 'numpy', 'flax', 'torch', 'kinetix')],
        'limitations': ['Not a complete library/image numeric profile.',
                       'Metadata availability does not establish import or compilation compatibility.',
                       'No model, tensor, environment reset, simulation, RNG or optimizer executed.'],
    }
    newly_loaded = sorted(set(sys.modules) - set(before_modules))
    result['framework_module_names_newly_loaded'] = [m for m in newly_loaded
        if m.split('.')[0] in ('jax', 'jaxlib', 'numpy', 'flax', 'torch', 'kinetix')]
    if result['framework_module_names_newly_loaded']:
        raise RuntimeError('UNEXPECTED_FRAMEWORK_IMPORT')
    result['probe_wall_before_final_write_seconds'] = time.perf_counter() - entry
    data = (json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode()
    if len(data) > 524288:
        raise RuntimeError('OUTPUT_BOUND')
    with Path(output).open('xb') as f:
        f.write(data)
    print(json.dumps({'status': result['status'], 'output_bytes': len(data),
                      'output_sha256': hashlib.sha256(data).hexdigest(),
                      'framework_imports': 0, 'GPU_queries': 0, 'model_or_simulation_calls': 0}))

if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Explicit approved output path required; preparation does not execute this probe.')
    main(sys.argv[1])
