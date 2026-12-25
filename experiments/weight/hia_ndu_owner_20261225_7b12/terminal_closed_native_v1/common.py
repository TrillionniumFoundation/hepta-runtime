"""Immutable records for the closed-cell native qualification, not an owner grant."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent


def raw_json(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def read_json(path):
    return json.loads(Path(path).read_bytes())


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def put(path, value):
    """Publish once by hard-link; a partial write cannot become the final record."""
    path = Path(path)
    raw = value if type(value) is bytes else raw_json(value)
    fd, temporary = tempfile.mkstemp(prefix='.unpublished-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
        sync_dir(path.parent)
    finally:
        os.unlink(temporary)
    return pin(raw)


def snapshot(path, value):
    """Only SUMMARY is replaceable; immutable events remain separately retained."""
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix='.summary-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw_json(value)); stream.flush(); os.fsync(stream.fileno())
        os.replace(temporary, path)
        sync_dir(path.parent)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def check_sources(require_solver=False):
    freeze = read_json(ROOT / 'SOURCE_FREEZE.json')
    for name, expected in freeze['files'].items():
        if pin((ROOT / name).read_bytes()) != expected:
            raise ValueError('source/input identity changed: ' + name)
    compiler = Path(freeze['compiler_root'])
    for name, expected in freeze['compiler_files'].items():
        if pin((compiler / name).read_bytes()) != expected:
            raise ValueError('unchanged compiler identity mismatch: ' + name)
    if any(compiler.rglob('*.pyc')):
        raise ValueError('unbound compiler bytecode exists; do not delete or use it')
    if any(name.startswith('HEPTA_HIA_') for name in os.environ):
        raise ValueError('selected HIA environment is not this isolated default-source contract')
    if pin(Path(sys.executable).resolve().read_bytes()) != freeze['python_executable']:
        raise ValueError('Python executable changed')
    if pin(Path(freeze['linker']).read_bytes()) != freeze['linker_executable']:
        raise ValueError('linker executable changed')
    if require_solver:
        deps = Path(freeze['solver_root'])
        for name, expected in freeze['solver_files'].items():
            if pin((deps / name).read_bytes()) != expected:
                raise ValueError('original solver file identity mismatch: ' + name)
        if any(deps.rglob('*.pyc')):
            raise ValueError('unbound solver bytecode exists')
    return freeze


def output_root(protocol):
    value = Path(protocol['output_root'])
    if not value.is_absolute() or value.parent.resolve(strict=True) != value.parent:
        raise ValueError('noncanonical isolated output parent')
    return value


def build_artifacts(protocol):
    target = output_root(protocol) / 'build'
    result = read_json(target / 'RESULT.json')
    if not result.get('attempt_completed') or not result.get('qualified'):
        raise ValueError('completed native build is required')
    artifacts = result['artifacts']
    data = {}
    for name, expected in artifacts.items():
        raw = (target / name).read_bytes()
        if pin(raw) != expected:
            raise ValueError('native build artifact changed: ' + name)
        data[name] = raw
    return target, result, data


def disk_preflight(directory, minimum):
    if shutil.disk_usage(directory).free < minimum:
        raise OSError('insufficient task scratch space before dispatch')
