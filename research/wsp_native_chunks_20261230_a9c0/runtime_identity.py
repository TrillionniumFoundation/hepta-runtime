"""Bind the qualified native loader and three direct helper source identities.

This is a declared, deliberately limited source identity boundary.  It does not
close the full transitive Python environment or defend a malicious Python host.
"""
import hashlib
import importlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parent
MANIFEST_NAME = 'RUNTIME_DEPENDENCIES.v2.json'
MANIFEST_SHA256 = 'e036c6a863ba6a389b33412e18e8a9868619d7403686c34ec46091fbb7fc0586'


class RuntimeIdentityError(ValueError):
    """The pinned loader dependency set or actual imported origins differ."""


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _source_identity(path, expected, *, stage, module):
    try:
        actual = sha(path.read_bytes())
    except OSError as error:
        raise RuntimeIdentityError('%s source unavailable: %s' % (stage, module)) from error
    if actual != expected:
        raise RuntimeIdentityError('%s source differs from qualified identity: %s' % (stage, module))
    return actual


def load_qualified_runtime(compiler_root):
    """Verify source files before import and exact imported paths/files afterward.

    Missing or changed dependency sources, a changed manifest, or a cached
    import from another compiler root refuse before any native loader call.
    The returned evidence records only these four modules, not every dependency.
    """
    compiler_root = Path(compiler_root).resolve()
    try:
        raw = (ROOT / MANIFEST_NAME).read_bytes()
    except OSError as error:
        raise RuntimeIdentityError('runtime dependency manifest unavailable') from error
    if sha(raw) != MANIFEST_SHA256:
        raise RuntimeIdentityError('runtime dependency manifest differs from qualified identity')
    manifest = json.loads(raw)
    rows = manifest['modules']
    for row in rows:
        _source_identity(compiler_root / row['relative_path'], row['sha256'],
                         stage='pre-import', module=row['module'])

    # Preserve the caller's path after resolving imports. Existing conflicting
    # module-cache entries are refused by the actual-origin checks below.
    previous_path = sys.path[:]
    sys.path.insert(0, str(compiler_root))
    try:
        modules = {row['module']: importlib.import_module(row['module']) for row in rows}
    finally:
        sys.path[:] = previous_path

    observed = []
    for row in rows:
        module = modules[row['module']]
        actual_file = getattr(module, '__file__', None)
        expected_file = (compiler_root / row['relative_path']).resolve()
        if actual_file is None or Path(actual_file).resolve() != expected_file:
            raise RuntimeIdentityError('imported source path differs from qualified compiler root: ' + row['module'])
        actual = _source_identity(expected_file, row['sha256'],
                                  stage='post-import', module=row['module'])
        observed.append({'module': row['module'], 'source_path': str(expected_file), 'sha256': actual})

    evidence = {'schema': 'hepta.wsp.native-runtime-identity.v2',
                'manifest_sha256': MANIFEST_SHA256,
                'compiler_root': str(compiler_root),
                'modules': observed,
                'pre_import_files_verified': True,
                'post_import_origins_and_files_verified': True,
                'all_runtime_dependencies_closed': False}
    return modules['hepta.hia_agent_runner'], evidence
