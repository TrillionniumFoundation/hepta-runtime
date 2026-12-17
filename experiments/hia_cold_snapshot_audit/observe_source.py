"""Independent source admission for one fixed cold candidate; no native calls."""
from __future__ import annotations

import argparse
from hashlib import sha1, sha256
import importlib.machinery
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
import time
import traceback
import types
import unittest

COMMIT = 'ce346543d35f1ce21f5322856597e7015815e250'
TREE = 'cf4af12ab51470da3fb5f841a2f12b45d1ded07d'
CONTRACT = 'docs/HIA_SELFHOST_CORE_SUPPORT.json'
CONTRACT_SHA = 'a3458bd111aae446209a8a61948c558f8ed155bfa35f5f7f5bf8860bd57e620d'
MANIFEST_SHA = 'e3229f3134d6d168384cda2f4c8699c808b7c5f0c038753860acb9148a09bbcc'
TESTS = [
    'tests.test_hia_selfhost_source_snapshot',
    'tests.test_hia_selfhost_contract.SelfhostContractTests',
    'tests.test_hia_selfhost.SelfhostSourceTests.test_reference_process_envelopes_refuse_changed_identity_payload_and_provenance',
    'tests.test_hia_selfhost.SelfhostSourceTests.test_qualification_phase_merge_requires_complete_disjoint_boolean_results',
    'tests.test_hia_selfhost.SelfhostSourceTests.test_qualification_phase_inputs_require_pinned_bytes_and_closed_inventory',
    'tests.test_hia_selfhost.SelfhostSourceTests.test_qualification_phase_process_failures_preserve_logs_and_refuse_merge',
]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def git(root, *args):
    env = {'PATH': os.defpath, 'GIT_CONFIG_GLOBAL': os.devnull,
           'GIT_CONFIG_SYSTEM': os.devnull, 'GIT_NO_LAZY_FETCH': '1', 'LC_ALL': 'C'}
    return subprocess.check_output(['git', '--no-replace-objects', '-C', str(root),
        '-c', 'core.fsmonitor=false', *args], env=env, timeout=30)


def inventory(root):
    require(git(root, 'rev-parse', 'HEAD').decode().strip() == COMMIT, 'candidate commit differs')
    require(git(root, 'rev-parse', 'HEAD^{tree}').decode().strip() == TREE, 'candidate tree differs')
    require(git(root, 'status', '--porcelain', '--untracked-files=all') == b'', 'candidate checkout is not clean')
    entries = git(root, 'ls-tree', '-r', '-z', 'HEAD')
    expected = {}
    for row in entries.split(b'\0'):
        if not row:
            continue
        meta, name = row.split(b'\t', 1)
        mode, kind, blob = meta.split(b' ')
        text = name.decode('utf-8')
        path = PurePosixPath(text)
        require(not path.is_absolute() and '..' not in path.parts and '\\' not in text,
                'invalid source path')
        require(mode == b'100644' and kind == b'blob' and text not in expected, 'source entry mode differs')
        expected[text] = blob.decode()
    require(len(expected) == 3492, 'full source tree member count differs')
    actual = {}
    for directory, dirs, files in os.walk(root, followlinks=False):
        parent = Path(directory)
        if parent == root:
            require('.git' in dirs and not (root / '.git').is_symlink(), 'ordinary checkout metadata required')
            dirs.remove('.git')
        for name in dirs:
            require(not (parent / name).is_symlink(), 'source directory link refused')
        for name in files:
            path = parent / name
            rel = path.relative_to(root).as_posix()
            require(rel in expected, 'untracked or ignored extra source member: ' + rel)
            before = path.lstat()
            require(stat.S_ISREG(before.st_mode) and not before.st_mode & 0o111, 'ordinary source file required')
            raw = path.read_bytes()
            after = path.lstat()
            identity = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_size,
                                      value.st_mtime_ns, value.st_ctime_ns)
            require(identity(before) == identity(after) and len(raw) == before.st_size,
                    'source changed during read: ' + rel)
            blob = sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
            require(blob == expected[rel], 'source bytes differ from fixed tree: ' + rel)
            actual[rel] = {'bytes': len(raw), 'sha256': sha256(raw).hexdigest(), 'git_blob': blob}
    require(set(actual) == set(expected), 'missing source tree member')
    require(actual[CONTRACT]['sha256'] == CONTRACT_SHA, 'support contract differs')
    value = json.loads((root / CONTRACT).read_bytes())
    closure = dict(value['source_identity']['files'])
    closure[CONTRACT] = CONTRACT_SHA
    require(len(closure) == 1216, 'source closure size differs')
    require(all(actual[name]['sha256'] == digest for name, digest in closure.items()), 'closure bytes differ')
    manifest_sha = sha256(wire(closure)).hexdigest()
    require(manifest_sha == MANIFEST_SHA, 'complete closure identity differs')
    return {'commit': COMMIT, 'tree': TREE, 'files': actual,
            'closure': closure, 'closure_sha256': manifest_sha,
            'metadata_is_atomic_snapshot': False}


def bind_local_tools(root):
    require('tools' not in sys.modules and 'hepta' not in sys.modules and 'tests' not in sys.modules,
            'foreign cached project module refused')
    directory = root / 'tools'
    require(directory.is_dir() and not directory.is_symlink() and not (directory / '__init__.py').exists(),
            'expected local tools namespace differs')
    module = types.ModuleType('tools')
    module.__package__ = 'tools'
    module.__path__ = [str(directory)]
    module.__spec__ = importlib.machinery.ModuleSpec('tools', loader=None, is_package=True)
    module.__spec__.submodule_search_locations = module.__path__
    sys.modules['tools'] = module
    sys.path.insert(0, str(root))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--compare', type=Path)
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            'isolated no-site no-bytecode interpreter required')
    root = args.source.resolve(strict=True)
    output = args.output.absolute()
    require(not output.exists() and not output.is_relative_to(root), 'fresh external report required')
    output.parent.mkdir(parents=True, exist_ok=True)
    result = {'schema': 'hepta.audit.fixed-source-cold-preflight.v1', 'status': 'STARTED',
        'observer_sha256': sha256(Path(__file__).read_bytes()).hexdigest(),
        'native_candidate_invocations': 0, 'full_cold_runs': 0, 'solver_invocations': 0,
        'python': sys.version, 'argv': sys.argv, 'test_names': TESTS if args.controls else []}
    started = time.monotonic_ns()
    try:
        before = inventory(root)
        result['source'] = before
        if args.compare:
            old = json.loads(args.compare.read_bytes())
            require(old['status'] == 'PASS' and old['source'] == before, 'source differs from preflight')
            result['compared_preflight_sha256'] = sha256(args.compare.read_bytes()).hexdigest()
        if args.controls:
            bind_local_tools(root)
            from tools.hia_selfhost_contract import validate_contract_snapshot
            _, manifest = validate_contract_snapshot(root)
            require(manifest == before['closure'], 'candidate validator differs from independent closure')
            suite = unittest.TestLoader().loadTestsFromNames(TESTS)
            run = unittest.TextTestRunner(verbosity=2).run(suite)
            result['tests'] = {'run': run.testsRun, 'failures': len(run.failures), 'errors': len(run.errors),
                'skipped': len(run.skipped), 'unexpected_successes': len(run.unexpectedSuccesses),
                'expected_failures': len(run.expectedFailures)}
            require(run.wasSuccessful() and run.testsRun == 28 and not run.skipped
                    and not run.expectedFailures and not run.unexpectedSuccesses,
                    'original 28 source controls did not all pass')
            require(inventory(root) == before, 'source changed during controls')
        result['status'] = 'PASS'
    except BaseException as exc:
        result.update(status='HOLD', error={'type': type(exc).__name__, 'message': str(exc),
                                         'traceback': traceback.format_exc()})
    finally:
        result['elapsed_ns'] = time.monotonic_ns() - started
        output.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: result[key] for key in ('status', 'elapsed_ns', 'native_candidate_invocations')}))
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
