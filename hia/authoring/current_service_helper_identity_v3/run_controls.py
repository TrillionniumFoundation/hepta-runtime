# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run retained helper controls with complete source and inverse admission."""
import argparse
import contextlib
import hashlib
import importlib
import json
from pathlib import Path
import stat
import sys
import time
import unittest

HERE = Path(__file__).resolve().parent
HIA = HERE.parents[1]
REPOSITORY = HIA.parent
MODULES = {'test_hia_current_service_helper_g3': 20,
           'test_hia_current_helper_content_identity': 15,
           'test_hia_current_service_helper_images': 14,
           'test_hia_current_service_helper': 12,
           'test_hia_current_service_helper_environment': 11}


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def inventory():
    result = {}
    for path in sorted(HIA.rglob('*')):
        if path.is_dir() or '__pycache__' in path.parts or path.suffix == '.pyc':
            continue
        before = path.lstat()
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        assert path.resolve(strict=True) == path
        raw = path.read_bytes()
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        assert tuple(getattr(path.lstat(), key) for key in fields) == tuple(getattr(before, key) for key in fields)
        result[path.relative_to(REPOSITORY).as_posix()] = {
            **pin(raw), 'mode': stat.S_IMODE(before.st_mode)}
    return result


def inverses():
    relation = json.loads((HERE / 'SOURCE_INVERSE.json').read_bytes())
    assert len(relation['files']) == 3
    for name, row in relation['files'].items():
        old = (REPOSITORY / row['original_retained_path']).read_bytes()
        new = (REPOSITORY / name).read_bytes()
        assert pin(old) == row['original'] and pin(new) == row['current']
        forward, inverse = old.decode(), new.decode()
        for before, after in row['changes']:
            assert forward.count(before) == 1
            forward = forward.replace(before, after, 1)
        for before, after in reversed(row['changes']):
            assert inverse.count(after) == 1
            inverse = inverse.replace(after, before, 1)
        assert forward.encode() == new and inverse.encode() == old
    return pin((HERE / 'SOURCE_INVERSE.json').read_bytes())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    output = parser.parse_args().output.absolute()
    assert not output.exists() and not output.is_relative_to(HIA)
    output.mkdir(mode=0o700)
    sys.dont_write_bytecode = True
    sys.path[:0] = [str(HIA / 'tests'), str(HIA / 'scripts')]
    before, inverse = inventory(), inverses()
    suites = {name: unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module(name))
              for name in MODULES}
    counts = {name: suite.countTestCases() for name, suite in suites.items()}
    started = time.monotonic()
    with (output / 'stdout').open('w') as stdout, (output / 'stderr').open('w') as stderr:
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = unittest.TextTestRunner(stream=stderr, verbosity=2).run(unittest.TestSuite(suites.values()))
    after = inventory()
    assert inverses() == inverse
    complete = (counts == MODULES and result.testsRun == sum(MODULES.values())
                and result.wasSuccessful() and not result.skipped
                and not result.expectedFailures and not result.unexpectedSuccesses and before == after)
    report = {'schema': 'hepta.runtime.current-helper-content-identity-source-controls.v1',
        'status': 'PASS' if complete else 'FAIL', 'modules': counts, 'tests_run': result.testsRun,
        'failures': len(result.failures), 'errors': len(result.errors), 'skips': len(result.skipped),
        'expected_failures': len(result.expectedFailures), 'unexpected_successes': len(result.unexpectedSuccesses),
        'seconds': time.monotonic() - started, 'complete_source_bytes_modes_unchanged': before == after,
        'complete_source_files': len(before), 'source_inventory': pin(encode(before)),
        'complete_source_inverse': inverse, 'whole_original_inverses': 3,
        'native_compiler_calls': 0, 'native_target_calls': 0, 'synthetic_native_producers': True,
        'new_native_profile_qualified': False, 'ordinary_route_qualified': False,
        'qualification_transferred': False, 'production_activated': False,
        'stdout': pin((output / 'stdout').read_bytes()), 'stderr': pin((output / 'stderr').read_bytes())}
    (output / 'SOURCE_INPUTS.json').write_bytes(encode(before))
    (output / 'REPORT.json').write_bytes(encode(report))
    print(json.dumps(report, sort_keys=True))
    return 0 if complete else 1


if __name__ == '__main__':
    raise SystemExit(main())
