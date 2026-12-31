# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Strict source controls for the G3 helper adapter, with complete old inverses."""
import hashlib
import json
from pathlib import Path
import sys
import time
import unittest

HERE = Path(__file__).resolve().parent
HIA = HERE.parents[1]
REPOSITORY = HIA.parent
MODULES = {
    'test_hia_current_paired_audit': 30,
    'test_hia_current_public_g3': 15,
    'test_hia_current_build_custody': 12,
    'test_hia_current_pack_custody': 6,
    'test_hia_current_public_g3_entry': 12,
    'test_hia_current_public_build_entry': 26,
    'test_hia_current_service_helper': 12,
    'test_hia_current_service_helper_images': 14,
    'test_hia_current_service_helper_graph': 14,
    'test_hia_current_service_helper_g3': 23,
    'test_build_legacy_baseline': 12,
    'test_collect_raw_custody_integration': 3,
}
sys.dont_write_bytecode = True
sys.path[:0] = [str(HIA / 'tests'), str(HIA / 'scripts'), str(HERE)]


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def source_files():
    roots = ['scripts', 'native', 'authoring/public_hia_service_current',
             'authoring/current_public_compiler', 'authoring/service_status',
             'authoring/public_hia_service_default_v1', 'asm']
    paths = {path for root in roots for path in (HIA / root).rglob('*')
             if path.is_file() and '__pycache__' not in path.parts and path.suffix != '.pyc'}
    paths.update(path for path in HERE.rglob('*.py') if '__pycache__' not in path.parts)
    paths.update(HIA / 'tests' / (name + '.py') for name in MODULES if name.startswith('test_hia_'))
    paths.update((HERE / 'SOURCE_INVERSE.json', HERE / 'README.md'))
    return paths


def capture(paths):
    return {path.relative_to(REPOSITORY).as_posix(): pin(path.read_bytes()) for path in sorted(paths)}


def check_inverses():
    inverse = json.loads((HERE / 'SOURCE_INVERSE.json').read_bytes())
    assert len(inverse['files']) == 6
    for relative, row in inverse['files'].items():
        old = (REPOSITORY / row['original_retained_path']).read_bytes()
        current = (REPOSITORY / relative).read_bytes()
        assert pin(old) == row['original'] and pin(current) == row['current']
        forward, restored = old.decode(), current.decode()
        for edit in row['edits']:
            assert forward.count(edit['before']) == 1
            forward = forward.replace(edit['before'], edit['after'], 1)
        for edit in reversed(row['edits']):
            assert restored.count(edit['after']) == 1
            restored = restored.replace(edit['after'], edit['before'], 1)
        assert forward.encode() == current and restored.encode() == old
    return inverse


def main():
    before = capture(source_files())
    inverse = check_inverses()
    suites = {name: unittest.defaultTestLoader.loadTestsFromName(name) for name in MODULES}
    counts = {name: suite.countTestCases() for name, suite in suites.items()}
    started = time.monotonic()
    log = HERE / 'source-controls.stderr'
    with log.open('w') as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.TestSuite(suites.values()))
    after = capture(source_files())
    check_inverses()
    strict = (result.wasSuccessful() and counts == MODULES and result.testsRun == 179
              and not result.skipped and not result.expectedFailures
              and not result.unexpectedSuccesses and before == after)
    report = {
        'schema': 'hepta.runtime.current-service-helper-g3-source-controls.v1',
        'status': 'PASS' if strict else 'FAIL', 'modules': counts,
        'tests_run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
        'skips': len(result.skipped), 'expected_failures': len(result.expectedFailures),
        'unexpected_successes': len(result.unexpectedSuccesses),
        'seconds': time.monotonic() - started, 'source_inputs': before,
        'all_source_inputs_terminal_reread': before == after,
        'whole_original_inverse_count': len(inverse['files']), 'whole_original_inverse_exact': True,
        'stderr': pin(log.read_bytes()), 'python_version': sys.version,
        'native_compiler_calls': 0, 'native_target_calls': 0,
        'actual_hepta_core_source_projections': True,
        'synthetic_native_producer_observations': True,
        'public_route_qualified': False, 'whole_runtime_qualified': False,
        'qualified_current_helper_profile_emitted': False, 'production_activated': False,
    }
    (HERE / 'SOURCE_CONTROLS.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: value for key, value in report.items() if key != 'source_inputs'}, sort_keys=True))
    return 0 if strict else 1


if __name__ == '__main__':
    raise SystemExit(main())
