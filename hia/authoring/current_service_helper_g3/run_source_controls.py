# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Strict source controls for the G3 helper adapter, with complete old inverses."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys
import tempfile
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
    'test_hia_current_public_build_entry': 30,
    'test_hia_current_service_helper': 12,
    'test_hia_current_service_helper_images': 14,
    'test_hia_current_service_helper_graph': 14,
    'test_hia_current_service_helper_g3': 23,
    'test_build_legacy_baseline': 12,
    'test_collect_raw_custody_integration': 3,
}
# This exact reviewed downstream #581 transition is additive to the original
# six historical source inverses; neither provenance can follow a new hash.
HISTORICAL_INVERSE_SHA256 = 'a823539c8ca822d188d123b6f274827a71bc7f47fbe1a3dcab472a9ee68b698d'
COPY_EXTENT_EXTENSION_SHA256 = 'd80843819898ed3d6541a258c11a69d7be8a32915c3daa351c5a4668856ce261'
COPY_EXTENT_BUILD = 'hia/scripts/public_hia_service_build.py'
COPY_EXTENT_TESTS = (
    'hia/tests/test_hia_current_public_build_entry.py',
    'hia/tests/test_hia_current_service_helper_graph.py',
)
COPY_EXTENT_ADDED_CONTROLS = {
    'test_actual_original_process_copy_extent_is_parsed',
    'test_wrong_service_extent_refuses_before_helper_or_public_report',
    'test_same_extent_wrong_hash_still_refuses_before_helper',
    'test_changed_process_extent_or_source_binding_cannot_follow_a_new_image',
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
    paths.update((HERE / 'SOURCE_INVERSE.json', HERE / 'README.md',
                  HERE / 'SOURCE_CONTROLS.json', HERE / 'source-controls.stderr'))
    paths.update(HIA / 'authoring/current_registry_source_v2/retained' / name.removeprefix('hia/')
                 for name in COPY_EXTENT_TESTS)
    return paths


def capture(paths):
    return {path.relative_to(REPOSITORY).as_posix(): pin(path.read_bytes()) for path in sorted(paths)}


def canonical_pin(value):
    return pin(json.dumps(value, sort_keys=True, separators=(',', ':'),
                          ensure_ascii=True, allow_nan=False).encode())['sha256']


def transition(before, after, edits):
    forward, restored = before.decode(), after.decode()
    for edit in edits:
        assert forward.count(edit['before']) == 1
        forward = forward.replace(edit['before'], edit['after'], 1)
    for edit in reversed(edits):
        assert restored.count(edit['after']) == 1
        restored = restored.replace(edit['after'], edit['before'], 1)
    assert forward.encode() == after and restored.encode() == before


def control_methods(raw):
    names = [node.name for node in ast.walk(ast.parse(raw))
             if isinstance(node, ast.FunctionDef) and node.name.startswith('test_')]
    assert len(names) == len(set(names))
    return set(names)


def reviewed_copy_extent(inverse, historical_current):
    extension = inverse['reviewed_copy_extent_extension']
    historical = {key: value for key, value in inverse.items()
                  if key != 'reviewed_copy_extent_extension'}
    assert canonical_pin(historical) == HISTORICAL_INVERSE_SHA256
    assert canonical_pin(extension) == COPY_EXTENT_EXTENSION_SHA256
    assert extension['schema'] == 'hepta.runtime.current-service-helper-copy-extent-source-extension.v1'
    assert extension['reviewed_runtime_commit'] == 'ca5fabbcf9d67b3c6affc6553b1d98ae56c1b885'
    assert extension['reviewed_runtime_parent'] == 'cf779f4dc0e862adcce853f3e94778cc71d6a454'
    assert extension['historical_source_inverse_unchanged'] is True
    assert set(extension['files']) == {COPY_EXTENT_BUILD, *COPY_EXTENT_TESTS}
    assert set(extension['added_public_build_controls']) == COPY_EXTENT_ADDED_CONTROLS
    for relative, row in extension['files'].items():
        selected = row['retained_original_current']
        if relative == COPY_EXTENT_BUILD:
            assert selected == {'kind': 'original_six_file_inverse_current'}
            before = historical_current
        else:
            path = 'hia/authoring/current_registry_source_v2/retained/' + relative.removeprefix('hia/')
            assert selected == {'kind': 'original_registry_retained_exact_file', 'path': path}
            before = (REPOSITORY / path).read_bytes()
        after = (REPOSITORY / relative).read_bytes()
        assert pin(before) == row['original_current'] and pin(after) == row['current']
        transition(before, after, row['edits'])
        if relative == COPY_EXTENT_TESTS[0]:
            assert len(control_methods(before)) == 26
            assert control_methods(after) == control_methods(before) | COPY_EXTENT_ADDED_CONTROLS
            assert len(control_methods(after)) == 30
        elif relative == COPY_EXTENT_TESTS[1]:
            assert control_methods(before) == control_methods(after)
            assert len(control_methods(after)) == 14
    return extension


def check_inverses():
    inverse = json.loads((HERE / 'SOURCE_INVERSE.json').read_bytes())
    assert len(inverse['files']) == 6
    for relative, row in inverse['files'].items():
        old = (REPOSITORY / row['original_retained_path']).read_bytes()
        current = (REPOSITORY / relative).read_bytes()
        assert pin(old) == row['original']
        if relative == COPY_EXTENT_BUILD:
            # Reconstruct the unchanged historical current bytes first, then
            # admit the exact reviewed guard on top of that complete inverse.
            historical = old.decode()
            for edit in row['edits']:
                assert historical.count(edit['before']) == 1
                historical = historical.replace(edit['before'], edit['after'], 1)
            current = historical.encode()
            reviewed_copy_extent(inverse, current)
        assert pin(current) == row['current']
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
    if sys.flags.optimize:
        raise RuntimeError('strict source controls require all original assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        help='fresh private evidence directory outside source repository')
    args = parser.parse_args()
    if args.output is None:
        output = Path(tempfile.mkdtemp(prefix='current-service-helper-source-controls-',
                                       dir=REPOSITORY.parent))
    else:
        output = args.output.absolute()
        if (output.parent.resolve(strict=True) != output.parent or output.exists()
                or output.is_relative_to(REPOSITORY)):
            raise ValueError('fresh canonical evidence outside source repository required')
        output.mkdir(mode=0o700)
    before = capture(source_files())
    inverse = check_inverses()
    suites = {name: unittest.defaultTestLoader.loadTestsFromName(name) for name in MODULES}
    counts = {name: suite.countTestCases() for name, suite in suites.items()}
    started = time.monotonic()
    log = output / 'source-controls.stderr'
    with log.open('x') as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.TestSuite(suites.values()))
    after = capture(source_files())
    check_inverses()
    strict = (result.wasSuccessful() and counts == MODULES and result.testsRun == 183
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
        'reviewed_copy_extent_inverse_count': len(inverse['reviewed_copy_extent_extension']['files']),
        'reviewed_copy_extent_inverse_exact': True,
        'reviewed_copy_extent_commit': inverse['reviewed_copy_extent_extension']['reviewed_runtime_commit'],
        'reviewed_added_public_build_controls': sorted(COPY_EXTENT_ADDED_CONTROLS),
        'stderr': pin(log.read_bytes()), 'python_version': sys.version,
        'native_compiler_calls': 0, 'native_target_calls': 0,
        'actual_hepta_core_source_projections': True,
        'synthetic_native_producer_observations': True,
        'public_route_qualified': False, 'whole_runtime_qualified': False,
        'qualified_current_helper_profile_emitted': False, 'production_activated': False,
    }
    with (output / 'SOURCE_CONTROLS.json').open('x') as stream:
        stream.write(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({**{key: value for key, value in report.items() if key != 'source_inputs'},
                      'output_directory': str(output)}, sort_keys=True))
    return 0 if strict else 1


if __name__ == '__main__':
    raise SystemExit(main())
