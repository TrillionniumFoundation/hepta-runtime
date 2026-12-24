# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run strict source-only controls and retain their exact scope and input pins."""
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
    'test_hia_current_component_custody': 13,
    'test_hia_current_build_custody': 12,
    'test_hia_current_public_g3_entry': 12,
    'test_hia_current_public_build_entry': 30,
    'test_hia_current_public_g3': 15,
    'test_hia_current_compiler_profiles': 6,
}
HISTORICAL_INVERSE_SHA256 = '2b9d32f6b359c4d33cca9e7092da6a66a1611d1e9c5187763b9a9006e72de598'
HISTORICAL_RUNNER = HIA / 'authoring/current_registry_source_v2/retained/authoring/current_component_custody/run_source_controls.py'
HISTORICAL_RUNNER_SHA256 = '00f0b376cdf99b9c4229ae6df1990ec4e75fb3db1e663b01a97e6464ff633fdc'
REVIEWED_INVERSE = HIA / 'authoring/current_service_helper_g3/SOURCE_INVERSE.json'
REVIEWED_EXTENSION_SHA256 = 'd80843819898ed3d6541a258c11a69d7be8a32915c3daa351c5a4668856ce261'
PUBLIC_TEST = 'hia/tests/test_hia_current_public_build_entry.py'
HISTORICAL_PUBLIC_TEST = HIA / 'authoring/current_registry_source_v2/retained/tests/test_hia_current_public_build_entry.py'
ADDED_PUBLIC_BUILD_TESTS = {
    'test_actual_original_process_copy_extent_is_parsed',
    'test_wrong_service_extent_refuses_before_helper_or_public_report',
    'test_same_extent_wrong_hash_still_refuses_before_helper',
    'test_changed_process_extent_or_source_binding_cannot_follow_a_new_image',
}
sys.dont_write_bytecode = True
sys.path[:0] = [str(HIA / 'tests'), str(HIA / 'scripts')]


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def control_methods(raw):
    names = [node.name for node in ast.walk(ast.parse(raw))
             if isinstance(node, ast.FunctionDef) and node.name.startswith('test_')]
    assert len(names) == len(set(names))
    return set(names)


def reviewed_test_transition():
    assert pin(HISTORICAL_RUNNER.read_bytes())['sha256'] == HISTORICAL_RUNNER_SHA256
    value = json.loads(REVIEWED_INVERSE.read_bytes())['reviewed_copy_extent_extension']
    digest = pin(json.dumps(value, sort_keys=True, separators=(',', ':'),
                           ensure_ascii=True, allow_nan=False).encode())['sha256']
    assert digest == REVIEWED_EXTENSION_SHA256
    assert value['reviewed_runtime_commit'] == 'ca5fabbcf9d67b3c6affc6553b1d98ae56c1b885'
    assert value['reviewed_runtime_parent'] == 'cf779f4dc0e862adcce853f3e94778cc71d6a454'
    assert set(value['added_public_build_controls']) == ADDED_PUBLIC_BUILD_TESTS
    row = value['files'][PUBLIC_TEST]
    assert row['retained_original_current'] == {
        'kind': 'original_registry_retained_exact_file',
        'path': str(HISTORICAL_PUBLIC_TEST.relative_to(REPOSITORY)),
    }
    old = HISTORICAL_PUBLIC_TEST.read_bytes()
    raw = (REPOSITORY / PUBLIC_TEST).read_bytes()
    assert pin(old) == row['original_current'] and pin(raw) == row['current']
    # Keep the complete historical public-build source and every test method;
    # admit only the exact reviewed four added fixed-copy controls.
    forward, restored = old.decode('utf-8'), raw.decode('utf-8')
    for edit in row['edits']:
        assert forward.count(edit['before']) == 1
        forward = forward.replace(edit['before'], edit['after'], 1)
    for edit in reversed(row['edits']):
        assert restored.count(edit['after']) == 1
        restored = restored.replace(edit['after'], edit['before'], 1)
    assert forward.encode('utf-8') == raw and restored.encode('utf-8') == old
    assert len(control_methods(old)) == 26
    assert control_methods(raw) == control_methods(old) | ADDED_PUBLIC_BUILD_TESTS
    assert len(control_methods(raw)) == 30


def main():
    if sys.flags.optimize:
        raise RuntimeError('strict source controls require all original assertions')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        help='fresh private evidence directory outside source repository')
    args = parser.parse_args()
    if args.output is None:
        output = Path(tempfile.mkdtemp(prefix='current-component-source-controls-',
                                       dir=REPOSITORY.parent))
    else:
        output = args.output.absolute()
        if (output.parent.resolve(strict=True) != output.parent or output.exists()
                or output.is_relative_to(REPOSITORY)):
            raise ValueError('fresh canonical evidence outside source repository required')
        output.mkdir(mode=0o700)
    paths = set((HIA / 'scripts').rglob('*.py'))
    paths.update(HIA / 'tests' / (name + '.py') for name in MODULES)
    paths.update(HERE.glob('original/*.py'))
    paths.update((Path(__file__).resolve(), HERE / 'SOURCE_INVERSE.json',
        HERE / 'SOURCE_CONTROLS.json', HERE / 'source-controls.stderr',
        HISTORICAL_RUNNER, HISTORICAL_PUBLIC_TEST, REVIEWED_INVERSE,
        HIA / 'native/runtime_mcp_sources.json', HIA / 'native/public_hia_service_compiler.json',
        HIA / 'scripts/PUBLIC_CURRENT_COMPONENT_CUSTODY.md'))
    before = {str(path.relative_to(REPOSITORY)): pin(path.read_bytes()) for path in sorted(paths)}
    inverse_raw = (HERE / 'SOURCE_INVERSE.json').read_bytes()
    assert pin(inverse_raw)['sha256'] == HISTORICAL_INVERSE_SHA256
    inverse = json.loads(inverse_raw)
    reviewed_test_transition()
    for relative, row in inverse['files'].items():
        old = (REPOSITORY / row['original_retained_path']).read_bytes()
        raw = (REPOSITORY / relative).read_bytes()
        assert pin(old) == row['original'] and pin(raw) == row['current']
        restored = raw.decode('utf-8')
        for edit in reversed(row['edits']):
            assert restored.count(edit['after']) == 1
            restored = restored.replace(edit['after'], edit['before'], 1)
        assert restored.encode('utf-8') == old
        forward = old.decode('utf-8')
        for edit in row['edits']:
            assert forward.count(edit['before']) == 1
            forward = forward.replace(edit['before'], edit['after'], 1)
        assert forward.encode('utf-8') == raw
    started = time.monotonic()
    suites = {name: unittest.defaultTestLoader.loadTestsFromName(name) for name in MODULES}
    counts = {name: suite.countTestCases() for name, suite in suites.items()}
    log = output / 'source-controls.stderr'
    with log.open('x') as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.TestSuite(suites.values()))
    after = {str(path.relative_to(REPOSITORY)): pin(path.read_bytes()) for path in sorted(paths)}
    reviewed_test_transition()
    strict = (result.wasSuccessful() and counts == MODULES and result.testsRun == 88 and not result.skipped
        and not result.expectedFailures and not result.unexpectedSuccesses and before == after)
    report = {'schema': 'hepta.runtime.current-component-custody-source-controls.v1',
        'status': 'PASS' if strict else 'FAIL', 'modules': counts,
        'tests_run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
        'skips': len(result.skipped), 'expected_failures': len(result.expectedFailures),
        'unexpected_successes': len(result.unexpectedSuccesses),
        'seconds': time.monotonic() - started, 'source_inputs': before,
        'all_source_inputs_terminal_reread': before == after,
        'whole_original_inverse_count': len(inverse['files']), 'whole_original_inverse_exact': True,
        'stderr': pin(log.read_bytes()), 'python_version': sys.version,
        'native_compiler_calls': 0, 'native_target_calls': 0, 'actual_assembler_calls': 0,
        'synthetic_producer_and_elf_observations': True, 'public_route_qualified': False,
        'whole_runtime_qualified': False, 'production_activated': False}
    report['reviewed_copy_extent_test_transition_exact'] = True
    report['reviewed_added_public_build_controls'] = sorted(ADDED_PUBLIC_BUILD_TESTS)
    with (output / 'SOURCE_CONTROLS.json').open('x') as stream:
        stream.write(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({**{key: value for key, value in report.items() if key != 'source_inputs'},
                      'output_directory': str(output)}, sort_keys=True))
    return 0 if strict else 1


if __name__ == '__main__':
    raise SystemExit(main())
