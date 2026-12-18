# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run strict source-only controls and retain their exact scope and input pins."""
import hashlib
import json
from pathlib import Path
import sys
import time
import unittest

HERE = Path(__file__).resolve().parent
HIA = HERE.parents[1]
REPOSITORY = HIA.parent
MODULES = (
    'test_hia_current_component_custody',
    'test_hia_current_build_custody',
    'test_hia_current_public_g3_entry',
    'test_hia_current_public_build_entry',
    'test_hia_current_public_g3',
    'test_hia_current_compiler_profiles',
)
sys.dont_write_bytecode = True
sys.path[:0] = [str(HIA / 'tests'), str(HIA / 'scripts')]


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def main():
    paths = set((HIA / 'scripts').rglob('*.py'))
    paths.update(HIA / 'tests' / (name + '.py') for name in MODULES)
    paths.update(HERE.glob('original/*.py'))
    paths.update((Path(__file__).resolve(), HERE / 'SOURCE_INVERSE.json',
        HIA / 'native/runtime_mcp_sources.json', HIA / 'native/public_hia_service_compiler.json',
        HIA / 'scripts/PUBLIC_CURRENT_COMPONENT_CUSTODY.md'))
    before = {str(path.relative_to(REPOSITORY)): pin(path.read_bytes()) for path in sorted(paths)}
    inverse = json.loads((HERE / 'SOURCE_INVERSE.json').read_bytes())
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
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromName(name) for name in MODULES)
    log = HERE / 'source-controls.stderr'
    with log.open('w') as stream:
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    after = {str(path.relative_to(REPOSITORY)): pin(path.read_bytes()) for path in sorted(paths)}
    strict = (result.wasSuccessful() and result.testsRun == 84 and not result.skipped
        and not result.expectedFailures and not result.unexpectedSuccesses and before == after)
    report = {'schema': 'hepta.runtime.current-component-custody-source-controls.v1',
        'status': 'PASS' if strict else 'FAIL', 'modules': list(MODULES),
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
    (HERE / 'SOURCE_CONTROLS.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({key: value for key, value in report.items() if key != 'source_inputs'}, sort_keys=True))
    return 0 if strict else 1


if __name__ == '__main__':
    raise SystemExit(main())
