#!/usr/bin/env python3
"""Isolated exact helper source inverse and output-custody negative controls.

Copies only source paths that the original repaired check_inverses reads.
This is source-only testing; no compiler, native service or physical device.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    output = args.output.absolute()
    if output.exists() or output.parent.resolve(strict=True) != output.parent or output.is_relative_to(root):
        raise ValueError('fresh external test evidence required')
    rel_owner = 'hia/authoring/current_service_helper_g3/'
    inverse_rel = rel_owner + 'SOURCE_INVERSE.json'
    runner_rel = rel_owner + 'run_source_controls.py'
    document = json.loads((root / inverse_rel).read_bytes())
    extension = document['reviewed_copy_extent_extension']
    paths = {inverse_rel, runner_rel}
    for rel, row in document['files'].items():
        paths.update((rel, row['original_retained_path']))
    for rel, row in extension['files'].items():
        paths.add(rel)
        retained = row['retained_original_current']
        if retained['kind'] == 'original_registry_retained_exact_file':
            paths.add(retained['path'])
    rows = []
    with tempfile.TemporaryDirectory(prefix='helper-strict-negative-', dir=output.parent) as directory:
        area = Path(directory)
        fixture = area / 'runtime'
        fixture.mkdir()
        for rel in sorted(paths):
            dst = fixture / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / rel, dst)
        api = runpy.run_path(str(fixture / runner_rel), run_name='strict_source_negative_controls')
        api['check_inverses']()
        rows.append({'name': 'unchanged_selected_exact_inverse', 'passed': True})
        before = {rel: pin((fixture / rel).read_bytes()) for rel in paths}
        def negative(name, rel, change):
            p = fixture / rel
            raw = p.read_bytes()
            try:
                p.write_bytes(change(raw))
                try:
                    api['check_inverses']()
                except (AssertionError, ValueError, KeyError):
                    rows.append({'name': name, 'passed': True, 'refused': True})
                else:
                    raise AssertionError(name + ' unexpectedly accepted')
            finally:
                p.write_bytes(raw)
        def change_json(raw, change):
            value = json.loads(raw)
            change(value)
            return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
        build = 'hia/scripts/public_hia_service_build.py'
        entry = 'hia/tests/test_hia_current_public_build_entry.py'
        graph = 'hia/tests/test_hia_current_service_helper_graph.py'
        negative('historical_inverse_mutated', inverse_rel,
                 lambda raw: change_json(raw, lambda d: d['files'][build]['current'].__setitem__('bytes', 18506)))
        negative('reviewed_extension_rehashed_binding', inverse_rel,
                 lambda raw: change_json(raw, lambda d: d['reviewed_copy_extent_extension']['files'][build]['current'].__setitem__('sha256', '0' * 64)))
        negative('reviewed_extension_commit_replaced', inverse_rel,
                 lambda raw: change_json(raw, lambda d: d['reviewed_copy_extent_extension'].__setitem__('reviewed_runtime_commit', '0' * 40)))
        negative('added_guard_method_removed_from_extension', inverse_rel,
                 lambda raw: change_json(raw, lambda d: d['reviewed_copy_extent_extension']['added_public_build_controls'].pop()))
        negative('actual_fixed_extent_changed', build,
                 lambda raw: raw.replace(b'SERVICE_COPY_BYTES = 9128893', b'SERVICE_COPY_BYTES = 9128894'))
        negative('actual_new_guard_control_removed', entry,
                 lambda raw: raw.replace(b'def test_wrong_service_extent_refuses_before_helper_or_public_report(', b'def not_a_test_wrong_extent('))
        negative('actual_helper_unit_fixture_changed', graph,
                 lambda raw: raw.replace(b'stream.truncate(9128893)', b'stream.truncate(9128894)'))
        negative('retained_old_public_test_changed',
                 extension['files'][entry]['retained_original_current']['path'], lambda raw: raw + b'\n# changed')
        negative('retained_original_historical_source_changed',
                 document['files'][build]['original_retained_path'], lambda raw: raw + b'\n# changed')
        assert all(pin((fixture / rel).read_bytes()) == expected for rel, expected in before.items())
        api['check_inverses']()
        def run_output_negative(name, destination, expected, optimize=False):
            command = [sys.executable, '-I', '-B']
            if optimize:
                command.append('-O')
            command += [str(fixture / runner_rel), '--output', str(destination)]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            assert result.returncode != 0 and expected in result.stderr, name
            rows.append({'name': name, 'passed': True, 'refused': True, 'exit': result.returncode})
        inner = fixture / 'not-created'
        run_output_negative('inside_repository_output_refused', inner, b'fresh canonical evidence outside source repository required')
        assert not inner.exists()
        preexisting = area / 'existing'
        preexisting.mkdir()
        sentinel = preexisting / 'sentinel'
        sentinel.write_bytes(b'immutable')
        run_output_negative('existing_output_refused', preexisting, b'fresh canonical evidence outside source repository required')
        assert list(preexisting.iterdir()) == [sentinel] and sentinel.read_bytes() == b'immutable'
        linked = area / 'linked'
        linked.symlink_to(preexisting, target_is_directory=True)
        run_output_negative('symlinked_output_parent_refused', linked / 'new', b'fresh canonical evidence outside source repository required')
        assert not (preexisting / 'new').exists()
        optimized = area / 'optimized-not-created'
        run_output_negative('optimized_assertions_refused', optimized, b'strict source controls require all original assertions', optimize=True)
        assert not optimized.exists()
        assert all(pin((fixture / rel).read_bytes()) == expected for rel, expected in before.items())
        api['check_inverses']()
    report = {'schema': 'hepta.audit.strict-helper-source-control-negatives.v1', 'status': 'PASS',
              'cases': len(rows), 'rows': rows, 'exact_terminal_source_bytes_unchanged': True,
              'native_compiler_calls': 0, 'native_target_calls': 0, 'production_activated': False}
    output.write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'cases': len(rows), 'passed': True}, sort_keys=True))


if __name__ == '__main__':
    main()
