#!/usr/bin/env python3
"""Independent exact source-only component-custody transition refusal controls."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--runtime', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    root, output = a.runtime.resolve(strict=True), a.output.absolute()
    assert not output.exists() and output.parent.resolve(strict=True) == output.parent and not output.is_relative_to(root)
    runner = 'hia/authoring/current_component_custody/run_source_controls.py'
    old_runner = 'hia/authoring/current_registry_source_v2/retained/authoring/current_component_custody/run_source_controls.py'
    old_test = 'hia/authoring/current_registry_source_v2/retained/tests/test_hia_current_public_build_entry.py'
    test = 'hia/tests/test_hia_current_public_build_entry.py'
    ext = 'hia/authoring/current_service_helper_g3/SOURCE_INVERSE.json'
    files = (runner, old_runner, old_test, test, ext)
    rows = []
    with tempfile.TemporaryDirectory(prefix='component-source-negatives-', dir=output.parent) as folder:
        area = Path(folder)
        fixture = area / 'runtime'
        fixture.mkdir()
        for rel in files:
            dst = fixture / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / rel, dst)
        api = runpy.run_path(str(fixture / runner), run_name='component_source_negatives')
        api['reviewed_test_transition']()
        rows.append({'name': 'exact_reviewed_test_transition', 'passed': True})
        before = {rel: digest((fixture / rel).read_bytes()) for rel in files}
        def mutated(name, rel, fn):
            path = fixture / rel
            raw = path.read_bytes()
            try:
                changed = fn(raw)
                assert changed != raw
                path.write_bytes(changed)
                try:
                    api['reviewed_test_transition']()
                except (AssertionError, ValueError, KeyError):
                    rows.append({'name': name, 'passed': True, 'refused': True})
                else:
                    raise AssertionError('unexpected acceptance: ' + name)
            finally:
                path.write_bytes(raw)
        def mutate_json(raw, fn):
            d = json.loads(raw)
            fn(d['reviewed_copy_extent_extension'])
            return (json.dumps(d, sort_keys=True, indent=2) + '\n').encode()
        mutated('changed_retained_original_runner', old_runner, lambda b: b + b'\n# changed')
        mutated('changed_retained_original_tests', old_test, lambda b: b + b'\n# changed')
        mutated('removed_current_guard_test', test,
                lambda b: b.replace(b'def test_actual_original_process_copy_extent_is_parsed(', b'def no_test_copy_extent('))
        mutated('changed_reviewed_test_transition_commit', ext,
                lambda b: mutate_json(b, lambda v: v.__setitem__('reviewed_runtime_commit', '0'*40)))
        mutated('changed_current_test_digest_even_with_updated_relation', ext,
                lambda b: mutate_json(b, lambda v: v['files'][test]['current'].__setitem__('sha256', '0'*64)))
        mutated('reduced_added_test_domain', ext,
                lambda b: mutate_json(b, lambda v: v['added_public_build_controls'].pop()))
        def output_refusal(name, dest, expected, optimize=False):
            cmd = [sys.executable, '-I', '-B'] + (['-O'] if optimize else []) + [str(fixture / runner), '--output', str(dest)]
            result = subprocess.run(cmd, capture_output=True, check=False)
            assert result.returncode != 0 and expected in result.stderr, name
            rows.append({'name': name, 'passed': True, 'refused': True, 'exit_code': result.returncode})
        inner = fixture / 'forbidden'
        expected = b'fresh canonical evidence outside source repository required'
        output_refusal('inside_repo_refused', inner, expected)
        assert not inner.exists()
        existing = area / 'existing'; existing.mkdir()
        sentinel = existing / 'sentinel'; sentinel.write_bytes(b'unchanged')
        output_refusal('existing_output_refused', existing, expected)
        assert sentinel.read_bytes() == b'unchanged' and list(existing.iterdir()) == [sentinel]
        alias = area / 'alias'; alias.symlink_to(existing, target_is_directory=True)
        output_refusal('symlinked_parent_refused', alias / 'forbidden', expected)
        assert not (existing / 'forbidden').exists()
        optimized = area / 'optimized'
        output_refusal('optimized_assertions_refused', optimized,
                       b'strict source controls require all original assertions', optimize=True)
        assert not optimized.exists()
        assert all(digest((fixture / rel).read_bytes()) == expected for rel, expected in before.items())
        api['reviewed_test_transition']()
    result = {'schema': 'hepta.audit.component-strict-source-control-negatives.v1', 'status': 'PASS',
              'cases': len(rows), 'rows': rows, 'exact_terminal_source_bytes_unchanged': True,
              'native_compiler_calls': 0, 'native_target_calls': 0, 'production_activated': False}
    output.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'cases': len(rows), 'passed': True}))


if __name__ == '__main__':
    main()
