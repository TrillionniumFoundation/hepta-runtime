#!/usr/bin/env python3
"""Verify the exported qualification files and optional exact Runtime source."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--repo', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    manifest = json.loads((root / 'MANIFEST.json').read_text())
    for row in manifest['files']:
        relative = PurePosixPath(row['path'])
        assert not relative.is_absolute() and '..' not in relative.parts
        path = root.joinpath(*relative.parts)
        assert path.is_file() and path.stat().st_size == row['bytes'], row['path']
        assert digest(path) == row['sha256'], row['path']
    patch = json.loads((root / 'runtime_patch_manifest.json').read_text())
    assert digest(root / 'runtime_portability.patch') == patch['patch_sha256']
    helper = next(row for row in patch['files']
                  if row['path'] == 'src/mcp/weight_atomic_publish.rs')
    assert digest(root / 'src/weight_atomic_publish.rs') == helper['after_sha256']
    storage = json.loads((root / 'evidence/mac_storage_final.json').read_text())
    privacy = json.loads((root / 'evidence/mac_privacy_final.json').read_text())
    owner = json.loads((root / 'evidence/owner-tests-006.json').read_text())
    assert storage['passed'] == storage['total'] == 28 and storage['all_passed']
    assert privacy['passed'] == privacy['total'] == 11 and privacy['all_passed']
    assert storage['binary_sha256'] == privacy['binary_sha256']
    assert owner['exit_code'] == 0 and owner['sources_unchanged']
    assert owner['summary_lines'] == ['Summary [  13.899s] 45 tests run: 45 passed, 2114 skipped']
    assert owner['source_before'] == owner['source_after']
    assert owner['source_before']['src/mcp/weight_atomic_publish.rs'] == helper['after_sha256']
    linux_root = root / 'evidence/linux'
    linux_source = json.loads((linux_root / 'source-complete-manifest.json').read_text())
    linux_owner = json.loads((linux_root / 'owner-nextest-v2-result.json').read_text())
    linux_build = json.loads((linux_root / 'owner-build-v4-result.json').read_text())
    assert digest(linux_root / 'source-complete-manifest.json') == linux_owner['source_manifest_sha256']
    assert linux_owner['source_file_count'] == len(linux_source['files']) == 623
    assert linux_owner['exit_code'] == linux_build['exit_code'] == 0
    assert linux_owner['source_unchanged'] and linux_owner['test_binary_unchanged']
    assert linux_build['source_unchanged']
    assert linux_owner['portability_patch_sha256'] == patch['patch_sha256']
    assert linux_owner['test_binary_sha256'] == linux_build['test_binaries'][0]['sha256']
    assert linux_owner['source_commit'] == 'f8fef63c51564386f16c7b07d9b0eda1829a8b04'
    assert 'Summary [  11.081s] 39 tests run: 39 passed, 2524 skipped' in (linux_root / 'owner-nextest-v2.stderr').read_text()
    linux_failures = json.loads((linux_root / 'failures.json').read_text())
    assert len(linux_failures['attempts']) == 5
    assert all(row['exit_code'] != 0 for row in linux_failures['attempts'])
    for row in patch['files']:
        if row['path'].endswith('.rs'):
            assert owner['source_before'][row['path']] == row['after_sha256'], row['path']
            assert linux_source['files'][row['path']] == row['after_sha256'], row['path']
        if args.repo is not None:
            assert digest(args.repo / row['path']) == row['after_sha256'], row['path']
    print(json.dumps({'qualification_file_count': len(manifest['files']),
                      'production_file_count': len(patch['files']),
                      'storage_checks': 28, 'privacy_checks': 11,
                      'mac_actual_owner_tests': 45, 'linux_actual_owner_tests': 39,
                      'package_verified': True,
                      'actual_runtime_source_checked': args.repo is not None,
                      'scope': 'file/source binding only; tests are not rerun'}))


if __name__ == '__main__':
    main()
