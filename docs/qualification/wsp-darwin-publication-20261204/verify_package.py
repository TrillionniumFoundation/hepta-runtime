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
    for row in patch['files']:
        if row['path'].endswith('.rs'):
            assert owner['source_before'][row['path']] == row['after_sha256'], row['path']
        if args.repo is not None:
            assert digest(args.repo / row['path']) == row['after_sha256'], row['path']
    print(json.dumps({'qualification_file_count': len(manifest['files']),
                      'production_file_count': len(patch['files']),
                      'storage_checks': 28, 'privacy_checks': 11,
                      'actual_owner_tests': 45, 'package_verified': True,
                      'actual_runtime_source_checked': args.repo is not None,
                      'scope': 'file/source binding only; tests are not rerun'}))


if __name__ == '__main__':
    main()
