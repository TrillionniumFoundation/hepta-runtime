"""Read the complete executable harness inputs before and after the Rust cell."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

PREFIX = 'tools/audit/discovery_observation_ci/'
FILES = ('SOURCE_BINDING.json', 'observe_original_owner_source.py',
         'run_discovery_rust_controls.py', 'own_discovery_rust_ci.py',
         'observe_discovery_harness.py')
WORKFLOW = '.github/workflows/hia-discovery-observation-rust-38b4.yml'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=('before', 'after'))
    parser.add_argument('--checkout', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--commit', required=True)
    args = parser.parse_args()
    checkout = args.checkout.resolve(strict=True)
    output = args.output.resolve(strict=True)
    assert not output.is_relative_to(checkout)

    def git(*command):
        completed = subprocess.run(['git', *command], cwd=checkout, capture_output=True,
                                   timeout=30, check=True)
        return completed.stdout

    assert git('rev-parse', 'HEAD').decode().strip() == args.commit
    assert not git('status', '--porcelain', '--untracked-files=all')
    assert git('write-tree') == git('rev-parse', 'HEAD^{tree}')
    expected = sorted([PREFIX + name for name in FILES] + [WORKFLOW])
    listing = git('ls-files', '--stage', '-z', '--', *expected)
    rows = {}
    for entry in listing.split(b'\0'):
        if not entry:
            continue
        metadata, raw_path = entry.split(b'\t', 1)
        mode, blob, stage = metadata.split()
        relative = os.fsdecode(raw_path)
        assert mode == b'100644' and stage == b'0' and relative in expected and relative not in rows
        path = checkout / relative
        assert all(not parent.is_symlink() for parent in (path, *path.parents))
        before = path.lstat()
        assert stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o644 and before.st_nlink == 1
        raw = path.read_bytes()
        after = path.lstat()
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        physical = [getattr(after, name) for name in fields]
        assert physical == [getattr(before, name) for name in fields]
        actual = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
        assert actual == blob.decode()
        rows[relative] = {'bytes': len(raw), 'git_blob': actual,
                          'sha256': hashlib.sha256(raw).hexdigest(), 'physical': physical}
    assert sorted(rows) == expected
    if args.phase == 'after':
        assert rows == json.loads((output / 'before-harness.json').read_text())
    with (output / (args.phase + '-harness.json')).open('x') as handle:
        json.dump(rows, handle, indent=2, sort_keys=True)
        handle.write('\n')
        handle.flush()
        os.fsync(handle.fileno())
    print(json.dumps({'phase': args.phase, 'commit': args.commit, 'files': len(rows),
                      'bytes': sum(row['bytes'] for row in rows.values()),
                      'physical_comparison': 'IDENTICAL' if args.phase == 'after' else 'BEFORE_ONLY'}))


if __name__ == '__main__':
    main()
