"""Materialize one exact local validation commit in a fresh desktop worktree."""
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import time

BASE = Path('<private-path-007>/source')
os.umask(0o022)
AREA = Path(tempfile.mkdtemp(prefix='hia-runtime-preflight-fcb-recovery-20261209-', dir='/tmp'))
SOURCE, EVIDENCE = AREA / 'source', AREA / 'evidence'
EVIDENCE.mkdir()
START = time.monotonic()
RESULT = {'schema': 'hepta.runtime.exact-metadata-preflight-capture.v1',
          'status': 'RUNNING', 'area': str(AREA), 'source': str(SOURCE),
          'commit': PAYLOAD['commit'], 'tree': PAYLOAD['tree'],
          'parent_commit': PAYLOAD['parent_commit'], 'parent_tree': PAYLOAD['parent_tree'],
          'previous_unknown_launch': PAYLOAD['previous_unknown_launch'],
          'inputs_read_from_old_working_tree_or_head': False,
          'current_product_qualified': False, 'inherited_300_second_job_qualified': False,
          'host_global_configuration_changed': False, 'validation_process_umask': '0o022'}

def git(root, *args, data=None):
    return subprocess.run(['git', '-C', str(root), *args], input=data, capture_output=True,
                          check=True, timeout=60).stdout

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def physical(root, tree):
    rows = []
    for line in git(root, 'ls-tree', '-rz', tree).split(b'\0'):
        if not line:
            continue
        header, name = line.split(b'\t', 1)
        mode, kind, blob = header.decode().split()
        name = name.decode()
        assert kind == 'blob' and mode in ('100644', '100755')
        path = root / name
        before = path.lstat()
        assert path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        assert stat.S_IMODE(before.st_mode) == (0o755 if mode == '100755' else 0o644), name
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        stamp = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_uid,
                              item.st_nlink, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
        try:
            assert stamp(os.fstat(descriptor)) == stamp(before)
            remaining, chunks = before.st_size + 1, []
            while remaining:
                chunk = os.read(descriptor, min(remaining, 1024 * 1024))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b''.join(chunks)
            assert len(raw) == before.st_size and stamp(os.fstat(descriptor)) == stamp(before)
            assert stamp(path.lstat()) == stamp(before)
        finally:
            os.close(descriptor)
        pin = identity(raw)
        assert pin['git_blob'] == blob, name
        rows.append({'path': name, 'mode': mode, **pin})
    return rows

def save():
    RESULT['elapsed_seconds'] = time.monotonic() - START
    (EVIDENCE / 'CAPTURE.json').write_text(json.dumps(RESULT, sort_keys=True, indent=2) + '\n')

print(json.dumps({'phase': 'capture-started', 'area': str(AREA)}), flush=True)
try:
    # Recover from immutable named Git objects, never from the old working
    # tree or its HEAD; the retired launch's historical effects stay unknown.
    parent_raw = git(BASE, 'cat-file', 'commit', PAYLOAD['parent_commit'])
    assert parent_raw == base64.b64decode(PAYLOAD['parent_raw_commit_base64'], validate=True)
    assert hashlib.sha256(parent_raw).hexdigest() == PAYLOAD['parent_raw_commit_sha256']
    assert parent_raw.startswith(('tree ' + PAYLOAD['parent_tree'] + '\n').encode())
    tree_raw = git(BASE, 'ls-tree', '-rz', PAYLOAD['parent_commit'])
    entries = []
    for line in tree_raw.split(b'\0'):
        if not line:
            continue
        header, name = line.split(b'\t', 1)
        mode, kind, blob = header.decode().split()
        name = name.decode()
        relative = Path(name)
        assert kind == 'blob' and mode in ('100644', '100755')
        assert not relative.is_absolute() and '..' not in relative.parts and relative.as_posix() == name
        assert '\n' not in name and '\r' not in name and '\t' not in name and not name.startswith('"')
        entries.append((name, mode, blob))
    assert len(entries) == 8455
    archive = Path(PAYLOAD['archive_path'])
    archive_raw = archive.read_bytes()
    assert len(archive_raw) == PAYLOAD['archive']['bytes']
    assert hashlib.sha256(archive_raw).hexdigest() == PAYLOAD['archive']['sha256']
    SOURCE.mkdir()
    git(SOURCE, 'init', '-q')
    process = subprocess.Popen(['git', '-C', str(BASE), 'cat-file', '--batch'],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for name, mode, blob in entries:
            process.stdin.write((blob + '\n').encode())
            process.stdin.flush()
            header = process.stdout.readline().decode().strip().split()
            assert len(header) == 3 and header[:2] == [blob, 'blob']
            raw = process.stdout.read(int(header[2]))
            assert process.stdout.read(1) == b'\n' and identity(raw)['git_blob'] == blob
            path = SOURCE / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as output:
                output.write(raw)
            path.chmod(0o755 if mode == '100755' else 0o644)
        process.stdin.close()
        assert process.wait(timeout=10) == 0 and not process.stderr.read()
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=3)
        process.stdout.close()
        process.stderr.close()
    paths = ''.join(name + '\n' for name, _, _ in entries).encode()
    hashes = git(SOURCE, 'hash-object', '-w', '--no-filters', '--stdin-paths', data=paths).decode().splitlines()
    assert hashes == [blob for _, _, blob in entries]
    index = ''.join(mode + ' ' + blob + '\t' + name + '\n' for name, mode, blob in entries).encode()
    git(SOURCE, 'update-index', '--index-info', data=index)
    assert git(SOURCE, 'write-tree').decode().strip() == PAYLOAD['parent_tree']
    assert git(SOURCE, 'hash-object', '-t', 'commit', '-w', '--stdin', data=parent_raw).decode().strip() == PAYLOAD['parent_commit']
    git(SOURCE, '-c', 'core.hooksPath=/dev/null', 'checkout', '--detach', PAYLOAD['parent_commit'])
    before_base = physical(SOURCE, 'HEAD')
    expected = {item['path']: item for item in PAYLOAD['changed']}
    with tarfile.open(archive, 'r:gz') as stream:
        members = stream.getmembers()
        assert len(members) == len(expected) == 7 and {item.name for item in members} == set(expected)
        for member in members:
            row = expected[member.name]
            assert member.isfile() and member.mode == (0o755 if row['mode'] == '100755' else 0o644)
            raw = stream.extractfile(member).read()
            assert identity(raw) == {key: row[key] for key in ('bytes', 'sha256', 'git_blob')}
            path = SOURCE / member.name
            assert path.is_file() and not path.is_symlink()
            path.write_bytes(raw)
            path.chmod(member.mode)
    paths = ''.join(name + '\n' for name in expected).encode()
    hashes = git(SOURCE, 'hash-object', '-w', '--no-filters', '--stdin-paths', data=paths).decode().splitlines()
    assert hashes == [row['git_blob'] for row in expected.values()]
    index = ''.join(row['mode'] + ' ' + row['git_blob'] + '\t' + name + '\n'
                    for name, row in expected.items()).encode()
    git(SOURCE, 'update-index', '--index-info', data=index)
    assert git(SOURCE, 'write-tree').decode().strip() == PAYLOAD['tree']
    raw = base64.b64decode(PAYLOAD['raw_commit_base64'], validate=True)
    assert len(raw) == PAYLOAD['raw_commit_bytes']
    assert hashlib.sha256(raw).hexdigest() == PAYLOAD['raw_commit_sha256']
    assert git(SOURCE, 'hash-object', '-t', 'commit', '-w', '--stdin', data=raw).decode().strip() == PAYLOAD['commit']
    git(SOURCE, '-c', 'core.hooksPath=/dev/null', 'checkout', '--detach', PAYLOAD['commit'])
    assert git(SOURCE, 'rev-parse', 'HEAD^').decode().strip() == PAYLOAD['parent_commit']
    rows = physical(SOURCE, 'HEAD')
    encoded = (json.dumps(rows, sort_keys=True, indent=2) + '\n').encode()
    assert len(rows) == PAYLOAD['files'] and sum(item['bytes'] for item in rows) == PAYLOAD['bytes']
    assert len(encoded) == PAYLOAD['source_manifest']['bytes']
    assert hashlib.sha256(encoded).hexdigest() == PAYLOAD['source_manifest']['sha256']
    (EVIDENCE / 'SOURCE_MANIFEST.json').write_bytes(encoded)
    assert {row['path']: row for row in rows if row['path'] not in expected} == {row['path']: row for row in before_base if row['path'] not in expected}
    assert not git(SOURCE, 'status', '--porcelain=v1', '--untracked-files=all')
    RESULT.update(status='PASS', files=len(rows), bytes=sum(item['bytes'] for item in rows),
                  source_manifest=PAYLOAD['source_manifest'], parent_objects_independently_captured=True, old_working_tree_not_written=True,
                  actual_git_commit_and_tree_exact=True, canonical_regular_single_link_all=True,
                  changed=PAYLOAD['changed'])
except BaseException as error:
    RESULT['status'] = 'FAIL'
    RESULT['error'] = repr(error)
finally:
    save()
    print(json.dumps({'phase': 'capture-terminal', 'area': str(AREA), 'status': RESULT['status'],
                      'elapsed_seconds': RESULT['elapsed_seconds'], 'error': RESULT.get('error')}, sort_keys=True), flush=True)
if RESULT['status'] != 'PASS':
    raise SystemExit(1)
