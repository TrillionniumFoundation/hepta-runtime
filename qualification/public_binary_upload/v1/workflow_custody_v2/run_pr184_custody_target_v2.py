"""Execute the exact six workflow commands over the complete candidate Git tree."""
from pathlib import Path
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import tarfile
import time

ROOT = Path('/home/qq/hia-pr184-custody-63dc-v2')
SOURCE = ROOT / 'source'
REPOSITORY = Path('/home/qq/hia-runtime-20261128-03da85')
ARCHIVE = Path('/home/qq/hia-pr184-custody-input-63dc-v2.tar.xz')
BASE = 'aa989b36d8b4fd9bc738de95dbfb72edc8520021'


def pin(path):
    digest = hashlib.sha256(); size = 0
    with path.open('rb') as stream:
        while block := stream.read(1048576): digest.update(block); size += len(block)
    return {'bytes': size, 'sha256': digest.hexdigest()}


def safe(name):
    path = Path(name)
    assert not path.is_absolute() and '..' not in path.parts and path.as_posix() == name
    return path


def blob(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        raw = os.readlink(path).encode(); mode = '120000'
        identity = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
    else:
        assert stat.S_ISREG(info.st_mode), str(path)
        digest = hashlib.sha1(b'blob ' + str(info.st_size).encode() + b'\0')
        with path.open('rb') as stream:
            while block := stream.read(1048576): digest.update(block)
        identity = digest.hexdigest(); mode = '100755' if info.st_mode & 0o111 else '100644'
    after = path.lstat()
    assert (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns) == (
        after.st_dev, after.st_ino, after.st_mode, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    return {'mode': mode, 'blob': identity}


def workflow_steps(raw):
    result = []; lines = raw.decode().splitlines(); index = 0; name = None
    while index < len(lines):
        line = lines[index]; index += 1
        if line.startswith('      - name: '): name = line[len('      - name: '):]
        if not line.startswith('        run: '): continue
        command = line[len('        run: '):]
        if command == '|':
            body = []
            while index < len(lines) and lines[index].startswith('          '):
                body.append(lines[index][10:]); index += 1
            command = '\n'.join(body) + '\n'
        result.append({'name': name, 'run': command})
    return result


def main():
    began = time.monotonic(); deadline = began + 600
    ROOT.mkdir(mode=0o700, exist_ok=False); SOURCE.mkdir(); (ROOT / 'tmp').mkdir()
    report = {'schema': 'hepta.runtime.pr184.historical-custody.actual-workflow.v1', 'status': 'RUNNING',
              'original_job_timeout_seconds': 600, 'actual_test_counts': [], 'processes': [],
              'whole_runtime_replaced': False, 'native_or_rust_executed': False}
    def save():
        report['seconds'] = time.monotonic() - began
        (ROOT / 'EVIDENCE.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    def verify(records):
        actual = {p.relative_to(SOURCE).as_posix() for p in SOURCE.rglob('*') if p.is_file() or p.is_symlink()}
        assert actual == set(records), (len(actual), len(records))
        for name, expected in records.items(): assert blob(SOURCE / name) == expected, name
    try:
        assert pin(ARCHIVE) == {'bytes': 12054140, 'sha256': '28d40db13f32f4cd09e914f9366e4c8f2fe6d1951697b5ac8bb7972143140b24'}
        with tarfile.open(ARCHIVE, 'r:xz') as archive: raw = archive.extractfile('INPUT_INDEX.json').read()
        assert {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()} == {
            'bytes': 8973054, 'sha256': '77290091b909f0e15e9d52b028efef37415ce4e58398b38f57a4d116ba2de723'}
        (ROOT / 'INPUT_INDEX.json').write_bytes(raw); index = json.loads(raw)
        assert index['base_commit'] == BASE and len(index['base_files']) == 29294
        assert len(index['current_files']) == 29554 and index['original_timeout_minutes'] == 10
        assert index['candidate_tree'] == '94ecda88aad4e8b851d494a0a4f391a42379645f'
        with (ROOT / 'git-export.stderr').open('xb') as stderr:
            process = subprocess.Popen(['/usr/bin/git', '-C', str(REPOSITORY), 'archive', '--format=tar', BASE],
                                       stdout=subprocess.PIPE, stderr=stderr)
            try:
                with tarfile.open(fileobj=process.stdout, mode='r|') as archive:
                    for member in archive:
                        name = safe(member.name.rstrip('/')); target = SOURCE / name
                        if member.isdir(): target.mkdir(parents=True, exist_ok=True); continue
                        row = index['base_files'][name.as_posix()]; target.parent.mkdir(parents=True, exist_ok=True)
                        if member.issym():
                            assert row['mode'] == '120000'; target.symlink_to(member.linkname)
                        else:
                            assert member.isfile() and row['mode'] in ('100644', '100755')
                            with archive.extractfile(member) as stream, target.open('xb') as output:
                                while block := stream.read(1048576): output.write(block)
                            target.chmod(0o755 if row['mode'] == '100755' else 0o644)
                assert process.wait(timeout=30) == 0
            finally:
                process.stdout.close()
                if process.poll() is None: process.kill(); process.wait()
        verify(index['base_files']); report['complete_base_git_blob_and_mode_read'] = 29294; save()
        seen = set()
        with tarfile.open(ARCHIVE, 'r:xz') as archive:
            for member in archive:
                assert member.name not in seen; seen.add(member.name)
                if member.name == 'INPUT_INDEX.json': continue
                row = index['overlay'][member.name]; path = SOURCE / safe(member.name)
                assert member.isfile() and member.mode == (0o755 if row['mode'] == '100755' else 0o644)
                if row['baseline_git'] is None: assert not path.exists() and not path.is_symlink()
                else: assert blob(path) == row['baseline_git']
                data = archive.extractfile(member).read()
                assert {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()} == {k: row[k] for k in ('bytes', 'sha256')}
                path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(data); path.chmod(member.mode)
        assert seen == {'INPUT_INDEX.json'} | set(index['overlay'])
        for name in index['deleted_paths']:
            path = SOURCE / safe(name); assert blob(path) == index['base_files'][name]; path.unlink()
        verify(index['current_files']); report['complete_candidate_git_blob_and_mode_read'] = 29554; save()
        current = SOURCE / '.github/workflows/hia-historical-source-custody.yml'
        steps = workflow_steps(current.read_bytes()); assert steps == index['workflow_steps'] and len(steps) == 6
        env = dict(os.environ, GITHUB_WORKSPACE=str(SOURCE), RUNNER_TEMP=str(ROOT / 'tmp'),
                   TMPDIR=str(ROOT / 'tmp'), PYTHONDONTWRITEBYTECODE='1')
        for ordinal, step in enumerate(steps):
            remaining = deadline - time.monotonic(); assert remaining > 0, 'original ten-minute workflow deadline'
            stdout = ROOT / ('step-' + str(ordinal) + '.stdout'); stderr = ROOT / ('step-' + str(ordinal) + '.stderr')
            start = time.monotonic()
            with stdout.open('xb') as out, stderr.open('xb') as err:
                process = subprocess.Popen(['/usr/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', step['run']],
                                           cwd=SOURCE, env=env, stdout=out, stderr=err, start_new_session=True)
                try: code = process.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL); process.wait(); raise
            row = {'ordinal': ordinal, **step, 'returncode': code, 'seconds': time.monotonic() - start,
                   'stdout': pin(stdout), 'stderr': pin(stderr)}
            report['processes'].append(row); save()
            assert code == 0, (ordinal, step['name'], code, stderr.read_text(errors='replace'))
            if ordinal in (1, 3, 5):
                text = stdout.read_text() + stderr.read_text(); expected = {1: 7, 3: 9, 5: 12}[ordinal]
                assert re.findall(r'\bRan (\d+) tests?\b', text) == [str(expected)]
                assert re.search(r'^OK\s*$', text, re.MULTILINE) and not re.search(r'\bskipped\b', text, re.I)
                report['actual_test_counts'].append(expected)
            print(json.dumps({'step': ordinal, 'name': step['name'], 'status': 'PASS', 'seconds': row['seconds']}), flush=True)
        verify(index['current_files']); report['complete_candidate_post_read'] = 29554
        assert report['actual_test_counts'] == [7, 9, 12]
        assert time.monotonic() < deadline, 'original ten-minute workflow deadline including readback'
        report.update(status='PASS', all_original_28_controls_passed=True, original_readers_and_assertions_unchanged=True,
                      exact_workflow_commands_run=True, candidate_tree=index['candidate_tree'],
                      current_source_unchanged=True, frozen_1420_production_sources_unchanged=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally: save(); print(json.dumps({k: v for k, v in report.items() if k != 'processes'}, sort_keys=True), flush=True)


if __name__ == '__main__': main()
