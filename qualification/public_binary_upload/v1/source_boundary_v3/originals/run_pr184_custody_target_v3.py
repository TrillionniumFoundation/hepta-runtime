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

ROOT = Path('/home/qq/hia-pr184-custody-63dc-v3')
SOURCE = ROOT / 'candidate'
REPOSITORY = Path('/home/qq/hia-runtime-20261128-03da85')
ARCHIVE = Path('/home/qq/hia-pr184-custody-input-63dc-v3.tar.xz')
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
        assert pin(ARCHIVE) == {'bytes': 12082004, 'sha256': '103b6f2b299b1b110f1eb7905729aa7fd51cca2bbef81496084f9aa1cc837f67'}
        with tarfile.open(ARCHIVE, 'r:xz') as archive: raw = archive.extractfile('INPUT_INDEX.json').read()
        assert {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()} == {
            'bytes': 8992834, 'sha256': 'da8089e74f147891541885b452347610ed14abe56e26617695189c258791733d'}
        (ROOT / 'INPUT_INDEX.json').write_bytes(raw); index = json.loads(raw)
        assert index['base_commit'] == BASE and len(index['base_files']) == 29294
        assert len(index['current_files']) == 29599 and index['original_timeout_minutes'] == 10
        assert index['candidate_tree'] == '5a892108837b011fba2f8b899c65c42c8941f3ec'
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
        verify(index['current_files']); report['complete_candidate_git_blob_and_mode_read'] = 29599; save()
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
        verify(index['current_files']); report['complete_candidate_post_read'] = 29599
        assert report['actual_test_counts'] == [7, 9, 12]
        assert time.monotonic() < deadline, 'original ten-minute workflow deadline including readback'

        report['exact_six_workflow_commands_completed_seconds'] = time.monotonic() - began
        report['additional_entry_processes'] = []
        save()

        def managed(label, command, timeout, cwd=SOURCE, environment=env):
            out = ROOT / (label + '.stdout'); err = ROOT / (label + '.stderr')
            start = time.monotonic()
            with out.open('xb') as stdout, err.open('xb') as stderr:
                process = subprocess.Popen(command, cwd=cwd, env=environment, stdout=stdout,
                    stderr=stderr, start_new_session=True)
                try: code = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL); process.wait(); raise
                finally:
                    row = {'label': label, 'argv': command, 'returncode': process.returncode,
                           'seconds': time.monotonic() - start, 'limit_seconds': timeout,
                           'stdout': pin(out), 'stderr': pin(err)}
                    report['additional_entry_processes'].append(row); save()
            assert code == 0, (label, code, err.read_text(errors='replace'))
            print(json.dumps({'entry': label, 'status': 'PASS', 'seconds': row['seconds']}), flush=True)
            return row

        prefix = SOURCE / 'tests/hia_native/historical_public58'
        managed('current-materialize', ['/usr/bin/python3', '-I', '-B', str(prefix / 'materialize.py'),
            '--source', str(SOURCE), '--output', str(ROOT / 'historical58')], 180)
        materialized = json.loads((ROOT / 'current-materialize.stdout').read_bytes())
        assert materialized['upload_source_projection']['current_runtime_hia_images'] == 207
        assert materialized['workflow_source_boundary']['restored_paths'] == sorted([
            '.github/workflows/hia-historical-source-custody.yml', '.github/workflows/hia-public-current.yml',
            'tests/hia_native/historical_public58/materialize.py', 'tests/hia_native/test_public_routes_projection.py'])
        report['current_materialization_result'] = materialized
        report['additional_original_test_counts'] = []
        for label, path, expected in [
            ('current-public-controls', SOURCE / 'tests/hia_native/test_public_routes_projection.py', 16),
            ('original-migration', ROOT / 'historical58/tests/hia_native/test_migration_target.py', 22),
            ('original-snapshot', ROOT / 'historical58/tests/hia_native/test_evidence_snapshot.py', 5),
            ('original-pipeline', ROOT / 'historical58/tests/hia_native/test_native_pipeline.py', 64),
            ('original-batch-routing', ROOT / 'historical58/tests/hia_native/test_batch_recipe_routing.py', 8),
            ('original-shell-capture', ROOT / 'historical58/tests/hia_native/test_shell_process_spawn_capture.py', 12)]:
            managed(label, ['/usr/bin/python3', '-I', '-B', str(path)], 300)
            text = (ROOT / (label + '.stdout')).read_text() + (ROOT / (label + '.stderr')).read_text()
            assert re.findall(r'\bRan (\d+) tests?\b', text) == [str(expected)], (label, text)
            assert re.search(r'^OK\s*$', text, re.MULTILINE) and not re.search(r'\bskipped\b', text, re.I)
            report['additional_original_test_counts'].append(expected); save()

        public_steps = workflow_steps((SOURCE / '.github/workflows/hia-public-current.yml').read_bytes())
        names = ['Restore exact public207, public190 and writer175 source boundaries',
                 'Restore the complete retained public126 source without changing current inputs']
        public_steps = [s for s in public_steps if s['name'] in names]
        assert [s['name'] for s in public_steps] == names
        public_env = dict(env, GITHUB_WORKSPACE=str(ROOT), GITHUB_ENV=str(ROOT / 'public-github-env'))
        public_start = time.monotonic()
        for ordinal, step in enumerate(public_steps):
            managed('public126-source-entry-' + str(ordinal),
                ['/usr/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', step['run']],
                900 - (time.monotonic() - public_start), ROOT, public_env)
        report['public126_source_entry_exact_workflow_commands'] = public_steps
        report['public126_fresh_build_requalified'] = False
        report['public126_uploaded_full_readback_requalified'] = False

        import types
        module_path = prefix / 'workflow_source_projection.py'
        raw = module_path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == '4200612d4a5c703f37f66d4aa398ac4cae653fe50909082d9d29f49d541bd75a'
        boundary = types.ModuleType('verified_current_source_boundary'); boundary.__file__ = str(module_path)
        exec(compile(raw, str(module_path), 'exec'), boundary.__dict__)
        _, _, _, reader = boundary.readers(SOURCE)
        controls = ROOT / 'boundary-negative-controls'; controls.mkdir()
        paths = [boundary.WORKFLOW, boundary.PUBLIC_WORKFLOW, boundary.MATERIALIZER, boundary.PUBLIC_TEST,
                 boundary.SELF, boundary.FIXTURE, boundary.PUBLIC_FIXTURE, boundary.MATERIALIZER_FIXTURE,
                 boundary.PUBLIC_TEST_FIXTURE]
        for name in paths:
            target = controls / name; target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((SOURCE / name).read_bytes()); target.chmod((SOURCE / name).stat().st_mode & 0o777)
        checked = types.ModuleType('actual_negative_boundary'); checked.__file__ = str(controls / boundary.SELF)
        exec(compile(raw, checked.__file__, 'exec'), checked.__dict__)
        assert checked.replacements(controls, reader) == boundary.replacements(SOURCE, reader)
        records = []
        for name in paths:
            path = controls / name; original = path.read_bytes()
            try:
                path.write_bytes(original + b'\0')
                try: checked.replacements(controls, reader)
                except (ValueError, AssertionError) as error: records.append({'path': str(name), 'refused': repr(error)})
                else: raise AssertionError(('modified source accepted', str(name)))
            finally: path.write_bytes(original)
        unknown = controls / boundary.FIXTURE.parent / 'undeclared'
        try:
            unknown.write_bytes(b'undeclared')
            try: checked.replacements(controls, reader)
            except ValueError as error: records.append({'extra_fixture': True, 'refused': repr(error)})
            else: raise AssertionError('undeclared fixture accepted')
        finally: unknown.unlink()
        alias = controls / boundary.MATERIALIZER_FIXTURE; original = alias.read_bytes()
        held = ROOT / 'boundary-held-materializer'; held.write_bytes(original)
        try:
            alias.unlink(); alias.symlink_to(held)
            try: checked.replacements(controls, reader)
            except (ValueError, AssertionError) as error: records.append({'symlink_fixture': True, 'refused': repr(error)})
            else: raise AssertionError('redirected fixture accepted')
        finally: alias.unlink(); alias.write_bytes(original)
        assert len(records) == 11
        report['new_boundary_negative_controls'] = records
        verify(index['current_files'])
        report['complete_all_entry_terminal_read'] = 29599
        report['additional_original_controls_passed'] = 127
        save()
        report.update(status='PASS', all_original_28_controls_passed=True, original_readers_and_assertions_unchanged=True,
                      exact_workflow_commands_run=True, candidate_tree=index['candidate_tree'],
                      current_source_unchanged=True, frozen_1420_production_sources_unchanged=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally: save(); print(json.dumps({k: v for k, v in report.items() if k != 'processes'}, sort_keys=True), flush=True)


if __name__ == '__main__': main()
