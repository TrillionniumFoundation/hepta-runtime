"""One bounded source-control execution with complete input and process custody."""
from pathlib import Path
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).absolute().parent
OUTPUT = ROOT / 'actual-source-controls-v1'
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
          'st_size', 'st_mtime_ns', 'st_ctime_ns')
SOURCE_FILES = sorted({p for directory in ('before', 'after', 'selected-source', 'reference')
                       for p in (ROOT.parent / 'runtime-batch-fixture-execution-profile-v1' / directory).rglob('*') if p.is_file()}
                      | {p for p in (ROOT.parent / 'runtime-r9-public-pipeline-product-v1/after').glob('*.py')}
                      | {p for p in (ROOT.parent / 'runtime-bytes-root-review/before').rglob('*') if p.is_file()}
                      | {ROOT.parent / 'runtime-r9-filesystem-callback-product-v1/reference' / name
                         for name in ('hia_native_runtime_mcp_pipeline.py','hia_native_rust_pipeline.py')}
                      | {ROOT.parent/'runtime-r9-public-pipeline-product-v1/test_public_original_binding.py',
                         ROOT.parent/'runtime-batch-fixture-execution-profile-v1/test_batch_fixture_profile.py',
                         ROOT/'test_composed_bindings.py',Path(__file__).absolute()})


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def stamp(value):
    return {name: str(getattr(value, name)) for name in FIELDS}


def snapshot():
    rows = {}
    for path in SOURCE_FILES:
        before = path.lstat()
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            assert stamp(before) == stamp(os.fstat(fd))
            with os.fdopen(os.dup(fd), 'rb') as stream:
                raw = stream.read()
            assert stamp(before) == stamp(os.fstat(fd)) == stamp(path.lstat())
        finally:
            os.close(fd)
        rows[str(path.relative_to(ROOT.parent))] = {**pin(raw), 'stamp': stamp(before)}
    return rows


def save(name, value):
    raw = (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
    with (OUTPUT / name).open('xb') as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return pin(raw)


def main():
    assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
    started = time.monotonic_ns()
    deadline = started + 60_000_000_000
    OUTPUT.mkdir(mode=0o700, exist_ok=False)
    report = {'schema': 'hepta.runtime.batch-public-composition.source-controls.v1',
        'status': 'HOLD', 'source_role': 'acceptance fixture/profile; not Rust MCP routing',
        'native_or_rust_workload_executed': False, 'original_batch_gate_executed': False,
        'whole_pipeline_qualified': False, 'qualification_seconds': 60, 'cleanup_seconds': 3,
        'expected_tests': 7, 'python': sys.version, 'stamp_fields': FIELDS,
        'deadline_monotonic_ns': str(deadline), 'pid': None, 'pid_starttime_ticks': None,
        'timed_out': False, 'returncode': None, 'observed_echild': False,
        'owned_process_group_absent': False, 'first_error': None, 'additional_errors': []}
    before, child, out, err, cleanup_deadline = None, None, b'', b'', None
    old_handler = signal.getsignal(signal.SIGALRM)
    def timeout(_signum, _frame):
        report['timed_out'] = True
        raise TimeoutError('source observer absolute 60-second deadline exceeded')
    signal.signal(signal.SIGALRM, timeout)
    signal.setitimer(signal.ITIMER_REAL, max(0.001, (deadline - time.monotonic_ns()) / 1e9))
    error = None
    try:
        before = snapshot()
        report['source_before'] = save('source-before.json', before)
        report['source_files'] = len(before)
        argv = [sys.executable, '-I', '-B', str(ROOT / 'test_composed_bindings.py'), '-v']
        report['argv'], report['cwd'] = argv, str(ROOT)
        child = subprocess.Popen(argv, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, start_new_session=True)
        report['pid'] = child.pid
        raw_stat = (Path('/proc') / str(child.pid) / 'stat').read_bytes()
        report['pid_starttime_ticks'] = raw_stat.rsplit(b')', 1)[1].split()[19].decode()
        (OUTPUT / 'child-start.stat').write_bytes(raw_stat)
        out, err = child.communicate(timeout=max(0.001, (deadline-time.monotonic_ns()) / 1e9))
        report['returncode'] = child.returncode
        assert child.returncode == 0
        text = err.decode('utf-8', 'strict')
        cases = re.findall(r'^(test_[A-Za-z0-9_]+ \([^\r\n]+\)) \.\.\. ok$', text, re.M)
        assert len(cases) == len(set(cases)) == 7
        assert re.findall(r'^Ran (\d+) tests? in [0-9.]+s$', text, re.M) == ['7']
        assert text.endswith('\nOK\n') and out == b''
        report['actual_test_ids'] = cases
    except BaseException as exc:
        error = exc
        report['first_error'] = type(exc).__name__ + ': ' + str(exc)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old_handler)
        if child is not None:
            try:
                if child.poll() is None:
                    cleanup_started = time.monotonic_ns()
                    cleanup_deadline = cleanup_started + 3_000_000_000
                    report['cleanup_deadline_monotonic_ns'] = str(cleanup_deadline)
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    out, err = child.communicate(timeout=max(0.001,
                        (cleanup_deadline-time.monotonic_ns()) / 1e9))
                    report['cleanup_elapsed_ns'] = time.monotonic_ns() - cleanup_started
                    assert time.monotonic_ns() <= cleanup_deadline
                report['returncode'] = child.returncode
                try:
                    os.waitpid(child.pid, os.WNOHANG)
                except ChildProcessError:
                    report['observed_echild'] = True
                try:
                    os.killpg(child.pid, 0)
                except ProcessLookupError:
                    report['owned_process_group_absent'] = True
                assert child.returncode is not None and report['observed_echild']
                assert report['owned_process_group_absent']
            except BaseException as secondary:
                report['additional_errors'].append(type(secondary).__name__ + ': ' + str(secondary))
                if error is None:error = secondary
            finally:
                if child.stdout is not None:child.stdout.close()
                if child.stderr is not None:child.stderr.close()
        for name, raw in (('controls.stdout', out), ('controls.stderr', err)):
            with (OUTPUT/name).open('xb') as stream:
                stream.write(raw);stream.flush();os.fsync(stream.fileno())
            report[name] = pin(raw)
        try:
            after = snapshot()
            report['source_after'] = save('source-after.json', after)
            report['source_before_after_equal'] = before == after
            assert before is not None and before == after
        except BaseException as secondary:
            report['additional_errors'].append(type(secondary).__name__ + ': ' + str(secondary))
            if error is None:error = secondary
        report['elapsed_ns'] = time.monotonic_ns() - started
        if report['elapsed_ns'] > 60_000_000_000:
            report['timed_out'] = True
            if error is None:error = TimeoutError('source observation completed after 60 seconds')
        if error is None:report['status'] = 'PASS_SOURCE_CONTROLS'
        save('report.json', report)
    print(json.dumps(report, sort_keys=True), flush=True)
    if time.monotonic_ns() > deadline and error is None:
        error = TimeoutError('source observation publication completed after 60 seconds')
        save('terminal-hold.json', {'status': 'HOLD', 'error': str(error),
            'elapsed_ns': time.monotonic_ns()-started, 'original_report_preserved': True})
    if error is not None:raise error


if __name__ == '__main__':
    main()
