"""Run only the eleven source-pair scheduling controls in an owned fixture."""
import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import sys
import time
import traceback
import types


ROOT = Path('/home/alex/HeptaRuntimeTasks/hia-r10-source-pair-controls-a0c846c577cc-v1')


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def stamp(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid,
            info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def read(path):
    assert path.is_absolute() and path.resolve(strict=True) == path
    first = path.lstat()
    assert stat.S_ISREG(first.st_mode) and first.st_nlink == 1
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        assert stamp(os.fstat(fd)) == stamp(first)
        data = bytearray()
        while part := os.read(fd, 1 << 20):
            data.extend(part)
        assert len(data) == first.st_size
        assert stamp(os.fstat(fd)) == stamp(first) == stamp(path.lstat())
        return bytes(data), stamp(first)
    finally:
        os.close(fd)


def save(path, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()
    with path.open('xb') as stream:
        assert stream.write(raw) == len(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return pin(read(path)[0])


def main(payload):
    assert sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode
    assert ROOT.parent.resolve(strict=True) == ROOT.parent
    assert not ROOT.exists() and not ROOT.is_symlink()
    ROOT.mkdir(mode=0o700)
    source = ROOT / 'source'
    source.mkdir(mode=0o700)
    evidence = ROOT / 'evidence'
    evidence.mkdir(mode=0o700)
    report = {'schema': 'hepta.runtime.source-pair-controls.actual.v1', 'status': 'HOLD',
              'original_native_or_whole_runtime_qualification': False,
              'source_controls_only': True, 'expected_methods': 11,
              'qualification_seconds': 60, 'cleanup_seconds': 3,
              'python': sys.version, 'environment_inherited': True, 'HOME_reassigned': False}
    owner = None
    error = None
    before = {}
    child = None
    try:
        assert set(payload) == {'schema', 'files'}
        assert payload['schema'] == 'hepta.runtime.source-pair-controls.inputs.v1'
        rows = payload['files']
        assert {row['name'] for row in rows} == {'hia_native_prepare.py', 'hia_native_prepare_source_pair.py',
                                                'test_hia_native_prepare_source_pair.py'}
        assert len(rows) == 3
        for row in rows:
            raw = base64.b64decode(row['base64'], validate=True)
            assert pin(raw) == row['pin']
            path = source / row['name']
            with path.open('xb') as stream:
                os.fchmod(stream.fileno(), 0o644)
                assert stream.write(raw) == len(raw)
                stream.flush()
                os.fsync(stream.fileno())
            held, identity = read(path)
            assert held == raw
            before[row['name']] = {**pin(held), 'stat': identity}
        report['source_before'] = before
        save(evidence / 'inputs.json', payload)
        helper_path = source / 'hia_native_prepare_source_pair.py'
        helper_raw, _ = read(helper_path)
        helper = types.ModuleType('hia_source_pair_controller_subject')
        helper.__file__ = str(helper_path)
        exec(compile(helper_raw, str(helper_path), 'exec', dont_inherit=True, optimize=0), helper.__dict__)
        owner_path = source / 'hia_native_prepare.py'
        module, identity = helper.load_owner(read(owner_path)[0], owner_path)
        report['actual_original_owner'] = identity
        owner = module.Owner()
        command = [sys.executable, '-I', '-B', str(source / 'test_hia_native_prepare_source_pair.py'), '-v']
        report['command'] = command
        started = time.monotonic()
        child = owner.launch('source-pair-controls', command, evidence, cwd=str(source), env=None)
        birth = module.proc_table()[child.pid]
        assert birth['ppid'] == os.getpid()
        report['child'] = {'pid': child.pid, **birth}
        deadline = started + 60
        report['timed_out'] = False
        while child.returncode is None:
            owner.tick()
            if owner.interrupted:
                raise InterruptedError('source control owner interrupted')
            if time.monotonic() >= deadline:
                report['timed_out'] = True
                raise TimeoutError('original 60-second source control budget exceeded')
            time.sleep(.01)
        report['child_seconds'] = time.monotonic() - started
        assert child.returncode == 0
        assert owner.observed_echild
    except BaseException:
        error = traceback.format_exc()
    finally:
        if owner is not None:
            try:
                report['cleanup'] = owner.cleanup()
                report['events'] = owner.events
                report['interrupted_signal'] = owner.interrupted
                report['registered_processes'] = [{'pid': pid, 'returncode': process.returncode,
                    'command': process.args} for pid, process in owner.processes.items()]
                assert report['cleanup']['complete'] and report['cleanup']['observed_echild']
                assert report['cleanup']['remaining_children'] == [] and report['cleanup']['errors'] == []
            except BaseException:
                error = (error or '') + traceback.format_exc()
            finally:
                owner.close()
        if child is not None:
            report['child']['returncode'] = child.returncode
        try:
            after = {}
            for name in before:
                raw, identity = read(source / name)
                after[name] = {**pin(raw), 'stat': identity}
            report['source_after'] = after
            assert before == after
            report['source_complete_bytes_and_nine_stamps_unchanged'] = True
            report['streams'] = {}
            for suffix in ('stdout', 'stderr'):
                path = evidence / ('source-pair-controls.' + suffix)
                if path.exists():
                    raw, identity = read(path)
                    report['streams'][suffix] = {**pin(raw), 'stat': identity}
            if error is None:
                stderr = read(evidence / 'source-pair-controls.stderr')[0]
                assert b'Ran 11 tests in ' in stderr and stderr.endswith(b'\nOK\n')
                report['status'] = 'SOURCE_PAIR_ELEVEN_CONTROLS_PASS'
        except BaseException:
            error = (error or '') + traceback.format_exc()
        if error is not None:
            report['error'] = error
        receipt = save(evidence / 'report.json', report)
        print(json.dumps({'status': report['status'], 'report': str(evidence / 'report.json'),
                          'receipt': receipt, 'native_qualified': False}, sort_keys=True), flush=True)
    return 0 if error is None else 1
