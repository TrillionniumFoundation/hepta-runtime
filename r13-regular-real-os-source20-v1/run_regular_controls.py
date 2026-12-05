"""Run the new regular real-OS-only boundary controls in a new owned source projection."""
from pathlib import Path
import ast
import hashlib
import importlib.util
import json
import os
import re
import stat
import sys
import time
import traceback
import zipfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'source'
OUTPUT = ROOT / 'actual'
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
          'st_size', 'st_mtime_ns', 'st_ctime_ns')


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def save(name, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
    with (OUTPUT / name).open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return pin(raw)


def snapshot(names):
    result = {}
    for name in names:
        path = SOURCE / name
        before = path.lstat()
        assert stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o644
        assert before.st_nlink == 1 and path.resolve(strict=True) == path
        raw = path.read_bytes()
        after = path.lstat()
        assert all(getattr(before, field) == getattr(after, field) for field in FIELDS)
        result[name] = {'pin': pin(raw), 'stamp': {field: str(getattr(after, field)) for field in FIELDS}}
    return result


def main():
    started = time.monotonic_ns()
    OUTPUT.mkdir(mode=0o700, exist_ok=False)
    manifest_raw = (ROOT / 'manifest.json').read_bytes()
    manifest = json.loads(manifest_raw)
    before = snapshot(sorted(manifest['source']))
    save('source-before.json', before)
    assert {name: row['pin'] for name, row in before.items()} == manifest['source']
    owner_path = SOURCE / '.github/scripts/hia_native_prepare.py'
    owner_raw = owner_path.read_bytes()
    assert pin(owner_raw) == manifest['owner']
    spec = importlib.util.spec_from_file_location('_exact_r12_owner', owner_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    test = SOURCE / '.github/scripts/test_hia_native_regular_shell_profile.py'
    test_raw = test.read_bytes()
    assert pin(test_raw) == manifest['original_test']
    expected_ids = sorted(cls.name + '.' + item.name for cls in ast.parse(test_raw).body
                          if isinstance(cls, ast.ClassDef) for item in cls.body
                          if isinstance(item, ast.FunctionDef) and item.name.startswith('test_'))
    assert len(expected_ids) == 20
    argv = [sys.executable, '-I', '-B', str(test), '--original-source', str(SOURCE), '--original-pipeline', str(SOURCE / 'scripts/hia_native_pipeline.py')]
    report = {'schema': 'hepta.runtime.regular-real-os-only-controls.v1', 'status': 'HOLD',
              'parent_commit': manifest['parent_commit'], 'manifest': pin(manifest_raw),
              'controller': pin(Path(__file__).read_bytes()), 'parent_python': sys.version,
              'parent_executable': sys.executable, 'child_executable': sys.executable,
              'child_argv': argv, 'cwd': str(SOURCE), 'qualification_seconds': 60, 'cleanup_seconds': 3,
              'full_new_control_source': pin(test_raw), 'expected_test_ids': expected_ids,
              'source_files': len(before), 'owner': pin(owner_raw), 'error': None,
              'native_or_rust_workload_executed': False, 'original900_qualified': False}
    owner = module.Owner()
    child = None
    first = None
    phase_started = time.monotonic()
    deadline = phase_started + 60
    try:
        child = owner.launch('regular20', argv, OUTPUT, cwd=SOURCE, env=os.environ.copy())
        report['pid'] = child.pid
        report['pid_starttime_ticks'] = module.proc_table()[child.pid]['start_ticks']
        while child.returncode is None:
            owner.tick()
            assert not owner.interrupted, 'new regular20 externally interrupted'
            assert time.monotonic() < deadline, 'new regular20 exhausted its original 60 seconds'
            time.sleep(0.005)
        report['returncode'] = child.returncode
        assert child.returncode == 0, 'new regular20 returned nonzero'
        assert time.monotonic() < deadline
    except BaseException as error:
        first = error
        report['error'] = {'type': type(error).__name__, 'message': str(error),
                           'traceback': traceback.format_exc()}
    finally:
        report['phase_elapsed_seconds'] = time.monotonic() - phase_started
        try:
            report['cleanup'] = owner.cleanup()
            assert report['cleanup']['complete'] and report['cleanup']['observed_echild']
            assert report['cleanup']['remaining_children'] == [] and report['cleanup']['errors'] == []
        except BaseException as error:
            report['cleanup_error'] = {'type': type(error).__name__, 'message': str(error)}
            if first is None:
                first = error
        finally:
            report['owner_events'] = list(owner.events)
            owner.close()
    report['returncode'] = None if child is None else child.returncode
    if child is not None:
        try:
            os.killpg(child.pid, 0)
            report['owned_process_group_absent'] = False
        except ProcessLookupError:
            report['owned_process_group_absent'] = True
    after = snapshot(sorted(manifest['source']))
    save('source-after.json', after)
    report['source_before_after_equal'] = before == after
    stdout = (OUTPUT / 'regular20.stdout').read_bytes() if (OUTPUT / 'regular20.stdout').exists() else b''
    stderr = (OUTPUT / 'regular20.stderr').read_bytes() if (OUTPUT / 'regular20.stderr').exists() else b''
    report['stdout'], report['stderr'] = pin(stdout), pin(stderr)
    matches = re.findall(r'^test_[A-Za-z0-9_]+ \(__main__\.([A-Za-z0-9_]+\.test_[A-Za-z0-9_]+)\) \.\.\. ok$',
                         stderr.decode('utf-8'), re.MULTILINE)
    report['actual_test_ids'] = sorted(matches)
    report['all_new_control_test_ids_match'] = sorted(matches) == expected_ids
    report['elapsed_ns'] = time.monotonic_ns() - started
    if (first is None and before == after and report.get('owned_process_group_absent')
            and sorted(matches) == expected_ids and len(matches) == 20
            and stderr.endswith(b'\nOK\n') and b'Ran 20 tests in ' in stderr):
        report['status'] = 'PASS_NEW_REGULAR_REAL_OS_ONLY_SOURCE_CONTROLS'
    saved = save('report.json', report)
    with zipfile.ZipFile(ROOT / 'original-regular20.zip', 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(OUTPUT.iterdir()):
            archive.write(path, 'actual/' + path.name)
        archive.write(ROOT / 'manifest.json', 'manifest.json')
        archive.write(Path(__file__), 'run_clock_controls.py')
    with zipfile.ZipFile(ROOT / 'original-regular20.zip') as archive:
        inventory = {item.filename: {**pin(archive.read(item)), 'crc32': item.CRC}
                     for item in archive.infolist()}
    print(json.dumps({'status': report['status'], 'report': saved,
                      'zip': pin((ROOT / 'original-regular20.zip').read_bytes()),
                      'members': len(inventory), 'source_files': len(before),
                      'returncode': report['returncode'], 'elapsed_ns': report['elapsed_ns']}, sort_keys=True), flush=True)
    return 0 if report['status'].startswith('PASS_') else 1


if __name__ == '__main__':
    raise SystemExit(main())
