"""Run original source controls on the exact R9 acceptance-pipeline successor."""
from pathlib import Path
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parent
FIXTURE = WORK / 'runtime-bytes-root-review/before'
TEST = WORK / 'runtime-bytes-fs-alias-fix-v1/test_combined_filesystem_callback.py'
COMPARISON = WORK / 'runtime-r8-batch-continuation-v1/original/scripts/compare_hia_runtime_rust.py'
BASELINE = ROOT / 'before/hia_native_observer_pipeline.py'
CANDIDATE = ROOT / 'after/hia_native_observer_pipeline.py'
OUTPUT = ROOT / 'actual-source-controls-v1'
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
FILES = sorted({p for p in FIXTURE.rglob('*') if p.is_file()} |
               {p for p in (ROOT / 'after').glob('*.py')} |
               {BASELINE, TEST, COMPARISON, Path(__file__).resolve()})


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}


def save(path, obj):
    with path.open('x') as stream:
        stream.write(json.dumps(obj, sort_keys=True, indent=2) + '\n')


def snapshot():
    rows = {}
    for p in FILES:
        before = p.lstat()
        assert stat.S_ISREG(before.st_mode)
        raw = p.read_bytes()
        after = p.lstat()
        assert all(getattr(before, k) == getattr(after, k) for k in FIELDS)
        rows[str(p.relative_to(WORK))] = {**pin(raw), 'stamp': {k: str(getattr(after, k)) for k in FIELDS}}
    return rows


def run(label, argv):
    started = time.monotonic_ns()
    child = subprocess.Popen(argv, cwd=WORK, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    process_stat = Path('/proc') / str(child.pid) / 'stat'
    stat_raw = process_stat.read_text()
    starttime = stat_raw.rsplit(')', 1)[1].split()[19]
    timed_out = False
    try:
        out, err = child.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(child.pid, signal.SIGTERM)
        try:
            out, err = child.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            out, err = child.communicate()
    elapsed = time.monotonic_ns() - started
    assert child.poll() is not None
    try:
        os.waitpid(child.pid, os.WNOHANG)
        echild = False
    except ChildProcessError:
        echild = True
    try:
        os.killpg(child.pid, 0)
        group_absent = False
    except ProcessLookupError:
        group_absent = True
    (OUTPUT / (label + '.stdout')).write_bytes(out)
    (OUTPUT / (label + '.stderr')).write_bytes(err)
    row = {'label': label, 'argv': argv, 'cwd': str(WORK), 'pid': child.pid,
           'pid_starttime_ticks': starttime, 'returncode': child.returncode,
           'timed_out': timed_out, 'qualification_seconds': 60, 'cleanup_seconds': 3,
           'elapsed_ns': elapsed, 'leader_reaped': True, 'observed_echild': echild,
           'owned_process_group_absent': group_absent, 'stdout': pin(out), 'stderr': pin(err)}
    save(OUTPUT / (label + '.json'), row)
    assert echild and group_absent and not timed_out
    return row, err


def main():
    OUTPUT.mkdir(mode=0o700, exist_ok=False)
    before = snapshot()
    save(OUTPUT / 'source-before.json', before)
    assert pin(TEST.read_bytes())['git_blob'] == '23504db70297105b53cc7a151ce2caeb75a43ece'
    assert pin(BASELINE.read_bytes())['git_blob'] == '25353f4a07bb128bebae114eaf3c439e1f255487'
    assert pin(CANDIDATE.read_bytes())['git_blob'] == '18fb5b4dd3a0ceb05c2e2982eb63c441a583fb2d'
    report = {'schema': 'hepta.runtime.r9-filesystem-callback.source-controls.v1',
              'status': 'INCOMPLETE', 'source_role': 'acceptance pipeline; not Rust MCP route implementation',
              'python': sys.version, 'results': [], 'source_files': len(before), 'stamp_fields': FIELDS,
              'native_or_rust_workload_executed': False, 'original_native_gate_qualified': False,
              'public_pipeline_regex_binding_included': False}
    try:
        row, err = run('baseline-original-filesystem', [sys.executable, '-I', '-B', str(TEST), '--dispatcher', str(BASELINE), '--baseline'])
        report['results'].append(row)
        assert row['returncode'] == 1 and b'Ran 1 test' in err and b'FAILED (errors=1)' in err
        assert b'unselected filesystem record_check alias' in err
        row, err = run('candidate-eight-controls', [sys.executable, '-I', '-B', str(TEST), '--dispatcher', str(CANDIDATE)])
        report['results'].append(row)
        assert row['returncode'] == 0 and b'Ran 8 tests' in err and err.endswith(b'\nOK\n')
        code = '''import importlib.util,sys,unittest
from pathlib import Path
root=Path.cwd()
sys.path.insert(0,str(root/'runtime-bytes-root-review/before/.github/scripts'))
spec=importlib.util.spec_from_file_location('hia_native_observer_pipeline',root/'runtime-r9-filesystem-callback-product-v1/after/hia_native_observer_pipeline.py')
module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
suite=unittest.defaultTestLoader.loadTestsFromNames(['test_hia_native_observer_pipeline','test_hia_native_view_fixture_profile'])
result=unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(not result.wasSuccessful())
'''
        row, err = run('two-original-source-groups', [sys.executable, '-I', '-B', '-c', code])
        report['results'].append(row)
        assert row['returncode'] == 0 and b'Ran 64 tests' in err and err.endswith(b'\nOK\n')
        report['status'] = 'PASS_SOURCE_CONTROLS'
    finally:
        after = snapshot()
        save(OUTPUT / 'source-after.json', after)
        report['source_before_after_equal'] = before == after
        report['source_before'] = pin((OUTPUT / 'source-before.json').read_bytes())
        report['source_after'] = pin((OUTPUT / 'source-after.json').read_bytes())
        save(OUTPUT / 'report.json', report)
        assert before == after
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main()
