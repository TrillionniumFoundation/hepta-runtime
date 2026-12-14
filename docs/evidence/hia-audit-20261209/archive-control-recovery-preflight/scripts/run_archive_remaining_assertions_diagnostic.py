"""Run the four unfinished original suites independently of the failed 300 s job.

This is assertion diagnosis only. It cannot repair or extend that original job.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import signal
import subprocess
import tempfile
import time

SOURCE = Path('<private-path-007>/source')
COMMIT = '4b643a9068eca04bbc34a8b6088c6e4f785cbed4'
TREE = 'a83a3d06c3972018e8947242ca5f23b55229719d'
os.umask(0o022)
AREA = Path(tempfile.mkdtemp(prefix='hia-archive-assertion-diagnostic-20261209-', dir='/tmp'))
EVIDENCE = AREA / 'evidence'
EVIDENCE.mkdir()
ROOT = AREA / 'checkout'
START = time.monotonic()
RESULT = {'schema': 'hepta.runtime.archive-assertion-diagnostic.v1',
          'commit': COMMIT, 'tree': TREE, 'area': str(AREA),
          'python': platform.python_version(), 'platform': platform.platform(),
          'failed_original_job': '1a25ae06c6a-e37d-2300f',
          'failed_original_job_result_changed': False,
          'original_300_second_job_qualified': False,
          'test_results_may_be_combined_into_whole_job_pass': False,
          'current_product_qualified': False, 'commands': [], 'status': 'RUNNING'}

def save():
    RESULT['elapsed_seconds'] = time.monotonic() - START
    (EVIDENCE / 'RESULT.json').write_text(json.dumps(RESULT, sort_keys=True, indent=2) + '\n')

print(json.dumps({'phase': 'diagnostic-started', 'area': str(AREA)}), flush=True)
try:
    assert subprocess.check_output(['git', '-C', str(SOURCE), 'rev-parse', 'HEAD']).decode().strip() == COMMIT
    assert subprocess.check_output(['git', '-C', str(SOURCE), 'rev-parse', 'HEAD^{tree}']).decode().strip() == TREE
    assert not subprocess.check_output(['git', '-C', str(SOURCE), 'status', '--porcelain=v1', '--untracked-files=all'])
    subprocess.run(['git', '-C', str(SOURCE), '-c', 'core.hooksPath=/dev/null', 'worktree', 'add',
                    '--detach', str(ROOT), COMMIT], check=True, capture_output=True, timeout=30)
    workflow = ROOT / 'hia/.github/workflows/hia-runtime-native.yml'
    raw = workflow.read_bytes()
    assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == 'fb08dd971fc4120b51007cd78b5cfbd1bb05a6c8'
    commands = [
        'python3 -I -B runtime/.github/scripts/test_hia_native_prepare.py -v',
        'python3 -I -B runtime/.github/scripts/test_hia_native_prepare_transport.py -v',
        'python3 -I -S -B runtime/tests/hia_native/test_ssh_proxy_build.py -v',
        'python3 -I -S -B runtime/tests/hia_native/test_ssh_proxy_stage.py -v',
    ]
    assert all(('          ' + command + '\n').encode() in raw for command in commands)
    env = dict(os.environ)
    env.pop('HIA_ARCHIVE_REQUIRE_SOCKET', None)
    for index, original in enumerate(commands):
        args = [str(ROOT / 'hia' / part[len('runtime/'):]) if part.startswith('runtime/') else part
                for part in shlex.split(original)]
        args[0] = '/usr/bin/python3'
        label = str(index) + '-' + Path(next(part for part in args if part.endswith('.py'))).stem
        row = {'original_yaml_command': original, 'command': args, 'label': label,
               'started_seconds': time.monotonic() - START}
        RESULT['commands'].append(row)
        save()
        with (EVIDENCE / (label + '.stdout')).open('xb') as out, (EVIDENCE / (label + '.stderr')).open('xb') as err:
            child = subprocess.Popen(args, cwd=AREA, env=env, stdin=subprocess.DEVNULL,
                                     stdout=out, stderr=err, start_new_session=True)
            try:
                child.wait(timeout=max(1, 800 - (time.monotonic() - START)))
            except subprocess.TimeoutExpired:
                row['diagnostic_budget_exceeded'] = True
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait(timeout=3)
            row['returncode'] = child.returncode
        row['elapsed_seconds'] = time.monotonic() - START - row['started_seconds']
        row['status'] = 'PASS' if child.returncode == 0 else 'FAIL'
        for stream in ('stdout', 'stderr'):
            data = (EVIDENCE / (label + '.' + stream)).read_bytes()
            row[stream] = {'file': label + '.' + stream, 'bytes': len(data),
                           'sha256': hashlib.sha256(data).hexdigest(),
                           'last_2000_characters': data[-2000:].decode(errors='replace')}
        save()
        print(json.dumps({'phase': 'diagnostic-command-finished', **row}, sort_keys=True), flush=True)
    assert not subprocess.check_output(['git', '-C', str(ROOT), 'status', '--porcelain=v1', '--untracked-files=all'])
    RESULT['status'] = 'PASS' if all(row['status'] == 'PASS' for row in RESULT['commands']) else 'FAIL'
    RESULT['source_commit_and_bytes_preserved'] = True
except BaseException as error:
    RESULT['status'] = 'FAIL'
    RESULT['error'] = repr(error)
finally:
    save()
    print(json.dumps({'phase': 'diagnostic-terminal', 'area': str(AREA),
                      'status': RESULT['status'], 'elapsed_seconds': RESULT['elapsed_seconds']}), flush=True)
if RESULT['status'] != 'PASS':
    raise SystemExit(1)
