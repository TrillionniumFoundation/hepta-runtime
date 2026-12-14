"""Reproduce every original archive_controls command inside its 300s budget.

The local checkout step and all commands count toward the same wall budget.
Network source acquisition is a preceding, separately recorded operation.
This is an Ubuntu host reproduction, not a GitHub Actions run.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import time


SOURCE = Path('<private-path-006>/source')
HEAD = '9a042852ff48fb647700f5f722293edf68d71ef2'
TREE = 'd91e05352a08559cf42a45feefdf59a44b1d9f66'
WORKFLOW_BLOB = 'fb08dd971fc4120b51007cd78b5cfbd1bb05a6c8'
SOURCE_COMPLETION = json.loads((SOURCE.parent / 'evidence/CAPTURE.json').read_bytes())
assert SOURCE_COMPLETION['status'] == 'PASS' and SOURCE_COMPLETION['commit'] == HEAD and SOURCE_COMPLETION['tree'] == TREE
ORIGINAL_PROCESS_UMASK = os.umask(0o022)
AREA = Path(tempfile.mkdtemp(prefix='hia-inherited-archive-controls-9a042-20261209-', dir='/tmp'))
EVIDENCE = AREA / 'evidence'
EVIDENCE.mkdir()
CHECKOUT = AREA / 'checkout'
START = time.monotonic()
DEADLINE = START + 300
RESULT = {'schema': 'hepta.runtime.original-archive-controls-budget.v1',
          'source_commit': HEAD, 'source_tree': TREE, 'budget_seconds': 300,
          'area': str(AREA), 'commands': [], 'observed_test_timings': [],
          'github_actions_run': False, 'top_level_active_workflow': False,
          'inherited_workflow_path': 'hia/.github/workflows/hia-runtime-native.yml',
          'original_operator_process_umask': oct(ORIGINAL_PROCESS_UMASK), 'validation_process_umask': '0o022',
          'host_global_configuration_changed': False, 'network_acquisition_included_in_budget': False,
          'local_git_checkout_included_in_budget': True,
          'current_product_qualified': False, 'status': 'RUNNING'}
print(json.dumps({'phase': 'started', 'area': str(AREA), 'budget_seconds': 300}), flush=True)


def save():
    RESULT['elapsed_seconds'] = time.monotonic() - START
    (EVIDENCE / 'RESULT.json').write_text(json.dumps(RESULT, sort_keys=True, indent=2) + '\n')


def run(label, command, env=None, original=None):
    row = {'label': label, 'command': command, 'original_yaml_command': original,
           'start_seconds': time.monotonic() - START, 'status': 'RUNNING'}
    RESULT['commands'].append(row)
    save()
    stdout, stderr = EVIDENCE / (label + '.stdout'), EVIDENCE / (label + '.stderr')
    with stdout.open('xb') as out, stderr.open('xb') as err:
        process = subprocess.Popen(command, cwd=AREA, env=env, stdin=subprocess.DEVNULL,
                                   stdout=out, stderr=err, start_new_session=True)
        reader = stderr.open('rb')
        pending, line_started = b'', None

        def observe():
            nonlocal pending, line_started
            data = reader.read()
            now = time.monotonic() - START
            if data and not pending:
                line_started = now
            pending += data
            while b'\n' in pending:
                line, pending = pending.split(b'\n', 1)
                match = re.match(rb'^(test_\w+) \(([^\n]+)\) \.\.\. (.*)$', line)
                if match:
                    RESULT['observed_test_timings'].append({
                        'command': label, 'test': match[1].decode(), 'owner': match[2].decode(),
                        'result': match[3].decode(), 'first_output_seconds': line_started,
                        'completed_output_seconds': now,
                        'approximate_seconds': now - line_started, 'poll_resolution_seconds': 0.1})
                line_started = now if pending else None

        try:
            while True:
                try:
                    process.wait(timeout=max(0.001, min(0.1, DEADLINE - time.monotonic())))
                    observe()
                    break
                except subprocess.TimeoutExpired:
                    observe()
                    if time.monotonic() >= DEADLINE:
                        raise
        except subprocess.TimeoutExpired:
            row['timed_out'] = True
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=3)
        finally:
            observe()
            reader.close()
            if pending:
                row['unfinished_stderr_line'] = pending.decode(errors='replace')
        row.update(returncode=process.returncode, end_seconds=time.monotonic() - START)
    row['elapsed_seconds'] = row['end_seconds'] - row['start_seconds']
    for name, path in (('stdout', stdout), ('stderr', stderr)):
        raw = path.read_bytes()
        row[name] = {'file': path.name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
        match = re.search(rb'Ran (\d+) tests in ([\d.]+)s\s+\n(OK[^\n]*|FAILED[^\n]*)', raw)
        if match:
            row['unittest'] = {'tests': int(match[1]), 'seconds': float(match[2]),
                               'result': match[3].decode()}
    row['status'] = ('PASS' if row['returncode'] == 0 and not row.get('timed_out')
                     and row['end_seconds'] <= 300 else 'FAIL')
    save()
    print(json.dumps({'phase': 'command-finished', **row}, sort_keys=True), flush=True)
    if row['status'] != 'PASS':
        raise RuntimeError('original command or complete wall budget failed: ' + label)


try:
    workflow = SOURCE / 'hia/.github/workflows/hia-runtime-native.yml'
    raw = workflow.read_bytes()
    blob = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
    assert blob == WORKFLOW_BLOB
    (EVIDENCE / 'original-workflow.yml').write_bytes(raw)
    text = raw.decode()
    block = '  archive_controls:\n' + text.split('  archive_controls:\n', 1)[1].split('\n  prepare:\n', 1)[0] + '\n'
    assert '    timeout-minutes: 5\n' in block
    (EVIDENCE / 'original-archive-controls.yml').write_text(block)
    runs = []
    for section in block.split('        run: |\n')[1:]:
        lines = []
        for line in section.splitlines():
            if line and not line.startswith('          '):
                break
            if line.strip():
                lines.append(line[10:])
        runs.append(lines)
    assert [len(lines) for lines in runs] == [6, 2, 2]
    expected = [
        'test -x /usr/bin/zstd',
        'python3 -I -B runtime/.github/scripts/test_hia_native_archive.py',
        'python3 -I -B runtime/.github/scripts/test_hia_native_archive_owner.py',
        'python3 -I -B runtime/.github/scripts/test_hia_native_complete_transport.py',
        'python3 -I -B runtime/.github/scripts/test_hia_native_partition.py',
        'python3 -I -B runtime/.github/scripts/test_hia_native_toolchain.py',
        'python3 -I -B runtime/.github/scripts/test_hia_native_prepare.py -v',
        'python3 -I -B runtime/.github/scripts/test_hia_native_prepare_transport.py -v',
        'python3 -I -S -B runtime/tests/hia_native/test_ssh_proxy_build.py -v',
        'python3 -I -S -B runtime/tests/hia_native/test_ssh_proxy_stage.py -v',
    ]
    assert [line for step in runs for line in step] == expected
    RESULT.update(workflow={'path': 'hia/.github/workflows/hia-runtime-native.yml',
                            'git_blob': blob, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()},
                  source_checkout_verified_by='preceding exact 8455-file independent immutable Git-object capture and real candidate commit identity',
                  original_yaml_commands=expected, platform=platform.platform(),
                  python=platform.python_version(), os_release=Path('/etc/os-release').read_text(),
                  original_checkout_prefix='runtime/', actual_checkout_prefix=str(CHECKOUT / 'hia') + '/',
                  source_layout_relocation_only=True,
                  original_socket_requirement={'step_1': 'HIA_ARCHIVE_REQUIRE_SOCKET=1'})
    run('00-exact-local-checkout', ['/usr/bin/git', '-C', str(SOURCE),
        '-c', 'core.hooksPath=/dev/null', 'worktree', 'add', '--detach', str(CHECKOUT), HEAD])
    assert subprocess.check_output(['/usr/bin/git', '-C', str(CHECKOUT), 'rev-parse', 'HEAD']).decode().strip() == HEAD
    assert subprocess.check_output(['/usr/bin/git', '-C', str(CHECKOUT), 'rev-parse', 'HEAD^{tree}']).decode().strip() == TREE
    index = 0
    for step_number, lines in enumerate(runs):
        env = dict(os.environ)
        env.pop('HIA_ARCHIVE_REQUIRE_SOCKET', None)
        if step_number == 0:
            env['HIA_ARCHIVE_REQUIRE_SOCKET'] = '1'
        for original in lines:
            index += 1
            parts = shlex.split(original)
            parts = [str(CHECKOUT / 'hia' / part[len('runtime/'):])
                     if part.startswith('runtime/') else part for part in parts]
            parts[0] = shutil.which(parts[0])
            assert parts[0]
            run(f'{index:02d}-' + Path(next((part for part in parts if part.endswith('.py')), parts[0])).stem,
                parts, env=env, original=original)
    assert not subprocess.check_output(['/usr/bin/git', '-C', str(CHECKOUT),
                                        'status', '--porcelain=v1', '--untracked-files=all'])
    RESULT['status'] = 'PASS' if time.monotonic() <= DEADLINE else 'FAIL'
    RESULT['all_original_archive_control_commands_executed'] = True
    RESULT['original_300_second_command_budget_met'] = RESULT['status'] == 'PASS'
except BaseException as exc:
    RESULT['status'] = 'FAIL'
    RESULT['error'] = repr(exc)
    RESULT['original_300_second_command_budget_met'] = False
    RESULT['all_original_archive_control_commands_executed'] = len(RESULT['commands']) == 11
finally:
    save()
    print(json.dumps({'phase': 'terminal', 'area': str(AREA), 'status': RESULT['status'],
                      'elapsed_seconds': RESULT['elapsed_seconds'],
                      'commands_started': len(RESULT['commands']),
                      'error': RESULT.get('error')}, sort_keys=True), flush=True)
if RESULT['status'] != 'PASS':
    raise SystemExit(1)
