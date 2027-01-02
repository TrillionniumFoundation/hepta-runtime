#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Upgrade only the existing user operator controller, with checked rollback.
Never changes DC, target sudoers/PAM, runtime config, token, or tunnel settings.
"""
import argparse
import atexit
import datetime
import fcntl
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import time
import types
import tempfile
import urllib.error
import urllib.request

sys.dont_write_bytecode = True
_SOURCE_CACHE = tempfile.TemporaryDirectory(prefix='hepta-operator-source-import-')
atexit.register(_SOURCE_CACHE.cleanup)
sys.pycache_prefix = _SOURCE_CACHE.name
ROOT = pathlib.Path(__file__).resolve().parents[1]
# Consume the selected source bytes, never an adjacent or cached .pyc module.
_release_package = types.ModuleType("_operator_release_package")
_release_package.__file__ = str(ROOT / "deploy/release_package.py")
exec(compile((ROOT / "deploy/release_package.py").read_bytes(),
             _release_package.__file__, "exec", dont_inherit=True),
     _release_package.__dict__)
SERVICE = 'hepta-runtime-operator.service'
URL = 'http://127.0.0.1:8790/mcp'


def run(args):
    p = subprocess.run(args, check=True, text=True, capture_output=True, timeout=40)
    return p.stdout.strip()


def sha(path):
    with pathlib.Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def atomic(path, content, mode=0o600):
    temp = path.with_name(path.name + '.new-' + secrets.token_hex(6))
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if temp.exists(): temp.unlink()


def require_idle_ptys(client):
    """Observe every retained PTY; a discovery summary is not a termination receipt."""
    cursor = None
    while True:
        request = {'limit': 128}
        if cursor is not None:
            request['after_session_id'] = cursor
        page = client.call('pty_list', request)
        if not isinstance(page, dict) or not isinstance(page.get('sessions'), list):
            raise RuntimeError('PTY inventory is not a complete page')
        rows, more = page['sessions'], page.get('has_more')
        if type(more) is not bool or len(rows) > 128:
            raise RuntimeError('PTY inventory pagination is invalid')
        previous = cursor
        for row in rows:
            if not isinstance(row, dict):
                raise RuntimeError('PTY inventory identity is invalid')
            host, identity = row.get('host'), row.get('session_id')
            if not isinstance(host, str) or not host or not isinstance(identity, str) or not identity:
                raise RuntimeError('PTY inventory identity is missing')
            if previous is not None and identity <= previous:
                raise RuntimeError('PTY inventory cursor did not advance')
            previous = identity
            observed = client.call('pty_read', {'host': host, 'session_id': identity,
                                               'limit': 1, 'raw_bytes': True})
            if not isinstance(observed, dict) or observed.get('host') != host or observed.get('session_id') != identity:
                raise RuntimeError('PTY observation differs from the original identity')
            status = observed.get('status')
            authoritative = observed.get('status_authoritative', True)
            if authoritative is not True or not isinstance(status, dict):
                raise RuntimeError('PTY termination is not confirmed; upgrade refused')
            state = status.get('state')
            if state == 'running':
                raise RuntimeError('active PTY exists; upgrade would interrupt it')
            if state not in ('exited', 'signalled'):
                raise RuntimeError('PTY termination is not confirmed; upgrade refused')
            if state == 'exited' and type(status.get('exit_code')) is not int:
                raise RuntimeError('PTY exit receipt is incomplete; upgrade refused')
        next_cursor = page.get('next_after_session_id')
        if not more:
            if next_cursor is not None:
                raise RuntimeError('terminal PTY page has an unexpected continuation')
            return
        if not rows or not isinstance(next_cursor, str) or next_cursor != previous:
            raise RuntimeError('PTY inventory continuation does not match the last identity')
        cursor = next_cursor


def configured_probe_targets(hosts, config):
    configured = config.get('hosts') if isinstance(config, dict) else None
    if not isinstance(configured, dict) or set(configured) != set(hosts):
        raise RuntimeError('installed configuration differs from the manifest host set')
    targets = {}
    for name, metadata in hosts.items():
        if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', name) or name.startswith('-'):
            raise RuntimeError('invalid installed host identity')
        if not isinstance(metadata, dict) or not isinstance(configured[name], dict):
            raise RuntimeError('installed target metadata is incomplete')
        target = {'home': metadata.get('home'), 'uid': metadata.get('uid'),
                  'remote_state_dir': configured[name].get('remote_state_dir')}
        if type(target['uid']) is not int or target['uid'] < 0:
            raise RuntimeError('installed target UID is missing')
        for key in ('home', 'remote_state_dir'):
            value = target[key]
            if not isinstance(value, str) or '\0' in value or not pathlib.PurePosixPath(value).is_absolute() or '..' in pathlib.PurePosixPath(value).parts:
                raise RuntimeError('installed target path is not an absolute selected path')
        targets[name] = target
    return targets


PROBE_DIRECTORY_CODE = """import json,os,pathlib,stat,sys
directory=pathlib.Path(sys.argv[1])
parent=directory.parent
before=parent.lstat()
if parent.resolve(strict=True)!=parent or not stat.S_ISDIR(before.st_mode) or before.st_uid!=os.getuid():
    raise RuntimeError('probe parent is not the selected owned runtime state directory')
os.mkdir(directory,0o700)
created=directory.lstat()
if not stat.S_ISDIR(created.st_mode) or created.st_uid!=os.getuid() or stat.S_IMODE(created.st_mode)!=0o700:
    raise RuntimeError('probe directory ownership differs')
print(json.dumps({'path':str(directory),'uid':os.getuid()},sort_keys=True))
"""


def start_restart_probes(client, report, persist):
    """Keep original operation keys and each target-owned directory before effects."""
    probes = report['restart_probes']
    for name, target in report['probe_targets'].items():
        directory = str(pathlib.PurePosixPath(target['remote_state_dir']) /
                        ('upgrade-probe-' + report['probe_attempt'] + '-' + name))
        prepare = {'host': name, 'executable': '/usr/bin/python3',
                   'args': ['-c', PROBE_DIRECTORY_CODE, directory], 'cwd': target['home'],
                   'timeout_seconds': 15, 'idempotency_key': report['directory_probe_keys'][name]}
        start = {'host': name,
                 'command': "set -eu; printf x >> once; sleep 5; printf 'COUNT='; wc -c < once",
                 'cwd': directory, 'timeout_seconds': 20,
                 'idempotency_key': report['restart_probe_keys'][name]}
        probe = {'directory': directory, 'prepare_request': prepare, 'start_request': start}
        probes[name] = probe
        persist()
        job = client.call('process_start', prepare)['job']['id']
        probe['prepare_job_id'] = job
        persist()
        status = client.call('process_wait', {'host': name, 'job_id': job, 'timeout_seconds': 20})
        if status.get('state') != 'succeeded' or not status.get('output_complete'):
            raise RuntimeError('target probe directory preparation did not complete: ' + name)
        output = client.call('process_read', {'host': name, 'job_id': job})['stdout']['text']
        prepared = json.loads(output)
        if prepared != {'path': directory, 'uid': target['uid']}:
            raise RuntimeError('prepared directory differs from the selected target: ' + name)
        probe['directory_prepared'] = True
        persist()
        probe['job_id'] = client.call('shell_start', start)['job']['id']
        persist()


def verify_restart_probes(client, probes):
    for name, probe in probes.items():
        job = probe['job_id']
        if client.call('shell_start', probe['start_request'])['job']['id'] != job:
            raise RuntimeError('controller restart changed the original job identity: ' + name)
        status = client.call('process_wait', {'host': name, 'job_id': job, 'timeout_seconds': 20})
        if status.get('state') != 'succeeded' or not status.get('output_complete'):
            raise RuntimeError('restarted controller did not observe complete target output: ' + name)
        text = client.call('process_read', {'host': name, 'job_id': job})['stdout']['text']
        if ''.join(text.split()) != 'COUNT=1':
            raise RuntimeError('target restart probe did not execute exactly once: ' + name)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--binary', required=True)
    ap.add_argument('--matrix', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--sudo-smoke', action='store_true')
    ap.add_argument('--exercise-rollback', action='store_true', help='After starting a qualified candidate, inject a validation failure and verify restoration of the original release')
    _release_package.add_selection_arguments(ap)
    # Parse the complete namespace once before executing the recovery payload.
    # Its owner retains profile, service and SSH alias validation after selection.
    ap.add_argument('--recovery-profile', metavar='PROFILE',
                    help='Independent recovery profile; defaults to the existing DC path')
    ap.add_argument('--recovery-system-unit', metavar='UNIT',
                    help='Existing system SSH service selected by the recovery owner')
    ap.add_argument('--recovery-peer-ssh-alias', metavar='ALIAS')
    ap.add_argument('--recovery-return-ssh-alias', metavar='ALIAS')
    a = ap.parse_args()
    release_selection = _release_package.select_for_installer(a, ROOT)
    Client = _release_package.load_http_client(ROOT, release_selection)
    global recovery
    recovery = _release_package.load_operator_recovery(ROOT, release_selection)
    if a.recovery_profile is None:
        a.recovery_profile = recovery.DC_PROFILE
    if not __debug__:
        raise RuntimeError('qualification requires Python assertions enabled')
    if os.geteuid() == 0:
        raise RuntimeError('use the existing normal desktop login, not root')
    os.environ.setdefault('XDG_RUNTIME_DIR', f'/run/user/{os.getuid()}')
    os.environ.setdefault('DBUS_SESSION_BUS_ADDRESS', f'unix:path=/run/user/{os.getuid()}/bus')
    home = pathlib.Path.home()
    conf = home / '.config/hepta-runtime-operator'
    unit = home / '.config/systemd/user' / SERVICE
    manifest = _release_package.json_value((conf / 'manifest.json').read_bytes())
    matrix_path = pathlib.Path(a.matrix).absolute()
    matrix_pin, matrix_raw = _release_package.read_member(
        _release_package.canonical_root(matrix_path.parent), matrix_path.name,
        retain=True, limit=_release_package.MAX_JSON_BYTES)
    matrix = _release_package.json_value(matrix_raw)
    binary = pathlib.Path(a.binary).resolve(strict=True)
    digest = sha(binary)
    if manifest.get('endpoint') != URL or manifest.get('service') != SERVICE:
        raise RuntimeError('unexpected installation; no changes made')
    hosts = manifest['hosts']
    config = _release_package.json_value((conf / 'runtime.json').read_bytes())
    targets = configured_probe_targets(hosts, config)
    expected_hosts = [
        {'host': name, 'ssh_target': config['hosts'][name].get('ssh_target'),
         'uid': metadata.get('uid'), 'platform': metadata.get('platform')}
        for name, metadata in hosts.items()
    ]
    revision = tree = None
    if release_selection is None:
        revision = run(['git', '-C', str(ROOT), 'rev-parse', '--verify', 'HEAD'])
        tree = run(['git', '-C', str(ROOT), 'rev-parse', '--verify', 'HEAD^{tree}'])
        run(['git', '-C', str(ROOT), 'diff', '--quiet', 'HEAD', '--'])
    binding = _release_package.operator_matrix_binding(
        ROOT, digest, release_selection, source_revision=revision, source_tree=tree)
    _release_package.validate_operator_acceptance_matrix(
        matrix, expected_hosts, binding, require_sudo_smoke=a.sudo_smoke)
    token = (conf / 'token').read_text().strip()

    def connect():
        for _ in range(60):
            try: return Client(URL, token)
            except (OSError, RuntimeError): time.sleep(.2)
        raise RuntimeError('operator endpoint not ready')

    def pid(service):
        return int(run(['systemctl', '--user', 'show', service, '-p', 'MainPID', '--value']))

    checks = []
    def passed(name):
        checks.append(name)
        print('PASS', name, flush=True)

    with (conf / 'install.lock').open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        client = connect()
        require_idle_ptys(client)
        old_pid = pid(SERVICE)
        old_sha = sha(f'/proc/{old_pid}/exe')
        if old_sha != manifest['binary_sha256']:
            raise RuntimeError('running binary differs from installation manifest')
        recovery_before = recovery.capture_recovery(a, controller_pid=old_pid)
        before = unit.read_text()
        old_path = manifest['binary']
        if before.count('"' + old_path + '"') != 1:
            raise RuntimeError('unit differs from expected immutable release layout')
        release = home / '.local/lib/hepta-runtime/releases' / ('operator-' + digest[:16])
        release.mkdir(parents=True, exist_ok=True)
        installed = release / 'hepta-runtime'
        if not installed.exists():
            temp = release / ('hepta-runtime.new-' + secrets.token_hex(6))
            shutil.copyfile(binary, temp)
            temp.chmod(0o755)
            if sha(temp) != digest: raise RuntimeError('copy checksum failed')
            os.replace(temp, installed)
        if sha(installed) != digest: raise RuntimeError('release checksum mismatch')
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        backup = conf / ('rollback-' + stamp + '.service')
        atomic(backup, before)
        atomic(conf / ('rollback-' + stamp + '.manifest.json'), json.dumps(manifest, indent=2))
        probe_attempt = secrets.token_hex(16)
        report = {'source_revision': matrix['source_revision'], 'binary_sha256': digest,
                  'operator_matrix': {'path': str(matrix_path), 'input': matrix_pin, 'binding': binding},
                  'previous_binary_sha256': old_sha, 'recorded_at': stamp,
                  'service': SERVICE, 'endpoint': URL, 'rollback_unit': str(backup),
                  'independent_recovery_before': recovery_before, 'checks': checks,
                  'installed': False, 'chatgpt_tunnel_verified': False,
                  'password_prompt_tested': False, 'reboot_tested': False,
                  'probe_attempt': probe_attempt, 'probe_targets': targets, 'restart_probes': {},
                  'uid_probe_keys': {name: 'operator-upgrade-uid-' + probe_attempt + '-' + name for name in hosts},
                  'unicode_pty_keys': {name: 'operator-upgrade-pty-' + probe_attempt + '-' + name for name in hosts},
                  'directory_probe_keys': {name: 'operator-upgrade-directory-' + probe_attempt + '-' + name for name in hosts},
                  'restart_probe_keys': {name: 'operator-upgrade-restart-' + probe_attempt + '-' + name for name in hosts}}
        if recovery_before['selection']['profile'] == recovery.DC_PROFILE:
            report['desktop_commander_pid_before'] = recovery_before['service']['pid']
        if release_selection is not None:
            report['release_selection'] = release_selection
        def persist_probe_report():
            atomic(pathlib.Path(a.out), json.dumps(report, indent=2) + '\n')
        persist_probe_report()
        try:
            _release_package.recheck_selection(release_selection)
            atomic(unit, before.replace('"' + old_path + '"', '"' + str(installed) + '"'))
            run(['systemd-analyze', '--user', 'verify', str(unit)])
            run(['systemctl', '--user', 'daemon-reload'])
            run(['systemctl', '--user', 'restart', SERVICE])
            client = connect()
            names = {x['name']: x for x in client.call('host_list', {})['hosts']}
            assert set(names) == set(hosts) and all(h['execution_mode'] == 'operator' for h in names.values())
            passed('installed authenticated host discovery and operator modes')
            if a.exercise_rollback:
                raise RuntimeError('HEPTA_EXPECTED_ROLLBACK_DRILL')
            for name, metadata in hosts.items():
                j = client.call('process_start', {'host': name, 'executable': '/usr/bin/id', 'args': ['-u'], 'timeout_seconds': 15, 'idempotency_key': report['uid_probe_keys'][name]})['job']['id']
                status = client.call('process_wait', {'host': name, 'job_id': j, 'timeout_seconds': 20})
                assert status['state'] == 'succeeded' and status['output_complete'], (name, status)
                text = client.call('process_read', {'host': name, 'job_id': j})['stdout']['text'].strip()
                assert text == str(metadata['uid']), (name, text)
                passed('installed UID and complete durable output: ' + name)
                if a.sudo_smoke:
                    sid = client.call('sudo_start', {'host': name, 'executable': '/usr/bin/id', 'args': ['-u'], 'non_interactive': True})['session_id']
                    for _ in range(60):
                        part = client.call('pty_read', {'host': name, 'session_id': sid})
                        if part['status']['state'] != 'running': break
                        time.sleep(.1)
                    assert part['output_complete'] and '0\r\n' in part['text'], (name, part)
                    client.call('pty_close', {'host': name, 'session_id': sid})
                    passed('installed existing sudo UID 0: ' + name)
            for name in hosts:
                sid = client.call('pty_start', {'host': name, 'executable': '/usr/bin/python3', 'args': ['-c', "print('中文α🦀',end='')"], 'idempotency_key': report['unicode_pty_keys'][name]})['session_id']
                text, cursor = '', 0
                for _ in range(200):
                    part = client.call('pty_read', {'host': name, 'session_id': sid, 'offset': cursor, 'limit': 1})
                    assert not part['text_is_lossy'], part
                    text += part['text']; cursor = part['next_offset']
                    if part['status']['state'] != 'running' and cursor == part['available_end']: break
                    time.sleep(.01)
                assert '中文α🦀' in text and part['output_complete'], part
                raw = client.call('pty_read', {'host': name, 'session_id': sid, 'offset': 0, 'limit': 1, 'raw_bytes': True})
                assert raw['next_offset'] == 1
                client.call('pty_close', {'host': name, 'session_id': sid})
                passed('installed real Unicode text pages and exact raw-byte compatibility: ' + name)
            try:
                urllib.request.urlopen(urllib.request.Request(URL, data=b'{}', headers={'Content-Type': 'application/json'}), timeout=5)
                raise AssertionError('unauthenticated endpoint request accepted')
            except urllib.error.HTTPError as error:
                assert error.code == 401
            passed('installed endpoint rejects missing token')
            start_restart_probes(client, report, persist_probe_report)
            run(['systemctl', '--user', 'restart', SERVICE]); client = connect()
            verify_restart_probes(client, report['restart_probes'])
            for name in hosts:
                passed('installed controller restart preserves once-only durable job: ' + name)
            actual_pid = pid(SERVICE)
            assert sha(f'/proc/{actual_pid}/exe') == digest
            recovery_after = recovery.recheck_recovery(recovery_before, controller_pid=actual_pid)
            assert run(['systemctl', '--user', 'is-active', SERVICE]) == 'active'
            passed('actual running binary checksum and unchanged independent recovery service')
            report.update({'installed': True, 'verified': True, 'pid': actual_pid,
                           'binary': str(installed), 'active': 'active',
                           'enabled': run(['systemctl', '--user', 'is-enabled', SERVICE]),
                           'independent_recovery_after': recovery_after,
                           'independent_recovery_unchanged': True})
            if recovery_before['selection']['profile'] == recovery.DC_PROFILE:
                report.update({'desktop_commander_pid_after': recovery_after['service']['pid'],
                               'desktop_commander_changed': False})
            _release_package.recheck_selection(release_selection)
            deployment_revision = (release_selection['source_commit'] if release_selection is not None
                                   else run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD']))
            new_manifest = {**manifest, **report, 'binary_source_revision': matrix['source_revision'],
                            'deployment_source_revision': deployment_revision}
            if recovery_before['selection']['profile'] != recovery.DC_PROFILE:
                for field in ('desktop_commander_pid_before', 'desktop_commander_pid_after',
                              'desktop_commander_changed'):
                    new_manifest.pop(field, None)
            atomic(conf / 'manifest.json', json.dumps(new_manifest, indent=2) + '\n')
            atomic(pathlib.Path(a.out), json.dumps(report, indent=2) + '\n')
            print('UPGRADE_VERIFIED', digest, flush=True)
        except BaseException as error:
            atomic(conf / 'manifest.json', json.dumps(manifest, indent=2) + '\n')
            atomic(unit, before)
            run(['systemctl', '--user', 'daemon-reload'])
            run(['systemctl', '--user', 'restart', SERVICE])
            connect()
            rollback_pid = pid(SERVICE)
            report.update({'installed': False, 'verified': False,
                           'rolled_back': sha(f'/proc/{rollback_pid}/exe') == old_sha,
                           'error': type(error).__name__ + ': ' + str(error)})
            try:
                recovery_after = recovery.recheck_recovery(recovery_before, controller_pid=rollback_pid)
                report.update({'independent_recovery_after': recovery_after,
                               'independent_recovery_unchanged': True})
                if recovery_before['selection']['profile'] == recovery.DC_PROFILE:
                    report.update({'desktop_commander_pid_after': recovery_after['service']['pid'],
                                   'desktop_commander_changed': False})
            except BaseException as recovery_error:
                report.pop('independent_recovery_after', None)
                report.pop('desktop_commander_pid_after', None)
                report.pop('desktop_commander_changed', None)
                report.update({'independent_recovery_unchanged': False,
                               'independent_recovery_error': type(recovery_error).__name__ + ': ' + str(recovery_error)})
            report['original_unit_restored'] = unit.read_text() == before
            report['original_manifest_restored'] = json.loads((conf / 'manifest.json').read_text()) == manifest
            expected = a.exercise_rollback and str(error) == 'HEPTA_EXPECTED_ROLLBACK_DRILL'
            report['rollback_drill_passed'] = bool(expected and report['rolled_back'] and report['original_unit_restored'] and report['original_manifest_restored'] and report['independent_recovery_unchanged'])
            atomic(pathlib.Path(a.out), json.dumps(report, indent=2) + '\n')
            if report['rollback_drill_passed']:
                print('ROLLBACK_DRILL_VERIFIED', old_sha, flush=True)
                return
            raise


if __name__ == '__main__':
    main()
