#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe current native Linux service_status through real private SSH.

The reference executes the original Rust service and SSH owner, remote Python
helper and SDK conversion. The candidate executes the normal source-built ELF
and its native service helper. Disposable manager-output cases are labelled;
ordinary units use actual systemctl. No existing service is started or stopped.
"""
from pathlib import Path
import argparse
import ast
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import time
import traceback
import types
from unittest.mock import patch

PIN = lambda path: {'bytes': path.stat().st_size, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
ENC = lambda value: json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode()
WRITE = lambda path, value: path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n')
FIXTURE_SHA = '3ba3619f85f67e58ddbe7b3608e4c14f61df2957fdd6cdad31658fee2685a706'
PUBLIC_AUTHOR_SHA = 'cba3aed8b6bae387967bd5499967a00d6e4abfddc1e82e011a17994f82cff39d'
HELPER = {'bytes': 977536, 'sha256': '71b4d05b7c9a752570e6aca924caa066ed4d352868da9481a7fa01741713ab21'}


def load_fixture(runtime, out):
    """Retain the SSH isolation; remove only its unrelated unit-start probe."""
    path = runtime / 'authoring/public_service_status_v1/retained_public_fixture/public_fixture.py'
    original = path.read_text()
    assert PIN(path) == {'bytes': 27571, 'sha256': FIXTURE_SHA}
    start = original.index("        unit = f'hia-public11-probe-")
    stop = original.index("        if self.account_configuration() != self.before:", start)
    removed = original[start:stop]
    assert removed.count('systemd-run') == 1 and "self.run(self.command([*ssh, probe], 'systemd-probe'))" in removed
    marker = '        # Read-only service fixture: no transient manager unit is started.\n'
    derived = original[:start] + marker + original[stop:]
    assert derived.replace(marker, removed, 1) == original
    fixture_path = out / 'private_ssh_fixture.py'
    fixture_path.write_text(derived)
    f = types.ModuleType('service_success_private_ssh')
    f.__file__ = str(fixture_path)
    exec(compile(derived, str(fixture_path), 'exec'), f.__dict__)
    public = runtime / 'authoring/public_service_status_v1/qualify_public.py'
    raw = public.read_text()
    assert PIN(public) == {'bytes': 19420, 'sha256': PUBLIC_AUTHOR_SHA}
    parsed = ast.parse(raw)
    main = next(node for node in parsed.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
    node = next(node for node in main.body if isinstance(node, ast.ClassDef) and node.name == 'ServiceQuerySSH')
    original_class = ''.join(raw.splitlines(keepends=True)[node.lineno - 1:node.end_lineno])
    begin = original_class.index('\n            program.write_text(') + 1
    end = original_class.index('\n            program.chmod(0o700)', begin) + 1
    old_program = original_class[begin:end]
    replacement = "            program.write_text(manager_program(manager, self.manager_pidfile))\n"
    current_class = original_class[:begin] + replacement + original_class[end:]
    assert current_class.replace(replacement, old_program, 1) == original_class
    namespace = {'f': f, 'Path': Path, 'json': json, 'os': os, 'subprocess': subprocess,
                 'shlex': shlex, 'patch': patch, 'manager_program': manager_program}
    exec(compile('if True:\n' + current_class, str(public) + ':private-success-fixture', 'exec'), namespace)
    observer = next(node for node in parsed.body if isinstance(node, ast.ClassDef) and node.name == 'HelperObserver')
    observer_source = ast.get_source_segment(raw, observer)
    observer_namespace = {'Path': Path, 'time': time, 'os': os,
        'threading': __import__('threading'), 'hashlib': hashlib,
        'SHA': lambda raw: hashlib.sha256(raw).hexdigest(), 'HELPER_SHA': HELPER['sha256']}
    exec(compile(observer_source, str(public) + ':helper-observer', 'exec'), observer_namespace)
    proof = {'schema': 'hepta.runtime.service-success.private-ssh-fixture.v1',
             'original_fixture': PIN(path), 'original_public_qualifier': PIN(public),
             'derived_fixture': PIN(fixture_path), 'removed_unrelated_systemd_probe': removed,
             'whole_fixture_inverse_exact': True, 'whole_ssh_class_inverse_exact': True,
             'manager_program_replacement': {'before': old_program, 'after': replacement},
             'private_tmp_and_ssh_mount_namespaces_retained': True,
             'ordinary_probes_use_actual_systemctl': True,
             'existing_account_configuration_changes': False,
             'existing_manager_start_stop_actions': False,
             'historical_fixture_pass_transferred': False}
    WRITE(out / 'SSH_FIXTURE_RELATION.json', proof)
    return f, namespace['ServiceQuerySSH'], observer_namespace['HelperObserver']


def manager_program(folder, pidfile):
    """Fixed test outputs; neither parser nor service resolution lives here."""
    large = ('LoadState=loaded\nActiveState=active\nSubState=running\n'
             'UnitFileState=enabled\nResult=success\nMainPID=123\nExecMainStatus=0\n'
             'Description=' + '汉' * 200 + '\nInvocationID=' + 'a' * 160 + '\n')
    return '''#!/bin/sh
scope=system
for argument in "$@"; do
  [ "$argument" != --user ] || scope=user
  unit=$argument
done
printf '%s\\0' "$@" > ''' + shlex.quote(str(folder / 'argv')) + '''."$$"
case "$unit" in
  hia-native-b622-system.service)
    if [ "$scope" = system ]; then printf 'LoadState=loaded\\nActiveState=active\\nDescription=private system fixture\\n';
    else printf 'LoadState=not-found\\n'; fi ;;
  hia-native-b622-user.service)
    if [ "$scope" = user ]; then printf 'LoadState=loaded\\nActiveState=active\\nDescription=private user fixture\\n';
    else printf 'LoadState=not-found\\n'; fi ;;
  hia-native-b622-dual.service)
    printf 'LoadState=loaded\\nActiveState=active\\nDescription=private dual fixture\\n' ;;
  hia-native-b622-unknown.service)
    if [ "$scope" = system ]; then printf 'LoadState=loaded\\nActiveState=active\\n';
    else printf 'LoadState=not-found\\n'; printf 'private manager unavailable\\n' >&2; exit 4; fi ;;
  hia-native-b622-failed.service)
    printf 'LoadState=not-found\\n'; printf 'private manager failed\\n' >&2; exit 4 ;;
  hia-native-b622-large.service)
    printf '%s' ''' + shlex.quote(large) + '''
    printf '%s\\n' ''' + shlex.quote('　' + 'é' * 300 + '\t ') + ''' >&2 ;;
  hia-native-b622-invalid-utf8.service)
    printf '\\377' ;;
  hia-native-b622-timeout.service)
    exec /bin/sleep 10 ;;
  hia-native-748d-cancel.service)
    printf '%s\\n' "$$" >> ''' + shlex.quote(str(pidfile)) + '''
    exec /bin/sleep 30 ;;
  *) exec /usr/bin/systemctl "$@" ;;
esac
'''


def source_identity(runtime):
    git = lambda *args: subprocess.check_output(['/usr/bin/git', '-C', str(runtime), *args], text=True).strip()
    return {'head': git('rev-parse', 'HEAD'), 'tree': git('rev-parse', 'HEAD^{tree}'),
            'tracked_status': git('status', '--porcelain=v1', '--untracked-files=no')}


def completed_syscalls(trace_text):
    """Join strace's interleaved halves only for the same thread and call."""
    pending = {}
    result = []
    for line in trace_text.splitlines():
        header = re.fullmatch(r'\s*(\d+)\s+(\d+\.\d+) (.*)', line)
        if header is None:
            continue
        tid, when, body = int(header[1]), float(header[2]), header[3]
        resumed = re.match(r'<\.\.\. (\w+) resumed>(.*)', body)
        if resumed is not None:
            assert tid in pending, ('resumed call has no start', line)
            start, prefix = pending.pop(tid)
            assert prefix.startswith(resumed[1] + '('), ('mismatched resumed call', prefix, line)
            result.append({'tid': tid, 'start': start, 'finish': when,
                           'body': prefix + resumed[2], 'split': True})
        elif body.endswith(' <unfinished ...>'):
            assert tid not in pending, ('two unfinished calls in one thread', line)
            pending[tid] = (when, body[:-len(' <unfinished ...>')])
        elif re.match(r'\w+\(', body):
            result.append({'tid': tid, 'start': when, 'finish': when,
                           'body': body, 'split': False})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'build', 'oracle', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    runtime, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, mode=0o700, exist_ok=False)
    initial_source = source_identity(runtime)
    assert initial_source == {'head': '0d476425ac7ff264b8522477d96149442db59008',
        'tree': '9da38ba8c8473dec770dee295207cafc99a06536', 'tracked_status': ''}
    built = json.loads((args.build / 'BUILD.json').read_bytes())
    assert built['status'] == 'NATIVE_BUILD_PASS' and built['default_public_entrypoint'] is True
    assert (built['direct_hia_members'], built['physical_images'], built['runtime_hia_images'],
            built['fresh_member_compiles'], built['fresh_embedded_service_compiles']) == (158, 164, 332, 158, 64)
    binary, manifest_path = Path(built['elf']), Path(built['manifest'])
    assert PIN(binary)['sha256'] == built['elf_sha256']
    assert PIN(manifest_path)['sha256'] == built['manifest_sha256']
    manifest = json.loads(manifest_path.read_bytes())
    assert manifest['elf_sha256'] == built['elf_sha256'] and 'source_override' not in manifest
    assert manifest['extra_table'][120:126] == [
        'service_gateway', 'read_ssh', 'service_params', 'service_wire', 'service_helpers', 'service_pretty']
    source_pins = {row['source']: {'bytes': (runtime / row['source']).stat().st_size,
        'sha256': row['source_sha256']} for row in manifest['members']}
    assert all(PIN(runtime / name) == expected for name, expected in source_pins.items())
    helper = manifest_path.parent / 'public-service-helper-fresh/helper/service-status-helper'
    assert PIN(helper) == HELPER
    bundle = manifest_path.parent / 'service-helper-images.bin'
    raw_bundle = bundle.read_bytes()
    assert raw_bundle[:8] == b'SVCHLP01' and int.from_bytes(raw_bundle[8:16], 'little') == HELPER['bytes']
    assert raw_bundle[16:64] == bytes(48) and raw_bundle[64:] == helper.read_bytes()
    oracle_manifest_path = args.oracle / 'oracle.json'
    oracle = json.loads(oracle_manifest_path.read_bytes())
    assert oracle['status'] == 'ORIGINAL_SERVICE_SSH_ORACLE_BUILD_PASS'
    assert oracle['reference_commit'] == initial_source['head']
    assert oracle['fragments_preserved_byte_for_byte'] and oracle['whole_original_ssh_owner_preserved']
    oracle_refs = oracle['source_references']
    assert set(oracle_refs) == {'Cargo.lock', 'Cargo.toml', 'src/mcp/runtime/config.rs',
        'src/mcp/runtime/inspect.rs', 'src/mcp/server.rs', 'src/mcp/runtime/service_inspect.py',
        'src/mcp/runtime/ssh.rs', 'src/mcp/runtime/ssh_direct.rs'}
    assert all(PIN(runtime / name) == expected for name, expected in oracle_refs.items())
    oracle_binary = args.oracle / 'target/debug/original-service-success-oracle'
    assert PIN(oracle_binary) == oracle['oracle_executable']
    inputs = {str(p): PIN(p) for p in (binary, manifest_path, helper, bundle,
        args.build / 'BUILD.json', oracle_manifest_path, oracle_binary, Path(__file__))}
    f, PrivateSSH, HelperObserver = load_fixture(runtime, out)
    report = {'schema': 'hepta.runtime.service-status.current-public-ssh.v1', 'status': 'RUNNING',
              'source_identity': initial_source, 'source_inputs': source_pins,
              'oracle_source_references': oracle_refs, 'immutable_inputs': inputs,
              'elf': PIN(binary), 'default_build_qualified': True,
              'actual_public_stdin': True, 'private_selectors_used': False,
              'linux_public_service_status_qualified': False, 'darwin_qualified': False,
              'whole_service_status_qualified': False, 'whole_runtime_replaced': False,
              'original_full_runtime_configuration_installation_qualified': False,
              'fixture_host_map_for_original_rust': True, 'cases': [], 'cleanup_errors': []}
    ssh = client = observer = None
    trace = out / 'public-exec.trace'
    started = time.monotonic()

    def save():
        WRITE(out / 'RESULT.json', report)

    def passed(label, **fields):
        report['cases'].append(dict(case=label, passed=True, **fields))
        save()
        print('PUBLIC_SERVICE_SSH_PASS', label, flush=True)

    def reference(arguments, label):
        command = ssh.command([str(oracle_binary)], 'reference-' + label)
        packet = ENC({'enabled': True, 'hosts': host_map}) + b'\n' + ENC(arguments) + b'\n'
        before = time.monotonic()
        observed = subprocess.run(command, input=packet, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  env=ssh.environment, timeout=45)
        (out / ('reference-' + label + '.stdin')).write_bytes(packet)
        (out / ('reference-' + label + '.stdout')).write_bytes(observed.stdout)
        (out / ('reference-' + label + '.stderr')).write_bytes(observed.stderr)
        assert observed.returncode == 0, (label, observed.returncode, observed.stderr)
        assert observed.stderr == b'', (label, observed.stderr)
        value = json.loads(observed.stdout)
        assert value['original_server_method_executed'] and value['error'] is None
        expected = json.loads(value['wire'])
        assert expected.pop('resultType') == 'complete'
        return value['text'], expected, time.monotonic() - before

    def send_service(arguments):
        call_id = client.next_id
        client.next_id += 1
        client.send({'jsonrpc': '2.0', 'id': call_id, 'method': 'tools/call',
                     'params': {'name': 'service_status', 'arguments': arguments}})
        return call_id

    def compare(label, services, *, fixture, expected_resolution=None, minimum_bytes=0):
        arguments = {'host': 'service_reader', 'services': services}
        expected_text, expected, reference_seconds = reference(arguments, label)
        before = time.monotonic()
        actual = client.receive(send_service(arguments), 45)
        seconds = time.monotonic() - before
        assert 'result' in actual and 'error' not in actual, actual
        assert 'resultType' not in actual['result']
        assert actual['result'] == expected, (label, actual, expected)
        assert actual['result']['content'][0]['text'] == expected_text
        payload = json.loads(expected_text)
        assert [row['name'] for row in payload['services']] == services
        if expected_resolution is not None:
            assert all(row['resolution'] == expected_resolution for row in payload['services']), payload
        assert len(expected_text.encode()) >= minimum_bytes
        passed(label, exact_original_rust_sdk_result=True, reference_seconds=reference_seconds,
               native_seconds=seconds, services=services, fixture_manager_outputs=fixture,
               original_result_bytes=len(expected_text.encode()), actual_response=actual)

    save()
    try:
        private = out / 'private'
        private.mkdir(mode=0o700)
        ssh = PrivateSSH(private)
        ssh.environment = {'HOME': ssh.user.pw_dir, 'USER': ssh.user.pw_name, 'LOGNAME': ssh.user.pw_name,
            'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C', 'SHELL': '/bin/sh', 'TMPDIR': str(private)}
        ssh.start()
        run_user = Path('/run/user') / str(ssh.user.pw_uid)
        run_info = run_user.lstat()
        assert stat.S_ISDIR(run_info.st_mode) and run_info.st_uid == ssh.user.pw_uid
        report['current_login_user_runtime_verified'] = True
        report['private_manager_script'] = PIN(private / 'manager/systemctl')
        report['account_configuration_before'] = ssh.before
        report['ssh_target'] = ssh.target
        state = private / 'controller-state'
        state.mkdir(mode=0o700)
        remote_state = private / 'reader-state'
        remote_state.mkdir(mode=0o700)
        host_map = {'service_reader': {'ssh_target': ssh.target, 'platform': 'linux',
            'remote_state_dir': str(remote_state), 'allow_execute': False, 'allow_write': False, 'allow_pty': False}}
        config = private / 'runtime-config.json'
        config.write_bytes(ENC({'state_dir': str(state), 'hosts': host_map}))
        config.chmod(0o600)
        config_pin = PIN(config)
        report['configuration'] = config_pin
        report['read_query_with_execute_write_pty_disabled'] = True
        command = ['/usr/bin/strace', '-f', '-ttt', '-qq', '-s', '4096',
                   '-e', 'trace=execve,execveat,kill,wait4,waitid,read',
                   '-o', str(trace), str(binary), '--runtime-config', str(config)]
        client = f.PublicClient(ssh.command(command, 'service-public'), out, ssh.environment)
        observer = HelperObserver(ssh.daemon_pid, ssh.manager_pidfile)
        observer.start()
        client.send({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
            'protocolVersion': '2025-06-18', 'capabilities': {},
            'clientInfo': {'name': 'service-success-native-qualification', 'version': '1'}}})
        assert 'result' in client.receive(1, 30)
        client.send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
        compare('actual-missing-unit', ['hia-native-b622-no-such-unit.service'], fixture=False,
                expected_resolution='not_found')
        compare('actual-system-managers', ['dbus.service', 'systemd-journald.service'], fixture=False)
        compare('unique-system-scope', ['hia-native-b622-system.service'], fixture=True, expected_resolution='unique')
        compare('unique-user-scope', ['hia-native-b622-user.service'], fixture=True, expected_resolution='unique')
        compare('ambiguous-two-scopes', ['hia-native-b622-dual.service'], fixture=True, expected_resolution='ambiguous')
        compare('present-other-scope-unknown', ['hia-native-b622-unknown.service'], fixture=True,
                expected_resolution='present_other_scope_unknown')
        compare('failed-probe-is-not-absence', ['hia-native-b622-failed.service'], fixture=True, expected_resolution='unknown')
        compare('invalid-utf8-manager-output', ['hia-native-b622-invalid-utf8.service'], fixture=True,
                expected_resolution='unknown')
        compare('order-and-duplicates', ['hia-native-b622-user.service', 'hia-native-b622-system.service',
                'hia-native-b622-user.service', 'hia-native-b622-dual.service'], fixture=True)
        compare('unicode-property-stderr-truncation', ['hia-native-b622-large.service'], fixture=True)
        compare('64-units-complete-large-result', ['hia-native-b622-large.service'] * 64,
                fixture=True, minimum_bytes=65537)
        compare('original-three-second-probe-timeouts', ['hia-native-b622-timeout.service'], fixture=True,
                expected_resolution='unknown')
        # Both original reference results are captured independently. The public
        # calls overlap their owned SSH futures, not just their JSON assembly.
        names = [['hia-native-b622-system.service'], ['hia-native-b622-user.service']]
        expected = [reference({'host': 'service_reader', 'services': units}, 'concurrent-' + str(i))[1]
                    for i, units in enumerate(names)]
        ids = [send_service({'host': 'service_reader', 'services': units}) for units in names]
        actual = [client.receive(ident, 45) for ident in ids]
        assert [value['result'] for value in actual] == expected
        passed('concurrent-service-requests-preserve-private-owners', exact_original_rust_sdk_results=True,
               responses=actual)
        seen = set(observer.records)
        request_id = send_service({'host': 'service_reader', 'services': ['hia-native-748d-cancel.service'] * 3})
        deadline = time.monotonic() + 10
        active = []
        while time.monotonic() < deadline:
            active = [key for key in set(observer.records) - seen if observer.alive(key)]
            if active and observer.manager_records:
                break
            time.sleep(.005)
        assert active and observer.manager_records, 'actual pending helper and blocking manager not observed'
        client.send({'jsonrpc': '2.0', 'method': 'notifications/cancelled',
                     'params': {'requestId': request_id, 'reason': 'native service future qualification'}})
        time.sleep(.15)
        assert any(observer.alive(key) for key in active), 'notification prematurely destroyed original handler'
        ping_id = client.next_id
        client.next_id += 1
        client.send({'jsonrpc': '2.0', 'id': ping_id, 'method': 'ping'})
        assert client.receive(ping_id, 10) == {'jsonrpc': '2.0', 'id': ping_id, 'result': {}}
        passed('context-cancellation-retains-pending-native-helper', helpers=[observer.records[k] for k in active])
        before_close_unix = time.time()
        before_close = time.monotonic()
        errors = client.close()
        returncode = client.process.returncode
        client = None
        assert errors == [] and returncode == 0, (errors, returncode)
        deadline = time.monotonic() + 10
        while any(observer.alive(key) for key in active) and time.monotonic() < deadline:
            time.sleep(.02)
        managers = set(observer.manager_records)
        assert not any(observer.alive(key) for key in active), 'original remote helper survived public EOF'
        assert managers and not any(observer.alive(key) for key in managers), 'owned blocking manager survived future drop'
        elapsed = time.monotonic() - before_close
        assert elapsed < 12, 'the 15-second aggregate deadline cannot substitute for future destruction'
        trace_text = trace.read_text()
        # A traced syscall can span two lines when another thread runs. Match
        # both halves by TID and method, then require actual worker EOF and the
        # successful kill/reap of an SSH child that this trace observed exec.
        calls = completed_syscalls(trace_text)
        worker_exec = [row for row in calls if row['body'].startswith(
            'execve(' + json.dumps(str(binary)) + ',') and row['body'].endswith(' = 0')]
        assert len(worker_exec) == 1, worker_exec
        worker_pid = worker_exec[0]['tid']
        eof = [row for row in calls if row['tid'] == worker_pid and
               re.fullmatch(r'read\(0, "", \d+\)\s+= 0', row['body']) and
               row['start'] >= before_close_unix]
        assert eof, 'no actual worker stdin EOF after public close'
        first_eof = min(row['start'] for row in eof)
        ssh_pids = {row['tid'] for row in calls if
                    row['body'].startswith('execve("/usr/bin/ssh",') and row['body'].endswith(' = 0')}
        killed = []
        for row in calls:
            m = re.fullmatch(r'kill\((\d+), SIGKILL\)\s+= 0', row['body'])
            if m and row['start'] >= first_eof and int(m[1]) in ssh_pids:
                killed.append((row, int(m[1])))
        assert killed, 'no actual local transport kill after public EOF'
        reaped = []
        for kill, pid in killed:
            pattern = r'wait4\(' + str(pid) + r',.*\)\s+= ' + str(pid)
            for row in calls:
                if (row['tid'] == kill['tid'] and row['start'] >= kill['finish'] and
                        re.fullmatch(pattern, row['body'])):
                    reaped.append({'pid': pid, 'owner_tid': kill['tid'],
                        'kill_unix': kill['start'], 'kill_complete_unix': kill['finish'],
                        'wait_unix': row['finish'], 'split_kill': kill['split'],
                        'split_wait': row['split'], 'kill_record': kill['body'], 'wait_record': row['body']})
        assert reaped, 'the killed original transport child was not observed reaped'
        replies = [json.loads(line) for line in (out / 'responses.jsonl').read_text().splitlines() if line.strip()]
        assert all(value.get('id') != request_id for value in replies), 'cancelled call produced public wire output'
        passed('public-eof-drops-pending-helper-and-reaps-original-transport', close_seconds=elapsed,
               returncode=returncode, actual_local_kill_reap=reaped, trace=PIN(trace),
               actual_worker_pid=worker_pid, actual_stdin_eof=eof,
               actual_helpers=[observer.records[k] for k in active],
               actual_managers=[observer.manager_records[k] for k in managers])
        assert PIN(config) == config_pin
        report.update(status='ACTUAL_PUBLIC_LINUX_PASS', linux_public_service_status_qualified=True,
                      native_helper_observations=list(observer.records.values()))
    except BaseException:
        report.update(status='FAIL', failure=traceback.format_exc(), linux_public_service_status_qualified=False)
    finally:
        if observer is not None:
            try:
                observer.close()
            except BaseException:
                report['cleanup_errors'].append(traceback.format_exc())
        if client is not None:
            report['cleanup_errors'] += client.close()
        if ssh is not None:
            report['cleanup_errors'] += ssh.close()
            report['account_configuration_after'] = ssh.account_configuration()
            if report['account_configuration_after'] != ssh.before:
                report['cleanup_errors'].append('account configuration changed outside fixture')
        try:
            assert source_identity(runtime) == initial_source
            assert all(PIN(runtime / name) == expected for name, expected in source_pins.items())
            assert all(PIN(runtime / name) == expected for name, expected in oracle_refs.items())
            assert all(PIN(Path(name)) == expected for name, expected in inputs.items())
            report['source_build_oracle_inputs_unchanged'] = True
        except BaseException:
            report['input_recheck_failure'] = traceback.format_exc()
            report['source_build_oracle_inputs_unchanged'] = False
        if report['cleanup_errors'] or not report['source_build_oracle_inputs_unchanged']:
            report.update(status='FAIL', linux_public_service_status_qualified=False)
        report['elapsed_seconds'] = time.monotonic() - started
        save()
        print(json.dumps({key: report[key] for key in ('status', 'linux_public_service_status_qualified',
            'darwin_qualified', 'whole_service_status_qualified', 'cleanup_errors')}, sort_keys=True), flush=True)
    raise SystemExit(0 if report['status'] == 'ACTUAL_PUBLIC_LINUX_PASS' else 1)


if __name__ == '__main__':
    main()
