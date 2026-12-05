#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe the actual default ELF's process_list route and owned request life.

The observer sends ordinary MCP stdio frames. The original Rust inventory and
rmcp result encoder supply independent successful result bytes and scan errors.
No private selector, native completion, config answer or synthetic FD is fed
to the executable under observation.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import select
import shutil
import signal
import subprocess
import sys
import time
import traceback

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda p: {'bytes': p.stat().st_size, 'sha256': SHA(p.read_bytes())}
ENC = lambda v: json.dumps(v, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()


def put(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)


def process_fds(pid):
    result = {}
    for p in Path('/proc/%d/fd' % pid).iterdir():
        try:
            result[int(p.name)] = os.readlink(p)
        except FileNotFoundError:
            pass
    return result


def wait_until(predicate, seconds, label):
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        value = predicate()
        if value:
            return value
        time.sleep(0.01)
    raise AssertionError('actual public observation deadline: ' + label)


def observe_eof_drop(area, binary, config, jobs, initialize, tool, request):
    """Observe an unfinished scan's own close syscall, before native exit."""
    area.mkdir(mode=0o700)
    tracer = shutil.which('strace')
    assert tracer, 'the separate EOF owner observation requires strace'
    prefix = area / 'syscalls'
    command = [tracer, '-ff', '-ttt', '-yy', '-s', '80',
               '-e', 'trace=read,close,getdents64,exit,exit_group,execve',
               '-o', str(prefix), str(binary), '--runtime-config', str(config)]
    err = (area / 'stderr').open('xb')
    process = subprocess.Popen(command, cwd=area, env={'PATH': '', 'LC_ALL': 'C'},
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=err, start_new_session=True)
    sent = bytearray()
    received = bytearray()
    pending = bytearray()
    observations = {'command': command, 'actual_elf': PIN(binary),
                    'public_private_selectors_used': False, 'status': 'INCOMPLETE'}
    native_pid = None

    def send(raw):
        sent.extend(raw)
        process.stdin.write(raw)
        process.stdin.flush()

    def receive():
        deadline = time.monotonic() + 60
        while b'\n' not in pending:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([process.stdout], [], [], remaining)[0]
            raw = os.read(process.stdout.fileno(), 65536)
            assert raw, ('traced public EOF before reply', process.poll())
            received.extend(raw)
            pending.extend(raw)
        line, _, tail = pending.partition(b'\n')
        pending[:] = tail
        return json.loads(line)

    try:
        send(initialize('2025-06-18') + b'\n')
        value = receive()
        assert value['id'] == 0 and 'result' in value
        send(ENC({'jsonrpc': '2.0', 'method': 'notifications/initialized'}) + b'\n')
        children = Path('/proc/%d/task/%d/children' % (process.pid, process.pid)).read_text().split()
        actual = []
        for name in children:
            pid = int(name)
            try:
                if Path(os.readlink('/proc/%d/exe' % pid)).resolve() == binary.resolve():
                    actual.append(pid)
            except FileNotFoundError:
                pass
        assert len(actual) == 1, ('exact ELF process under tracer', actual)
        native_pid = actual[0]
        send(tool('process_list', b'{}', ident=10001) + b'\n')
        owned = wait_until(lambda: {fd: name for fd, name in process_fds(native_pid).items()
                                   if name == str(jobs)}, 10, 'traced native directory opened')
        assert len(owned) == 1
        owned_fd = next(iter(owned))
        send(request('ping', ident=10002) + b'\n')
        value = receive()
        assert value['id'] == 10002 and value['result'] == {}
        assert process_fds(native_pid).get(owned_fd) == str(jobs)
        before = time.monotonic()
        process.stdin.close()
        # The preserved SDK owner drains for five seconds. Observe the real
        # directory still owned near that deadline, rather than infer this
        # only from the fixture's record count.
        while time.monotonic() - before < 4.5:
            assert process.poll() is None
            assert process_fds(native_pid).get(owned_fd) == str(jobs)
            time.sleep(0.01)
        near_deadline = time.monotonic() - before
        code = process.wait(timeout=55)
        tail = process.stdout.read()
        received.extend(tail)
        assert code == 0 and not pending and tail == b''
        err.flush()
        assert (area / 'stderr').read_bytes() == b''
        trace_path = Path(str(prefix) + '.' + str(native_pid))
        trace = trace_path.read_text()
        eof = [float(m.group(1)) for m in re.finditer(
            r'^(\d+\.\d+) read\(0(?:<[^>]*>)?,.*\)\s+= 0(?:\s|$)', trace, re.M)]
        closes = [float(m.group(1)) for m in re.finditer(
            r'^(\d+\.\d+) close\(' + str(owned_fd) + '<' + re.escape(str(jobs)) +
            r'>\)\s+= 0(?:\s|$)', trace, re.M)]
        directory_eof = [float(m.group(1)) for m in re.finditer(
            r'^(\d+\.\d+) getdents64\(' + str(owned_fd) + '<' + re.escape(str(jobs)) +
            r'>,.*\)\s+= 0(?:\s|$)', trace, re.M)]
        exits = [float(m.group(1)) for m in re.finditer(
            r'^(\d+\.\d+) exit(?:_group)?\(0\)', trace, re.M)]
        assert eof and len(closes) == 1 and exits
        assert eof[0] < closes[0] < exits[-1]
        assert not directory_eof, 'the scan completed normally before its owned drop'
        elapsed = closes[0] - eof[0]
        assert 4.95 <= elapsed <= 15, ('original five-second drain observation', elapsed)
        observations.update(status='PASS', native_pid=native_pid, owned_directory_fd=owned_fd,
                            owned_directory_observed_until_seconds=near_deadline,
                            actual_stdin_eof_unix=eof[0], actual_stdin_eof_unix_all=eof,
                            actual_owned_close_unix=closes[0],
                            actual_exit_unix=exits[-1], eof_to_owned_close_seconds=elapsed,
                            directory_eof_before_close=False, explicit_close_returned_zero=True,
                            trace=PIN(trace_path), exit_code=code,
                            native_process_gone=not Path('/proc/%d' % native_pid).exists())
        return observations
    except BaseException:
        observations['status'] = 'FAIL'
        observations['error'] = traceback.format_exc()
        raise
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
        if not process.stdin.closed:
            process.stdin.close()
        process.stdout.close()
        err.close()
        (area / 'stdin').write_bytes(sent)
        (area / 'stdout').write_bytes(received)
        (area / 'RESULT.json').write_text(json.dumps(observations, sort_keys=True, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'build', 'oracle', 'service-error-oracle', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--smoke', action='store_true')
    a = parser.parse_args()
    runtime = a.runtime.resolve(strict=True)
    area = a.output.resolve()
    area.mkdir(mode=0o700, parents=True, exist_ok=False)
    build_path = a.build.resolve(strict=True) / 'BUILD.json'
    build = json.loads(build_path.read_bytes())
    assert build['status'] == 'NATIVE_BUILD_PASS' and build['default_public_entrypoint'] is True
    manifest_path = Path(build['manifest'])
    assert PIN(manifest_path)['sha256'] == build['manifest_sha256']
    manifest = json.loads(manifest_path.read_bytes())
    binary = Path(build['elf'])
    assert PIN(binary)['sha256'] == build['elf_sha256'] == manifest['elf_sha256']
    assert (build['direct_hia_members'], build['physical_images'], build['runtime_hia_images']) == (158, 164, 332)
    assert manifest['extra_table'][128:135] == [
        'process_list_gateway', 'process_list_registry', 'process_params',
        'process_record_io', 'process_record', 'process_list_rows', 'process_errno']
    source_inputs = {}
    for member in manifest['members']:
        path = runtime / member['source']
        assert SHA(path.read_bytes()) == member['source_sha256']
        source_inputs[member['source']] = PIN(path)
    sys.path.insert(0, str(runtime / 'tests/hia_native'))
    from runtime_mcp_public_capture import Public
    from public_registry_cases import initialize, tool, request, metadata

    oracle_root = a.oracle.resolve(strict=True)
    oracle_manifest = json.loads((oracle_root / 'oracle.json').read_bytes())
    assert oracle_manifest['status'] == 'ORIGINAL_INVENTORY_ORACLE_BUILD_PASS'
    oracle_sources = oracle_manifest['source_references']
    assert set(oracle_sources) == {
        'Cargo.lock', 'Cargo.toml', 'src/mcp/runtime/config.rs', 'src/mcp/runtime/jobs.rs'}
    assert all(PIN(runtime / name) == expected for name, expected in oracle_sources.items())
    oracle_binary = oracle_root / 'target/debug/original-process-list-oracle'
    assert PIN(oracle_binary) == oracle_manifest['oracle_executable']
    service_oracle_root = a.service_error_oracle.resolve(strict=True)
    service_oracle_path = service_oracle_root / 'oracle.json'
    service_oracle_manifest = json.loads(service_oracle_path.read_bytes())
    assert service_oracle_manifest['status'] == 'ORIGINAL_SERVICE_ERROR_ORACLE_BUILD_PASS'
    service_oracle_sources = service_oracle_manifest['source_references']
    assert set(service_oracle_sources) == {
        'Cargo.lock', 'Cargo.toml', 'src/mcp/runtime/config.rs',
        'src/mcp/runtime/inspect.rs', 'src/mcp/runtime/service_inspect.py', 'src/mcp/server.rs'}
    assert all(PIN(runtime / name) == expected for name, expected in service_oracle_sources.items())
    service_oracle_binary = service_oracle_root / 'target/debug/original-service-error-oracle'
    assert PIN(service_oracle_binary) == service_oracle_manifest['oracle_executable']
    service_oracle_pin = PIN(service_oracle_path)
    oracle_stderr = (area / 'oracle.stderr').open('xb')
    oracle = subprocess.Popen([str(oracle_binary)], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=oracle_stderr)
    oracle_inputs = (area / 'oracle.stdin').open('xb')
    oracle_outputs = (area / 'oracle.stdout').open('xb')
    report = {'schema': 'hepta.runtime.public-process.list-default-qualification.v1',
              'status': 'INCOMPLETE', 'actual_default_entrypoint': True,
              'build': PIN(build_path), 'manifest': PIN(manifest_path), 'elf': PIN(binary),
              'oracle': PIN(oracle_root / 'oracle.json'), 'oracle_source_references': oracle_sources,
              'oracle_scope': 'original inventory, record reader, ordering, budget and result codec; configured host lookup and full runtime entry are observed separately',
              'service_error_oracle': service_oracle_pin,
              'service_error_oracle_source_references': service_oracle_sources,
              'service_error_oracle_scope': 'original host lookup, service entry, server error method and SDK codec; fixture host map, no config installation or SSH execution',
              'original_service_error_parity_qualified': False,
              'cases': [],
              'public_route_qualified': False, 'public_cancellation_qualified': False,
              'whole_runtime_replaced': False, 'old_stack_removal_qualified': False,
              'observer': PIN(Path(__file__)), 'public_private_selectors_used': False}
    sessions = []
    closed = set()
    next_id = 1

    def save():
        (area / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')

    def passed(label, **facts):
        report['cases'].append({'case': label, 'passed': True, **facts})
        save()
        print('PUBLIC_PROCESS_LIST_PASS', label, flush=True)

    def original(jobs, host=None):
        wire = ENC({'path_hex': os.fsencode(jobs).hex(), 'host': host, 'create': True}) + b'\n'
        oracle_inputs.write(wire)
        oracle_inputs.flush()
        oracle.stdin.write(wire)
        oracle.stdin.flush()
        answer = oracle.stdout.readline()
        assert answer
        oracle_outputs.write(answer)
        oracle_outputs.flush()
        return json.loads(answer)

    def original_service_error(label, arguments, hosts):
        packet = ENC({'enabled': True, 'hosts': hosts}) + b'\n' + ENC(arguments) + b'\n'
        folder = area / 'service-original' / label
        folder.mkdir(parents=True, mode=0o700)
        (folder / 'stdin.jsonl').write_bytes(packet)
        observed = subprocess.run([str(service_oracle_binary)], input=packet,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  env={'LC_ALL': 'C', 'PATH': ''}, timeout=15)
        (folder / 'stdout.jsonl').write_bytes(observed.stdout)
        (folder / 'stderr').write_bytes(observed.stderr)
        assert observed.returncode == 0 and observed.stderr == b'', (label, observed.returncode, observed.stderr)
        answer = json.loads(observed.stdout)
        assert answer['transport_entered'] == 0 and answer['original_server_method_executed'] is True
        expected = json.loads(answer['wire'])
        assert expected['resultType'] == 'complete' and expected['isError'] is True
        assert expected['content'] == [{'type': 'text', 'text': answer['error']}]
        # The original SDK removes only complete's resultType for this
        # ordinary protocol. Never normalize the observed native response.
        expected.pop('resultType')
        return answer, expected, PIN(folder / 'stdout.jsonl')

    def start(label, config, version='2025-06-18'):
        s = Public(area / label, binary, area, config)
        sessions.append(s)
        reply = json.loads(s.exchange(initialize(version) + b'\n')[0])
        assert reply['id'] == 0 and 'result' in reply
        s.exchange(ENC({'jsonrpc': '2.0', 'method': 'notifications/initialized'}) + b'\n', expected=0)
        return s

    def close(s):
        receipt = s.close()
        closed.add(s)
        assert receipt['exit_code'] == 0 and receipt['unconsumed_stdout_bytes'] == 0
        return receipt

    def call(s, arguments, name='process_list', *, meta=None):
        nonlocal next_id
        ident = next_id
        next_id += 1
        raw = arguments if isinstance(arguments, bytes) else ENC(arguments)
        output = s.exchange(tool(name, raw, ident=ident, meta=meta) + b'\n')[0]
        value = json.loads(output)
        assert value['id'] == ident
        return value, output

    def assert_result(value, reference, *, modern=False):
        assert reference['ok']
        expected = json.loads(reference['wire'])
        assert expected['resultType'] == 'complete'
        if not modern:
            assert 'resultType' not in value['result']
            expected.pop('resultType')
        assert value['result'] == expected, (value, reference)
        assert value['result']['content'][0]['text'].encode() == reference['text'].encode()

    def assert_business(value, text):
        result = value['result']
        assert result['isError'] is True
        assert result['content'] == [{'type': 'text', 'text': text}], value

    record = {'id': 'job-a', 'host': 'rog', 'ssh_target': 'rog-ts', 'unit': 'unit',
              'remote_job_dir': '/retained/jobs/job-a', 'executable': '/bin/true',
              'args': [], 'env_keys': [], 'created_unix_ms': 100, 'request_fingerprint': 0}
    state = area / 'state'
    jobs = state / 'jobs'
    jobs.mkdir(parents=True, mode=0o700)
    config = area / 'config.json'
    put(config, ENC({'state_dir': str(state), 'hosts': {
        'rog': {'ssh_target': 'rog-ts', 'remote_state_dir': '/remote'},
        'desktop': {'ssh_target': 'desktop-ts', 'remote_state_dir': '/remote'}}}))
    try:
        for ident, host, created in [('job-z', 'rog', 300), ('job-a', 'desktop', 100), ('job-m', 'rog', 200)]:
            put(jobs / (ident + '.json'), ENC(dict(record, id=ident, host=host, created_unix_ms=created)))
        session = start('configured', config)
        baseline_fds = process_fds(session.process.pid)
        for label, params, host in [('unfiltered', {}, None), ('null-host', {'host': None}, None),
                                    ('configured-host', {'host': 'rog'}, 'rog'),
                                    ('second-host', {'host': 'desktop'}, 'desktop'),
                                    ('escaped-host', b'{"host":"r\\u006fg"}', 'rog')]:
            expected = original(jobs, host)
            value, raw = call(session, params)
            assert_result(value, expected)
            assert process_fds(session.process.pid) == baseline_fds
            passed(label, response={'bytes': len(raw), 'sha256': SHA(raw)}, original_result_sha256=SHA(expected['wire'].encode()))
        if a.smoke:
            close(session)
            report.update(status='SMOKE_PASS', public_route_qualified=False)
            return
        for label, host in [('unknown-host', 'missing'), ('ssh-alias-refused', 'rog-ts'),
                            ('empty-host', ''), ('unicode-host', '中😀'),
                            ('long-unicode-host-complete-response', '台😀' * 3000)]:
            value, raw = call(session, {'host': host})
            assert_business(value, 'unknown host `' + host + '`; call host_list for configured names')
            assert process_fds(session.process.pid) == baseline_fds
            passed(label, response={'bytes': len(raw), 'sha256': SHA(raw)})
        put(jobs / 'job-bad.json', b'{broken')
        for label, args, error in [
                ('typed-host-before-registry', {'host': 42}, 'invalid type: integer `42`, expected a string'),
                ('state-path-injection', {'state_dir': '/tmp'}, 'unknown field `state_dir`, expected `host`'),
                ('job-id-injection', {'job_id': 'job-a'}, 'unknown field `job_id`, expected `host`'),
                ('typed-error-output-growth', {'x' * 12000: 1}, 'unknown field `' + 'x' * 12000 + '`, expected `host`')]:
            value, raw = call(session, args)
            assert value['error']['code'] == -32602 and error in value['error']['message'], value
            passed(label, response={'bytes': len(raw), 'sha256': SHA(raw)})
        value, raw = call(session, {'host': 'missing'})
        assert_business(value, 'unknown host `missing`; call host_list for configured names')
        passed('host-lookup-before-registry')
        expected = original(jobs, 'rog')
        assert not expected['ok']
        value, raw = call(session, {'host': 'rog'})
        assert_business(value, expected['error'])
        passed('invalid-unselected-record', original_error_sha256=SHA(expected['error'].encode()))
        (jobs / 'job-bad.json').unlink()
        for i in range(128):
            ident = 'growth-%03d' % i
            put(jobs / (ident + '.json'), ENC(dict(record, id=ident, host='rog' if i % 2 else 'desktop', created_unix_ms=1000-i)))
        first, second = next_id, next_id + 1
        next_id += 2
        wire = tool('process_list', ENC({'host': 'rog'}), ident=first) + b'\n'
        wire += tool('process_list', ENC({'host': 'desktop'}), ident=second) + b'\n'
        answers = {value['id']: value for value in map(json.loads, session.exchange(wire, expected=2))}
        assert set(answers) == {first, second}
        assert_result(answers[first], original(jobs, 'rog'))
        assert_result(answers[second], original(jobs, 'desktop'))
        assert process_fds(session.process.pid) == baseline_fds
        passed('concurrent-requests-retain-private-native-owners', records=131)
        value, raw = call(session, {}, name='host_list')
        assert value['result']['isError'] is False
        passed('retained-host-list-still-executes')
        for label, host in [('service-first-high-word-original-error', 'missing'),
                            ('service-long-host-original-error', '台😀' * 1000)]:
            arguments = {'host': host, 'services': ['example.service']}
            reference, expected, original_wire = original_service_error(
                label, arguments, json.loads(config.read_bytes())['hosts'])
            value, raw = call(session, arguments, name='service_status')
            assert 'resultType' not in value['result']
            assert value['result'] == expected, (value, reference)
            assert value['result']['content'][0]['text'].encode() == reference['error'].encode()
            assert process_fds(session.process.pid) == baseline_fds
            passed(label, response={'bytes': len(raw), 'sha256': SHA(raw)},
                   original_error_sha256=SHA(reference['error'].encode()),
                   original_wire=original_wire, original_service_error_parity_qualified=True)
        catalog = json.loads(session.exchange(request('tools/list', ident=next_id) + b'\n')[0])
        next_id += 1
        names = [row['name'] for row in catalog['result']['tools']]
        assert names.count('process_list') == 1 and 'host_list' in names
        passed('original-advertised-catalog-retained', tools=len(names))
        put(config, ENC({'state_dir': str(area / 'attacker-state'), 'hosts': {}}))
        expected = original(jobs, 'rog')
        value, raw = call(session, {'host': 'rog'})
        assert_result(value, expected)
        assert not (area / 'attacker-state').exists()
        passed('installed-config-is-immutable')
        # A few wide records cross the unchanged one-MiB wire contract without
        # turning the test into an unrelated large-directory benchmark.
        wide = []
        for i in range(20):
            ident = 'wide-%02d' % i
            path = jobs / (ident + '.json')
            wide.append(path)
            put(path, ENC(dict(record, id=ident, host='w' * 65536, created_unix_ms=2000+i)))
        expected = original(jobs)
        assert not expected['ok'] and '1 MiB' in expected['error']
        value, raw = call(session, {})
        assert_business(value, expected['error'])
        passed('original-full-inventory-budget-no-partial-identities')
        put(jobs / 'job-bad.json', b'{broken')
        expected = original(jobs)
        assert not expected['ok'] and '1 MiB' not in expected['error']
        value, raw = call(session, {})
        assert_business(value, expected['error'])
        passed('complete-source-validation-before-wire-budget')
        (jobs / 'job-bad.json').unlink()
        for path in wide:
            path.unlink()
        receipt = close(session)
        passed('normal-completion-and-process-teardown', exit_code=receipt['exit_code'])
        put(config, ENC({'state_dir': str(state), 'hosts': {
            'rog': {'ssh_target': 'rog-ts', 'remote_state_dir': '/remote'},
            'desktop': {'ssh_target': 'desktop-ts', 'remote_state_dir': '/remote'}}}))
        modern = start('modern-protocol', config)
        expected = original(jobs)
        value, raw = call(modern, {}, meta=metadata())
        assert_result(value, expected, modern=True)
        assert value['result']['resultType'] == 'complete'
        close(modern)
        passed('modern-per-request-protocol', response={'bytes': len(raw), 'sha256': SHA(raw)})
        absent = start('unconfigured', None)
        for arguments in ({}, {'host': 'rog'}):
            value, raw = call(absent, arguments)
            assert_business(value, 'runtime tools are disabled; start with --runtime-config <file>')
        close(absent)
        passed('actual-unconfigured-owner-diagnostic')
        # Reinstall from the same physical configuration to observe native
        # cancellation, completion, and EOF at a real owned directory FD.
        put(config, ENC({'state_dir': str(state), 'hosts': {
            'rog': {'ssh_target': 'rog-ts', 'remote_state_dir': '/remote'}}}))
        for i in range(600):
            ident = 'pending-%04d' % i
            put(jobs / (ident + '.json'), ENC(dict(record, id=ident, created_unix_ms=4000+i)))
        cancelled = start('notification-cancellation', config)
        ident = next_id
        next_id += 1
        cancelled.exchange(tool('process_list', b'{}', ident=ident) + b'\n', expected=0)
        owned = wait_until(lambda: {fd: name for fd, name in process_fds(cancelled.process.pid).items()
                                   if name == str(jobs)}, 10, 'native directory opened')
        cancel = ENC({'jsonrpc': '2.0', 'method': 'notifications/cancelled',
                      'params': {'requestId': ident, 'reason': 'actual retained owner control'}}) + b'\n'
        ping_id = next_id
        next_id += 1
        ping = json.loads(cancelled.exchange(cancel + request('ping', ident=ping_id) + b'\n')[0])
        assert ping['id'] == ping_id and ping['result'] == {}
        assert all(process_fds(cancelled.process.pid).get(fd) == path for fd, path in owned.items())
        wait_until(lambda: not any(path == str(jobs) for path in process_fds(cancelled.process.pid).values()),
                   50, 'retained native scan completed after notification')
        ping = json.loads(cancelled.exchange(request('ping', ident=next_id) + b'\n')[0])
        assert ping['id'] == next_id and ping['result'] == {}
        next_id += 1
        close(cancelled)
        passed('notification-retains-native-owner-and-discards-cancelled-wire', observed_directory_fds=sorted(owned))
        drop = observe_eof_drop(area / 'transport-eof-syscalls', binary, config, jobs,
                                initialize, tool, request)
        passed('actual-transport-close-aborts-unfinished-native-scan', observation=drop)
        assert all(PIN(runtime / name) == expected for name, expected in source_inputs.items())
        report.update(status='PASS', public_route_qualified=True, public_cancellation_qualified=True,
                      original_inventory_bytes_compared=True,
                      original_service_error_parity_qualified=True,
                      growth_evidence='original 4096-byte initial capacities and observed full replies; source-constrained inference, no per-stage production trace',
                      public_sdk_and_all_other_routes_qualified=False)
    except BaseException:
        report['status'] = 'FAIL'
        report['error'] = traceback.format_exc()
        raise
    finally:
        for session in sessions:
            if session not in closed:
                session.close(failed=True)
        oracle.stdin.close()
        oracle.wait(timeout=5)
        oracle.stdout.close()
        oracle_stderr.close()
        oracle_inputs.close()
        oracle_outputs.close()
        report['oracle_exit_code'] = oracle.returncode
        report['oracle_source_references_unchanged'] = all(
            PIN(runtime / name) == expected for name, expected in oracle_sources.items())
        report['service_error_oracle_source_references_unchanged'] = all(
            PIN(runtime / name) == expected for name, expected in service_oracle_sources.items())
        report['service_error_oracle_unchanged'] = (
            PIN(service_oracle_path) == service_oracle_pin
            and PIN(service_oracle_binary) == service_oracle_manifest['oracle_executable'])
        oracle_unchanged = (report['oracle_source_references_unchanged']
                            and report['service_error_oracle_source_references_unchanged']
                            and report['service_error_oracle_unchanged'])
        if not oracle_unchanged:
            report.update(status='FAIL', public_route_qualified=False,
                          public_cancellation_qualified=False,
                          original_service_error_parity_qualified=False,
                          error='oracle source reference changed during public observation')
        save()
        assert oracle_unchanged
        print(json.dumps({'status': report['status'], 'cases': len(report['cases']),
                          'public_route_qualified': report['public_route_qualified']}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
