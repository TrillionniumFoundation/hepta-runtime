#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe real public HIA cancellation, peer progress and owned EOF teardown.

All requests use the native MCP endpoint and the installed native Worker.
The only local executor fixtures are the private SSH listener and an unrelated
sentinel used to check that owned process-group cleanup stays confined.
"""
from __future__ import annotations

import argparse
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    helper_path = Path(__file__).with_name('qualify_public.py')
    spec = importlib.util.spec_from_file_location('owned_public_controls', helper_path)
    q = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(q)
    out = args.output.absolute()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    private = out / 'private'
    private.mkdir(mode=0o700)
    report = {'schema': 'hepta.runtime.public-hia.actual-cancellation.v1', 'status': 'RUNNING',
              'checks': {}, 'cleanup_errors': [], 'requests': [],
              'qualifier_source': q.identity(Path(__file__).read_bytes()),
              'public_observer_source': q.identity(helper_path.read_bytes()),
              'public_route_qualified': False, 'whole_cold_qualified': False,
              'public_process_blockers': []}
    ssh = client = observer = sentinel = None
    trace = out / 'public-exec.trace'
    def save():
        q.write_json(out / 'report.json', report)

    def held_locks():
        values = []
        for name in ('controller.owner.lock', 'controller.lock'):
            path = private / 'controller-state' / name
            fd = os.open(path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
            try:
                info = os.fstat(fd)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    held = True
                else:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                    held = False
                values.append({'name': name, 'inode': info.st_ino, 'device': info.st_dev,
                               'uid': info.st_uid, 'mode': info.st_mode & 0o7777, 'held': held})
            finally:
                os.close(fd)
        return values

    def service_pids():
        raw = trace.read_text() if trace.exists() else ''
        return sorted(set(int(match[1]) for match in re.finditer(
            r'(?m)^(\d+)\s+execveat\([^\n]*\["hia-mcp-service-sealed-config-v1"', raw)))

    def alive(pid):
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False

    def unwrap(answer):
        if 'error' in answer:
            raise ValueError('uncancelled public peer returned error: ' + str(answer))
        result = answer['result']
        value = result.get('structuredContent')
        if value is None:
            value = next(json.loads(row['text']) for row in result['content'] if row['type'] == 'text')
        if not isinstance(value, dict) or result.get('isError') is True:
            raise ValueError('uncancelled public peer returned no successful object')
        return value

    def completed(arguments, first=None):
        bound = {'schema': 'hia-agent-worker-request-v1', 'tool': 'hia_describe',
                 'arguments': arguments, 'profile_sha256': q.identity(q.encoded(config['hia_worker']))['sha256'],
                 'catalog_sha256': q.CATALOG_SHA}
        expected = q.identity(q.encoded(bound))['sha256']
        observed_job = None
        deadline = time.monotonic() + 160
        frames = []
        while time.monotonic() < deadline:
            if first is not None:
                answer, first = first, None
                value = unwrap(answer)
            else:
                answer, value = client.call('hia_describe', arguments)
            frames.append({'id': answer['id'], 'status': value.get('status')})
            if value.get('status') == 'accepted':
                current = value['operation']
                assert current['request_sha256'] == expected
                if observed_job is None:
                    observed_job = current['job_id']
                assert current['job_id'] == observed_job
                time.sleep(.1)
                continue
            if value.get('status') != 'completed':
                raise ValueError('public peer did not complete: ' + str(value))
            matches = []
            for path in (private / 'owner-state/jobs').iterdir():
                source = path / 'stdin.bin'
                if source.is_file() and json.loads(source.read_bytes()).get('request_sha256') == expected:
                    matches.append(path)
            if len(matches) != 1 or (observed_job is not None and matches[0].name != observed_job):
                raise ValueError('public peer has no unique original Worker job')
            job = matches[0]
            worker = json.loads((job / 'stdout.log').read_bytes())
            exit_raw = (job / 'exit.json').read_bytes()
            terminal = json.loads(exit_raw)
            witness = json.loads((job / 'exit.witness.json').read_bytes())
            if (worker.get('complete') is not True or worker.get('request_sha256') != expected
                    or worker.get('response') != value or terminal.get('exit_code') != 0
                    or terminal.get('output_durable') is not True or terminal.get('output_complete') is not True
                    or witness.get('exit_sha256') != q.identity(exit_raw)['sha256']):
                raise ValueError('public peer lost its bound complete durable Worker output')
            report['requests'].append({'arguments': arguments, 'job_id': job.name,
                'request_sha256': expected, 'observations': frames,
                'worker_report': q.identity((job / 'stdout.log').read_bytes()), 'witness': witness})
            save()
            return value
        raise TimeoutError('original public peer completion deadline')

    try:
        construction = json.loads((args.build / 'construction.json').read_bytes())
        binary = Path(construction['elf_path'])
        if q.identity(binary.read_bytes()) != construction['elf']:
            raise ValueError('complete public ELF changed')
        report['public_elf'] = construction['elf']
        assert q.identity(q.CONFIG.read_bytes())['sha256'] == q.CONFIG_SHA
        assert q.identity(q.CONTROLLER.read_bytes())['sha256'] == q.CONTROLLER_SHA
        ssh = q.PrivateSSH(private)
        ssh.start()
        config = json.loads(q.CONFIG.read_bytes())
        config['state_dir'] = str(private / 'controller-state')
        config['controller_workspace_roots'].append(str(private))
        config['hosts']['public_native']['ssh_target'] = ssh.target
        config['hosts']['public_native']['remote_state_dir'] = str(private / 'owner-state')
        config['hosts']['public_native']['allowed_read_path_prefixes'].append(str(private))
        config['hosts']['public_native']['allowed_write_path_prefixes'].append(str(private))
        config['hia_worker']['state_root'] = str(private / 'worker-state')
        for name in ('controller-state', 'owner-state', 'worker-state'):
            (private / name).mkdir(mode=0o700)
        config_path = private / 'runtime-config.json'
        q.write_json(config_path, config)
        config_path.chmod(0o600)
        report['configuration'] = q.identity(config_path.read_bytes())
        sentinel = subprocess.Popen(['/usr/bin/sleep', '600'], start_new_session=True)
        report['unrelated_sentinel_pid'] = sentinel.pid
        observer = q.WorkerObserver(Path(config['hia_worker']['python_executable']), private / 'worker-state')
        observer.start()
        command = ['/usr/bin/strace', '-f', '-qq', '-s', '256',
                   '-e', 'trace=execve,execveat,kill,wait4,waitid,write', '-o', str(trace), str(binary),
                   '--runtime-config', str(config_path), '--hia-controller-manifest', str(q.CONTROLLER),
                   '--hia-controller-sha256', q.CONTROLLER_SHA]
        client = q.PublicClient(ssh.command(command, 'cancel-public', empty_path=True), out, ssh.environment)
        client.send({'jsonrpc':'2.0','id':1,'method':'initialize','params':{
            'protocolVersion':'2024-11-05','capabilities':{},'clientInfo':{'name':'native-cancel-control','version':'1'}}})
        assert 'result' in client.receive(1, 30)
        client.send({'jsonrpc':'2.0','method':'notifications/initialized'})
        completed({'section':'manifest','max_bytes':65536})
        locks_before = held_locks()
        if not all(row['held'] for row in locks_before):
            raise ValueError('both original parent locks must remain held before cancellation')
        prior_pids = service_pids()
        if len(prior_pids) != 1 or not alive(prior_pids[0]):
            raise ValueError('actual persistent HIA service identity not observed')
        active = {'section':'manifest','max_bytes':32768}
        queued = {'section':'manifest','max_bytes':32767}
        peer = {'section':'manifest','max_bytes':65534}
        messages = [
            {'jsonrpc':'2.0','id':100,'method':'tools/call','params':{'name':'hia_describe','arguments':active}},
            {'jsonrpc':'2.0','id':101,'method':'tools/call','params':{'name':'hia_describe','arguments':queued}},
            {'jsonrpc':'2.0','method':'notifications/cancelled','params':{'requestId':101,'reason':'owned queued control'}},
            {'jsonrpc':'2.0','id':102,'method':'ping','params':{}},
            {'jsonrpc':'2.0','method':'notifications/cancelled','params':{'requestId':100,'reason':'owned active control'}},
            {'jsonrpc':'2.0','id':103,'method':'tools/call','params':{'name':'hia_describe','arguments':peer}},
        ]
        for message in messages:
            client.send(message)
        client.next_id = 200
        ping = client.receive(102, 15)
        assert 'result' in ping
        completed(peer, first=client.receive(103, 160))
        # The retained public request registry suppresses the completed reply
        # of a cancelled caller. Its absence alone is not cancellation proof:
        # require the real service's cancelled reply and exact child reaping.
        cancelled = [value for value in client.responses.values() if value.get('id') in (100, 101)]
        if cancelled:
            raise ValueError('public registry published a response for a cancelled caller: ' + str(cancelled))
        physical = trace.read_text()
        service_pid = prior_pids[0]
        emitted = [line for line in physical.splitlines() if line.startswith(str(service_pid) + ' ')
                   and 'write(1,' in line and '-32800' in line]
        killed = [int(match[1]) for match in re.finditer(
            r'(?m)^' + str(service_pid) + r'\s+kill\((\d+), SIGKILL\)\s+= 0', physical)]
        reaped = [pid for pid in killed if re.search(
            r'(?m)^' + str(service_pid) + r'\s+wait4\(' + str(pid)
            + r',[^\n]*WIFSIGNALED[^\n]*= ' + str(pid) + r'$', physical)]
        if not emitted or not reaped:
            raise ValueError('active cancellation lacks the real HIA -32800 reply and original child reap')
        report['checks']['active_and_queued_public_cancellation'] = {
            'cancelled_caller_replies_suppressed': [100, 101],
            'native_service_cancelled_reply': emitted, 'original_request_child_reaped': reaped}
        report['checks']['uncancelled_peer_completed'] = True
        if service_pids() != prior_pids or not alive(prior_pids[0]):
            raise ValueError('cancellation replaced or lost the original service and audit owner')
        report['checks']['same_service_after_cancellation'] = prior_pids
        if held_locks() != locks_before:
            raise ValueError('cancellation changed original controller inode or lock ownership')
        report['checks']['both_original_parent_locks_unchanged'] = locks_before
        queued_hash = q.identity(q.encoded({'schema':'hia-agent-worker-request-v1','tool':'hia_describe',
            'arguments':queued,'profile_sha256':q.identity(q.encoded(config['hia_worker']))['sha256'],
            'catalog_sha256':q.CATALOG_SHA}))['sha256']
        records = [json.loads(path.read_bytes()) for path in (private / 'owner-state/jobs').glob('*/stdin.bin')]
        if any(row.get('request_sha256') == queued_hash for row in records):
            raise ValueError('cancelled queued request started a Worker')
        report['checks']['queued_request_started_no_worker'] = True
        # A transport cancellation aborts its original observation. Any already
        # created durable remote operation is reconciled through its native owner.
        listing = None
        try:
            _, listing = client.call('process_list', {'host':'public_native'})
        except q.PublicToolRejected as error:
            if error.response.get('error') != {'code': -32602, 'message': 'Unknown tool'}:
                raise
            report['public_process_blockers'].append({'tool': 'process_list', 'response': error.response})
        if listing is not None and listing.get('inventory_complete') is not True:
            raise ValueError('public native owner inventory is incomplete')
        reconciled = []
        for job in listing['jobs'] if listing is not None else []:
            _, status = client.call('process_status', {'host':'public_native','job_id':job['id']})
            if status.get('terminal_publication_confirmed') is not True:
                client.call('process_cancel', {'host':'public_native','job_id':job['id']})
                _, status = client.call('process_wait', {'host':'public_native','job_id':job['id'],'timeout_seconds':30})
            if status.get('terminal_publication_confirmed') is not True:
                raise ValueError('original durable Worker termination not confirmed')
            reconciled.append(status)
        report['checks']['original_worker_jobs_reconciled'] = reconciled
        physical_jobs = []
        for job in (private / 'owner-state/jobs').iterdir():
            if not job.is_dir():
                continue
            exit_raw = (job / 'exit.json').read_bytes()
            terminal = json.loads(exit_raw)
            witness = json.loads((job / 'exit.witness.json').read_bytes())
            if (terminal.get('output_complete') is not True or terminal.get('output_durable') is not True
                    or witness.get('exit_sha256') != q.identity(exit_raw)['sha256']):
                raise ValueError('cancelled-session original Worker job lacks a complete durable terminal')
            physical_jobs.append({'job_id':job.name, 'terminal':terminal, 'witness':witness})
        report['checks']['original_worker_physical_terminal_witnesses'] = physical_jobs
        client.send({'jsonrpc':'2.0','id':500,'method':'tools/call','params':{
            'name':'hia_describe','arguments':{'section':'manifest','max_bytes':65533}}})
        client.send({'jsonrpc':'2.0','id':501,'method':'tools/call','params':{
            'name':'hia_describe','arguments':{'section':'manifest','max_bytes':65532}}})
        close_errors = client.close()
        if close_errors or client.process.returncode != 0:
            raise ValueError('actual EOF with outstanding requests did not retire cleanly: ' + str(close_errors))
        report['checks']['active_and_queued_eof_returncode'] = client.process.returncode
        client = None
        if any(alive(pid) for pid in prior_pids):
            raise ValueError('original service leader survived actual public EOF')
        after = held_locks()
        if any(row['held'] for row in after) or any(
                {k:v for k,v in before.items() if k != 'held'} != {k:v for k,v in current.items() if k != 'held'}
                for before,current in zip(locks_before,after,strict=True)):
            raise ValueError('EOF did not release the original unchanged controller lock inodes')
        if sentinel.poll() is not None:
            raise ValueError('owned group cleanup affected the unrelated sentinel')
        report['checks']['service_reaped_locks_released_sentinel_alive'] = True
        if q.identity(config_path.read_bytes()) != report['configuration'] or q.identity(binary.read_bytes()) != construction['elf']:
            raise ValueError('complete fixed inputs changed during cancellation qualification')
        report.update(status='PUBLIC_CANCELLATION_PASS',public_route_qualified=True)
    except BaseException as error:
        report['error'] = {'type':type(error).__name__,'message':str(error)}
    finally:
        if client is not None:
            report['cleanup_errors'].extend(client.close())
            report['public_returncode'] = client.process.poll()
        if ssh is not None:
            report['cleanup_errors'].extend(ssh.close())
            report['account_configuration_unchanged'] = ssh.account_configuration() == ssh.before
        if observer is not None:
            observer.close()
            report['actual_worker_processes'] = observer.records
        if sentinel is not None:
            if sentinel.poll() is None:
                sentinel.terminate()
            sentinel.wait(timeout=5)
        report['end_state'] = 'PASS' if report['status']=='PUBLIC_CANCELLATION_PASS' and not report['cleanup_errors'] else 'FAIL'
        report['hia_route_end_state'] = report['end_state']
        if report['end_state'] == 'PASS' and report['public_process_blockers']:
            report['end_state'] = 'HIA_PASS_PUBLIC_PROCESS_BLOCKED'
        save()
    print(json.dumps({key:report.get(key) for key in ('status','end_state','error','cleanup_errors')},sort_keys=True))
    return 0 if report['end_state']=='PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
