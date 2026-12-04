#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Restart the exact completed public HIA11 session and observe its original job.

The original immutable scenario is not rerun. The observer requires its complete
schema-checked eleven-tool journal and clean EOF, then replays one already bound
mutation through a new native public process with byte-identical configuration.
Unsupported generic process tools remain explicit unresolved public blockers.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import time
from urllib.parse import urlparse


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('build', 'prior', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    source = Path(__file__).with_name('qualify_public.py')
    spec = importlib.util.spec_from_file_location('fixed_public_restart_observer', source)
    q = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(q)
    out = args.output.absolute()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    fixture = out / 'private'
    fixture.mkdir(mode=0o700)
    report = {'schema': 'hepta.runtime.public-hia.actual-restart.v1', 'status': 'RUNNING',
              'public_process_blockers': [], 'cleanup_errors': [],
              'qualifier_source': q.identity(Path(__file__).read_bytes()),
              'observer_source': q.identity(source.read_bytes()),
              'public_route_qualified': False, 'whole_cold_qualified': False}
    ssh = client = observer = None
    def save():
        q.write_json(out / 'report.json', report)
    try:
        prior_raw = (args.prior / 'report.json').read_bytes()
        prior = json.loads(prior_raw)
        if (prior.get('all_input_output_schemas_validated') is not True
                or sorted(prior.get('qualified_public_tools', [])) != sorted(q.TOOLS)
                or sorted({row['tool'] for row in prior.get('scenario_calls', [])}) != sorted(q.TOOLS)
                or prior.get('public_returncode') != 0 or prior.get('cleanup_errors')):
            raise ValueError('prior session did not complete the original eleven-tool scenario with clean EOF')
        if prior.get('scenario_source') != {'bytes': 21980,
                'sha256': 'edd4f6c4347febb929b3f9f858da4eeb399a76e154418d08b1c3609c3a7c49f8'}:
            raise ValueError('original complete scenario source binding differs')
        prior_error = prior.get('error')
        if prior_error is not None:
            if prior_error.get('type') not in ('RuntimeError', 'PublicToolRejected'):
                raise ValueError('prior public session ended with a different failure')
            prefix = 'public tool rejected: '
            if not prior_error.get('message', '').startswith(prefix):
                raise ValueError('prior public session failure was not a retained tool rejection')
            refusal = json.loads(prior_error['message'][len(prefix):])
            requests = [json.loads(line) for line in (args.prior / 'requests.jsonl').read_bytes().splitlines()]
            matching = [row for row in requests if row.get('id') == refusal.get('id')]
            if (len(matching) != 1 or matching[0].get('params', {}).get('name') != 'process_read'
                    or refusal.get('error') != {'code': -32602, 'message': 'Unknown tool'}):
                raise ValueError('prior failure was not the precise missing public process_read route')
            report['public_process_blockers'].append({'tool': 'process_read', 'response': refusal,
                                                      'source': 'completed_prior_session'})
        report['prior_report'] = q.identity(prior_raw)
        report['original_eleven_tools'] = prior['qualified_public_tools']
        report['original_scenario_source'] = prior['scenario_source']
        report['original_scenario_calls'] = len(prior['scenario_calls'])
        construction = json.loads((args.build / 'construction.json').read_bytes())
        binary = Path(construction['elf_path'])
        if q.identity(binary.read_bytes()) != construction['elf'] or construction['elf'] != prior['public_elf']:
            raise ValueError('complete native public ELF differs from the completed original scenario')
        report['public_elf'] = construction['elf']
        original_private = args.prior / 'private'
        config_path = original_private / 'runtime-config.json'
        config_raw = config_path.read_bytes()
        if q.identity(config_raw) != prior['configuration']:
            raise ValueError('complete prior installed configuration differs')
        config = json.loads(config_raw)
        target = urlparse(config['hosts']['public_native']['ssh_target'])
        if target.hostname != '127.0.0.1' or target.scheme != 'ssh' or target.port is None:
            raise ValueError('prior endpoint is not the owned private SSH fixture')
        if q.identity(q.CONTROLLER.read_bytes())['sha256'] != q.CONTROLLER_SHA:
            raise ValueError('complete fixed installed controller manifest differs')
        original = next(row for row in prior['scenario_calls'] if row['tool'] == 'hia_artifact'
                        and row['response']['status'] == 'completed')
        operation = next(row for row in prior['operations'] if row['tool'] == original['tool']
                         and row['arguments'] == original['arguments'])
        jobs = original_private / 'owner-state/jobs'
        job = jobs / operation['job_id']
        job_ids = sorted(path.name for path in jobs.iterdir() if path.is_dir())
        files = {name: q.identity((job / name).read_bytes()) for name in
                 ('stdin.bin', 'stdout.log', 'stderr.log', 'exit.json', 'exit.witness.json')}
        if files['stdout.log'] != operation['complete_worker_report']:
            raise ValueError('original durable Worker report differs from its successful public operation')
        report['original_job_id'] = job.name
        report['original_durable_files'] = files
        report['configuration'] = q.identity(config_raw)
        ssh = q.PrivateSSH(fixture)
        ssh.start(port=target.port)
        if ssh.target != config['hosts']['public_native']['ssh_target']:
            raise ValueError('owned replacement SSH fixture changed the installed target')
        worker = Path(config['hia_worker']['python_executable'])
        if q.identity(worker.read_bytes()) != prior['installed_worker_elf']:
            raise ValueError('installed original Worker ELF changed')
        observer = q.WorkerObserver(worker, Path(config['hia_worker']['state_root']))
        observer.start()
        command = ['/usr/bin/strace', '-f', '-qq', '-s', '256', '-e', 'trace=execve,execveat,kill,wait4,waitid',
                   '-o', str(out / 'public-exec.trace'), str(binary), '--runtime-config', str(config_path),
                   '--hia-controller-manifest', str(q.CONTROLLER), '--hia-controller-sha256', q.CONTROLLER_SHA]
        client = q.PublicClient(ssh.command(command, 'restart-public', empty_path=True), out, ssh.environment)
        client.send({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {
            'protocolVersion': '2024-11-05', 'capabilities': {},
            'clientInfo': {'name': 'public-hia-original-job-restart', 'version': '1'}}})
        assert 'result' in client.receive(1, 30)
        client.send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
        deadline = time.monotonic() + 160
        frames = []
        while time.monotonic() < deadline:
            answer, value = client.call(original['tool'], original['arguments'])
            frames.append({'id': answer['id'], 'status': value.get('status')})
            if value.get('status') == 'accepted':
                if value['operation']['job_id'] != job.name:
                    raise ValueError('public restart rebound the original mutation to a new job')
                time.sleep(.1)
                continue
            if value != original['response']:
                raise ValueError('new public process changed the original bound mutation response')
            break
        else:
            raise TimeoutError('public restart did not observe the original operation to completion')
        if sorted(path.name for path in jobs.iterdir() if path.is_dir()) != job_ids:
            raise ValueError('public restart launched a second durable Worker job')
        for name, pin in files.items():
            if q.identity((job / name).read_bytes()) != pin:
                raise ValueError('restart changed original durable job file: ' + name)
        terminal_raw = (job / 'exit.json').read_bytes()
        terminal = json.loads(terminal_raw)
        witness = json.loads((job / 'exit.witness.json').read_bytes())
        if (terminal.get('exit_code') != 0 or terminal.get('output_complete') is not True
                or terminal.get('output_durable') is not True
                or witness.get('exit_sha256') != q.identity(terminal_raw)['sha256']):
            raise ValueError('original complete durable terminal witness no longer holds')
        report['restart_replay'] = {'same_response': True, 'no_new_job': True, 'observations': frames,
            'durable_files_unchanged': files, 'original_terminal_witness': witness}
        for name, arguments in (
                ('process_read', {'host': 'public_native', 'job_id': job.name, 'limit': 16384}),
                ('process_status', {'host': 'public_native', 'job_id': job.name})):
            try:
                _, result = client.call(name, arguments)
            except q.PublicToolRejected as error:
                if error.response.get('error') != {'code': -32602, 'message': 'Unknown tool'}:
                    raise
                report['public_process_blockers'].append({'tool': name, 'response': error.response,
                                                          'source': 'actual_restart_session'})
            else:
                if name == 'process_read':
                    if (result.get('job_id') != job.name or result['stdout'].get('eof') is not True
                            or q.identity(bytes.fromhex(result['stdout']['bytes_hex'])) != files['stdout.log']):
                        raise ValueError('public durable output read does not match the original job')
                elif result.get('terminal_publication_confirmed') is not True or result.get('exit_code') != 0:
                    raise ValueError('public owner terminal observation is not confirmed')
                report[name] = result
        if config_path.read_bytes() != config_raw or q.identity(binary.read_bytes()) != construction['elf']:
            raise ValueError('fixed original inputs changed during restart qualification')
        report.update(status='PUBLIC_HIA_RESTART_PASS', public_route_qualified=True)
    except BaseException as error:
        report['error'] = {'type': type(error).__name__, 'message': str(error)}
    finally:
        if client is not None:
            report['cleanup_errors'].extend(client.close())
            report['public_returncode'] = client.process.poll()
        if ssh is not None:
            report['cleanup_errors'].extend(ssh.close())
            report['account_configuration_unchanged'] = ssh.account_configuration() == ssh.before
        if observer is not None:
            observer.close()
            report['observed_original_worker_processes'] = observer.records
        report['hia_route_end_state'] = ('PASS' if report['status'] == 'PUBLIC_HIA_RESTART_PASS'
            and not report['cleanup_errors'] and report.get('public_returncode') == 0 else 'FAIL')
        report['end_state'] = ('HIA_PASS_PUBLIC_PROCESS_BLOCKED' if report['hia_route_end_state'] == 'PASS'
                              and report['public_process_blockers'] else report['hia_route_end_state'])
        save()
    print(json.dumps({key: report.get(key) for key in
        ('status', 'end_state', 'hia_route_end_state', 'error', 'cleanup_errors', 'public_returncode')}, sort_keys=True))
    return 0 if report['end_state'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
