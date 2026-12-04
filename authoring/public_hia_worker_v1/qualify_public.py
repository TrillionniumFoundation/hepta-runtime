#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe the real public HIA routes in an owned, non-root mount namespace.

The namespace changes only the SSH configuration visible to its child. The
actual account configuration, running services, installer, and previous
qualification sources remain untouched. All requests and responses are kept.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import select
import signal
import socket
import stat
import subprocess
import sys
import threading
import time


TOOLS = ('hia_describe', 'hia_artifact', 'hia_read', 'hia_context', 'hia_inspect',
         'hia_candidate', 'hia_verify', 'hia_emit', 'hia_evaluate', 'hia_adopt', 'hia_rollback')
PRIOR = Path('/home/qian-qi/HeptaRuntimeTasks/hia-provider-c523-20261204')
CONFIG = PRIOR / 'sealed-service-startup-v1-inputs/runtime-config.json'
CONFIG_SHA = '62127db25312d10ce1a1bd76b81f5be309b6dbb008a2c2c9d7a4f5553031cb69'
CONTROLLER = PRIOR / 'worker-dispatch-f011c-install-v1/private/native-installation/controller/53ee019dc9ea2c78cde2ca5371e67384729cbd35a4dacfeecbbef708f70ab3d3/hia-controller.json'
CONTROLLER_SHA = '6d5d04b5281f7c9bb51126dd22665a65b93fc8fab6ee9ab01482086ba74d4150'
CATALOG_SHA = 'bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26'


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + '\n')


NAMESPACE_LAUNCHER = r'''
from pathlib import Path
import hashlib,json,os,subprocess,sys
p=json.loads(Path(sys.argv[1]).read_bytes())
assert os.geteuid()==0 and p['uid']!=0
namespace=os.readlink('/proc/self/ns/mnt')
assert namespace!=p['original_namespace']
target=Path(p['real_ssh']);source=Path(p['private_ssh'])
assert target.is_dir() and not target.is_symlink()
assert source.is_dir() and not source.is_symlink()
subprocess.run(['/usr/bin/mount','--bind',str(source),str(target)],check=True)
subprocess.run(['/usr/bin/mount','-o','remount,bind,ro',str(target)],check=True)
assert hashlib.sha256((target/'known_hosts').read_bytes()).hexdigest()==p['known_sha256']
os.setgroups(p['groups']);os.setgid(p['gid']);os.setuid(p['uid'])
assert os.getuid()==os.geteuid()==p['uid'] and os.getuid()!=0
event={'mount_namespace':namespace,'original_namespace':p['original_namespace'],
       'uid':os.getuid(),'euid':os.geteuid(),'gid':os.getgid(),
       'uid_map':Path('/proc/self/uid_map').read_text(),
       'private_ssh_sha256':p['known_sha256'],'argv':p['argv']}
Path(p['evidence']).write_text(json.dumps(event,indent=2,sort_keys=True)+'\n')
os.execve(p['argv'][0],p['argv'],p['environment'])
'''


class PrivateSSH:
    def __init__(self, folder):
        self.folder = folder
        self.user = pwd.getpwuid(os.getuid())
        if self.user.pw_uid == 0:
            raise ValueError('the public qualifier requires the original non-root user')
        self.real_ssh = Path(self.user.pw_dir) / '.ssh'
        if not self.real_ssh.is_dir() or self.real_ssh.is_symlink():
            raise ValueError('existing ordinary SSH directory is required as namespace mount target')
        self.before = self.account_configuration()
        self.private_ssh = folder / 'ssh'
        self.private_ssh.mkdir(mode=0o700)
        self.launcher = folder / 'namespace_exec.py'
        self.launcher.write_text(NAMESPACE_LAUNCHER)
        self.launcher.chmod(0o600)
        self.environment = {key: value for key, value in os.environ.items()
                            if key not in {'PYTHONPATH', 'PYTHONHOME', 'SSH_AUTH_SOCK', 'SSH_AGENT_PID'}
                            and not key.startswith(('HEPTA_HIA_', 'HIA_TRANSPORT_'))}
        self.daemon = None
        self.daemon_log = None
        self.daemon_pid = None
        self.commands = []
        self.namespaces = []

    def account_configuration(self):
        result = {}
        for name in ('config', 'known_hosts'):
            p = self.real_ssh / name
            if p.exists():
                info = p.lstat()
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError('ordinary existing SSH configuration required')
                result[name] = {**identity(p.read_bytes()), 'mode': stat.S_IMODE(info.st_mode)}
            else:
                result[name] = None
        return result

    def run(self, argv, timeout=30):
        p = subprocess.run([str(x) for x in argv], capture_output=True, timeout=timeout,
                           env=self.environment)
        event = {'argv': [str(x) for x in argv], 'returncode': p.returncode,
                 'stdout': p.stdout.decode(errors='replace'), 'stderr': p.stderr.decode(errors='replace')}
        self.commands.append(event)
        write_json(self.folder / 'setup-processes.json', self.commands)
        if p.returncode:
            raise RuntimeError('owned SSH setup failed: ' + json.dumps(event))
        return p

    def command(self, argv, name, *, empty_path=False):
        environment = dict(self.environment)
        if empty_path:
            environment['PATH'] = ''
        environment['LC_ALL'] = 'C'
        spec = self.folder / (name + '.namespace-input.json')
        event = self.folder / (name + '.namespace.json')
        value = {'uid': self.user.pw_uid, 'gid': self.user.pw_gid, 'groups': os.getgroups(),
                 'original_namespace': os.readlink('/proc/self/ns/mnt'),
                 'real_ssh': str(self.real_ssh), 'private_ssh': str(self.private_ssh),
                 'known_sha256': identity((self.private_ssh / 'known_hosts').read_bytes())['sha256'],
                 'environment': environment, 'argv': [str(x) for x in argv], 'evidence': str(event)}
        write_json(spec, value)
        spec.chmod(0o600)
        self.namespaces.append(event)
        return ['/usr/bin/sudo', '-n', '/usr/bin/unshare', '--mount', '--propagation', 'private',
                '--fork', '/usr/bin/python3', '-I', '-S', '-B', str(self.launcher), str(spec)]

    def read_daemon_pid(self):
        # The root-owned daemon may inherit umask 077. Read only our exact PID
        # file with its owner's authority; do not loosen either user's modes.
        raw = self.run(['/usr/bin/sudo', '-n', '/usr/bin/cat', self.folder / 'sshd.pid']).stdout.strip()
        if not raw.isdigit() or len(raw) > 10:
            raise ValueError('owned SSH daemon PID is not a bounded decimal')
        return int(raw)

    def start(self, port=None):
        for name in ('client_key', 'host_key'):
            self.run(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', self.folder / name])
        authorized = self.folder / 'authorized_keys'
        authorized.write_bytes((self.folder / 'client_key.pub').read_bytes())
        authorized.chmod(0o600)
        with socket.socket() as bound:
            bound.bind(('127.0.0.1', 0 if port is None else port))
            self.port = bound.getsockname()[1]
        self.target = f'ssh://{self.user.pw_name}@127.0.0.1:{self.port}'
        key = (self.folder / 'host_key.pub').read_text().split()
        (self.private_ssh / 'known_hosts').write_text(f'[127.0.0.1]:{self.port} ' + ' '.join(key[:2]) + '\n')
        (self.private_ssh / 'known_hosts').chmod(0o600)
        (self.private_ssh / 'config').write_text('\n'.join([
            'Host *', '  IdentityAgent none', '  IdentityFile ' + str(self.folder / 'client_key'),
            '  IdentitiesOnly yes', '  UserKnownHostsFile ' + str(self.private_ssh / 'known_hosts'),
            '  GlobalKnownHostsFile /dev/null', '  StrictHostKeyChecking yes', '  BatchMode yes',
            '  ControlMaster no', '  ForwardAgent no', '  ProxyCommand none', '  ClearAllForwardings yes']) + '\n')
        (self.private_ssh / 'config').chmod(0o600)
        self.config = self.folder / 'sshd_config'
        self.config.write_text('\n'.join([
            f'Port {self.port}', 'ListenAddress 127.0.0.1', 'HostKey ' + str(self.folder / 'host_key'),
            'AuthorizedKeysFile ' + str(authorized), 'PidFile ' + str(self.folder / 'sshd.pid'),
            'AllowUsers ' + self.user.pw_name, 'PermitRootLogin no', 'PasswordAuthentication no',
            'KbdInteractiveAuthentication no', 'PubkeyAuthentication yes', 'AuthenticationMethods publickey',
            'UsePAM yes', 'StrictModes yes', 'AllowTcpForwarding no', 'AllowAgentForwarding no',
            'X11Forwarding no', 'PermitTunnel no', 'LogLevel VERBOSE', 'PrintMotd no',
            'PrintLastLog no', 'UseDNS no']) + '\n')
        self.run(['/usr/bin/sudo', '-n', '/usr/sbin/sshd', '-t', '-f', self.config])
        self.daemon_log = (self.folder / 'sshd.log').open('xb')
        self.daemon = subprocess.Popen(['/usr/bin/sudo', '-n', '/usr/sbin/sshd', '-D', '-e', '-f', str(self.config)],
                                       stdout=self.daemon_log, stderr=subprocess.STDOUT,
                                       env=self.environment, start_new_session=True)
        deadline = time.monotonic() + 10
        while True:
            if self.daemon.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError('owned disposable SSH listener did not become ready')
            try:
                with socket.create_connection(('127.0.0.1', self.port), timeout=.2):
                    break
            except OSError:
                time.sleep(.02)
        self.daemon_pid = self.read_daemon_pid()
        ssh = ['/usr/bin/ssh', '-T', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8',
               '-o', 'StrictHostKeyChecking=yes', '-o', 'ForwardAgent=no', self.target]
        self.run(self.command([*ssh, '/usr/bin/true'], 'ssh-probe'))
        unit = f'hia-public11-probe-{self.user.pw_uid}-{self.port}'
        probe = (f'env XDG_RUNTIME_DIR=/run/user/{self.user.pw_uid} '
                 f'DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{self.user.pw_uid}/bus '
                 '/usr/bin/systemd-run --user --quiet --collect --wait --unit=' + unit
                 + ' --property=CPUQuota=100% --property=MemoryMax=67108864 /usr/bin/true')
        self.run(self.command([*ssh, probe], 'systemd-probe'))
        if self.account_configuration() != self.before:
            raise RuntimeError('account SSH configuration changed outside the private namespace')

    def close(self):
        errors = []
        if self.daemon is not None and self.daemon.poll() is None:
            try:
                if self.daemon_pid is None:
                    self.daemon_pid = self.read_daemon_pid()
                command = (Path('/proc') / str(self.daemon_pid) / 'cmdline').read_bytes()
                if str(self.config).encode() not in command:
                    raise RuntimeError('owned SSH daemon identity changed')
                self.run(['/usr/bin/sudo', '-n', '/bin/kill', '-TERM', str(self.daemon_pid)])
                self.daemon.wait(timeout=10)
            except BaseException as error:
                errors.append(type(error).__name__ + ': ' + str(error))
        if self.daemon_log is not None:
            self.daemon_log.close()
        if self.account_configuration() != self.before:
            errors.append('account SSH configuration changed outside the qualifier')
        return errors


class PublicToolRejected(RuntimeError):
    def __init__(self, response):
        self.response = response
        super().__init__('public tool rejected: ' + json.dumps(response))


class PublicClient:
    def __init__(self, command, output, environment):
        self.output = output
        self.pending = bytearray()
        self.responses = {}
        self.next_id = 3
        self.input = (output / 'requests.jsonl').open('xb')
        self.stdout = (output / 'responses.jsonl').open('xb')
        self.stderr = (output / 'runtime.stderr').open('xb')
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, env=environment, start_new_session=True)

    def send(self, value):
        raw = encoded(value) + b'\n'
        self.input.write(raw)
        self.input.flush()
        self.process.stdin.write(raw)
        self.process.stdin.flush()

    def receive(self, expected, timeout=160):
        deadline = time.monotonic() + timeout
        while True:
            while b'\n' in self.pending:
                raw, _, rest = self.pending.partition(b'\n')
                self.pending[:] = rest
                if raw.strip():
                    value = json.loads(raw)
                    if 'id' in value:
                        self.responses[value['id']] = value
            if expected in self.responses:
                return self.responses.pop(expected)
            if time.monotonic() >= deadline:
                raise TimeoutError('public response deadline: ' + str(expected))
            ready, _, _ = select.select([self.process.stdout, self.process.stderr], [], [],
                                        min(1, deadline - time.monotonic()))
            for stream in ready:
                raw = os.read(stream.fileno(), 65536)
                if stream is self.process.stdout:
                    if not raw:
                        raise RuntimeError('public runtime ended before response: ' + str(self.process.poll()))
                    self.stdout.write(raw)
                    self.stdout.flush()
                    self.pending.extend(raw)
                else:
                    self.stderr.write(raw)
                    self.stderr.flush()

    def call(self, name, arguments):
        rpc_id = self.next_id
        self.next_id += 1
        self.send({'jsonrpc': '2.0', 'id': rpc_id, 'method': 'tools/call',
                   'params': {'name': name, 'arguments': arguments}})
        answer = self.receive(rpc_id)
        if 'error' in answer:
            raise PublicToolRejected(answer)
        result = answer['result']
        value = result.get('structuredContent')
        if not isinstance(value, dict):
            value = next((json.loads(item['text']) for item in result.get('content', [])
                          if item.get('type') == 'text'), None)
        domain_error = (name in TOOLS and isinstance(value, dict)
                        and value.get('contract_version') == 'hepta.hia.agent-native.v1'
                        and value.get('status') in ('rejected', 'unknown'))
        if not isinstance(value, dict) or (result.get('isError') is True and not domain_error):
            raise RuntimeError('public tool result is not a successful object: ' + json.dumps(answer))
        return answer, value

    def close(self):
        errors = []
        try:
            if self.process.poll() is None:
                self.process.stdin.close()
            out, err = b'', b''
            deadline = time.monotonic() + 20
            while self.process.poll() is None and time.monotonic() < deadline:
                ready, _, _ = select.select([self.process.stdout, self.process.stderr], [], [], .2)
                for stream in ready:
                    raw = os.read(stream.fileno(), 65536)
                    if stream is self.process.stdout:
                        out += raw
                    else:
                        err += raw
            if self.process.poll() is None:
                subprocess.run(['/usr/bin/sudo', '-n', '/bin/kill', '-TERM', '--', '-' + str(self.process.pid)],
                               capture_output=True, timeout=10, check=True)
                self.process.wait(timeout=10)
                errors.append('public runtime required forced group cleanup')
            out += self.process.stdout.read()
            err += self.process.stderr.read()
            self.stdout.write(out)
            self.stderr.write(err)
        except BaseException as error:
            errors.append(type(error).__name__ + ': ' + str(error))
        finally:
            for stream in (self.input, self.stdout, self.stderr):
                stream.close()
        return errors


class WorkerObserver:
    """Read-only observations of this fixture's exact native Worker argv."""
    def __init__(self, executable, state_root):
        self.executable = str(executable).encode()
        self.state_root = str(state_root).encode()
        self.records = []
        self.seen = set()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.watch, daemon=True)

    def watch(self):
        while not self.stop.is_set():
            for process in Path('/proc').iterdir():
                if not process.name.isdigit():
                    continue
                try:
                    if process.stat().st_uid != os.getuid():
                        continue
                    raw = (process / 'cmdline').read_bytes()
                    if self.executable not in raw or self.state_root not in raw:
                        continue
                    state = (process / 'stat').read_text()
                    start = state[state.rfind(')') + 2:].split()[19]
                    key = (int(process.name), start)
                    if key in self.seen:
                        continue
                    self.seen.add(key)
                    row = {'pid': key[0], 'start_time_ticks': start,
                           'argv': [item.decode(errors='replace') for item in raw.split(b'\0') if item]}
                    try:
                        row['actual_executable'] = identity((process / 'exe').read_bytes())
                    except OSError as error:
                        row['executable_readback_error'] = type(error).__name__
                    self.records.append(row)
                except (OSError, ValueError, IndexError):
                    continue
            self.stop.wait(.005)

    def start(self):
        self.thread.start()

    def close(self):
        self.stop.set()
        self.thread.join(timeout=5)
        if self.thread.is_alive():
            raise RuntimeError('owned Worker observer did not stop')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--trace-syscalls', action='store_true')
    parser.add_argument('--full-eleven', action='store_true')
    parser.add_argument('--restart-replay', action='store_true')
    args = parser.parse_args()
    out = args.output.absolute()
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    private = out / 'private'
    private.mkdir(mode=0o700)
    report = {'schema': 'hepta.runtime.public-hia-worker.actual-public.v1', 'status': 'RUNNING',
              'source_runtime_commit': '1feb3a7e2df2a48bdf1f48c7afbb5d9e1eb9eb64',
              'operations': [], 'cleanup_errors': [], 'public_route_qualified': False,
              'native_worker_executed': False, 'whole_runtime_replaced': False,
              'production_activated': False, 'started_at': time.time(),
              'public_process_blockers': []}
    qualifier = Path(__file__).read_bytes()
    (out / 'qualifier.py').write_bytes(qualifier)
    report['qualifier_source'] = identity(qualifier)
    ssh = client = observer = None

    def save():
        write_json(out / 'report.json', report)

    def completed_tool(name, arguments):
        deadline = time.monotonic() + 160
        operation = {'tool': name, 'arguments': arguments, 'observations': []}
        report['operations'].append(operation)
        bound = {'schema': 'hia-agent-worker-request-v1', 'tool': name,
                 'arguments': arguments, 'profile_sha256': identity(encoded(config['hia_worker']))['sha256'],
                 'catalog_sha256': CATALOG_SHA}
        expected_request_sha = identity(encoded(bound))['sha256']
        job_id = request_sha = request_id = None
        while time.monotonic() < deadline:
            answer, value = client.call(name, arguments)
            operation['observations'].append({'status': value.get('status'), 'response': identity(encoded(answer))})
            save()
            if value.get('status') == 'accepted':
                current = value['operation']
                if job_id is None:
                    job_id, request_sha, request_id = current['job_id'], current['request_sha256'], value['request_id']
                assert request_sha == expected_request_sha
                if (current['job_id'], current['request_sha256'], value['request_id']) != (job_id, request_sha, request_id):
                    raise ValueError('public observation changed the original operation identity')
                time.sleep(.1)
                continue
            if value.get('status') not in ('completed', 'rejected'):
                raise ValueError('no originally observed durable Worker completion: ' + json.dumps(value))
            if job_id is None:
                # A replay or a fast original completion need not emit another
                # accepted frame. Resolve only the exact original request hash;
                # ambiguity is a failure and never launches a replacement job.
                matches = []
                for candidate in (private / 'owner-state/jobs').iterdir():
                    source = candidate / 'stdin.bin'
                    if source.is_file():
                        original = json.loads(source.read_bytes())
                        if original.get('request_sha256') == expected_request_sha:
                            matches.append(candidate.name)
                if len(matches) != 1:
                    raise ValueError('completed public request has no unique original owner job')
                job_id, request_sha = matches[0], expected_request_sha
            job = private / 'owner-state/jobs' / job_id
            original = json.loads((job / 'stdin.bin').read_bytes())
            complete = json.loads((job / 'stdout.log').read_bytes())
            terminal_raw = (job / 'exit.json').read_bytes()
            terminal = json.loads(terminal_raw)
            witness = json.loads((job / 'exit.witness.json').read_bytes())
            assert complete['schema'] == 'hia-agent-worker-report-v1' and complete['complete'] is True
            assert complete['request_sha256'] == request_sha == original['request_sha256']
            assert complete['tool'] == original['tool'] == name and complete['response'] == value
            assert complete['profile_sha256'] == original['profile_sha256']
            assert {key: original[key] for key in bound} == bound
            for field in ('worker_sha256', 'backend_sha256', 'native_helpers_sha256', 'catalog_sha256'):
                assert complete[field] == config['hia_worker'][field]
            assert terminal['exit_code'] == 0 and terminal['output_complete'] is True
            assert terminal['output_durable'] is True and not terminal['timed_out']
            assert witness['exit_sha256'] == identity(terminal_raw)['sha256']
            operation.update(job_id=job_id, request_sha256=request_sha, terminal=terminal, witness=witness,
                             status=value['status'], completed_response=identity(encoded(value)),
                             complete_worker_report=identity((job / 'stdout.log').read_bytes()),
                             original_worker_request=identity((job / 'stdin.bin').read_bytes()),
                             actual_owner_request=json.loads((job / 'request.json').read_bytes()))
            save()
            return value
        raise TimeoutError('original public operation completion deadline: ' + name)

    try:
        built_raw = (args.build / 'construction.json').read_bytes()
        built = json.loads(built_raw)
        binary = Path(built['elf_path'])
        assert identity(binary.read_bytes()) == built['elf']
        assert identity(CONFIG.read_bytes())['sha256'] == CONFIG_SHA
        assert identity(CONTROLLER.read_bytes())['sha256'] == CONTROLLER_SHA
        report['construction'] = identity(built_raw)
        report['public_elf'] = built['elf']
        report['fixed_embedded_service'] = built['embedded_service']
        ssh = PrivateSSH(private)
        ssh.start()
        report['private_ssh_target'] = ssh.target
        report['account_configuration_before'] = ssh.before
        config = json.loads(CONFIG.read_bytes())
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
        write_json(config_path, config)
        config_path.chmod(0o600)
        config_pin = identity(config_path.read_bytes())
        report['configuration'] = config_pin
        worker = Path(config['hia_worker']['python_executable'])
        worker_raw = worker.read_bytes()
        assert worker_raw.startswith(b'\x7fELF')
        report['installed_worker_elf'] = identity(worker_raw)
        observer = WorkerObserver(worker, private / 'worker-state')
        observer.start()
        command = ['/usr/bin/strace', '-f', '-qq', '-s', '256' if args.trace_syscalls else '4096',
                   '-e', 'trace=all' if args.trace_syscalls else 'trace=execve,execveat',
                   '-o', str(out / 'public-exec.trace'), str(binary),
                   '--runtime-config', str(config_path), '--hia-controller-manifest', str(CONTROLLER),
                   '--hia-controller-sha256', CONTROLLER_SHA]
        invocation = ssh.command(command, 'public-runtime', empty_path=True)
        report['command'] = command
        save()
        client = PublicClient(invocation, out, ssh.environment)
        client.send({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
                     'params': {'protocolVersion': '2024-11-05', 'capabilities': {},
                                'clientInfo': {'name': 'public-hia11-native-control', 'version': '1'}}})
        initialized = client.receive(1, 30)
        assert 'result' in initialized, initialized
        client.send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
        client.send({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}})
        listing = client.receive(2, 30)
        names = [tool['name'] for tool in listing['result']['tools']]
        assert set(TOOLS) <= set(names) and len(names) == len(set(names))
        report['advertised_tools'] = len(names)
        report['advertised_hia_tools'] = [name for name in names if name in TOOLS]
        save()
        describe = completed_tool('hia_describe', {'section': 'manifest', 'max_bytes': 65536})
        assert describe['result']['catalog_sha256'] == CATALOG_SHA
        manifest = describe['result']['manifest']
        read = completed_tool('hia_read', {'catalog_sha256': CATALOG_SHA, 'artifact': manifest, 'max_bytes': 65536})
        report['described_manifest'] = manifest
        report['read_result_keys'] = sorted(read['result'])
        report['qualified_public_tools'] = ['hia_describe', 'hia_read']
        if args.full_eleven:
            source = Path('/home/qian-qi/HeptaRuntimeTasks/hia-native-closure-c523-qualification-011c037/source')
            scenario_path = source / 'tools/hia_agent_native_qualification.py'
            scenario_raw = scenario_path.read_bytes()
            if identity(scenario_raw) != {'bytes': 21980, 'sha256': 'edd4f6c4347febb929b3f9f858da4eeb399a76e154418d08b1c3609c3a7c49f8'}:
                raise ValueError('complete original eleven-tool scenario source differs')
            catalog_path = source / 'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json'
            if identity(catalog_path.read_bytes())['sha256'] != CATALOG_SHA:
                raise ValueError('complete fixed HIA tool catalog differs')
            sys.path.insert(0, str(source))
            spec = importlib.util.spec_from_file_location('tools.hia_agent_native_qualification', scenario_path)
            scenario = importlib.util.module_from_spec(spec)
            exec(compile(scenario_raw, str(scenario_path), 'exec', dont_inherit=True), scenario.__dict__)
            report['scenario_source'] = identity(scenario_raw)
            journal = (out / 'eleven-tool-journal.jsonl').open('xb')
            def journal_event(event):
                journal.write(encoded(event) + b'\n')
                journal.flush()
                os.fsync(journal.fileno())
            contract = scenario.ToolClient(completed_tool, catalog_path=catalog_path, journal=journal_event)
            campaign = scenario.campaign_binding('public-hia11-' + out.name)
            report['campaign'] = campaign
            try:
                session = scenario.Session(contract, prefix=campaign['request_prefix'])
                report['scenario'] = scenario.scripted_loop(session, target_slot=campaign['target_slot'])
            finally:
                journal.close()
                report['scenario_calls'] = contract.records
                save()
            if sorted({record['tool'] for record in contract.records}) != sorted(TOOLS):
                raise ValueError('original complete scenario did not exercise all eleven tools')
            report['qualified_public_tools'] = sorted(TOOLS)
            report['all_input_output_schemas_validated'] = True
            if scenario_path.read_bytes() != scenario_raw:
                raise ValueError('fixed original scenario source changed during execution')
        if args.restart_replay:
            if not args.full_eleven:
                raise ValueError('restart control requires the original full mutation scenario')
            original = next(row for row in contract.records if row['tool'] == 'hia_artifact'
                            and row['response']['status'] == 'completed')
            owner_ids = sorted(path.name for path in (private / 'owner-state/jobs').iterdir() if path.is_dir())
            old_operation = next(row for row in report['operations'] if row['tool'] == original['tool']
                                 and row['arguments'] == original['arguments'])
            job_root = private / 'owner-state/jobs' / old_operation['job_id']
            original_files = {name: identity((job_root / name).read_bytes())
                              for name in ('stdin.bin', 'stdout.log', 'stderr.log', 'exit.json', 'exit.witness.json')}
            if original_files['stdout.log'] != old_operation['complete_worker_report']:
                raise ValueError('original durable Worker report changed before restart')
            try:
                _, retained = client.call('process_read', {'host': 'public_native',
                    'job_id': old_operation['job_id'], 'limit': 16384})
            except PublicToolRejected as error:
                if error.response.get('error') != {'code': -32602, 'message': 'Unknown tool'}:
                    raise
                report['public_process_blockers'].append({'tool': 'process_read', 'response': error.response})
            else:
                if retained.get('job_id') != old_operation['job_id'] or retained['stdout'].get('eof') is not True:
                    raise ValueError('public process_read did not retain the original full Worker report')
                retained_raw = bytes.fromhex(retained['stdout']['bytes_hex'])
                if identity(retained_raw) != old_operation['complete_worker_report']:
                    raise ValueError('public process_read differs from the durable Worker output')
                report['retained_worker_report_via_public_process_read'] = retained
            errors = client.close()
            if errors or client.process.returncode != 0:
                raise ValueError('original public session failed clean EOF: ' + str(errors))
            report['first_session_returncode'] = client.process.returncode
            client = None
            following = out / 'restart-session'
            following.mkdir(mode=0o700)
            resumed_command = list(command)
            resumed_command[resumed_command.index('-o') + 1] = str(following / 'public-exec.trace')
            client = PublicClient(ssh.command(resumed_command, 'public-runtime-restart', empty_path=True),
                                  following, ssh.environment)
            client.send({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize',
                         'params': {'protocolVersion': '2024-11-05', 'capabilities': {},
                                    'clientInfo': {'name': 'public-hia11-restart-control', 'version': '1'}}})
            assert 'result' in client.receive(1, 30)
            client.send({'jsonrpc': '2.0', 'method': 'notifications/initialized'})
            replay = completed_tool(original['tool'], original['arguments'])
            if replay != original['response']:
                raise ValueError('public runtime restart changed the original mutation response')
            if sorted(path.name for path in (private / 'owner-state/jobs').iterdir() if path.is_dir()) != owner_ids:
                raise ValueError('public runtime restart replay launched a second Worker job')
            for name, pin in original_files.items():
                if identity((job_root / name).read_bytes()) != pin:
                    raise ValueError('public HIA restart changed original durable Worker file: ' + name)
            exit_raw = (job_root / 'exit.json').read_bytes()
            terminal = json.loads(exit_raw)
            witness = json.loads((job_root / 'exit.witness.json').read_bytes())
            if (terminal.get('exit_code') != 0 or terminal.get('output_complete') is not True
                    or terminal.get('output_durable') is not True
                    or witness.get('exit_sha256') != identity(exit_raw)['sha256']):
                raise ValueError('original HIA operation has no complete durable terminal witness')
            owner_status = None
            try:
                _, status = client.call('process_status', {'host': 'public_native', 'job_id': old_operation['job_id']})
            except PublicToolRejected as error:
                if error.response.get('error') != {'code': -32602, 'message': 'Unknown tool'}:
                    raise
                report['public_process_blockers'].append({'tool': 'process_status', 'response': error.response})
            else:
                if (status.get('state') != 'succeeded' or status.get('exit_code') != 0
                        or status.get('terminal_publication_confirmed') is not True):
                    raise ValueError('public original owner terminal observation is not confirmed')
                owner_status = status
            report['restart_replay'] = {'same_response': True, 'no_new_job': True,
                'original_job_id': old_operation['job_id'], 'durable_files_unchanged': original_files,
                'original_terminal_witness': witness, 'owner_status': owner_status}
        assert identity(config_path.read_bytes()) == config_pin
        assert identity(binary.read_bytes()) == built['elf']
        report['status'] = 'PUBLIC_ELEVEN_COMPLETED' if args.full_eleven else 'PUBLIC_DESCRIBE_READ_COMPLETED'
        report['public_route_qualified'] = True
        report['native_worker_executed'] = True
    except BaseException as error:
        report['error'] = {'type': type(error).__name__, 'message': str(error)}
    finally:
        if client is not None:
            report['cleanup_errors'].extend(client.close())
            report['public_returncode'] = client.process.poll()
        if ssh is not None:
            report['cleanup_errors'].extend(ssh.close())
            report['account_configuration_after'] = ssh.account_configuration()
            report['account_configuration_unchanged'] = ssh.account_configuration() == ssh.before
            report['namespace_events'] = [json.loads(path.read_bytes()) for path in ssh.namespaces if path.exists()]
            report['owned_sshd_returncode'] = ssh.daemon.poll() if ssh.daemon is not None else None
        if observer is not None:
            observer.close()
            report['actual_worker_process_observations'] = observer.records
        report['end_state'] = ('PASS' if report['status'] in ('PUBLIC_DESCRIBE_READ_COMPLETED', 'PUBLIC_ELEVEN_COMPLETED')
                               and not report['cleanup_errors'] and report.get('public_returncode') == 0 else 'FAIL')
        report['hia_route_end_state'] = report['end_state']
        if report['end_state'] == 'PASS' and report['public_process_blockers']:
            report['end_state'] = 'HIA_PASS_PUBLIC_PROCESS_BLOCKED'
        report['finished_at'] = time.time()
        save()
    print(json.dumps({key: report.get(key) for key in ('status', 'end_state', 'error', 'cleanup_errors',
        'public_returncode', 'qualified_public_tools', 'native_worker_executed', 'account_configuration_unchanged')}, sort_keys=True))
    return 0 if report['end_state'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
