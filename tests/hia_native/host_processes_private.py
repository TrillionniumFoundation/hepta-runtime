#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Qualify the private host_processes graph with actual native children.

Python supplies only the independent driver, owned SSH/configuration fixtures,
buffer plumbing and original semantic oracles. Every product decision is made
by admitted HIA images and the unchanged native SSH owner. No public selector
is assigned, and the configuration owner is installed through its real argv.
"""
from __future__ import annotations

import argparse
import ctypes
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import select
import shlex
import signal
import struct
import subprocess
import sys
import time


CALL, GROW, DELIVERY = 0xFFFFFFF0, 0xFFFFFFD0, 0xFFFFFFCD
WAIT, DROP, INVALID = 0xFFFFFFDF, 0xFFFFFFF7, 0xFFFFFFFF
TASK = Path('/home/qian-qi/HeptaRuntimeTasks/hia-native-continuation-029db-20261204')
PINS = {
    'params_build': ('host-processes-controller/params-v3/build/build.json',
        '6e40af236f937990d3d27311d5588685a068b4144317e6cafe2c8c589993e41d'),
    'gateway_build': ('host-processes-public/v2/build/build.json',
        '2763796a35291c89be7b0c593553a3ed7bbba108cca706a426149d46662f0fc5'),
    'config_build': ('host-processes-config-native-jobs/build-v1/build.json',
        'c0dda7e48382381a7f2cfa7d593a1ef55312f1c3e83dcf8d645a0e6a383e7df6'),
    'probe_build': ('host-processes-private/config-probe-v2/build/build.json',
        'b7e7111cdc0fb7255dcfda607f61c69c61937e8b5e083ba28782097b56356db2'),
    'transport_build': ('host-processes-transport/build-v3/build.json',
        '71b2c2e2d25b74469d7df79788131e7beefca288649d910a3169b09d63e97596'),
    'result_build': ('host-processes-result/full-v2/run/build/build.json',
        'a4143b3a1274f460abbba6c22650d7311c53bf1679d705730edc40668c9799a8'),
}
ORACLE_PINS = {
    'params': '980e1cf802ce4ea79a69f660a50c2b04e178297810d661ca44fc97e40969c4e3',
    'config': '4cefb66eabfa3732e8ecdf9af955efc3901f73f16194c883ebcac2f1a4b160de',
    'result': 'd74c72b7fd2bc0bc57beb7b3c556bebb0a39bf6903e3ff3b95229d6ef632d3e7',
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(raw):
    return dict(bytes=len(raw), sha256=sha(raw))


def encode(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()


def words(magic, *values):
    return magic + struct.pack('<' + 'Q' * len(values), *values)


def message(status, body):
    return words(b'HRCFGM01', status, 0, len(body)) + body


class Custody:
    def __init__(self):
        self.files = {}

    def capture(self, path, digest=None):
        path = Path(path).resolve(strict=True)
        raw = path.read_bytes()
        if digest is not None:
            assert sha(raw) == digest, ('captured source differs', str(path), sha(raw), digest)
        if path in self.files:
            assert self.files[path] == raw
        self.files[path] = raw
        return raw

    def module(self, path, name, digest=None):
        raw = self.capture(path, digest)
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        exec(compile(raw, str(path), 'exec'), module.__dict__)
        return module

    def manifest(self, row):
        path = Path(row['manifest'])
        manifest = json.loads(self.capture(path, row['manifest_sha256']))
        source = self.capture(path.parent / manifest['source'], row['source_sha256'])
        image = self.capture(path.parent / manifest['image'], row['image_sha256'])
        assert sha(source) == manifest['source_sha256'] and sha(image) == manifest['image_sha256']
        assert manifest['buffer_profile'] == 'history.v1'
        return path.parent / manifest['image'], row['image_sha256'], manifest

    def recheck(self):
        for path, raw in self.files.items():
            assert path.read_bytes() == raw, ('input changed', str(path))
        return {str(path): identity(raw) for path, raw in self.files.items()}


class InstalledOwner:
    """Length framing only; startup, policy and retained state are native."""
    def __init__(self, binary, path):
        self.process = subprocess.Popen([str(binary), '--runtime-config', str(path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={'PATH': '', 'LC_ALL': 'C'}, umask=0o22)
        self.calls = 0
        self.closed = False

    def read(self, count):
        result = bytearray()
        deadline = time.monotonic() + 15
        while len(result) < count:
            remaining = deadline - time.monotonic()
            assert remaining > 0 and select.select([self.process.stdout], [], [], remaining)[0], 'native owner timeout'
            part = os.read(self.process.stdout.fileno(), count - len(result))
            if not part:
                raise AssertionError(('native owner exited', self.process.poll(), self.process.stderr.read()))
            result.extend(part)
        return bytes(result)

    def call(self, raw):
        assert raw == words(b'HRCFGQ01', 16, 0)
        self.process.stdin.write(struct.pack('<Q', len(raw)) + raw)
        self.process.stdin.flush()
        count, = struct.unpack('<Q', self.read(8))
        assert 32 <= count <= 16 * 1024 * 1024
        response = self.read(count)
        magic, status, reserved, size = struct.unpack('<8s3Q', response[:32])
        assert magic == b'HRCFGM01' and reserved == 0 and status in (0, 1) and size == count - 32
        self.calls += 1
        return count, response

    def close(self, failed=False):
        if self.closed:
            return
        if failed and self.process.poll() is None:
            self.process.terminate()
        if not self.process.stdin.closed:
            self.process.stdin.close()
        try:
            self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
            raise
        stderr = self.process.stderr.read()
        self.closed = True
        if not failed:
            assert (self.process.returncode, stderr) == (0, b''), (self.process.returncode, stderr)


def unlocked(path):
    fd = os.open(path, os.O_RDWR)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False
    finally:
        os.close(fd)


class ParamsLeaf:
    """Mechanical HPPRR001 extent/growth classification, without defaults."""
    def __init__(self, native, module):
        self.native, self.module = native, module
        self.growth = []

    def run(self, request):
        source = ctypes.create_string_buffer(request)
        work_size, out_size = 0, 256
        work, out = self.module.Session.buffer(0, 0x5A), self.module.Session.buffer(256, 0xA5)
        for _ in range(10):
            result = self.native.entry(source, len(request), out, out_size, work, work_size)
            assert source.raw == request + b'\0'
            assert ctypes.string_at(ctypes.addressof(out) + out_size, 32) == b'\xA5' * 32
            assert ctypes.string_at(ctypes.addressof(work) + work_size, 32) == b'\x5A' * 32
            assert result == 256
            header = struct.unpack('<32Q', ctypes.string_at(out, 256))
            assert header[0] == int.from_bytes(b'HPPRR001', 'little') and header[2] == 1
            assert all(value == 0 for n, value in enumerate(header) if n not in (0, 1, 2, 3, 4, 7, 9, 10))
            status = header[1]
            if status in (2, 3):
                needed = header[10]
                assert header[3] == header[4] == header[7] == header[9] == 0
                assert 0 < needed <= 16 * 1024 * 1024
                if status == 2:
                    assert needed > work_size
                    work, work_size = self.module.Session.buffer(needed, 0x5A), needed
                else:
                    assert needed > out_size
                    out, out_size = self.module.Session.buffer(needed, 0xA5), needed
                self.growth.append((status, needed))
                continue
            assert status in (0, 1) and header[10] == 0
            size = header[7] if status == 0 else header[9]
            assert size <= out_size - 256
            if status == 0:
                assert header[9] == 0 and header[3] <= 0xFFFFFFFF and 1 <= header[4] <= 128
            else:
                assert header[3] == header[4] == header[7] == 0
            return result, ctypes.string_at(out, 256 + size)
        raise AssertionError('parameter growth did not settle')


class BorrowedCapture:
    """Retain the actual gateway workspace loan through asynchronous capture."""
    def __init__(self, transport, hub, pointer, raw):
        self.transport, self.hub, self.pointer, self.raw = transport, hub, pointer, raw
        self.context = ctypes.create_string_buffer(4112)
        self.descriptor = ctypes.create_string_buffer(48)
        ctypes.memset(ctypes.addressof(self.context) + 4096, 0xCA, 16)
        ctypes.memset(ctypes.addressof(self.descriptor) + 32, 0xDC, 16)
        self.phase, self.polls = None, 0
        self.reset_done = False
        self.started_ns = time.monotonic_ns()
        self.call(0)
        self.first_return_ns = time.monotonic_ns()

    def call(self, mode, pointer=None, extent=None):
        code = self.transport.step(self.context, self.hub.address,
            self.pointer if pointer is None else pointer,
            len(self.raw) if extent is None else extent, mode, self.descriptor)
        descriptor = struct.unpack('<4Q', self.descriptor.raw[:32])
        assert descriptor[0] == code
        assert ctypes.string_at(self.pointer, len(self.raw)) == self.raw
        assert self.context.raw[4096:] == b'\xCA' * 16 and self.descriptor.raw[32:] == b'\xDC' * 16
        if code == 64:
            _, pointer, extent, capacity = descriptor
            assert 64 <= extent <= capacity
            self.response = ctypes.string_at(pointer, extent)
            magic, kind, reason, error, status, outlen, errlen, reserved = struct.unpack('<8s7Q', self.response[:64])
            assert magic == b'HPCPR001' and kind in (0, 1) and reserved == 0
            assert extent == 64 + outlen + errlen and outlen <= 8388608 and errlen <= 8388608
            self.fields = dict(kind=kind, reason=reason, errno=error, raw_status=status)
            self.stdout, self.stderr = self.response[64:64 + outlen], self.response[64 + outlen:]
            if kind == 1:
                assert status == 0 and not self.stdout and not self.stderr
        else:
            assert descriptor[1:] == (0, 0, 0)
        if code != INVALID or mode == 0:
            self.phase = code
        if mode == 2:
            self.polls += 1
        return code

    def finish(self):
        deadline = time.monotonic() + 26
        while self.phase == WAIT:
            assert time.monotonic() < deadline, 'native capture did not settle'
            time.sleep(.001)
            self.call(2)
        assert self.phase == 64, self.phase

    def reset(self):
        if not self.reset_done:
            assert self.transport.reset(self.context) == 0
            self.reset_done = True


class SSHFixture:
    def __init__(self, transport_module, original, output):
        self.module = transport_module
        fixture, self.original_identity = transport_module.loopback_class(original)
        self.remote = fixture(output)
        self.readiness, self.delayed = [], []
        self.delay = self.remote.root / 'delay-enabled'
        self.marker = self.remote.root / 'delay-pid'
        self.control = self.remote.root / 'controlled-response'
        self.stdout = self.remote.root / 'response.stdout'
        self.stderr = self.remote.root / 'response.stderr'
        self.status = self.remote.root / 'response.status'
        self.force = self.remote.root / 'force-command'
        q = lambda path: shlex.quote(str(path))
        self.force.write_text('#!/bin/sh\nset -eu\n'
            'if [ "$SSH_ORIGINAL_COMMAND" = hia-process-private-ready ]; then\n'
            "  printf 'HIA_PROCESS_PRIVATE_READY\\n'; exit 0\nfi\n"
            + 'if [ -f ' + q(self.delay) + ' ]; then\n'
            + '  printf \'%s\\n\' "$$" > ' + q(self.marker) + '\n'
            + '  /bin/sleep 120 & child=$!\n'
            + '  trap \'kill -TERM "$child" 2>/dev/null || :; wait "$child" 2>/dev/null || :\' EXIT\n'
            + '  trap \'exit 143\' HUP INT TERM\n  wait "$child"\n'
            + 'elif [ -f ' + q(self.control) + ' ]; then\n'
            + '  /bin/cat >/dev/null\n  /bin/cat ' + q(self.stdout) + '\n'
            + '  /bin/cat ' + q(self.stderr) + ' >&2\n  exit "$(/bin/cat ' + q(self.status) + ')"\n'
            + 'else\n  exec /bin/sh -c "$SSH_ORIGINAL_COMMAND"\nfi\n')
        self.force.chmod(0o700)
        with (self.remote.root / 'sshd_config').open('a') as stream:
            stream.write('ForceCommand ' + str(self.force) + '\n')
        subprocess.run([self.remote.sshd, '-t', '-f', str(self.remote.root / 'sshd_config')],
            capture_output=True, check=True, timeout=10)
        os.kill(self.remote.process.pid, signal.SIGHUP)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            probe = subprocess.run(self.remote.argv('hia-process-private-ready'), input=b'',
                capture_output=True, timeout=3)
            self.readiness.append(dict(exit=probe.returncode, stdout_sha256=sha(probe.stdout),
                stderr=probe.stderr.decode(errors='replace')[:2048]))
            if probe.returncode == 0 and probe.stdout == b'HIA_PROCESS_PRIVATE_READY\n' and not probe.stderr:
                break
            time.sleep(.05)
        else:
            raise AssertionError(('owned SSH fixture not ready', self.readiness))
        client = self.remote.root / 'ssh_config'
        client.write_text('Host hia-process-fixture\n  HostName 127.0.0.1\n  Port ' + str(self.remote.port)
            + '\n  User ' + self.remote.user + '\n  IdentityFile ' + str(self.remote.root / 'client')
            + '\n  IdentitiesOnly yes\n  UserKnownHostsFile ' + str(self.remote.known_hosts)
            + '\n  GlobalKnownHostsFile /dev/null\n')
        self.environment = transport_module.script_environment(output / 'ssh-client',
            'exec ' + q(self.remote.ssh) + ' -F ' + q(client) + ' "$@"')

    def configure(self, stdout=None, stderr=b'', status=0, delay=False):
        for path in (self.delay, self.marker, self.control):
            path.unlink(missing_ok=True)
        if delay:
            self.delay.write_text('owned delayed fixture\n')
        elif stdout is not None:
            self.stdout.write_bytes(stdout)
            self.stderr.write_bytes(stderr)
            self.status.write_text(str(status) + '\n')
            self.control.write_text('owned controlled stream\n')

    def delayed_started(self):
        pid = int(self.module.wait_file(self.marker))
        birth = self.module.process_birth(pid)
        assert birth is not None
        self.delayed.append((pid, birth))
        return pid

    def clean_delayed(self):
        for pid, birth in self.delayed:
            if self.module.process_birth(pid) == birth:
                os.kill(pid, signal.SIGTERM)
        self.delayed.clear()

    def close(self, output):
        self.clean_delayed()
        log = self.remote.root / 'sshd.log'
        if log.is_file():
            (output / 'sshd.log').write_bytes(log.read_bytes())
        self.remote.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'original-runtime', 'params-oracle', 'config-oracle', 'result-oracle', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    custody = Custody()
    custody.capture(Path(__file__))
    loaders = {name: custody.module(args.source / 'tests/hia_native' / ('host_processes_' + name + '.py'),
        'private_graph_' + name) for name in ('public', 'result', 'transport')}
    gm, rm, tm = (loaders[name] for name in ('public', 'result', 'transport'))
    builds = {name: json.loads(custody.capture(TASK / path, digest)) for name, (path, digest) in PINS.items()}
    for name in ('params', 'config', 'result'):
        custody.capture(getattr(args, name + '_oracle'), ORACLE_PINS[name])
    original_processes = custody.module(args.original_runtime / 'src/mcp/runtime/process_ops.py',
        'private_graph_original_processes', '5a8c03b281221eda9d95eba4ee8f811d304cad4b9d198995082bc91743d2fec1')
    custody.capture(args.original_runtime / 'tests/hia_native/test_native_read_bootstrap.py',
        '1985f61e7986d61ba811e0631c32474bd9cfb3c541f63c3edc31e5ac1acaeaf1')
    native, manifests = {}, {}
    rows = dict(params=builds['params_build'], gateway=builds['gateway_build'],
        config=builds['config_build']['members']['host-processes-config-native-jobs'])
    rows.update(builds['result_build']['modules'])
    for name, row in rows.items():
        path, digest, manifest = custody.manifest(row)
        native[name] = rm.Native(path, digest)
        assert ctypes.string_at(native[name].address, len(native[name].raw)) == custody.capture(path)
        manifests[name] = manifest
    assert len({(m['compiler_commit'], m['compiler_sha256']) for m in manifests.values()}) == 1
    probe = builds['probe_build']
    assert probe['schema'] == 'hepta.runtime.host-processes-private.config-probe.v2'
    for row in probe['probes'].values():
        assert row['private_query_only'] == 16 and row['retained_span_adapter_full_inverse']
        assert row['original_growth_and_delivery_unchanged']
        custody.capture(row['path'], row['sha256'])
    for row in probe['members'].values():
        custody.manifest(row)
    tb = builds['transport_build']
    for key, digest in [('transport_elf', tb['transport']['sha256']), ('actor_elf', tb['actor']['sha256']),
                        ('fixed_helper_bundle', tb['helper_bundle']['sha256'])]:
        custody.capture(tb[key], digest)
    for row in tb['members'].values():
        custody.capture(row['image_path'], row['image']['sha256'])
    transport = tm.Transport(tb)
    for child in (transport.bootstrap, transport.wire):
        assert ctypes.string_at(child.address, child.size) == child.raw
    params = ParamsLeaf(native['params'], rm)
    config_leaf = rm.Leaf(native['config'], 0, 32)
    scratch = rm.Session.buffer(256 * 1024 * 1024, 0x5A)
    result_leaves = {0: rm.Leaf(native['serde_error'], 0, 1024),
        1: rm.Leaf(native['serde_json'], 0, 64 * 1024 * 1024),
        2: rm.Leaf(native['host_processes_result_pretty'], 0, 32),
        3: rm.Leaf(native['host_processes_result_error'], 0, 32)}
    for n in (0, 1):
        result_leaves[n].work, result_leaves[n].work_size = scratch, 256 * 1024 * 1024
    oracle_records, records, owner_records = [], [], []
    ssh = None
    owners, hubs, witnesses = [], [], []

    def oracle(name, request):
        raw = json.dumps(request, ensure_ascii=False, separators=(',', ':')).encode()
        if name in ('params', 'result'):
            raw += b'\n'
        process = subprocess.run([str(getattr(args, name + '_oracle'))], input=raw,
            capture_output=True, timeout=30)
        assert process.returncode == 0 and not process.stderr, (name, process.returncode, process.stderr)
        observation = json.loads(process.stdout)
        oracle_records.append(dict(oracle=name, input=request, input_sha256=sha(raw),
            output=observation, output_sha256=sha(process.stdout)))
        return observation

    def host(mode='operator', execute=True, target='hia-process-fixture', **extra):
        return dict(ssh_target=target, platform='linux', remote_state_dir='/remote',
            execution_mode=mode, allow_execute=execute, allow_job_network=True, **extra)

    def run(label, arguments, owner, config_value, *, mode='normal', installed=True,
            environment=None, context=b'', helper_check=False, expected_children=None):
        observed_params = oracle('params', arguments)
        assert observed_params['input_is_map'] is True
        canonical = observed_params['canonical_json'].encode()
        request = words(b'HPCGQ003' if context else b'HPCGQ002', 1, len(canonical),
            int(bool(context)), len(context), 0) + canonical + context
        session = gm.Session(native['gateway'], request)
        seen, nested, capture_records = [], [], []
        baseline_calls = owner.calls
        hub = transport.hub(ssh.environment if environment is None else environment)
        hubs.append(hub)
        expected_policy, captured, result_expected = None, None, None
        if observed_params['ok']:
            expected_policy = oracle('config', dict(config=config_value,
                names=[observed_params['value']['host']], installed=installed))['results'][0]
        before = after = None

        def execute(child, child_request):
            nonlocal captured, before, after, result_expected
            assert child not in seen, ('effect replay', label, child, seen)
            seen.append(child)
            if child == 0:
                assert child_request == words(b'HPPRQ001', len(canonical), 1) + canonical
                code, response = params.run(child_request)
                header = struct.unpack('<32Q', response[:256])
                if observed_params['ok']:
                    value = observed_params['value']
                    assert header[1] == 0 and header[3:5] == (value['after_pid'], value['limit'])
                    assert response[256:] == value['host'].encode()
                else:
                    assert header[1] == 1 and response[256:] == observed_params['error'].encode()
                return code, response
            if child == 1:
                return owner.call(child_request)
            if child == 2:
                code, response = config_leaf.run(child_request)
                wanted = expected_policy
                if wanted['ok']:
                    value = wanted['value']
                    target = value['target'].encode()
                    expected = message(0, words(b'HPCFI001', value['platform'], len(target)) + target)
                else:
                    expected = message(1, wanted['error'].encode())
                assert (code, response) == (len(expected), expected)
                return code, response
            if child == 3:
                p, policy = observed_params['value'], expected_policy['value']
                target = policy['target'].encode()
                native_request = words(b'HPNQ0001', p['after_pid'], p['limit'], 0)
                assert child_request == words(b'HPCPQ001', policy['platform'], len(target), 32,
                    20_000_000_000, 0, 0, 0) + target + native_request
                workspace_address = ctypes.addressof(session.work)
                workspace_before = sha(ctypes.string_at(session.work, session.work_size))
                request_address = workspace_address + session.get(288)
                assert ctypes.string_at(request_address, len(child_request)) == child_request
                if helper_check:
                    before = original_processes.list_processes(dict(after_pid=p['after_pid'], limit=p['limit']))
                captured = BorrowedCapture(transport, hub, request_address, child_request)
                if mode in ('drop', 'deadline'):
                    assert captured.phase == WAIT
                    other = ctypes.create_string_buffer(child_request)
                    assert captured.call(2, pointer=ctypes.addressof(other)) == INVALID
                    assert captured.call(3, extent=len(child_request) - 1) == INVALID
                    assert captured.phase == WAIT
                    ssh.delayed_started()
                if mode == 'drop':
                    assert captured.call(3) == DROP and captured.call(3) == INVALID
                    response, code = b'', DROP
                else:
                    captured.finish()
                    response, code = captured.response, 64
                assert ctypes.addressof(session.work) == workspace_address
                assert ctypes.string_at(request_address, len(child_request)) == child_request
                assert sha(ctypes.string_at(session.work, session.work_size)) == workspace_before
                assert session.source.raw == request + b'\0'
                ctx = ctypes.addressof(captured.context)
                if tm.word(ctx, 120):
                    copied = ctypes.string_at(tm.word(ctx, 120), tm.word(ctx, 136))
                    assert copied == transport.helper_bytes[64:] + native_request
                elapsed = (time.monotonic_ns() - captured.started_ns) / 1e9
                if mode == 'deadline':
                    assert captured.fields['kind'] == 1 and captured.fields['reason'] in (403, 703)
                    assert 19.5 <= elapsed < 24
                if helper_check:
                    after = original_processes.list_processes(dict(after_pid=p['after_pid'], limit=p['limit']))
                    assert captured.fields == dict(kind=0, reason=0, errno=0, raw_status=0) and not captured.stderr
                    value = json.loads(captured.stdout)
                    stamp = value.pop('sampled_at_unix_ms')
                    before_stamp, after_stamp = before.pop('sampled_at_unix_ms'), after.pop('sampled_at_unix_ms')
                    assert before == value == after and before_stamp <= stamp <= after_stamp
                    assert value['processes'][0]['pid'] == p['after_pid'] + 1
                capture_records.append(dict(fields=None if mode == 'drop' else captured.fields,
                    seconds=elapsed, request_sha256=sha(child_request), helper_request_sha256=sha(native_request),
                    actual_parent_workspace_borrow=True, parent_workspace_stable_through_pending=True,
                    whole_parent_workspace_immutable_through_pending=True,
                    wrong_borrow_refused=mode in ('drop', 'deadline'), poll_calls=captured.polls,
                    original_before_after_equal=helper_check, owner=hub.settle()))
                captured.reset()
                ssh.clean_delayed()
                return code, response
            assert child == 4
            assert captured is not None and captured.phase == 64
            target = expected_policy['value']['target'].encode()
            expected_request = b'HPRRQ001' + captured.response[8:56] + struct.pack('<Q', len(target)) + captured.response[64:] + target
            assert child_request == expected_request
            result_session = rm.Session(native['host_processes_result'], child_request)
            result_seen = []
            def result_execute(local, local_request):
                assert local not in result_seen, ('nested effect replay', label, local)
                result_seen.append(local)
                return result_leaves[local].run(local_request)
            code, status, body = result_session.run(result_execute)
            if captured.fields['kind'] == 0:
                wanted = oracle('result', dict(id=label, stdout_hex=captured.stdout.hex(),
                    stderr_hex=captured.stderr.hex(), raw_status=captured.fields['raw_status']))
                assert (status, body) == (wanted['status'], wanted['text'].encode())
            else:
                reason = captured.fields['reason']
                wanted = rm.REASONS[reason].encode() + (target if reason in (105, 205) else b'')
                assert (status, body) == (1, wanted)
            result_expected = (32, status, body)
            nested.append(dict(children=result_seen, growth=result_session.growth,
                redeliveries=result_session.redeliveries, effects=result_session.effects))
            return code, message(status, body)

        try:
            actual = session.run(execute)
            if not observed_params['ok']:
                assert actual == (32, 2, observed_params['error'].encode()) and seen == [0]
            elif not expected_policy['ok']:
                assert actual == (32, 1, expected_policy['error'].encode()) and seen == [0, 1, 2]
            elif mode == 'drop':
                assert actual == (DROP, None, b'') and seen == [0, 1, 2, 3]
            else:
                assert seen == [0, 1, 2, 3, 4] and actual == result_expected
            if expected_children is not None:
                assert seen == expected_children
            assert owner.calls - baseline_calls == int(1 in seen)
            counts = hub.settle()
            if 3 not in seen:
                assert counts == dict(allocated=0, freed=0, spawned=0, reaped=0)
            else:
                assert counts['allocated'] == counts['freed'] and counts['spawned'] == counts['reaped']
            row = dict(case=label, return_code=actual[0], status=actual[1], body_bytes=len(actual[2]),
                body_sha256=sha(actual[2]), children=seen, gateway_growth=session.growth,
                gateway_redeliveries=session.redeliveries, effects=session.effects, nested=nested,
                captures=capture_records, owner=counts, installed_owner_queries=owner.calls-baseline_calls,
                no_automatic_effect_retry=True, input_and_tail_guards_intact=True)
            records.append(row)
            print(json.dumps(dict(completed=label, status=actual[1], children=seen,
                gateway_redeliveries=session.redeliveries)), flush=True)
            return row
        finally:
            if captured is not None:
                if captured.phase == WAIT:
                    captured.call(3)
                captured.reset()
            hub.close()
            ssh.clean_delayed()

    failed = True
    try:
        ssh = SSHFixture(tm, args.original_runtime, output)
        roles = [('entry', 'hia-job-entry'), ('submit', 'hia-job-submit'),
            ('observation', 'hia-job-observation'), ('cancel', 'hia-job-cancel'), ('launcher', 'hia-job-launch')]
        jobs = {key: dict(executable='/installed/' + role, sha256=str(n) * 64)
            for n, (key, role) in enumerate(roles)}
        config = dict(state_dir=str(output / 'state'), hosts={
            'primary': host(native_jobs=jobs),
            'hia-process-fixture': host(mode='isolated'),
            'isolated': host(mode='isolated', execute=False),
            'denied': host(execute=False),
        })
        path = output / 'runtime-config.json'
        path.write_bytes(encode(config))
        owner = InstalledOwner(probe['probes']['installed']['path'], path)
        owners.append(owner)
        _, snapshot = owner.call(words(b'HRCFGQ01', 16, 0))
        assert snapshot[:8] == b'HRCFGM01' and struct.unpack_from('<Q', snapshot, 8)[0] == 0
        assert snapshot[32:40] == b'HRCFGI01' and struct.unpack_from('<Q', snapshot, 40)[0] == 3
        assert snapshot[56:64] == b'HRCFGA01'
        for _, role in roles:
            assert ('/installed/' + role).encode() in snapshot
        locks = [output / 'state' / name for name in ('controller.owner.lock', 'controller.lock')]
        assert all(not unlocked(p) for p in locks)
        initial_fds = len(list(Path('/proc/%d/fd' % owner.process.pid).iterdir()))
        path.write_bytes(b'not JSON after native installation\n')
        for _ in range(3):
            assert owner.call(words(b'HRCFGQ01', 16, 0))[1] == snapshot
            assert len(list(Path('/proc/%d/fd' % owner.process.pid).iterdir())) == initial_fds
        owner_records.append(dict(case='actual-installed-native-jobs-snapshot', snapshot=identity(snapshot),
            original_startup=True, native_jobs_all_five_roles_retained=True, queries_after_file_change=3,
            bytes_unchanged=True, lock_files_held=True, fd_count_stable=True))

        for label, arguments in [
            ('missing-required-host', {}), ('wrong-host-type', {'host': None}),
            ('u32-overflow', {'host': 'primary', 'after_pid': 4294967296}),
            ('u16-overflow', {'host': 'primary', 'limit': 65536}),
            ('unknown-argument', {'host': 'primary', 'ssh_target': 'untrusted'}),
        ]:
            run(label, arguments, owner, config)
        for label, name in [('unknown-configured-name', 'not-configured'), ('unknown-unicode-name', '主机🙂'),
            ('exact-name-precedes-target-alias', 'hia-process-fixture'), ('isolated-before-permission', 'isolated'),
            ('inspection-disabled', 'denied'), ('unknown-nul-name', 'nul\0host'),
            ('large-unknown-name', 'long-' + 'x' * 9000)]:
            run(label, {'host': name}, owner, config)

        disabled = InstalledOwner(probe['probes']['disabled']['path'], output / 'absent-config-do-not-open')
        owners.append(disabled)
        run('actual-native-unconfigured-owner', {'host': 'primary'}, disabled, config, installed=False)
        disabled.close()
        assert not (output / 'absent-config-do-not-open').exists()

        for _ in range(2):
            witnesses.append(subprocess.Popen(['/bin/sleep', '120'], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        after = min(p.pid for p in witnesses) - 1
        ssh.configure()
        run('actual-native-helper-loopback', {'host': 'primary', 'after_pid': after, 'limit': 1},
            owner, config, helper_check=True, context=b'private-context-retained')

        for label, arguments in [
            ('default-pagination', {'host': 'primary'}),
            ('null-pagination', {'host': 'primary', 'after_pid': None, 'limit': None}),
            ('zero-limit-clamped', {'host': 'primary', 'limit': 0}),
            ('maximum-pagination', {'host': 'primary', 'after_pid': 4294967295, 'limit': 65535}),
        ]:
            ssh.configure(b'{"z":1,"a":[true,false,null]}')
            run(label, arguments, owner, config)
        for label, stdout, stderr, status in [
            ('raw-value-once', b'{"z":1,"$serde_json::private::RawValue":"not JSON","a":2}', b'', 0),
            ('actual-invalid-json', b'{"a":1,\n"b":\xff}', b'', 0),
            ('actual-status-lossy-stderr', b'ignored invalid JSON\xff', b' \xff\xe2\x82\nkeep\0\r\n', 7),
            ('growth-cached-capture', json.dumps({'rows': [{'n': n, 'text': '汉字🙂' * 8}
                for n in range(1200)]}, ensure_ascii=False, separators=(',', ':')).encode(), b'', 0),
        ]:
            ssh.configure(stdout, stderr, status)
            run(label, {'host': 'primary'}, owner, config)
        ssh.configure()
        run('actual-spawn-error-target-context', {'host': 'primary'}, owner, config,
            environment=[b'PATH=/private/no-executable-hia029db'])
        for mode in ('drop', 'deadline'):
            ssh.configure(delay=True)
            run('actual-' + mode + '-whole-graph', {'host': 'primary'}, owner, config, mode=mode)
        ssh.configure()
        assert owner.call(words(b'HRCFGQ01', 16, 0))[1] == snapshot
        assert all(not unlocked(p) for p in locks)
        owner.close()
        assert all(unlocked(p) for p in locks)
        owner_records.append(dict(case='native-owner-eof-releases-both-locks', queries=owner.calls,
            retained_snapshot_unchanged=True, lock_files_held_until_eof=True, both_unlocked_after_eof=True))
        assert any(r['gateway_redeliveries'] for r in records)
        assert any(n['redeliveries'] for r in records for n in r['nested'])
        inputs = custody.recheck()
        for value in native.values():
            assert ctypes.string_at(value.address, len(value.raw)) == value.raw
        report = dict(schema='hepta.runtime.host-processes-private.native.v1', status='PASS',
            cases=len(records), records=records, installed_owner_controls=owner_records,
            input_files=inputs, all_inputs_rechecked=True, all_mapped_flat_images_rechecked=True,
            fixture_authenticated_readiness=ssh.readiness, original_loopback_fixture=ssh.original_identity,
            actual_native_gateway=True, actual_native_params=True, actual_native_installed_config_owner=True,
            actual_native_paired_config_projection=True, actual_native_ssh_transport=True,
            actual_loopback_native_helper=True, actual_native_all_result_children=True,
            original_rust_params_config_result_oracles=True, config_from_public_arguments=False,
            private_local_roles_only=True, public_registered=False, scheduler_pump_integration_qualified=False,
            darwin_implemented=False, configuration_growth_adapter_qualified=False,
            fixture_key_material_in_receipt=False)
        (output / 'qualification.json').write_bytes(encode(report))
        (output / 'oracle-observations.json').write_bytes(encode(oracle_records))
        print(json.dumps(dict(status='PASS', cases=len(records), qualification_sha256=sha(encode(report)))), flush=True)
        failed = False
    finally:
        for hub in hubs:
            hub.close()
        for owner in owners:
            owner.close(failed=failed)
        for process in witnesses:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=5)
        if ssh is not None:
            ssh.close(output)
        for value in native.values():
            value.close()
        if failed:
            (output / 'partial-records.json').write_bytes(encode(dict(records=records,
                installed_owner_controls=owner_records, oracle_observations=oracle_records)))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
