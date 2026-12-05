#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the HIA launchd policy chain against the original whole helper main.

The HIA code executes on Darwin arm64. Captures and clocks remain explicit fixtures.
The original helper determines argv, timeouts, ordering and result semantics.
"""
from pathlib import Path
import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import struct
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

Q = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
SHA = lambda value: hashlib.sha256(value).hexdigest()
ENC = lambda value: json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()
MASK = (1 << 64) - 1


def frame(name, env):
    name = name.encode()
    entries = b''.join(Q(len(value)) + value + b'\0' for value in env)
    return b'SVDMD001' + Q(len(name), len(entries), len(env)) + name + entries


def decode_command(raw):
    assert raw[:8] == b'HSDCMD01'
    executable, argc, envc, flags, size, zero0, zero1 = struct.unpack_from('<7Q', raw, 8)
    assert size == len(raw) and zero0 == zero1 == 0 and raw[64 + executable] == 0
    at, records = 65 + executable, []
    for _ in range(argc + envc):
        length, = struct.unpack_from('<Q', raw, at)
        assert raw[at + 8 + length] == 0
        records.append(raw[at + 8:at + 8 + length])
        at += 9 + length
    assert at == size
    return {'executable': raw[64:64 + executable], 'argv': records[:argc],
        'environment': records[argc:], 'flags': flags}


def original(module, names, captures, elapsed):
    index = [-2]
    calls = []

    def clock():
        index[0] += 1
        return 0 if index[0] == -1 else elapsed[index[0]] / 1000000000

    def run(argv, **kwargs):
        assert 'env' not in kwargs and kwargs['text'] is True
        calls.append({'index': index[0], 'argv': [x.encode() for x in argv], 'timeout': kwargs['timeout']})
        kind, code, out, err = captures[index[0]]
        if kind == 2:
            raise subprocess.TimeoutExpired(argv, kwargs['timeout'])
        if kind == 3:
            raise OSError('explicit capture fixture')
        assert kind == 0
        text = lambda value: io.TextIOWrapper(io.BytesIO(value), encoding='utf-8', newline=None).read()
        return SimpleNamespace(returncode=code, stdout=text(out), stderr=text(err))

    target = io.StringIO()
    with patch.object(module.sys, 'stdin', io.StringIO(json.dumps({'platform': 'macos', 'services': names}))), \
            contextlib.redirect_stdout(target), patch.object(module.time, 'monotonic', clock), \
            patch.object(module.subprocess, 'run', run):
        module.main()
    assert index[0] == len(names) - 1
    return json.loads(target.getvalue()), calls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'command', 'controller', 'observation', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from macho_loader import loader_class
    NativeModule = loader_class(args.runtime)
    load = lambda path: NativeModule(path, manifest_sha256=SHA(path.read_bytes()))
    command, controller, observation = [load(getattr(args, x)) for x in ('command', 'controller', 'observation')]
    path = args.runtime / 'src/mcp/runtime/service_inspect.py'
    original_bytes = path.read_bytes()
    assert SHA(original_bytes) == '39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1'
    spec = importlib.util.spec_from_file_location('original_launchd_policy_chain', path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    args.output.mkdir(parents=True, exist_ok=False)
    evidence = []
    envs = [[], [b'PATH=/usr/bin:/bin', b'LANG=C.UTF-8'],
        [b'A=first', b'A=second', b'XDG_RUNTIME_DIR=/unchanged', b'Z=\xff', b'invalid', b'=invalid', b'']]
    for count in (1, 2, 64):
        names = ['com.hepta@' + str(i % 2) for i in range(count)]
        captures = [(0, 0, b'hello\r\nworld\r', '　diagnostic　'.encode()) for _ in names]
        elapsed = [0] * count
        scenarios = [('success-order-duplicates', captures, elapsed)]
        if count == 64:
            kinds = [0, 2, 3, 0, 0]
            captures = [(kinds[i % 5], -9 if i % 5 == 3 else 0,
                b'\xff' if i % 5 == 4 else b'hello\r\n', b' diagnostic ') for i in range(count)]
            elapsed = [0 if i < 10 else 14500000000 if i < 20 else 15000000000 for i in range(count)]
            scenarios.append(('budget-and-capture-errors', captures, elapsed))
        for label, captures, elapsed in scenarios:
            expected, original_calls = original(helper, names, captures, elapsed)
            requested = b'SVCRQ001' + Q(count) + b''.join(Q(len(name)) + name.encode() for name in names)
            decoded = controller.invoke(requested, output_capacity=4096, workspace_capacity=0)
            assert decoded[:16] == b'SVCRP001' + Q(count)
            actual_calls = []
            with controller.session(output_capacity=32, workspace_capacity=64) as sequence, \
                    controller.session(output_capacity=1048576, workspace_capacity=1048576) as aggregate:
                assert sequence.invoke(b'SVCSQ001' + Q(0, count)) == b'SVCSO001' + Q(1, 0, 0)
                assert aggregate.invoke(b'SVCAG001' + Q(0, count)) == b''
                for i, name in enumerate(names):
                    at, size = struct.unpack_from('<2Q', decoded, 16 + i * 16)
                    assert requested[at:at + size].decode() == name
                    budget = controller.invoke(b'SVCBG001' + Q(0, elapsed[i]), output_capacity=32, workspace_capacity=0)
                    assert budget[:8] == b'SVCBR001'
                    exhausted, timeout, remaining = struct.unpack_from('<3Q', budget, 8)
                    out, err, code, answer = b'', b'', 0, 1
                    if not exhausted:
                        env = envs[i % len(envs)]
                        returned, buffer, _ = command.invoke_raw(frame(name, env), output_capacity=8192, workspace_capacity=0)
                        assert returned == 64 and buffer[:16] == b'HRWRR001' + Q(0)
                        extent, = struct.unpack_from('<Q', buffer, 16)
                        planned = decode_command(buffer[64:64 + extent])
                        assert planned['executable'] == b'launchctl' and planned['environment'] == env and planned['flags'] == 6
                        actual_calls.append({'index': i, 'argv': planned['argv'], 'timeout': timeout / 1000000000})
                        kind, exit_code, raw_out, raw_err = captures[i]
                        status = exit_code << 8 if exit_code >= 0 else -exit_code
                        reason = 403 if kind == 2 else 404 if kind == 3 else 0
                        capture = b'SVCCP001' + Q(int(kind != 0), reason, 0, status,
                            len(raw_out), len(raw_err), 0) + raw_out + raw_err
                        ret, captured, _ = controller.invoke_raw(capture, output_capacity=8192, workspace_capacity=0)
                        assert ret == 40 and captured[:8] == b'SVCCR001'
                        answer, code, outlen, errlen = struct.unpack_from('<4Q', captured, 8)
                        out, err = captured[64:64 + outlen], captured[64 + outlen:64 + outlen + errlen]
                    row = observation.invoke(b'SVDOBS01' + Q(len(name), answer, code, len(out), len(err)) + name.encode() + out + err,
                        output_capacity=1048576, workspace_capacity=1024)
                    assert sequence.invoke(b'SVCSQ001' + Q(1, 0)) == b'SVCSO001' + Q(2, i, 0)
                    result = aggregate.invoke(b'SVCAG001' + Q(1, i) + row)
                    if i < count - 1:
                        assert result == b''
                    assert sequence.invoke(b'SVCSQ001' + Q(2, 0)) == b'SVCSO001' + Q(3 if i + 1 == count else 1, i + 1, 0)
                assert result == ENC(expected)
                assert actual_calls == original_calls
                evidence.append({'case': label + '-' + str(count), 'services': count,
                    'actual_launchctl_plans': len(actual_calls), 'original_calls_exact': True,
                    'exact_original_result': True, 'result_sha256': SHA(result), 'passed': True})
    for pending in (False, True):
        with controller.session(output_capacity=32, workspace_capacity=64) as session:
            session.invoke(b'SVCSQ001' + Q(0, 1))
            if pending:
                session.invoke(b'SVCSQ001' + Q(1, 0))
            assert session.invoke(b'SVCSQ001' + Q(3, 0)) == b'SVCSO001' + Q(4, 0, 0)
            assert session.invoke_raw(b'SVCSQ001' + Q(1, 0))[0] == 0xffffffff
            evidence.append({'case': 'cancel-' + str(pending), 'passed': True})
    valid = frame('com.example', envs[-1])
    malformed = [b'', valid[:31], valid + b'x', valid[:32] + b'/' + valid[33:]]
    for offset, value in ((0, 0), (8, 0), (8, 129), (16, MASK), (24, MASK)):
        raw = bytearray(valid)
        struct.pack_into('<Q', raw, offset, value)
        malformed.append(bytes(raw))
    for raw in malformed:
        ret, out, _ = command.invoke_raw(raw, output_capacity=8192, workspace_capacity=0, output_fill=0xa7)
        assert ret == 0xffffffff and out == bytes([0xa7]) * len(out)
    extent = 186 + len('com.example') + sum(len(x) + 9 for x in envs[-1])
    for capacity in (0, 63, extent - 1, extent, extent + 1):
        ret, out, _ = command.invoke_raw(valid, output_capacity=capacity, workspace_capacity=0, output_fill=0xa7)
        assert ret == (0xfffffffe if capacity < extent else 64)
        if capacity < extent:
            assert out == bytes([0xa7]) * len(out)
    assert path.read_bytes() == original_bytes
    report = {'schema': 'hepta.runtime.darwin-policy-chain.qualification.v1', 'status': 'NATIVE_CHAIN_PASS',
        'cases': evidence, 'command_refusals': len(malformed), 'command_capacity_controls': 5,
        'original_helper_main_sha256': SHA(original_bytes),
        'manifests': {name: SHA(getattr(args, name).read_bytes()) for name in ('command', 'controller', 'observation')},
        'native_images': {name: module.metadata['image_sha256'] for name, module in
            [('command', command), ('controller', controller), ('observation', observation)]},
        'host_execution': 'Darwin arm64 native component', 'darwin_executed': True,
        'public_route_qualified': False, 'ssh_transport_qualified': False,
        'whole_service_status_qualified': False, 'whole_runtime_replaced': False,
        'subprocess_capture_and_clock_are_fixtures': True}
    (args.output / 'RESULT.json').write_bytes(ENC(report) + b'\n')
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
