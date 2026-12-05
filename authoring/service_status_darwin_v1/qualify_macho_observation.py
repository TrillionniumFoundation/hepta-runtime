#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare native HIA rows with the unchanged original launchd main branch.

Only the OS subprocess capture and time are fixtures. The reference executes the
original helper's main function. Actual Darwin execution uses the distinct Mach-O profile; public SSH is not claimed.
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

SHA = lambda data: hashlib.sha256(data).hexdigest()
ENC = lambda value: json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()
MAGIC = b'SVDOBS01'
MASK = (1 << 64) - 1


def capture(stdout=b'', stderr=b'', code=0, kind=0):
    return dict(stdout=stdout, stderr=stderr, code=code, kind=kind)


def wire(name, row):
    name = name.encode()
    return MAGIC + struct.pack('<5Q', len(name), row['kind'], row['code'] & MASK,
        len(row['stdout']), len(row['stderr'])) + name + row['stdout'] + row['stderr']


def reference(module, name, row):
    moments = iter((0, 15 if row['kind'] == 1 else 0))
    invoked = []

    def run(argv, **kwargs):
        invoked.append(argv)
        assert argv == ['launchctl', 'print', 'system/' + name]
        assert kwargs == dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=3)
        if row['kind'] == 2:
            raise subprocess.TimeoutExpired(argv, kwargs['timeout'])
        if row['kind'] == 3:
            raise OSError('owned capture fixture')
        assert row['kind'] == 0
        # This is the original subprocess text boundary: strict UTF-8 and
        # universal newlines. Slicing, strip, fields, and errors stay in main.
        text = lambda value: io.TextIOWrapper(io.BytesIO(value), encoding='utf-8', newline=None).read()
        return SimpleNamespace(returncode=row['code'], stdout=text(row['stdout']), stderr=text(row['stderr']))

    input_stream = io.StringIO(json.dumps({'platform': 'macos', 'services': [name]}))
    output_stream = io.StringIO()
    with patch.object(module.sys, 'stdin', input_stream), contextlib.redirect_stdout(output_stream), \
            patch.object(module.time, 'monotonic', lambda: next(moments)), \
            patch.object(module.subprocess, 'run', run):
        module.main()
    assert len(invoked) == (0 if row['kind'] == 1 else 1)
    value = json.loads(output_stream.getvalue())
    assert list(value) == ['services'] and len(value['services']) == 1
    return value['services'][0]


def cases():
    for code in (-(1 << 63), -(1 << 31), -9, -1, 0, 1, (1 << 31) - 1, (1 << 63) - 1):
        yield 'exit-' + str(code), 'com.hepta-test@1', capture(b'actual capture\n', b' diagnostic \n', code)
    for kind in (1, 2, 3):
        yield 'exception-' + str(kind), 'x', capture(kind=kind)
    for label, value in [('ascii', 'a'), ('three-byte', '汉'), ('four-byte', '😀'),
                         ('newline', '\r\n'), ('mixed', '汉\r\n😀\r')]:
        for count in (65535, 65536, 65537):
            yield 'stdout-' + label + '-' + str(count), 'com.example', capture((value * count).encode())
    whitespace = '\t\n\v\f\r\x1c\x1d\x1e\x1f \x85\xa0\u1680' + ''.join(chr(x) for x in range(0x2000, 0x200b)) + '\u2028\u2029\u202f\u205f\u3000'
    for label, value in [('ascii', 'a'), ('three-byte', '汉'), ('four-byte', '😀'),
                         ('newline', '\r\n'), ('whitespace', whitespace)]:
        for count in (2047, 2048, 2049):
            yield 'stderr-' + label + '-' + str(count), '_.@-', capture(b'', (value * count).encode())
    for i, value in enumerate([whitespace, whitespace + 'x' + whitespace, '\u200b', '\ufeff',
                               ' ' * 2047 + '汉', ' ' * 2048 + 'x', '\x00\x01\x08\x0b\\"\r\n']):
        yield 'strip-' + str(i), 'a' * 128, capture(value.encode(), value.encode())
    for i, value in enumerate([b'\xff', b'\xed\xa0\x80', b'\xf4\x90\x80\x80', b'\xc0\x80',
                               b'\xf0\x9f\x98', b'\xff' + b'a' * 70000, b'a' * 70000 + b'\xff']):
        yield 'strict-stdout-utf8-' + str(i), 'com.test', capture(value, b'valid')
        yield 'strict-stderr-utf8-' + str(i), 'com.test', capture(b'valid', value)
    yield 'newlines-across-character-tail', 'com.test', capture(b'a\r\n' + b'b' * 65535 + b'\r\n')
    yield 'newlines-across-character-prefix', 'com.test', capture(b'', b'a' * 2047 + b'\r\nb')


def malformed(valid):
    for size in (0, 1, 7, 8, 15, 16, 24, 40, 47, 48):
        yield 'short-' + str(size), valid[:size]
    for offset, value in ((0, 0), (8, 0), (8, 129), (8, MASK), (16, 4),
                          (32, MASK), (40, MASK)):
        raw = bytearray(valid)
        struct.pack_into('<Q', raw, offset, value)
        yield 'header-' + str(offset) + '-' + str(value), bytes(raw)
    yield 'trailing', valid + b'x'
    for byte in (0, 10, 32, 47, 58, 92, 127, 128, 255):
        raw = bytearray(valid)
        raw[48] = byte
        yield 'name-' + str(byte), bytes(raw)
    raw = bytearray(valid)
    struct.pack_into('<Q', raw, 16, 2)
    yield 'exception-with-capture', bytes(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'manifest', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    original_path = args.runtime / 'src/mcp/runtime/service_inspect.py'
    original = original_path.read_bytes()
    assert SHA(original) == '39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1'
    spec = importlib.util.spec_from_file_location('original_service_launchd', original_path)
    reference_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reference_module)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from macho_loader import loader_class
    NativeModule = loader_class(args.runtime)
    args.output.mkdir(parents=True, exist_ok=False)
    native = NativeModule(args.manifest, manifest_sha256=SHA(args.manifest.read_bytes()))
    observed = []
    with (args.output / 'observations.jsonl').open('xb') as handle:
        for label, name, row in cases():
            request = wire(name, row)
            expected = reference(reference_module, name, row)
            actual = native.invoke(request, output_capacity=1048576, workspace_capacity=1024)
            record = {'case': label, 'request_bytes': len(request), 'request_sha256': SHA(request),
                'expected_bytes': len(ENC(expected)), 'expected_sha256': SHA(ENC(expected)),
                'actual_bytes': len(actual), 'actual_sha256': SHA(actual), 'passed': actual == ENC(expected)}
            handle.write(ENC(record) + b'\n')
            handle.flush()
            if not record['passed']:
                (args.output / 'MISMATCH.json').write_bytes(ENC({'case': label, 'expected': expected,
                    'actual': actual.decode('utf-8', 'backslashreplace')}))
                raise AssertionError(('original native launchd mismatch', label))
            observed.append(record)
    fixture = wire('com.example', capture(b'out', b'err'))
    controls = []
    for label, request in malformed(fixture):
        code, out, workspace = native.invoke_raw(request, output_capacity=8192,
            workspace_capacity=1024, output_fill=0xa7, workspace_fill=0x39)
        assert code == 0xffffffff and out == bytes([0xa7]) * len(out), label
        controls.append({'case': label, 'passed': True})
    expected = ENC(reference(reference_module, 'com.example', capture(b'out', b'err')))
    for capacity in (0, 1, len(expected) - 1, len(expected), len(expected) + 1):
        code, out, workspace = native.invoke_raw(fixture, output_capacity=capacity,
            workspace_capacity=1024, output_fill=0xa7, workspace_fill=0x39)
        assert code == (0xfffffffe if capacity < len(expected) else len(expected))
        assert out[:min(capacity, len(expected))] == expected[:capacity]
        assert int.from_bytes(workspace[:8], 'little') == len(expected)
        controls.append({'case': 'output-' + str(capacity), 'passed': True})
    for capacity in (0, 1, 1023):
        code, out, workspace = native.invoke_raw(fixture, output_capacity=8192,
            workspace_capacity=capacity, output_fill=0xa7, workspace_fill=0x39)
        assert code == 0xfffffffe and out == bytes([0xa7]) * len(out)
        controls.append({'case': 'workspace-' + str(capacity), 'passed': True})
    assert original_path.read_bytes() == original
    report = {'schema': 'hepta.runtime.darwin-observation.native-policy-qualification.v1',
        'status': 'NATIVE_POLICY_PASS', 'original_sha256': SHA(original),
        'manifest_sha256': SHA(args.manifest.read_bytes()), 'image_sha256': native.metadata['image_sha256'],
        'source_sha256': native.metadata['source_sha256'], 'exact_original_cases': len(observed),
        'admission_controls': len(controls), 'controls': controls, 'native_policy_executed': True,
        'host_execution': 'Darwin arm64 native component', 'darwin_executed': True,
        'public_route_qualified': False, 'ssh_transport_qualified': False,
        'whole_service_status_qualified': False, 'whole_runtime_replaced': False,
        'original_whole_main_executed': True, 'subprocess_capture_and_time_are_fixtures': True,
        'observer': {'bytes': Path(__file__).stat().st_size, 'sha256': SHA(Path(__file__).read_bytes())}}
    (args.output / 'RESULT.json').write_bytes(ENC(report) + b'\n')
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
