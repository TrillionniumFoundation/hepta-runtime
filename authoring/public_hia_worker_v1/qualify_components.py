#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the real native Worker framing/digest/result components.

This is a component observer. Simulated service captures exercise framing
only and never count as a public route or Worker execution qualification.
"""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys
import types

PACK = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
Q = lambda raw, at: struct.unpack_from('<Q', raw, at)[0]
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
TOOLS = ('hia_describe', 'hia_artifact', 'hia_read', 'hia_context', 'hia_inspect',
         'hia_candidate', 'hia_verify', 'hia_emit', 'hia_evaluate', 'hia_adopt', 'hia_rollback')


def load(path, name):
    raw = path.read_bytes()
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'sources', 'bootstrap', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    a.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    sources = sorted(a.sources.glob('*.hepta'))
    before = {str(path): {'bytes': path.stat().st_size, 'sha256': SHA(path.read_bytes())} for path in sources}
    controls = {}
    report = {'schema': 'hepta.runtime.public-hia-worker.component-qualification.v1',
              'status': 'INCOMPLETE', 'source_before': before, 'controls': controls,
              'public_route_qualified': False, 'native_worker_executed': False,
              'service_captures_are_observer_inputs': True}
    def save():
        (a.output / 'qualification.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    save()
    bm = load(a.runtime / 'scripts/hia_native_build.py', 'hia_native_build')
    lm = load(a.runtime / 'scripts/hia_native_loader.py', 'hia_native_loader')
    root = a.output / 'build'
    root.mkdir()
    shutil.copytree(a.bootstrap, root / 'bootstrap')
    builder = bm.NativeBuild(a.hepta, root)
    manifests = {}
    for path in sources:
        name = path.stem
        manifests[name] = builder.compile(name.replace('_', '-'), path, standalone=None, buffer_profile='history.v1')
    report['manifests'] = {name: {'path': str(path), 'sha256': SHA(path.read_bytes())} for name, path in manifests.items()}
    save()
    modules = {name: lm.NativeModule(path, manifest_sha256=SHA(path.read_bytes())) for name, path in manifests.items()}
    count = 0
    def record(label, wire, code, output, expected=None):
        nonlocal count
        folder = a.output / 'controls'
        folder.mkdir(exist_ok=True)
        (folder / (label + '.input')).write_bytes(wire)
        (folder / (label + '.output')).write_bytes(output)
        controls[label] = {'code': code, 'input_bytes': len(wire), 'input_sha256': SHA(wire),
                           'output_bytes': len(output), 'output_sha256': SHA(output)}
        count += 1
        save()
        if expected is not None:
            if (code, output) != expected:
                save()
                raise AssertionError((label, code, output[:120], expected[0], expected[1][:120]))

    result = modules['public_hia_worker_result_v1']
    def result_call(raw, ocap=65536, wcap=131072):
        code, output, _ = result.invoke_raw(raw, output_capacity=ocap, workspace_capacity=wcap, output_fill=0xa7)
        extent = 32 + Q(output, 16) if code == 32 else 32 if code == 0xffffffd0 else min(len(output), 32)
        return code, output[:extent]
    success = [(1, b'{"protocolVersion":"2025-11-25","capabilities":{}}'),
               (2, b'{ "content" : [ {"type":"text","text":"ok \\u20ac"} ], "isError":false }'),
               (2, b'{"structuredContent":{"status":"accepted","job_id":"j-7"},"content":[]}')]
    for index, (ident, payload) in enumerate(success):
        raw = b' { "jsonrpc" : "2.0", "id":' + str(ident).encode() + b',"result":' + payload + b' } '
        suffix = b',"result":' + payload + b'}'
        code, output = result_call(raw)
        record('result-success-' + str(index), raw, code, output,
               (32, b'HHIRR001' + PACK(ident, len(suffix), 0) + suffix))
    error_payload = b'{"code":-32602,"message":"input rejected","data":{"detail":"exact"}}'
    error_raw = b'{"jsonrpc":"2.0","id":2,"error":' + error_payload + b'}'
    code, output = result_call(error_raw)
    suffix = b',"error":' + error_payload + b'}'
    record('result-error', error_raw, code, output, (32, b'HHIRR001' + PACK(2, len(suffix), 1) + suffix))
    rejects = [b'{"jsonrpc":"2.0","id":2,"result":{},"error":{"code":1,"message":"x"}}',
               b'{"jsonrpc":"2.0","id":1.0,"result":{}}',
               b'{"jsonrpc":"2.0","id":"2","result":{}}',
               b'{"jsonrpc":"2.0","id":3,"result":{}}',
               b'{"jsonrpc":"2.0","id":2,"result":{},"re\\u0073ult":{}}',
               b'{"jsonrpc":"2.0","id":2,"result":{"x":1,"\\u0078":2}}',
               b'{"jsonrpc":"2.0","id":2,"error":{"code":1.5,"message":"x"}}',
               b'{"jsonrpc":"2.0","id":2,"result":[]}',
               b'{"jsonrpc":"2.0","id":2,"result":{}} garbage']
    for index, raw in enumerate(rejects):
        code, output = result_call(raw)
        record('result-refusal-' + str(index), raw, code, output)
        assert code == 0xffffffff
    raw = b'{"jsonrpc":"2.0","id":2,"result":{}}'
    for ocap, wcap, expected_kind in ((32, 131072, 2), (65536, 32, 1)):
        code, output = result_call(raw, ocap, wcap)
        record('result-growth-' + str(expected_kind), raw, code, output)
        assert code == 0xffffffd0 and output[:8] == b'HGRWS002' and Q(output, 8) == expected_kind
    digest = modules['public_hia_raw_config_digest_v1']
    for index, raw in enumerate([b'x', b'{}', bytes(range(256)), b'a' * 55, b'a' * 56, b'a' * 63,
                                 b'a' * 64, b'a' * 65, b' ' * (1048576 + 1), b'Z' * 8388608]):
        code, output, _ = digest.invoke_raw(raw, output_capacity=64, workspace_capacity=1184)
        record('digest-' + str(index), raw, code, output, (64, SHA(raw).encode()))
    for index, raw in enumerate([b'', b'a' * 8388609]):
        code, output, _ = digest.invoke_raw(raw, output_capacity=64, workspace_capacity=1184)
        record('digest-bound-' + str(index), raw, code, output)
        assert code == 0xffffffff

    gateway = modules['public_hia_worker_gateway_v1']
    # Exact retained continuation ABI; child outputs are synthetic controls.
    # The actual native result component executes on both wire response lines.
    def gateway_run(label, ordinal, args, metadata, stdout, *, expected_code=32, frames=2, failure=0):
        wire = ('HHIQ' + str(ordinal).zfill(4)).encode() + PACK(1, len(args), int(metadata is not None), len(metadata or b''), 0) + args + (metadata or b'')
        with gateway.session(output_capacity=65536, workspace_capacity=262144) as session:
            returned = []
            for step in range(8):
                code, output, workspace = session.invoke_raw(wire)
                if code != 0xfffffff0:
                    extent = 32 + Q(output, 16) if code == 32 else 32
                    record(label, wire, code, output[:extent])
                    assert code == expected_code, (label, code)
                    return code, output[:extent], returned
                footer = workspace[256:368]
                slot = Q(footer, 16)
                at, size = Q(footer, 32), Q(footer, 40)
                child = workspace[at:at + size]
                returned.append(child)
                if slot == 0:
                    assert child[:8] == b'HHIPQ002' and Q(child,8)==1 and Q(child,16)==len(child)-64 and child[48:64]==bytes(16)
                    assert Q(child,32)+Q(child,40)==len(child)-64 and 0<Q(child,40)<=256
                    lines = child[64:64+Q(child,32)].splitlines()
                    assert len(lines) == 3
                    assert Q(child,24) == len(lines[0])+len(lines[1])+2
                    call = json.loads(lines[2])
                    assert call['params']['name'] == TOOLS[ordinal-1] and call['params']['arguments'] == json.loads(args)
                    if metadata is not None:
                        assert call['params']['_meta'] == json.loads(metadata)
                    cancel = json.loads(child[64+Q(child,32):])
                    assert cancel == {'jsonrpc':'2.0','method':'notifications/cancelled',
                                      'params':{'requestId':2,'reason':'Caller cancelled'}}
                    capture = b'HHICP001' + PACK(int(failure != 0),failure,0,0,len(stdout),0,frames,0,0,0,0,0,0,0,0) + stdout
                    child_code, child_output = 128, capture
                else:
                    assert slot == 1
                    child_code, child_output = result_call(child)
                out_at, out_cap = Q(footer, 48), Q(footer, 56)
                if len(child_output) > out_cap:
                    # Original actual engine requests a repeated delivery with
                    # the exact same completion, never reruns the child.
                    ctypes.memmove(ctypes.addressof(session._workspace)+256+72, PACK(0xffffffcd), 8)
                    ctypes.memmove(ctypes.addressof(session._workspace)+256+64, PACK(Q(footer,8)), 8)
                    ctypes.memmove(ctypes.addressof(session._workspace)+256+96, PACK(len(child_output)), 8)
                    code, output, workspace = session.invoke_raw(wire)
                    assert code == 0xfffffff0
                    footer = workspace[256:368]
                    out_at, out_cap = Q(footer,48), Q(footer,56)
                    assert len(child_output) <= out_cap
                ctypes.memmove(ctypes.addressof(session._workspace)+out_at, child_output, len(child_output))
                for offset, value in ((64,Q(footer,8)), (72,child_code), (80,0), (88,0), (96,len(child_output)), (104,0)):
                    ctypes.memmove(ctypes.addressof(session._workspace)+256+offset, PACK(value), 8)
            raise AssertionError('gateway did not terminate in its three actual phases')
    initial = b'{"jsonrpc":"2.0","id":1,"result":{}}\n'
    answer = b'{"jsonrpc":"2.0","id":2,"result":{"content":[],"structuredContent":{"ok":true}}}\n'
    expected_suffix = b',"result":{"content":[],"structuredContent":{"ok":true}}}'
    for ordinal in range(1,12):
        for meta in (None, b'{"trace":"native-control"}'):
            label = 'gateway-' + str(ordinal) + '-' + str(int(meta is not None))
            code, output, _ = gateway_run(label, ordinal, b'{"host":"h"}', meta, initial + answer)
            assert output == b'HRCATR02' + PACK(0,len(expected_suffix),0) + expected_suffix
    for label, stdout in [('reversed', answer + initial), ('duplicate-id1', initial + initial)]:
        gateway_run('gateway-refusal-' + label, 1, b'{}', None, stdout, expected_code=0xffffffff)
    code, output, _ = gateway_run('gateway-same-session-next', 1, b'{}', None, answer, frames=1)
    assert output == b'HRCATR02' + PACK(0,len(expected_suffix),0) + expected_suffix
    cancelled = b',"error":{"code":-32800,"message":"Request cancelled"}}'
    _, output, _ = gateway_run('gateway-queued-cancellation', 1, b'{}', None, b'', failure=10)
    assert output == b'HRCATR02' + PACK(0,len(cancelled),0) + cancelled
    cancel_response = b'{"jsonrpc":"2.0","id":2' + cancelled + b'\n'
    _, output, _ = gateway_run('gateway-active-cancellation', 1, b'{}', None, cancel_response, frames=1)
    assert output == b'HRCATR02' + PACK(0,len(cancelled),0) + cancelled
    for module in modules.values():
        module.close()
    builder._recheck()
    report['source_after'] = {str(path): {'bytes': path.stat().st_size, 'sha256': SHA(path.read_bytes())} for path in sources}
    assert report['source_after'] == before
    report.update(status='COMPONENT_PASS', actual_native_observations=count,
                  complete_source_before_after_equal=True)
    save()
    print(json.dumps({key: report[key] for key in ('status','actual_native_observations','public_route_qualified','native_worker_executed')}, sort_keys=True))


if __name__ == '__main__':
    main()
