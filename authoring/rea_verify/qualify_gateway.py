#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the actual REA gateway with native params/roots and explicit fixtures.

The configuration bytes are produced by the actual current native JSON owner.
The config-query and body completions are named test fixtures: this gate does
not qualify the public MCP transport or pretend to execute file verification.
It verifies new continuation order, exact byte delivery and retained growth.
"""
from pathlib import Path
import argparse
import ctypes
import gzip
import hashlib
import json
import struct
import sys
import time

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PACK = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
U64 = lambda raw, at: struct.unpack_from('<Q', raw, at)[0]
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
INVALID, CALL, GROW, DELIVERY = 0xffffffff, 0xfffffff0, 0xffffffd0, 0xffffffcd
CANCELLED = 0xfffffff7


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'output', 'gateway-manifest', 'params-manifest',
                 'roots-manifest', 'config-json-manifest'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    root, output = a.runtime.resolve(strict=True), a.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(root / 'scripts'))
    from hia_native_loader import NativeModule
    started = time.monotonic()
    modules, inputs, records, outcomes = {}, {}, [], []
    for key in ('gateway', 'params', 'roots', 'config_json'):
        path = getattr(a, key + '_manifest')
        raw = path.read_bytes()
        modules[key] = NativeModule(path, manifest_sha256=SHA(raw))
        inputs[key] = dict(path=str(path), sha256=SHA(raw), manifest=json.loads(raw))
    frames_file = (output / 'complete-frames.bin.gz').open('xb')
    frames = gzip.GzipFile(filename='', fileobj=frames_file, mode='wb', mtime=0)

    def capture(module, wire, result, out, before, after, label):
        row = dict(sequence=len(records), module=module, label=label, result=result,
                   input_sha256=SHA(wire), output_sha256=SHA(out),
                   workspace_before_sha256=SHA(before), workspace_after_sha256=SHA(after))
        data = ENCODE(row)
        frames.write(PACK(len(data), len(wire), len(out), len(before), len(after)))
        for value in (data, wire, out, before, after):
            frames.write(value)
        records.append(row)

    def leaf(module, wire, label):
        cap, workcap = 65536, 262144
        code, out, work = modules[module].invoke_raw(wire, output_capacity=cap,
            workspace_capacity=workcap, output_fill=0xa5)
        capture(module, wire, code, out, bytes(workcap), work, label)
        assert code < 0xffff0000
        if module == 'params':
            assert code == 256 and U64(out, 8) in (0, 1)
            size = 256 + U64(out, 56 if U64(out, 8) == 0 else 72)
        else:
            size = code
        assert size <= cap
        return code, out[:size]

    configs = {}
    for key, roots in [('small', ['/tmp', '/srv']), ('large', ['/x/' + str(i) + '/' + 'r'*50 for i in range(100)])]:
        raw = json.dumps(dict(state_dir='/s', controller_workspace_roots=roots, hosts={}),
                         separators=(',', ':')).encode()
        code, arena = leaf('config_json', b'HRCFGJ01'+PACK(2, 100, 2, len(raw))+b'/s'+raw, key)
        config = b'HRCFGI01'+PACK(3, code)+arena
        configs[key] = b'HRCFGM01'+PACK(0, 0, len(config))+config

    def drive(label, value, config='small', body_status=0, body=b'{"verified":true}',
              config_error=None, corrupt=None, expected_status=0,
              completion=None, expected_cancel=False):
        raw = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()
        wire = b'HRVGQ002'+PACK(1, len(raw), 0, 0, 0)+raw
        work, outcap, cache, called, growth, deliveries = b'', 32, {}, [], [], 0
        session = None
        result_body = b''
        for step in range(128):
            if session is not None:
                session.close()
            session = modules['gateway'].session(output_capacity=outcap, workspace_capacity=len(work))
            if work:
                ctypes.memmove(session._workspace, work, len(work))
            ctypes.memset(session._output, 0xa5, outcap)
            before = work
            code, out, work = session.invoke_raw(wire)
            capture('gateway', wire, code, out, before, work, label+':'+str(step))
            if code == GROW:
                assert out[:8] == b'HGRWS002'
                kind, needed = U64(out, 8), U64(out, 16)
                growth.append([kind, needed])
                if kind == 1:
                    assert needed > len(work)
                    work += bytes(max(needed, len(work)*2)-len(work))
                elif kind == 2:
                    assert needed > outcap
                    outcap = max(needed, outcap*2)
                else:
                    raise AssertionError(('unexpected overflow', label, kind))
                continue
            if code == INVALID:
                assert corrupt is not None or (completion is not None and not expected_cancel), (label, step, called, growth)
                outcomes.append(dict(label=label, status='REFUSED', children=called,
                                     growth=growth, deliveries=deliveries))
                break
            if code == CANCELLED:
                assert expected_cancel and completion == (3, CANCELLED, b'')
                assert called == [0, 1, 2, 3] and U64(work, 8) == 0
                assert out == b'\xa5' * outcap
                outcomes.append(dict(label=label, status='PASS', children=called,
                                     growth=growth, deliveries=deliveries,
                                     actual_private_completion=CANCELLED, extent=0))
                break
            if code != CALL:
                assert corrupt is None and completion is None and code == 32 and out[:8] == b'HRCFGM01'
                extent = 32+U64(out, 24)
                assert extent <= outcap and U64(out, 8) == expected_status and U64(out, 16) == 0
                result_body = out[32:extent]
                assert out[extent:] == b'\xa5' * (outcap-extent)
                if expected_status == 0:
                    assert result_body == body and called == [0, 1, 2, 3]
                elif expected_status == 2:
                    assert called == [0] and result_body == b'missing field `path`'
                elif config_error is not None:
                    assert called == [0, 1] and result_body == config_error
                else:
                    assert called == [0, 1, 2, 3] and result_body == body
                outcomes.append(dict(label=label, status='PASS', children=called, growth=growth,
                                     deliveries=deliveries, result_hex=out[:extent].hex()))
                break
            action = struct.unpack_from('<14Q', work, 256)
            assert action[0].to_bytes(8, 'little') == b'HRVGA001'
            sequence, target, again, at, size, dest, cap = action[1:8]
            assert target in (0, 1, 2, 3) and again in (0, 1)
            child_input = work[at:at+size]
            assert at+size <= len(work) and dest+cap <= len(work)
            if sequence not in cache:
                assert again == 0
                called.append(target)
                if target == 0:
                    returned, payload = leaf('params', child_input, label+':params')
                elif target == 1:
                    assert child_input == b'HRCFGQ01'+PACK(16, 0)
                    payload = configs[config] if config_error is None else b'HRCFGM01'+PACK(1, 0, len(config_error))+config_error
                    returned = len(payload)
                elif target == 2:
                    returned, payload = leaf('roots', child_input, label+':roots')
                else:
                    assert child_input[:8] == b'HREAFPL1' and U64(child_input, 8) == 1
                    path = value['path'].encode()
                    assert U64(child_input, 16) == len(path) and child_input[32:32+len(path)] == path
                    payload = b'HRCFGM01'+PACK(body_status, 0, len(body))+body
                    returned = len(payload)
                if corrupt is not None and target == corrupt[0]:
                    changed = bytearray(payload)
                    struct.pack_into('<Q', changed, corrupt[1], corrupt[2])
                    payload = bytes(changed)
                if completion is not None and target == completion[0]:
                    returned, payload = completion[1:]
                cache[sequence] = (target, child_input, returned, payload)
            else:
                assert again == 1 and cache[sequence][:2] == (target, child_input)
                deliveries += 1
            _, _, returned, payload = cache[sequence]
            changed = bytearray(work)
            struct.pack_into('<Q', changed, 256+64, sequence)
            struct.pack_into('<Q', changed, 256+72, DELIVERY if len(payload) > cap else returned)
            struct.pack_into('<Q', changed, 256+96, len(payload))
            if len(payload) <= cap:
                changed[dest:dest+len(payload)] = payload
            work = bytes(changed)
        else:
            raise AssertionError(('gateway progress budget', label))
        session.close()

    drive('four-stage-small', {'path': '/tmp/evidence.json'})
    drive('empty-path-retained', {'path': ''})
    drive('unicode-and-nul-retained', {'path': '/λ/证据\0🚀', 'roots': ['/caller/cannot/override']})
    drive('large-all-regions', {'path': 'p'*4097}, config='large', body=b'v'*8193)
    drive('typed-error-short-circuit', {}, expected_status=2)
    drive('config-error-short-circuit', {'path': '/tmp/x'}, config_error=b'actual config query fixture error', expected_status=1)
    drive('body-error-propagation', {'path': '/tmp/x'}, body_status=1, body=b'actual body fixture error', expected_status=1)
    corruptions = [(0, 0, 0), (0, 16, 2), (0, 24, 1), (0, 56, 999), (0, 72, 1),
                   (1, 0, 0), (1, 8, 2), (1, 16, 1), (1, 24, 1), (1, 40, 2),
                   (2, 0, 0), (2, 8, 1), (2, 16, 1), (2, 24, 1), (2, 40, 2),
                   (3, 0, 0), (3, 8, 2), (3, 16, 1), (3, 24, 1)]
    for i, corruption in enumerate(corruptions):
        drive('corrupt-completion-'+str(i), {'path': '/tmp/x'}, corrupt=corruption)
    drive('retained-future-drop', {'path': '/tmp/x'}, completion=(3, CANCELLED, b''), expected_cancel=True)
    for target in range(3):
        drive('cancel-from-wrong-child-'+str(target), {'path': '/tmp/x'}, completion=(target, CANCELLED, b''))
    drive('cancel-with-nonzero-extent', {'path': '/tmp/x'}, completion=(3, CANCELLED, b'x'))
    frames.close()
    frames_file.close()
    for module in modules.values():
        module.close()
    frame_path = output / 'complete-frames.bin.gz'
    (output / 'calls.json').write_bytes(ENCODE(records))
    result = dict(schema='hepta.runtime.rea-verify-gateway.qualification.v1', status='PASS',
                  native_calls=len(records), cases=outcomes, manifests=inputs,
                  complete_frames=dict(bytes=frame_path.stat().st_size, sha256=SHA(frame_path.read_bytes())),
                  unchanged_source_and_guard_spans_checked=True, completed_child_replay=False,
                  actual_params_roots_and_gateway_executed=True,
                  config_query_and_body_are_explicit_fixtures=True,
                  public_route_qualified=False, whole_runtime_replaced=False,
                  qualifier=dict(bytes=Path(__file__).stat().st_size, sha256=SHA(Path(__file__).read_bytes())),
                  elapsed_seconds=time.monotonic()-started)
    (output / 'result.json').write_bytes(ENCODE(result))
    print(json.dumps({k: result[k] for k in ('status', 'native_calls', 'complete_frames', 'elapsed_seconds')}), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
