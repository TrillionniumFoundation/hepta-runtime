#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute network ownership continuations against the independent HIA machine.

Configuration and SSH captures are explicit fixtures. Typed parameters, SSH
wire, JSON/transport/error owners and bounded result policy are actual images.
This is development component integration, never a public route qualification.
"""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

Q = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
U = lambda raw, at=0: struct.unpack_from('<Q', raw, at)[0]
PIN = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
COMPACT = lambda value: json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()
WAIT, INVALID, CANCEL = 0xfffffff0, 0xffffffff, 0xfffffff7
ORIGINAL_ERROR = b'network_inspect result exceeds the native SDK byte limit; no fields were truncated; no automatic retry'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'build', 'oracle', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    args.hepta = args.hepta.resolve(strict=True)
    args.build = args.build.resolve(strict=True)
    args.oracle = args.oracle.resolve(strict=True)
    args.output.mkdir(parents=True, exist_ok=False)
    args.output = args.output.resolve(strict=True)
    sys.path.insert(0, str(args.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Owner, _View
    from tests.hia_independent_vm import IndependentMachine
    captured = {}

    def read(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        assert path not in captured or captured[path] == raw
        captured[path] = raw
        return raw

    read(Path(__file__))
    probe = Path(__file__).with_name('continuation_probe_v2.py')
    probe_bytes = read(probe)
    build = json.loads(read(args.build))
    assert build['compiler_development_only'] and not build['public_route_registered']
    programs, images = {}, {}
    for name, member in build['members'].items():
        raw = read(Path(member['source']))
        image = Path(member['image'])
        assert PIN(raw) == member['source_identity']
        assert PIN(read(image)) == member['image_identity']
        receipt = member['receipt']
        assert receipt['status'] == 'returned' and receipt['abi_status'] == 0
        assert receipt['source_unchanged'] and receipt['forbidden_compiler_modules_loaded'] == []
        programs[name], images[name] = assemble_program(raw), image
    read(args.oracle)
    read(args.hepta / 'tests/hia_independent_vm.py')
    observations, flows = [], []

    def execute(name, wire, output=None, workspace=None, label='call'):
        output = bytes([0xa5]) * 65536 if output is None else output
        workspace = bytes([0x5a]) * 262144 if workspace is None else workspace
        owners = [_Owner(1, bytearray(wire)), _Owner(2, bytearray(output)), _Owner(3, bytearray(workspace))]
        machine = IndependentMachine(programs[name], 8_000_000, 8 << 20, None, 128)
        expected = machine.invoke(machine.functions['f0'], [_View(owners[0], False), _View(owners[1], True), _View(owners[2], True)])[0]
        expected_output, expected_workspace = bytes(owners[1].data), bytes(owners[2].data)
        assert bytes(owners[0].data) == wire
        directory = args.output / (f'{len(observations):04d}-' + label + '-' + name)
        directory.mkdir()
        for filename, raw in (('input.bin', wire), ('output-initial.bin', output), ('workspace-initial.bin', workspace)):
            (directory / filename).write_bytes(raw)
        request = {'format': 'flat-x86-64-continuation-v1', 'source': str(directory / 'input.bin'),
                   'source_sha256': PIN(wire)['sha256'], 'image': str(images[name]),
                   'image_sha256': build['members'][name]['image_identity']['sha256'],
                   'capacity': len(output), 'workspace_size': len(workspace),
                   'output_initial': str(directory / 'output-initial.bin'),
                   'output_initial_sha256': PIN(output)['sha256'],
                   'workspace_initial': str(directory / 'workspace-initial.bin'),
                   'workspace_initial_sha256': PIN(workspace)['sha256'],
                   'output': str(directory / 'output.bin'), 'workspace': str(directory / 'workspace.bin')}
        (directory / 'request.json').write_text(json.dumps(request, sort_keys=True, indent=2) + '\n')
        result = subprocess.run([sys.executable, '-I', '-B', str(probe), str(directory / 'request.json')],
                                capture_output=True, timeout=20)
        (directory / 'stdout.log').write_bytes(result.stdout)
        (directory / 'stderr.log').write_bytes(result.stderr)
        assert result.returncode == 0, (name, label, result.stderr.decode(errors='replace'))
        receipt = json.loads(result.stdout)
        actual_output = (directory / 'output.bin').read_bytes()
        actual_workspace = (directory / 'workspace.bin').read_bytes()
        assert receipt['core_u32'] == expected, (name, label, expected, receipt)
        assert actual_output == expected_output, (name, label, 'output differs')
        assert actual_workspace == expected_workspace, (name, label, 'workspace differs')
        assert receipt['source_unchanged'] and receipt['explicit_initial_buffers_verified']
        assert receipt['runner_sha256'] == PIN(probe_bytes)['sha256']
        assert receipt['artifact_sha256'] == build['members'][name]['image_identity']['sha256']
        observations.append({'label': label, 'member': name, 'code': expected, 'input': PIN(wire),
                             'output': PIN(actual_output), 'workspace': PIN(actual_workspace),
                             'native_receipt': PIN(result.stdout), 'native_vm_complete_buffers_exact': True})
        return expected, actual_output, actual_workspace

    def bounded(name, wire, label='child'):
        # The unchanged serde diagnostic entry requires 1 MiB + payload bytes.
        # This application budget is independent of the fixed compiler profile.
        workspace = bytes([0x5a]) * ((1 << 20) + len(wire) - 24) if name == 'diagnostic' else None
        code, out, _ = execute(name, wire, workspace=workspace, label=label)
        if code == 256:
            length = 256 + (U(out, 56) + U(out, 64) if U(out, 8) == 0 else U(out, 72))
        elif code == 64 and out[:8] == b'HRTRR001':
            length = 64 + U(out, 56)
        elif code == 64 and out[:8] == b'HRWRR001':
            length = 64 + U(out, 16) + U(out, 24) if U(out, 8) == 0 else 64
        elif code == 32 and out[:8] == b'HJSVR002':
            length = 32 + U(out, 16)
        elif code == 32 and out[:8] == b'HRCFGM01':
            length = 32 + U(out, 24)
        elif code < 0xffff0000:
            length = code
        else:
            raise AssertionError((name, code, out[:128].hex()))
        assert length <= len(out)
        return code, out[:length]

    def typed(value):
        raw = COMPACT(value)
        code, result = bounded('params', b'HHPRQ001' + Q(len(raw), 1) + raw, 'typed')
        assert code == 256
        return result

    diagnostic_raw = b'not-json\n'
    diagnostic_request = b'HSJERQ01' + Q(1, len(diagnostic_raw)) + diagnostic_raw
    for size in ((1 << 20) - 1, (1 << 20) + len(diagnostic_raw) - 1):
        initial_output = bytes([0xa5]) * 64
        initial_workspace = bytes([0x5a]) * size
        code, out, work = execute('diagnostic', diagnostic_request, initial_output,
                                  initial_workspace, 'original-diagnostic-workspace-short-' + str(size))
        assert code == 0xfffffffe and out == initial_output and work == initial_workspace

    for value in ({'host': 'ai395'}, {'host': 'rog'}, {'host': '中文'}, {'host': ''}):
        result = typed(value)
        expected = bytearray(256)
        expected[:24] = b'HHPRR001' + Q(0, 1)
        struct.pack_into('<Q', expected, 56, len(value['host'].encode()))
        assert result == bytes(expected) + value['host'].encode()
    for value, message in (({}, b'missing field `host`'), ({'host': None}, b'expected a string'),
                           ({'host': 1}, b'expected a string'), ({'host': []}, b'expected a string'),
                           ({'host': 'rog', 'services': []}, b'unknown field `services`')):
        result = typed(value)
        assert U(result, 8) == 1 and message in result[256:]

    helper_size = 12345  # Only a wire-length fixture; no helper/SSH process is executed.
    _, bootstrap = bounded('bootstrap', b'HSSBQ001' + Q(helper_size) + bytes(48), 'bootstrap')
    fixed_arguments = None

    def ssh_wire(typed_result, target=b'ai395-fixture', kind=1, label='wire'):
        request = b'HRSSQ001' + Q(kind, len(typed_result), 0, len(target), 0, 0, 0) + typed_result + target
        environment = [b'PATH=/usr/bin:/bin', b'BYTE=\xff']
        records = b''.join(Q(len(item)) + item + b'\0' for item in environment)
        wire = b'HRWRQ001' + Q(kind, len(request), len(bootstrap), len(records), len(environment), helper_size, 0) + request + bootstrap + records
        code, out = bounded('wire', wire, label)
        assert code == 64
        if b'\0' in target:
            assert out == b'HRWRR001' + Q(1, 205, 22) + bytes(32)
            return request, wire, out
        assert U(out, 8) == 0
        frame = out[64:64 + U(out, 16)]
        assert frame[:8] == b'HSDCMD01' and U(frame, 16) == 12 and U(frame, 32) == 7
        cursor = 65 + U(frame, 8)
        values = []
        for _ in range(U(frame, 16) + U(frame, 24)):
            length = U(frame, cursor)
            assert frame[cursor + 8 + length] == 0
            values.append(frame[cursor + 8:cursor + 8 + length])
            cursor += length + 9
        assert cursor == len(frame) and values[10] == target and values[11] == bootstrap[64:]
        assert values[12:] == environment
        nonlocal fixed_arguments
        if fixed_arguments is None:
            fixed_arguments = values[:10]
        assert values[:10] == fixed_arguments
        assert out[64 + U(out, 16):] == b'NINRQ001' + Q(kind)
        return request, wire, out

    for host in ('ai395', 'rog', '中文'):
        for kind in (1, 2):
            ssh_wire(typed({'host': host}), b'configured-' + host.encode(), kind)
    _, valid_wire, _ = ssh_wire(typed({'host': 'ai395'}))
    ssh_wire(typed({'host': 'ai395'}), b'bad\0target')
    for label, raw in (('wire-wrong-magic', b'INVALID!' + valid_wire[8:]),
                       ('wire-short', valid_wire[:63]),
                       ('wire-bad-platform', valid_wire[:8] + Q(3) + valid_wire[16:])):
        code, out, _ = execute('wire', raw, label=label)
        assert code == INVALID and out == bytes([0xa5]) * len(out)

    value = {'addresses': {'data': [{'ifname': 'fixture0', 'addr_info': []}], 'exit_code': 0, 'stderr': ''},
             'links': [], 'listeners': 'line\nquoted "value" 雪', 'routes': [], 'thunderbolt': []}
    stdout = COMPACT(value) + b'\n'
    original = subprocess.run([str(args.oracle)], input=COMPACT({'value': value, 'limit': 1 << 20}) + b'\n',
                              capture_output=True, timeout=10, check=True)
    original_result = json.loads(original.stdout)
    (args.output / 'original-rust-result.json').write_bytes(original.stdout)
    assert original_result['success']

    def gateway(label, request_value=None, mode='success', kind=1):
        request_value = {'host': 'ai395'} if request_value is None else request_value
        raw = COMPACT(request_value)
        wire = b'NIGGQ002' + Q(1, len(raw), 0, 0, 0) + raw
        out, work = bytes([0xa5]) * 8192, Q(0) + bytes([0x5a]) * (65536 - 8)
        cache, children, config_operations = {}, [], []
        redeliveries = 0
        for step in range(80):
            code, out, work = execute('gateway', wire, out, work, label + '-' + str(step))
            if code != WAIT:
                flow = {'case': label, 'mode': mode, 'terminal_code': code, 'children': children,
                        'config_operations': config_operations, 'redeliveries': redeliveries,
                        'native_vm_all_continuation_buffers_exact': True}
                flows.append(flow)
                print(json.dumps(flow, sort_keys=True), flush=True)
                if code in (INVALID, CANCEL):
                    return code, b'', children, config_operations
                assert code < 0xffff0000 and out[:8] == b'HRCFGM01', (label, code, work[:512].hex())
                result = out[:32 + U(out, 24)]
                flow['result'] = PIN(result)
                return code, result, children, config_operations
            action = work[256:368]
            assert action[:8] == b'NIGGWA01'
            sequence, child, redelivery, in_at, in_len, out_at, out_cap = struct.unpack_from('<7Q', action, 8)
            incoming = work[in_at:in_at + in_len]
            assert in_len == len(incoming) and out_at + out_cap <= len(work)
            if not redelivery:
                assert sequence not in cache
                children.append(child)
                if child == 0:
                    assert incoming == b'HHPRQ001' + Q(len(raw), 1) + raw
                    response = bounded('params', incoming, label + '-params')
                elif child == 1:
                    assert incoming[:8] == b'HRCFGQ01'
                    operation = U(incoming, 8)
                    config_operations.append(operation)
                    host = request_value['host'].encode()
                    if operation == 4:
                        assert config_operations == [4] and incoming == b'HRCFGQ01' + Q(4, len(host)) + host
                        if mode == 'unknown-host':
                            error = b'unknown host `ai395`'
                            response = (32 + len(error), b'HRCFGM01' + Q(1, 0, len(error)) + error)
                        else:
                            returned_host = b'alias' if mode == 'host-name-mismatch' else host
                            payload = b'HRCFHOST' + Q(1, 1, len(returned_host)) + returned_host
                            response = (32 + len(payload), b'HRCFGM01' + Q(0, 0, len(payload)) + payload)
                    else:
                        assert operation == 13 and config_operations == [4, 13]
                        assert len(incoming) == 64 + len(host) and U(incoming, 16) == 40 + len(host)
                        assert U(incoming, 48) == len(host) and incoming[64:] == host
                        assert incoming[24:48] == bytes(24) and incoming[56:64] == bytes(8)
                        if mode == 'target-error':
                            error = b'configured target fixture unavailable'
                            response = (32 + len(error), b'HRCFGM01' + Q(1, 0, len(error)) + error)
                        else:
                            target = b'ai395-fixture'
                            platform = 2 if mode == 'invalid-platform' else kind - 1
                            payload = b'HHCFI001' + Q(platform, len(target)) + target
                            response = (32 + len(payload), b'HRCFGM01' + Q(0, 0, len(payload)) + payload)
                elif child == 2:
                    assert config_operations == [4, 13]
                    if mode == 'cancel':
                        response = (CANCEL, b'')
                    else:
                        typed_result = incoming[64:64 + U(incoming, 16)]
                        request, _, _ = ssh_wire(typed_result, kind=kind, label=label + '-owned-wire')
                        assert request == incoming
                        observed_stdout = b'not-json\n' if mode == 'invalid-json' else stdout
                        observed_stderr = b'fixture failure' if mode == 'nonzero-exit' else b''
                        exit_code = 7 if mode == 'nonzero-exit' else 0
                        response = (128, b'HRSCAP01' + Q(0, 0, 0, exit_code << 8, len(observed_stdout), len(observed_stderr))
                                    + bytes(72) + observed_stdout + observed_stderr)
                elif child in (3, 4, 5, 6):
                    name = {3: 'transport', 4: 'value', 5: 'diagnostic', 6: 'result'}[child]
                    if child == 6:
                        assert incoming[:24] == b'NINJQ001' + Q(1, 1 << 20)
                        assert U(incoming, 24) == len(incoming) - 32
                    if mode == 'bounded-error-propagation' and child == 6:
                        response = (32, b'HRCFGM01' + Q(1, 0, len(ORIGINAL_ERROR)) + ORIGINAL_ERROR)
                    else:
                        response = bounded(name, incoming, label + '-' + name)
                else:
                    raise AssertionError((label, child))
                cache[sequence] = (incoming, response)
            else:
                assert sequence in cache and cache[sequence][0] == incoming
                redeliveries += 1
            returned, payload = cache[sequence][1]
            updated = bytearray(work)
            completion = 0xffffffcd if len(payload) > out_cap else returned
            if len(payload) <= out_cap:
                updated[out_at:out_at + len(payload)] = payload
            for offset, value_word in ((64, sequence), (72, completion), (96, len(payload))):
                struct.pack_into('<Q', updated, 256 + offset, value_word)
            work = bytes(updated)
        raise AssertionError('gateway did not terminate')

    request_bytes = COMPACT({'host': 'ai395'})
    fresh_request = b'NIGGQ002' + Q(1, len(request_bytes), 0, 0, 0) + request_bytes
    code, rejected_output, rejected_work = execute('gateway', fresh_request, label='foreign-workspace-owner-refused')
    assert code == INVALID
    assert rejected_output == bytes([0xa5]) * len(rejected_output)
    assert rejected_work == bytes([0x5a]) * len(rejected_work)

    for kind in (1, 2):
        _, out, children, operations = gateway('complete-platform-' + str(kind), kind=kind)
        assert children == [0, 1, 1, 2, 3, 4, 3, 6] and operations == [4, 13], (children, operations, out[:128].hex())
        assert U(out, 8) == 0 and out[32:] == original_result['text'].encode()
    _, out, children, operations = gateway('typed-error', {})
    assert children == [0] and operations == [] and U(out, 8) == 2 and out[32:] == b'missing field `host`'
    for mode, expected in (('unknown-host', b'unknown host `ai395`'),
                           ('target-error', b'configured target fixture unavailable'),
                           ('bounded-error-propagation', ORIGINAL_ERROR)):
        _, out, children, operations = gateway(mode, mode=mode)
        assert U(out, 8) == 1 and out[32:] == expected
        assert 2 not in children if mode in ('unknown-host', 'target-error') else True
    for mode in ('host-name-mismatch', 'invalid-platform'):
        code, _, children, _ = gateway(mode, mode=mode)
        assert code == INVALID and 2 not in children
    code, _, children, _ = gateway('cancel', mode='cancel')
    assert code == CANCEL and children == [0, 1, 1, 2]
    for mode in ('invalid-json', 'nonzero-exit'):
        _, out, _, _ = gateway(mode, mode=mode)
        assert U(out, 8) == 1 and out[32:]
        if mode == 'nonzero-exit':
            assert out[32:] == b'remote helper on ai395-fixture failed with 7\nstdout:\n' + stdout.rstrip() + b'\nstderr:\nfixture failure'
    # Nonzero exit is the original wait status at capture offset 32.
    # Putting it in owner-error kind offset 16 is a malformed capture.
    bad_capture = b'HRSCAP01' + Q(0, 7, 0, 0, 0, 0) + bytes(72)
    malformed_transport = b'HRTRQ001' + Q(0, 0, len(bad_capture), 0, 0, 0, 0) + bad_capture
    code, rejected_out, rejected_work = execute('transport', malformed_transport, label='misplaced-exit-code-rejected')
    assert code == INVALID and rejected_out == bytes([0xa5]) * len(rejected_out)
    assert rejected_work == bytes([0x5a]) * len(rejected_work)
    for path, raw in captured.items():
        assert path.read_bytes() == raw
    report = {'schema': 'hepta.runtime.network-chain.native-vm-equivalence.v1', 'status': 'PASS',
              'native_calls': len(observations), 'gateway_scenarios': len(flows),
              'all_native_vm_complete_buffers_exact': True, 'nonzero_initial_buffers': True, 'fresh_gateway_owner_word_zero': True, 'foreign_owner_word_refused': True, 'diagnostic_original_workspace_budget_enforced': True,
              'continuation_buffers_restored_byte_exact_between_calls': True,
              'same_physical_native_buffers_claimed': False,
              'configured_host_before_configured_target': True, 'alias_substitution_refused': True,
              'fixed_network_packet_exact': True, 'original_rust_valid_result_exact': True,
              'original_rust_invalid_transport_equivalence_claimed': False,
              'configuration_and_capture_are_explicit_fixtures': True, 'actual_ssh_executed': False,
              'public_route_registered': False, 'native_remote_collection_qualified': False,
              'compiler_development_only': True, 'installed_qualified': False,
              'whole_runtime_replaced': False, 'production_activated': False,
              'old_stack_removal_qualified': False, 'terminal_inputs_rechecked': True,
              'observations': observations, 'gateway_flows': flows,
              'inputs': {str(path): PIN(raw) for path, raw in captured.items()}}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'native_calls', 'gateway_scenarios')}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
