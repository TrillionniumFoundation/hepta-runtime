#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare real HIA classification, fallback, wire and Value children to Python."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import random
import struct
import subprocess
import sys

Q = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
INVALID, SHORT, GROW, WORKSPACE_SHORT = 0xffffffff, 0xfffffffe, 0xffffffd0, 0xfffffffd
HERE = Path(__file__).resolve().parent


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'build', 'classifier_build', 'text_build', 'input_corpus', 'original', 'oracle', 'probe', 'output'):
        parser.add_argument('--' + name.replace('_', '-'), type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    for name in ('hepta', 'build', 'classifier_build', 'text_build', 'input_corpus', 'original', 'oracle', 'probe'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    args.output = args.output.resolve(strict=True)
    captured = {}

    def read(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        assert path not in captured or raw == captured[path]
        captured[path] = raw
        return raw

    for path in (Path(__file__), HERE / 'build.py', HERE / 'wire.pseudo', args.original, args.oracle,
                 args.probe, args.hepta / 'tests/hia_independent_vm.py', args.hepta / 'hepta/hia_agent_assembly.py',
                 args.hepta / 'hepta/hia_program_runtime.py'):
        read(path)
    assert identity(read(args.oracle)) == {'bytes': 4024, 'sha256': '3d314ee9f9e595afd460720ad428042d382babe873d3525d36017ac2c7144c1a'}
    assert identity(read(args.original)) == {'bytes': 21176, 'sha256': 'be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2'}
    assert identity(read(args.probe)) == {'bytes': 6809, 'sha256': 'e73687ae27043645847082b2141e77c9b314f5de4be98c7cf0dc80be7d125c78'}
    build = json.loads(read(args.build))
    classifier_build = json.loads(read(args.classifier_build))
    text_build = json.loads(read(args.text_build))
    members = dict(build['members'], classifier={key: classifier_build[key] for key in ('source', 'source_identity', 'image', 'image_identity', 'receipt')},
                   text=text_build['members']['text'])
    for path, pin in build['inputs'].items():
        assert identity(read(Path(path))) == pin
    assert identity(read(Path(build['compiler']))) == build['compiler_identity']
    assert members['classifier']['source_identity']['sha256'] == 'b6af3381a8fab306c150f4207fa4efbc59bb58000032389a2d1e640eae573bcc'
    assert members['text']['source_identity']['sha256'] == '57cf0b3545ad7cd48ad0620a05da0b71d7a8528f6fe01e33269b275047b2a86e'
    assert members['value']['source_identity']['sha256'] == '23b1f1117f15e303526402c75fa0fa43f354ac98823d1b88fe282c152be1bbc2'
    sys.path.insert(0, str(args.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Owner, _View
    from tests.hia_independent_vm import IndependentMachine
    programs = {}
    for name, member in members.items():
        raw = read(Path(member['source']))
        assert identity(raw) == member['source_identity']
        assert identity(read(Path(member['image']))) == member['image_identity']
        assert member['receipt']['status'] == 'returned' and member['receipt']['abi_status'] == 0
        assert member['receipt']['source_unchanged'] and member['receipt']['forbidden_compiler_modules_loaded'] == []
        programs[name] = assemble_program(raw)
    corpus_raw = read(args.input_corpus)
    assert identity(corpus_raw) == {'bytes': 97059, 'sha256': '76afb756713c815bc6b29b7b65306fe52894b879d1c4fc037ecb5077c0934c61'}
    baseline = [json.loads(line) for line in corpus_raw.splitlines()]
    cases, seen, omitted = [], set(), []

    def add(text, label):
        if text not in seen:
            seen.add(text)
            cases.append({'label': label, 'text': text, 'integer_digits': 4300})

    for item in baseline:
        if item['integer_digits'] != 4300 or item['label'] in ('array-depth-64', 'object-depth-64'):
            omitted.append({'label': item['label'], 'integer_digits': item['integer_digits'],
                            'reason': 'fixed original 4300-digit profile and bounded serializer observation through depth 63'})
            continue
        add(item['text'], item['label'])
    targeted = [
        '{"z":1,"a":2,"m":3}', '{"a":1,"z":0,"a":2}',
        '{"a":NaN,"\\u0061":1}', '{"a":1,"\\u0061":NaN}',
        '{"a":Infinity,"a":-Infinity,"a":-0}',
        '{"a":"\\ud800","a":{"z":1,"a":2}}',
        '{"a":{"z":NaN},"a":true}', '{"a":true,"a":{"z":NaN}}',
        '{"x":{"a":1,"a":2},"y":[{"b":NaN,"b":0}]}',
        '{"\\ud800":1,"\\ud800":2,"x":"\\udc00"}',
        '{"\\ud83c\\udf0d":1,"🌍":2}',
        '{"\\ud83c":1,"\\udfff":2,"\\ue000":3,"🌍":4,"a":5}',
        '{"\\u0061":1,"a":2,"\\u0000":3,"":4,"a\\u0000":5}',
        '[-0,-0.0,-0e-0,1e-0,1E-0,-0.5e-0]',
        '[1e400,-1e400,1e-400,-1e-400,NaN,Infinity,-Infinity]',
        '[5e-324,2.2250738585072014e-308,1.7976931348623157e308]',
        '[9007199254740991,9007199254740992,9007199254740993,9007199254740993.0]',
        '[18446744073709551615,18446744073709551616,-9223372036854775809]',
        '[0.1,0.1000000000000000055511151231257827021181583404541015625]',
        '[1e-6,1e-7,1e15,1e16,1e20,1e21,1.234567890123456789]',
        '["\\u0000\\u001f\\u007f\\u0080\\u2028\\u2029\\uffff","雪🌍"]',
        'not-json 雪🌍 \\ud800', '{"bad":NaN,} 雪', '\u001c not json \u3000',
        '[' + ','.join(['-0', '1e-0', 'NaN', '"\\ud800"'] * 16) + ']',
    ]
    for index, text in enumerate(targeted):
        add(text, f'value-target-{index}')
    randomizer = random.Random(0x484941565)
    for index in range(64):
        value = struct.unpack('<d', struct.pack('<Q', randomizer.getrandbits(64)))[0]
        if math.isfinite(value):
            add(repr(value), f'binary64-roundtrip-{index}')
    original_request = b''.join(json.dumps(item, ensure_ascii=True, sort_keys=True).encode() + b'\n' for item in cases)
    original = subprocess.run([sys.executable, '-I', '-B', str(args.oracle), str(args.original)],
                              input=original_request, capture_output=True, timeout=60)
    (args.output / 'original.request.jsonl').write_bytes(original_request)
    (args.output / 'original.stdout.jsonl').write_bytes(original.stdout)
    (args.output / 'original.stderr.log').write_bytes(original.stderr)
    assert original.returncode == 0 and not original.stderr, original.stderr
    reference = [json.loads(line) for line in original.stdout.splitlines()]
    assert len(reference) == len(cases)
    for item, result in zip(cases, reference):
        assert result['label'] == item['label'] and result['stripped'] == item['text'].strip()
        assert result['python_value_json'] is not None, item['label']
        assert result['profile']['default_integer_digits'] == 4300
        assert result['profile']['original_function_sha256'] == 'bc8de462825a348c04cbf16538a3f35c369fa668f23da23eb5e26a83a4fe0b25'
    observations, chains = [], []

    def execute(member_name, raw, label, capacity, workspace_size, expected_code=None,
                expected_prefix=None, workspace_unchanged=False, initial_output=None, initial_workspace=None,
                domain='native_child_chain'):
        output = bytes([0xa5]) * capacity if initial_output is None else initial_output
        workspace = bytes([0x5a]) * workspace_size if initial_workspace is None else initial_workspace
        owners = [_Owner(1, bytearray(raw)), _Owner(2, bytearray(output)), _Owner(3, bytearray(workspace))]
        program = programs[member_name]
        machine = IndependentMachine(program, 64_000_000, 8 << 20, None, 128)
        returned = machine.invoke(machine.functions['f0'], [_View(owners[0], False), _View(owners[1], True), _View(owners[2], True)])[0]
        vm_output, vm_workspace = bytes(owners[1].data), bytes(owners[2].data)
        assert bytes(owners[0].data) == raw
        folder = args.output / (f'{len(observations):04d}-' + label + '-' + member_name)
        folder.mkdir()
        for name, data in [('input.bin', raw), ('output-initial.bin', output), ('workspace-initial.bin', workspace),
                           ('vm-output.bin', vm_output), ('vm-workspace.bin', vm_workspace)]:
            (folder / name).write_bytes(data)
        member = members[member_name]
        request = {'format': 'flat-x86-64-continuation-v1', 'source': str(folder / 'input.bin'),
                   'source_sha256': identity(raw)['sha256'], 'image': member['image'],
                   'image_sha256': member['image_identity']['sha256'], 'capacity': len(output), 'workspace_size': len(workspace),
                   'output_initial': str(folder / 'output-initial.bin'), 'output_initial_sha256': identity(output)['sha256'],
                   'workspace_initial': str(folder / 'workspace-initial.bin'), 'workspace_initial_sha256': identity(workspace)['sha256'],
                   'output': str(folder / 'output.bin'), 'workspace': str(folder / 'workspace.bin')}
        (folder / 'request.json').write_text(json.dumps(request, sort_keys=True, indent=2) + '\n')
        result = subprocess.run([sys.executable, '-I', '-B', str(args.probe), str(folder / 'request.json')], capture_output=True, timeout=20)
        (folder / 'stdout.log').write_bytes(result.stdout)
        (folder / 'stderr.log').write_bytes(result.stderr)
        assert result.returncode == 0 and not result.stderr, (label, member_name, result.returncode, result.stderr)
        receipt = json.loads(result.stdout)
        actual_output, actual_workspace = (folder / 'output.bin').read_bytes(), (folder / 'workspace.bin').read_bytes()
        assert receipt['core_u32'] == returned, (label, member_name, 'native/VM status', receipt['core_u32'], returned)
        assert actual_output == vm_output and actual_workspace == vm_workspace, (label, member_name, 'native/VM whole buffers')
        assert receipt['artifact_sha256'] == member['image_identity']['sha256']
        assert receipt['runner_sha256'] == identity(read(args.probe))['sha256']
        assert receipt['source_unchanged'] and receipt['explicit_initial_buffers_verified']
        assert receipt['forbidden_compiler_modules_loaded'] == []
        if expected_code is not None:
            assert returned == expected_code, (label, member_name, 'expected status', returned, expected_code)
        if expected_prefix is not None:
            assert actual_output == expected_prefix + output[len(expected_prefix):], (label, member_name, 'expected bytes', actual_output[:96].hex(), expected_prefix[:96].hex())
        elif returned < INVALID - 64:
            assert actual_output[returned:] == output[returned:]
        if workspace_unchanged:
            assert actual_workspace == workspace
        observations.append({'label': label, 'member': member_name, 'comparison_domain': domain,
                             'code': returned, 'input': identity(raw), 'output': identity(actual_output),
                             'workspace': identity(actual_workspace), 'initial_output': identity(output),
                             'initial_workspace': identity(workspace), 'native_receipt': identity(result.stdout),
                             'independent_vm_full_buffers_compared': True, 'source_unchanged': True})
        if len(observations) % 100 == 0:
            print(json.dumps({'native_calls_so_far': len(observations)}, sort_keys=True), flush=True)
        return returned, actual_output, actual_workspace

    def classifier_request(raw):
        return b'NINPYQ01' + Q(1, 4300, 64, len(raw)) + raw

    def wire_request(raw, parse_budget=128, dump_budget=128):
        return b'NINPVQ01' + Q(1, parse_budget, dump_budget, len(raw)) + raw

    def expected_wire(text, parse_budget=128, dump_budget=128):
        raw = text.encode('utf-32-le')
        return b'HPYJSQ01' + Q(3, len(raw) // 4, 0, parse_budget, dump_budget, 0, len(raw)) + raw

    def expected_value(result):
        tag = {'NoneType': 0, 'bool': 2 if result['truth'] else 1, 'int': 3, 'float': 4, 'str': 5, 'list': 6, 'dict': 7}[result['type_name']]
        raw = result['python_value_json'].encode('ascii')
        return b'HPYJSR01' + Q(1, tag, int(result['truth']), 0, len(raw), 2, len(raw)) + raw

    for index, (item, result) in enumerate(zip(cases, reference)):
        label = f'case-{index:03d}'
        first = len(observations)
        code, classified, _ = execute('classifier', classifier_request(item['text'].encode()), label,
                                      capacity=64 + len(item['text'].encode()) + 19, workspace_size=64 + 64 * 8 + 19)
        assert code >= 64 and classified[:8] == b'NINPYR01'
        version, status, size, maximum, zeros, nonfinite, reason = struct.unpack_from('<7Q', classified, 8)
        assert version == 1 and code == 64 + size and status == (0 if result['accepted'] else 1)
        data = classified[64:code]
        if status == 1:
            assert data == result['stripped'].encode()
            quoted = json.dumps(result['stripped'], ensure_ascii=False, separators=(',', ':')).encode()
            expected_text = b'NINTR001' + Q(1, 3, len(quoted)) + quoted
            text_code, text_output, _ = execute('text', b'NINTQ001' + Q(1, 3, len(data)) + data, label,
                                                capacity=len(expected_text) + 19, workspace_size=64,
                                                expected_code=len(expected_text), expected_prefix=expected_text, workspace_unchanged=True)
            data = text_output[32:text_code]
        text = data.decode('utf-8', 'strict')
        encoded = expected_wire(text)
        wire_code, wired, _ = execute('wire', wire_request(data), label, capacity=len(encoded) + 19, workspace_size=37,
                                      expected_code=len(encoded), expected_prefix=encoded, workspace_unchanged=True)
        value_input = wired[:wire_code]
        expected = expected_value(result)
        count = struct.unpack_from('<Q', value_input, 16)[0]
        value_code, final, _ = execute('value', value_input, label, capacity=len(expected) + 19,
                                       workspace_size=16480 + 72 * count + 23, expected_code=len(expected), expected_prefix=expected)
        chains.append({'label': item['label'], 'text': identity(item['text'].encode()), 'original_accepted': result['accepted'],
                       'native_child_sequence': [row['member'] for row in observations[first:]],
                       'native_child_calls': len(observations) - first, 'original_type': result['type_name'],
                       'original_truth': result['truth'], 'python_sorted_json': identity(result['python_value_json'].encode('ascii')),
                       'final_native_frame': identity(final[:value_code]), 'original_value_serialization_exact': True})

    wire_text = '\0\x7f\u0080\u07ff\u0800\ud7ff\ue000\uffff\U00010000\U0010ffff雪🌍'
    wire_expected = expected_wire(wire_text)
    for name, capacity in [('zero', 0), ('short', 63), ('header', 64), ('one-short', len(wire_expected) - 1),
                           ('exact', len(wire_expected)), ('tail', len(wire_expected) + 19)]:
        code = SHORT if capacity < 64 else GROW if capacity < len(wire_expected) else len(wire_expected)
        prefix = b'' if code == SHORT else b'HGRWS002' + Q(2, len(wire_expected), 0) if code == GROW else wire_expected
        execute('wire', wire_request(wire_text.encode()), 'wire-capacity-' + name, capacity, 19,
                expected_code=code, expected_prefix=prefix, workspace_unchanged=True, domain='private_wire_capacity')
    invalid_utf8 = [b'\x80', b'\xc0\x80', b'\xc2', b'\xe0\x80\x80', b'\xed\xa0\x80',
                    b'\xed\xbf\xbf', b'\xf0\x8f\xbf\xbf', b'\xf4\x90\x80\x80', b'\xff']
    for index, raw in enumerate(invalid_utf8):
        execute('wire', wire_request(b' [0] ' + raw), f'wire-utf8-{index}', 128, 19,
                expected_code=INVALID, expected_prefix=b'', workspace_unchanged=True, domain='private_wire_framing')
    bad_wire = [b'', b'NINPVQ01' + bytes(31), b'BADMAGIC' + Q(1, 128, 128, 0),
                b'NINPVQ01' + Q(0, 128, 128, 0), b'NINPVQ01' + Q(2, 128, 128, 0),
                b'NINPVQ01' + Q(1, 0, 128, 0), b'NINPVQ01' + Q(1, 20001, 128, 0),
                b'NINPVQ01' + Q(1, 128, 0, 0), b'NINPVQ01' + Q(1, 128, 20001, 0),
                b'NINPVQ01' + Q(1, 128, 128, 1), b'NINPVQ01' + Q(1, 128, 128, (1 << 64) - 1),
                wire_request(b'0') + b'x']
    for index, raw in enumerate(bad_wire):
        execute('wire', raw, f'wire-frame-{index}', 128, 19, expected_code=INVALID, expected_prefix=b'',
                workspace_unchanged=True, domain='private_wire_framing')
    sample = targeted[0]
    sample_reference = reference[next(index for index, item in enumerate(cases) if item['text'] == sample)]
    value_request = expected_wire(sample)
    value_expected = expected_value(sample_reference)
    work_required = 16480 + 72 * len(sample)
    for name, capacity in [('zero', 0), ('short', 63), ('one-short', len(value_expected) - 1),
                           ('exact', len(value_expected)), ('tail', len(value_expected) + 19)]:
        code = SHORT if capacity < len(value_expected) else len(value_expected)
        execute('value', value_request, 'value-capacity-' + name, capacity, work_required + 23,
                expected_code=code, expected_prefix=b'' if code == SHORT else value_expected, domain='private_retained_value_capacity')
    for amount in (0, 16384, work_required - 1, work_required, work_required + 23):
        code = WORKSPACE_SHORT if amount < work_required else len(value_expected)
        execute('value', value_request, f'value-workspace-{amount}', len(value_expected) + 19, amount,
                expected_code=code, expected_prefix=b'' if code == WORKSPACE_SHORT else value_expected,
                workspace_unchanged=code == WORKSPACE_SHORT, domain='private_retained_value_capacity')
    malformed_value = [b'', b'HPYJSQ01' + bytes(55), b'BADMAGIC' + value_request[8:]]
    for at, value in [(8, 0), (8, 7), (16, 8388609), (24, 1), (32, 0), (32, 20001),
                      (40, 0), (40, 20001), (48, 1), (56, 1)]:
        altered = bytearray(value_request)
        struct.pack_into('<Q', altered, at, value)
        malformed_value.append(bytes(altered))
    malformed_value.append(b'HPYJSQ01' + Q(3, 1, 0, 128, 128, 0, 4) + struct.pack('<I', 0x110000))
    for index, raw in enumerate(malformed_value):
        execute('value', raw, f'value-frame-{index}', 128, work_required + 23, expected_code=INVALID,
                expected_prefix=b'', workspace_unchanged=True, domain='private_retained_value_framing')
    reuse_output = bytes([0xa5]) * 1024
    reuse_workspace = bytes([0x5a]) * (16480 + 72 * 1024 + 23)
    for index, sample in enumerate([targeted[0], targeted[2], targeted[8], '[-0,-0.0,-0e-0,1e-0,1E-0,-0.5e-0]', 'null']):
        reference_value = reference[next(i for i, item in enumerate(cases) if item['text'] == sample)]
        expected = expected_value(reference_value)
        _, reuse_output, reuse_workspace = execute('value', expected_wire(sample), f'value-reused-{index}', 1024, len(reuse_workspace),
                                                   expected_code=len(expected), expected_prefix=expected,
                                                   initial_output=reuse_output, initial_workspace=reuse_workspace,
                                                   domain='private_retained_value_reused_buffers')
        if index == 1:
            _, reuse_output, reuse_workspace = execute('value', b'BADMAGIC' + value_request[8:], 'value-reused-invalid',
                                                       1024, len(reuse_workspace), expected_code=INVALID, expected_prefix=b'',
                                                       workspace_unchanged=True, initial_output=reuse_output,
                                                       initial_workspace=reuse_workspace, domain='private_retained_value_reused_buffers')
    depth_text = '[' * 65 + '0' + ']' * 65
    code, output, _ = execute('classifier', classifier_request(depth_text.encode()), 'depth-unclassified-no-value-child',
                              256, 64 + 64 * 8 + 19, domain='private_depth_capacity_not_python_fallback')
    assert code == 64 + len(depth_text) and output[64:code] == depth_text.encode()
    assert struct.unpack_from('<Q', output, 16)[0] == 2
    refusals = []
    for script in (Path(__file__), HERE / 'build.py', args.oracle):
        for mode in ('-O', '-OO', 'environment-1', 'environment-2'):
            env = dict(os.environ)
            env.pop('PYTHONOPTIMIZE', None)
            flags = [mode] if mode.startswith('-') else []
            if not flags:
                env['PYTHONOPTIMIZE'] = mode[-1]
            absent = args.output / ('unwritten-' + script.stem + '-' + mode)
            result = subprocess.run([sys.executable, *flags, '-B', str(script), '--output', str(absent)], env=env, capture_output=True, timeout=10)
            assert result.returncode != 0 and not result.stdout and not absent.exists()
            assert result.stderr == b'optimized Python disables required development checks\n'
            refusals.append({'script': str(script), 'mode': mode, 'returncode': result.returncode,
                             'stderr': identity(result.stderr), 'requested_output_absent': True})
    for path, raw in captured.items():
        assert path.read_bytes() == raw
    report = {'schema': 'hepta.runtime.network-python-value.native-original-equivalence.v1', 'status': 'PASS',
              'native_calls': len(observations), 'native_vm_full_buffer_comparisons': len(observations),
              'independent_vm_step_limit': 64000000, 'native_observer_cpu_limit_seconds': 10,
              'original_value_chains': len(chains), 'original_accepted': sum(item['accepted'] for item in reference),
              'original_fallback': sum(not item['accepted'] for item in reference),
              'native_calls_by_member': {name: sum(row['member'] == name for row in observations) for name in members},
              'fixed_original_integer_digit_limit': 4300, 'native_parse_and_dump_budget': 128,
              'original_resource_exception_policy_qualified': False, 'original_profile': reference[0]['profile'],
              'retained_value_source_modified': False, 'historical_value_qualification_transferred': False,
              'exact_sorted_ascii_json_and_type_and_truth_compared': True, 'source_unchanged_all_calls': True,
              'native_vm_complete_output_and_workspace_compared': True,
              'buffer_state_restored_byte_exact': True, 'same_physical_native_buffers_claimed': False,
              'private_framing_cases_claim_original_collector_equivalence': False,
              'omitted_prior_policy_cases': omitted, 'original_requests': identity(original_request),
              'original_stdout': identity(original.stdout), 'observations': observations, 'chains': chains,
              'optimized_entry_refusals': refusals,
              'members': {name: {key: member[key] for key in ('source_identity', 'image_identity')} for name, member in members.items()},
              'captured_files': {str(path): identity(raw) for path, raw in captured.items()},
              'complete_transitive_dependency_seal': False, 'in_memory_module_byte_identity_claimed': False,
              'python_test_transport_driver_retained': True, 'single_native_chain_actor_implemented': False,
              'actual_os_text_decoding_qualified': False, 'actual_ssh_bootstrap_context_qualified': False,
              'actual_remote_commands_executed': False, 'thunderbolt_collection_implemented': False,
              'public_route_registered': False, 'native_remote_collection_qualified': False,
              'compiler_development_only': True, 'installed_qualified': False,
              'whole_runtime_replaced': False, 'production_activated': False, 'old_stack_removal_qualified': False}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'native_calls', 'original_value_chains',
                                                   'original_accepted', 'original_fallback', 'native_calls_by_member')}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
