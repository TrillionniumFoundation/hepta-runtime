#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare actual HIA collector primitives with original Python and Rust owners."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')

import argparse
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
Q = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
INVALID, SHORT, GROW = 0xffffffff, 0xfffffffe, 0xffffffd0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'build', 'oracle', 'original', 'probe', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    for name in ('hepta', 'build', 'oracle', 'original', 'probe'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    args.output = args.output.resolve(strict=True)
    sys.path.insert(0, str(HERE))
    from reference import load_reference, original_strip, identity
    reference = load_reference(args.original)
    sys.path.insert(0, str(args.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Owner, _View
    from tests.hia_independent_vm import IndependentMachine
    captured = {}

    def read(path):
        raw = path.read_bytes()
        assert path not in captured or captured[path] == raw
        captured[path] = raw
        return raw

    for path in (Path(__file__), HERE / 'reference.py', HERE / 'build.py', args.oracle, args.original,
                 args.probe, args.hepta / 'tests/hia_independent_vm.py'):
        read(path)
    assert identity(read(args.oracle)) == {'bytes': 1643560, 'sha256': '263e075fe50621b5985ee8a899db5ef75ef0bf47fc1e9bf0ab91b7263274796c'}
    build = json.loads(read(args.build))
    assert build['compiler_development_only'] and not build['public_route_registered']
    assert build['original'] == reference['original'] and build['network_code'] == reference['network_code']
    programs = {}
    for name, member in build['members'].items():
        raw = read(Path(member['source']))
        assert identity(raw) == member['source_identity']
        assert identity(read(Path(member['image']))) == member['image_identity']
        assert member['receipt']['source_unchanged'] and member['receipt']['forbidden_compiler_modules_loaded'] == []
        assert member['receipt']['status'] == 'returned' and member['receipt']['abi_status'] == 0
        programs[name] = assemble_program(raw)

    refusals = []
    for script in (Path(__file__), HERE / 'reference.py', HERE / 'build.py'):
        for mode in ('-O', '-OO', 'environment-1', 'environment-2'):
            env = dict(os.environ)
            env.pop('PYTHONOPTIMIZE', None)
            flags = [mode] if mode.startswith('-') else []
            if not flags:
                env['PYTHONOPTIMIZE'] = mode[-1]
            absent = args.output / ('unwritten-' + script.stem + '-' + mode)
            result = subprocess.run([sys.executable, *flags, '-B', str(script), '--output', str(absent)],
                                    env=env, capture_output=True, timeout=10)
            assert result.returncode != 0 and not result.stdout and not absent.exists()
            assert result.stderr == b'optimized Python disables required development checks\n'
            refusals.append({'script': str(script), 'mode': mode, 'returncode': result.returncode,
                             'stderr': identity(result.stderr), 'requested_output_absent': True})

    spaces = [chr(point) for point in range(0x110000) if chr(point).isspace()]
    strings = ['', 'plain', ' \tline\nquoted "value"\\\n ', '  雪🌍e\u0301  ',
               ' '.join(spaces), ''.join(spaces), 'X' + ''.join(chr(i) for i in range(32)) + 'Y']
    strings.extend(value + 'edge' + value for value in spaces)
    strings.extend(spaces)
    nonspaces = [0, 1, 7, 14, 27, 33, 127, 128, 132, 134, 159, 161, 0x7ff, 0x800,
                 0x1681, 0x180e, 0x200b, 0x2027, 0x202a, 0x2060, 0x3001, 0xd7ff,
                 0xe000, 0xfeff, 0xffff, 0x10000, 0x10ffff]
    strings.extend(chr(point) for point in nonspaces)
    randomizer = random.Random(0x484941)
    alphabet = spaces + list('abXY09"\\\0雪🌍') + [chr(point) for point in nonspaces]
    strings.extend(''.join(randomizer.choice(alphabet) for _ in range(40)) for _ in range(12))
    strings = list(dict.fromkeys(strings))
    large_success = ' \u3000' + '雪🌍' * 16384 + '\u001c '
    large_growth = '\0' * 200000
    oracle_values = {}
    strips = {}
    for value in [*strings, large_success, large_growth]:
        stripped = original_strip(reference, value)
        assert stripped == original_strip(reference, value, 'stderr')
        strips[value] = stripped
        oracle_values.setdefault(value, None)
        oracle_values.setdefault(stripped, None)
    oracle_input = b''.join(json.dumps({'value': value, 'limit': 1 << 20}, ensure_ascii=True).encode() + b'\n' for value in oracle_values)
    original = subprocess.run([str(args.oracle)], input=oracle_input, capture_output=True, timeout=60, check=True)
    assert not original.stderr
    original_lines = [line for line in original.stdout.split(b'\n') if line]
    assert len(original_lines) == len(oracle_values)
    for value, line in zip(oracle_values, original_lines):
        result = json.loads(line)
        assert json.loads(result['compact']) == value
        oracle_values[value] = result['compact'].encode()
    (args.output / 'original-rust-strings.request.jsonl').write_bytes(oracle_input)
    (args.output / 'original-rust-strings.stdout.jsonl').write_bytes(original.stdout)
    observations = []

    def execute(name, wire, expected_code, expected_prefix=None, capacity=512, vm=True,
                initial_output=None, initial_workspace=None, label='case'):
        output = bytes([0xa5]) * capacity if initial_output is None else initial_output
        workspace = bytes([0x5a]) * 64 if initial_workspace is None else initial_workspace
        expected_output = bytearray(output)
        if expected_prefix is not None:
            assert len(expected_prefix) <= len(expected_output)
            expected_output[:len(expected_prefix)] = expected_prefix
        if vm:
            owners = [_Owner(1, bytearray(wire)), _Owner(2, bytearray(output)), _Owner(3, bytearray(workspace))]
            machine = IndependentMachine(programs[name], 8_000_000, 8 << 20, None, 128)
            returned = machine.invoke(machine.functions['f0'], [_View(owners[0], False), _View(owners[1], True), _View(owners[2], True)])[0]
            assert returned == expected_code, (label, 'VM status', returned, expected_code)
            assert bytes(owners[0].data) == wire and bytes(owners[1].data) == bytes(expected_output), (label, 'VM bytes')
            assert bytes(owners[2].data) == workspace, (label, 'VM workspace')
        directory = args.output / (f'{len(observations):04d}-' + label)
        directory.mkdir()
        for filename, raw in (('input.bin', wire), ('output-initial.bin', output), ('workspace-initial.bin', workspace)):
            (directory / filename).write_bytes(raw)
        request = {'format': 'flat-x86-64-continuation-v1', 'source': str(directory / 'input.bin'),
                   'source_sha256': identity(wire)['sha256'], 'image': build['members'][name]['image'],
                   'image_sha256': build['members'][name]['image_identity']['sha256'],
                   'capacity': len(output), 'workspace_size': len(workspace),
                   'output_initial': str(directory / 'output-initial.bin'), 'output_initial_sha256': identity(output)['sha256'],
                   'workspace_initial': str(directory / 'workspace-initial.bin'), 'workspace_initial_sha256': identity(workspace)['sha256'],
                   'output': str(directory / 'output.bin'), 'workspace': str(directory / 'workspace.bin')}
        (directory / 'request.json').write_text(json.dumps(request, sort_keys=True, indent=2) + '\n')
        result = subprocess.run([sys.executable, '-I', '-B', str(args.probe), str(directory / 'request.json')], capture_output=True, timeout=20)
        (directory / 'stdout.log').write_bytes(result.stdout)
        (directory / 'stderr.log').write_bytes(result.stderr)
        assert result.returncode == 0 and not result.stderr, (label, result.stderr)
        receipt = json.loads(result.stdout)
        actual_output = (directory / 'output.bin').read_bytes()
        actual_workspace = (directory / 'workspace.bin').read_bytes()
        assert receipt['core_u32'] == expected_code, (label, 'native status', receipt, expected_code)
        assert actual_output == bytes(expected_output), (label, 'native output', actual_output[:80].hex(), bytes(expected_output)[:80].hex())
        assert actual_workspace == workspace and receipt['source_unchanged']
        assert receipt['artifact_sha256'] == build['members'][name]['image_identity']['sha256']
        assert receipt['runner_sha256'] == identity(read(args.probe))['sha256']
        assert receipt['forbidden_compiler_modules_loaded'] == [] and receipt['explicit_initial_buffers_verified']
        observations.append({'label': label, 'member': name, 'code': expected_code,
                             'input': identity(wire), 'output': identity(actual_output), 'workspace': identity(actual_workspace),
                             'native_receipt': identity(result.stdout), 'independent_vm_full_buffers_compared': vm,
                             'original_semantics_full_output_and_tail_exact': True})
        if len(observations) % 100 == 0:
            print(json.dumps({'native_calls_so_far': len(observations)}, sort_keys=True), flush=True)
        return actual_output, actual_workspace

    def request_text(raw, operation=1):
        return b'NINTQ001' + Q(1, operation, len(raw)) + raw

    def expected_text(value, operation):
        if operation == 1:
            data = strips[value].encode()
        else:
            data = oracle_values[strips[value] if operation == 2 else value]
        return b'NINTR001' + Q(1, operation, len(data)) + data

    for index, value in enumerate(strings):
        for operation in (1, 2, 3):
            expected = expected_text(value, operation)
            execute('text', request_text(value.encode(), operation), len(expected), expected,
                    capacity=len(expected) + 17, label=f'text-{index}-op-{operation}')
    expected = expected_text(large_success, 2)
    execute('text', request_text(large_success.encode(), 2), len(expected), expected,
            capacity=len(expected) + 17, vm=False, label='large-complete-unicode-native-original')
    expected = expected_text(large_growth, 2)
    execute('text', request_text(large_growth.encode(), 2), GROW, b'HGRWS002' + Q(2, len(expected), 0),
            capacity=32, vm=False, label='large-complete-measure-native-original')
    for operation in (1, 2, 3):
        value = strings[2]
        expected = expected_text(value, operation)
        wire = request_text(value.encode(), operation)
        execute('text', wire, len(expected), expected, capacity=len(expected), label=f'exact-capacity-{operation}')
        execute('text', wire, GROW, b'HGRWS002' + Q(2, len(expected), 0), capacity=len(expected) - 1, label=f'one-short-{operation}')
        execute('text', wire, SHORT, capacity=31, label=f'short-header-{operation}')
    invalid_utf8 = [b'\x80', b'\xbf', b'\xc0\x80', b'\xc1\xbf', b'\xc2', b'\xdf', b'\xc2A',
                    b'\xe0', b'\xe0\xa0', b'\xe0\x80\x80', b'\xe0\x9f\xbf', b'\xed\xa0\x80', b'\xed\xbf\xbf',
                    b'\xe1A\x80', b'\xe1\x80A', b'\xef\xbf', b'\xf0', b'\xf0\x90', b'\xf0\x90\x80',
                    b'\xf0\x80\x80\x80', b'\xf0\x8f\xbf\xbf', b'\xf4\x90\x80\x80', b'\xf5\x80\x80\x80',
                    b'\xf8\x80\x80\x80\x80', b'\xff', b'\xfe', b'\xf1\x80\x80A']
    for index, raw in enumerate(invalid_utf8):
        try:
            raw.decode('utf-8', 'strict')
        except UnicodeDecodeError:
            pass
        else:
            raise AssertionError('invalid UTF-8 control was valid')
        for operation in (1, 2, 3):
            execute('text', request_text(b' prefix ' + raw + b' suffix ', operation), INVALID,
                    label=f'invalid-utf8-{index}-op-{operation}')
    malformed = [b'', b'NINTQ001' + bytes(23), b'BADMAGIC' + Q(1, 1, 0),
                 b'NINTQ001' + Q(0, 1, 0), b'NINTQ001' + Q(2, 1, 0),
                 b'NINTQ001' + Q(1, 0, 0), b'NINTQ001' + Q(1, 4, 0),
                 b'NINTQ001' + Q(1, 1, 1), b'NINTQ001' + Q(1, 1, (1 << 64) - 1),
                 b'NINTQ001' + Q(1, 1, 0) + b'x']
    for index, wire in enumerate(malformed):
        execute('text', wire, INVALID, label=f'malformed-text-{index}')

    reuse_output, reuse_workspace = bytes([0xa5]) * 128, bytes([0x5a]) * 64
    for index, (wire, code, prefix) in enumerate([
            (request_text(strings[1].encode(), 2), len(expected_text(strings[1], 2)), expected_text(strings[1], 2)),
            (request_text(b'\xff', 2), INVALID, None),
            (request_text(large_growth.encode(), 2), GROW, b'HGRWS002' + Q(2, len(expected_text(large_growth, 2)), 0)),
            (request_text(b'', 1), 32, b'NINTR001' + Q(1, 1, 0)),
            (request_text(strings[1].encode(), 3), len(expected_text(strings[1], 3)), expected_text(strings[1], 3))]):
        reuse_output, reuse_workspace = execute('text', wire, code, prefix, vm=index != 2,
                                                initial_output=reuse_output, initial_workspace=reuse_workspace,
                                                label=f'reused-nonzero-buffers-{index}')

    catalog_cases = []
    for platform, records in reference['catalog'].items():
        for selector, record in enumerate(records):
            body = b''.join(Q(len(value.encode())) + value.encode() + b'\0' for value in [record['key'], *record['argv']])
            expected = b'NINCPR01' + Q(1, platform, selector, len(records), 10, len(record['argv']), len(body)) + body
            wire = b'NINCPQ01' + Q(1, platform, selector)
            for mode, capacity in (('tail', len(expected) + 17), ('exact', len(expected)), ('one-short', len(expected) - 1), ('header-short', 63)):
                code = SHORT if capacity < 64 else GROW if capacity < len(expected) else len(expected)
                prefix = None if code == SHORT else b'HGRWS002' + Q(2, len(expected), 0) if code == GROW else expected
                execute('catalog', wire, code, prefix, capacity=capacity, label=f'catalog-{platform}-{selector}-{mode}')
            catalog_cases.append({'platform': platform, 'selector': selector, **record, 'result': identity(expected)})
    for index, wire in enumerate([b'', b'NINCPQ01' + bytes(23), b'NINCPQ01' + Q(0, 1, 0),
                                   b'BADMAGIC' + Q(1, 1, 0), b'NINCPQ01' + Q(1, 0, 0), b'NINCPQ01' + Q(1, 3, 0),
                                   b'NINCPQ01' + Q(1, 1, 4), b'NINCPQ01' + Q(1, 2, 3),
                                   b'NINCPQ01' + Q(1, 1, (1 << 64) - 1), b'NINCPQ01' + Q(1, 1, 0) + b'x']):
        execute('catalog', wire, INVALID, label=f'malformed-catalog-{index}')
    for path, raw in captured.items():
        assert path.read_bytes() == raw
    report = {'schema': 'hepta.runtime.network-collector.native-original-equivalence.v1', 'status': 'PASS',
              'native_calls': len(observations), 'native_vm_comparisons': sum(x['independent_vm_full_buffers_compared'] for x in observations),
              'original_python_strip_expressions': ['p.stdout.strip()', 'p.stderr.strip()'],
              'python_whitespace_codepoints': [ord(value) for value in spaces], 'text_values': len(strings),
              'rust_oracle_distinct_strings': len(oracle_values), 'all_native_output_tails_and_workspace_exact': True,
              'buffer_state_restored_byte_exact': True, 'same_physical_native_buffers_claimed': False,
              'large_cases_use_native_and_original_oracles_without_vm': True,
              'fixed_original_commands': catalog_cases, 'optimized_entry_refusals': refusals,
              'original': reference['original'], 'network_code': reference['network_code'],
              'original_rust_request': identity(oracle_input), 'original_rust_stdout': identity(original.stdout),
              'inputs': {str(path): identity(raw) for path, raw in captured.items()}, 'observations': observations,
              'original_os_text_decoding_qualified': False, 'python_json_loads_fallback_implemented': False,
              'thunderbolt_collection_implemented': False, 'actual_remote_commands_executed': False,
              'actual_platform_detection_implemented': False, 'public_route_registered': False,
              'native_remote_collection_qualified': False, 'compiler_development_only': True,
              'installed_qualified': False, 'whole_runtime_replaced': False,
              'production_activated': False, 'old_stack_removal_qualified': False}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'native_calls', 'native_vm_comparisons', 'text_values', 'rust_oracle_distinct_strings')}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
