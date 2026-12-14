#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute bounded HIA JSON classification against unchanged original Python."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
Q = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
INVALID, SHORT, GROW = 0xffffffff, 0xfffffffe, 0xffffffd0
TOKEN = re.compile(r'"(?:\\(?:["\\/bfnrt]|u[0-9A-Fa-f]{4})|[^"\\\x00-\x1f])*"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|NaN|-?Infinity|[\[\]{}]')


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def normalize_accepted(text):
    zeros, nonfinite, depth, maximum = 0, 0, 0, 0
    for match in TOKEN.finditer(text):
        token = match.group()
        zeros += token == '-0'
        nonfinite |= token in ('NaN', 'Infinity', '-Infinity')
        if token in ('[', '{'):
            depth += 1
            maximum = max(maximum, depth)
        elif token in (']', '}'):
            depth -= 1
    assert depth == 0
    normalized = TOKEN.sub(lambda match: '0' if match.group() == '-0' else match.group(), text)
    return normalized, zeros, nonfinite, maximum


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'build', 'original', 'oracle', 'profile', 'probe', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    for name in ('hepta', 'build', 'original', 'oracle', 'profile', 'probe'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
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

    for path in (Path(__file__), HERE / 'classifier.pseudo', HERE / 'build.py', args.oracle,
                 args.original, args.probe, args.profile, args.hepta / 'tests/hia_independent_vm.py',
                 args.hepta / 'hepta/hia_agent_assembly.py', args.hepta / 'hepta/hia_program_runtime.py'):
        read(path)
    assert identity(read(args.original)) == {'bytes': 21176, 'sha256': 'be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2'}
    assert identity(read(args.oracle)) == {'bytes': 3874, 'sha256': 'dc4ec7374403104f0140ee577699bd3eb610c0f43cefd34326f6f672c75c455f'}
    assert identity(read(args.probe)) == {'bytes': 6809, 'sha256': 'e73687ae27043645847082b2141e77c9b314f5de4be98c7cf0dc80be7d125c78'}
    build = json.loads(read(args.build))
    profile = json.loads(read(args.profile))
    assert build['compiler_development_only'] and not build['public_route_registered']
    assert build['receipt']['status'] == 'returned' and build['receipt']['abi_status'] == 0
    assert build['receipt']['source_unchanged'] and build['receipt']['forbidden_compiler_modules_loaded'] == []
    for kind in ('source', 'image', 'compiler'):
        assert identity(read(Path(build[kind]))) == build[kind + '_identity']
    for path, expected in build['inputs'].items():
        assert identity(read(Path(path))) == expected
    composition = json.loads(read(Path(build['source']).with_name('network_python_json_classifier_v1_composition.json')))
    assert composition['source'] == build['source_identity']
    assert composition['result_status']['2'] == 'unclassified at native depth capacity'
    assert not composition['python_value_construction_implemented']
    program = assemble_program(read(Path(build['source'])))
    cases, seen = [], set()

    def case(text, digits=4300, label=None):
        key = text, digits
        if key not in seen:
            seen.add(key)
            cases.append({'text': text, 'integer_digits': digits, 'label': label or f'grammar-{len(cases):03d}'})

    fixed = [
        '', ' ', '\t\r\n', 'true', 'false', 'null', '0', '-0', '1', '-1', '42',
        '1.0', '-0.0', '-0e0', '-0E+000', '1e-9999', '1e9999', '-1e9999',
        '1e-0', '1E-0', '-0.5e-0', '[-0,1e-0]', '[1e-0]', '-0e-0',
        'NaN', 'Infinity', '-Infinity', '[NaN,Infinity,-Infinity]',
        '""', '"-0 NaN Infinity [ }"', '"雪🌍é"', '"\\u0000"',
        '"\\uD800"', '"\\uDC00"', '"\\uD800x"', '"\\uDC00\\uD800"',
        '"\\ud83c\\udf0d"', '"\\u0022\\/\\\\\\b\\f\\n\\r\\t"',
        '{}', '[]', '[[]]', '{"":null}', '[true,false,null,0,-0,-0.0,-0e0]',
        '{"a":-0,"b":[-0,{"c":-0}]}', '{"a":NaN,"a":1}',
        '{"a":"\\ud800","a":1}', '{"a":1,"a":Infinity}',
        '{"a":-0,"\\u0061":2}', '{"\\ud800":1,"\\ud800":2}',
        '[ -0 , -0\t, -0\r, -0\n, "-0", {"x": -0} ]',
        'nullx', 'True', 'FALSE', 'undefined', '+0', '+1', '00', '01', '-00',
        '.1', '1.', '1e', '1e+', '1e-', '--1', '- 0', '0x0', '0_1', '1 2',
        '-NaN', '+Infinity', 'inf', 'nan', 'NaNNaN', 'Infinityx', 'true false',
        '[', ']', '{', '}', '[,]', '[1,]', '[,1]', '[1 2]', '[1,,2]', '[1}',
        '{,}', '{"a"}', '{"a":}', '{"a":1,}', '{"a" 1}', '{a:1}',
        '{"a":1 "b":2}', '{"a":1,,"b":2}', '{"a":1]',
        '"', '"\\', '"\\x00"', '"\\v"', '"\\a"', '"\\u"', '"\\u000"',
        '"\\u000g"', '"\\U0000"', '"\\u+001"', '"\\u１２３４"',
        "'text'", '\ufefftrue', 'true\ufeff', '[\u00a0true]', '[true\x1c]',
        '{"a":NaN,}', '[-0,]', '[-0]x', '[-0,NaN,]', ' [-0,NaN,] ',
        '[０]', '١', '１２', '\x00true', 'true\x00', '"a\x00b"',
        '\u200btrue', 'true\u200b', '1e400',
    ]
    for text in fixed:
        case(text)
    spaces = [chr(point) for point in range(0x110000) if chr(point).isspace()]
    for index, space in enumerate(spaces):
        case(space + '[-0,"\\ud800",NaN]' + space, label=f'outer-python-space-{index}')
        case('[0,' + space + '1]', label=f'inner-json-space-{index}')
    for point in range(32):
        case('"left' + chr(point) + 'right"', label=f'unescaped-control-{point}')
    for point in (127, 128, 0x7ff, 0x800, 0xd7ff, 0xe000, 0xffff, 0x10000, 0x10ffff):
        case('"' + chr(point) + '"', label=f'unicode-{point}')
    for depth in (1, 2, 4, 16, 32, 63, 64):
        case('[' * depth + '-0' + ']' * depth, label=f'array-depth-{depth}')
        case('{"k":' * depth + '-0' + '}' * depth, label=f'object-depth-{depth}')
    for digits in (640, 4300):
        for width in (digits - 1, digits, digits + 1):
            for sign in ('', '-'):
                case(sign + '9' * width, digits, f'integer-limit-{digits}-{width}-{len(sign)}')
        case('9' * (digits + 1) + '.0', digits, f'float-bypasses-limit-{digits}')
        case('1e' + '9' * (digits + 1), digits, f'exponent-bypasses-limit-{digits}')
    case('9' * 4301, 0, 'unlimited-integer-4301')
    case('-' + '9' * 4301, 0, 'unlimited-negative-integer-4301')
    case('0' * 641, 640, 'invalid-leading-zero-before-digit-limit')
    case('9' * 641 + 'x', 640, 'digit-limit-before-trailing-junk')
    case('0.' + '9' * 4301, 640, 'fraction-bypasses-integer-limit')
    case('"' + '雪🌍' * 400 + '"', label='complete-unicode-2802-bytes')
    randomizer = random.Random(0x4849414a)
    atoms = [None, True, False, -123456789, 0, 1.25, 'snow 雪🌍', '\x00\n"\\', '-0 NaN [ ]']

    def random_value(depth=0):
        if depth >= 3 or randomizer.randrange(3) == 0:
            return randomizer.choice(atoms)
        if randomizer.randrange(2):
            return [random_value(depth + 1) for _ in range(randomizer.randrange(4))]
        return {str(index) + randomizer.choice(['', '雪', '"']): random_value(depth + 1)
                for index in range(randomizer.randrange(4))}

    for index in range(48):
        text = json.dumps(random_value(), ensure_ascii=bool(index % 2), separators=(',', ':'))
        case(text, label=f'deterministic-valid-{index}')
        case(text + randomizer.choice(['x', ',', '\x00', ']']), label=f'deterministic-trailing-{index}')
        if text:
            at = randomizer.randrange(len(text))
            case(text[:at] + randomizer.choice([':', ',', '"', '\\', '\n']) + text[at + 1:], label=f'deterministic-mutation-{index}')
    original_request = b''.join(json.dumps(item, ensure_ascii=True, sort_keys=True).encode() + b'\n' for item in cases)
    original = subprocess.run([sys.executable, '-I', '-B', str(args.oracle), str(args.original)],
                              input=original_request, capture_output=True, timeout=60)
    (args.output / 'original.request.jsonl').write_bytes(original_request)
    (args.output / 'original.stdout.jsonl').write_bytes(original.stdout)
    (args.output / 'original.stderr.log').write_bytes(original.stderr)
    assert original.returncode == 0 and not original.stderr, original.stderr
    results = [json.loads(line) for line in original.stdout.splitlines()]
    assert len(results) == len(cases)
    oracle_results, normalized_cases = {}, []
    for item, result in zip(cases, results):
        assert result['label'] == item['label'] and result['stripped'] == item['text'].strip()
        assert result['profile'] == profile['profile']
        oracle_results[(item['text'], item['integer_digits'])] = result
        if result['accepted']:
            normalized, zeros, nonfinite, maximum = normalize_accepted(result['stripped'])
            assert maximum <= 64
            if result['negative_integer_zeros'] is not None:
                assert result['negative_integer_zeros'] == zeros
            if result['python_value_json'] is not None:
                normalized_cases.append({'label': item['label'], 'text': normalized, 'integer_digits': item['integer_digits']})
    normalized_request = b''.join(json.dumps(item, ensure_ascii=True, sort_keys=True).encode() + b'\n' for item in normalized_cases)
    normalized_run = subprocess.run([sys.executable, '-I', '-B', str(args.oracle), str(args.original)],
                                    input=normalized_request, capture_output=True, timeout=60)
    (args.output / 'normalized.request.jsonl').write_bytes(normalized_request)
    (args.output / 'normalized.stdout.jsonl').write_bytes(normalized_run.stdout)
    (args.output / 'normalized.stderr.log').write_bytes(normalized_run.stderr)
    assert normalized_run.returncode == 0 and not normalized_run.stderr, normalized_run.stderr
    normalized_results = [json.loads(line) for line in normalized_run.stdout.splitlines()]
    assert len(normalized_results) == len(normalized_cases)
    by_label = {item['label']: item for item in results}
    for result in normalized_results:
        assert result['accepted'] and result['python_value_json'] == by_label[result['label']]['python_value_json']
        assert result['negative_integer_zeros'] == 0 and result['profile'] == profile['profile']
    refusals = []
    for script in (Path(__file__), HERE / 'build.py', args.oracle, HERE / 'profile_v2.py'):
        read(script)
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
    observations = []

    def request(raw, integer_digits=4300, depth=64):
        return b'NINPYQ01' + Q(1, integer_digits, depth, len(raw)) + raw

    def execute(wire, label, domain, expected=None, status=None, reason=None, capacity=None,
                workspace_size=64 + 64 * 8 + 19, initial_output=None, initial_workspace=None,
                oracle=None, expected_payload=None):
        if capacity is None:
            capacity = max(96, len(wire) + 64 + 17)
        output = bytes([0xa5]) * capacity if initial_output is None else initial_output
        workspace = bytes([0x5a]) * workspace_size if initial_workspace is None else initial_workspace
        owners = [_Owner(1, bytearray(wire)), _Owner(2, bytearray(output)), _Owner(3, bytearray(workspace))]
        machine = IndependentMachine(program, 8_000_000, 8 << 20, None, 128)
        returned = machine.invoke(machine.functions['f0'], [_View(owners[0], False), _View(owners[1], True), _View(owners[2], True)])[0]
        vm_output, vm_workspace = bytes(owners[1].data), bytes(owners[2].data)
        assert bytes(owners[0].data) == wire
        if expected is not None:
            assert returned == expected, (label, 'VM status', returned, expected)
        if returned in (INVALID, SHORT):
            assert vm_output == output and vm_workspace == workspace, (label, 'refusal mutated buffers')
        elif returned == GROW:
            assert vm_output[:8] == b'HGRWS002' and vm_output[24:32] == bytes(8)
            assert vm_output[32:] == output[32:]
            growth_kind, growth_size = struct.unpack_from('<QQ', vm_output, 8)
            if status is not None:
                assert growth_kind == status
            if reason is not None:
                assert growth_size == reason
            if growth_kind == 1:
                assert vm_workspace == workspace
        else:
            assert 64 <= returned <= len(output)
            assert vm_output[:8] == b'NINPYR01' and vm_output[returned:] == output[returned:]
            version, parsed_status, size, maximum, zeros, nonfinite, parsed_reason = struct.unpack_from('<7Q', vm_output, 8)
            assert version == 1 and returned == 64 + size, (label, 'header/render length', returned, size)
            if status is not None:
                assert parsed_status == status, (label, parsed_status, status)
            if reason is not None:
                assert parsed_reason == reason, (label, parsed_reason, reason)
            if expected_payload is not None:
                assert vm_output[64:returned] == expected_payload
            if oracle is not None:
                assert parsed_status == (0 if oracle['accepted'] else 1), (label, 'original predicate', parsed_status, oracle['accepted'])
                if oracle['accepted']:
                    normalized, expected_zeros, expected_nonfinite, expected_maximum = normalize_accepted(oracle['stripped'])
                    assert vm_output[64:returned] == normalized.encode()
                    assert (maximum, zeros, nonfinite, parsed_reason) == (expected_maximum, expected_zeros, expected_nonfinite, 0)
                else:
                    assert vm_output[64:returned] == oracle['stripped'].encode()
                    assert zeros == nonfinite == 0 and parsed_reason in (1, 2)
            if parsed_status == 2:
                assert zeros == nonfinite == 0 and parsed_reason == 3
            assert vm_workspace[48:64] == bytes(16)
            assert vm_workspace[64 + maximum * 8:] == workspace[64 + maximum * 8:]
        directory = args.output / (f'{len(observations):04d}-' + label)
        directory.mkdir()
        for filename, raw in (('input.bin', wire), ('output-initial.bin', output), ('workspace-initial.bin', workspace)):
            (directory / filename).write_bytes(raw)
        native_request = {'format': 'flat-x86-64-continuation-v1', 'source': str(directory / 'input.bin'),
                          'source_sha256': identity(wire)['sha256'], 'image': build['image'],
                          'image_sha256': build['image_identity']['sha256'], 'capacity': len(output), 'workspace_size': len(workspace),
                          'output_initial': str(directory / 'output-initial.bin'), 'output_initial_sha256': identity(output)['sha256'],
                          'workspace_initial': str(directory / 'workspace-initial.bin'), 'workspace_initial_sha256': identity(workspace)['sha256'],
                          'output': str(directory / 'output.bin'), 'workspace': str(directory / 'workspace.bin')}
        (directory / 'request.json').write_text(json.dumps(native_request, sort_keys=True, indent=2) + '\n')
        result = subprocess.run([sys.executable, '-I', '-B', str(args.probe), str(directory / 'request.json')], capture_output=True, timeout=20)
        (directory / 'stdout.log').write_bytes(result.stdout)
        (directory / 'stderr.log').write_bytes(result.stderr)
        assert result.returncode == 0 and not result.stderr, (label, result.returncode, result.stderr)
        receipt = json.loads(result.stdout)
        actual_output = (directory / 'output.bin').read_bytes()
        actual_workspace = (directory / 'workspace.bin').read_bytes()
        assert receipt['core_u32'] == returned, (label, 'native/VM return', receipt['core_u32'], returned)
        assert actual_output == vm_output and actual_workspace == vm_workspace, (label, 'native/VM full buffers')
        assert receipt['source_unchanged'] and receipt['explicit_initial_buffers_verified']
        assert receipt['artifact_sha256'] == build['image_identity']['sha256']
        assert receipt['runner_sha256'] == identity(read(args.probe))['sha256']
        assert receipt['forbidden_compiler_modules_loaded'] == []
        record = {'label': label, 'comparison_domain': domain, 'code': returned,
                  'input': identity(wire), 'initial_output': identity(output), 'initial_workspace': identity(workspace),
                  'output': identity(actual_output), 'workspace': identity(actual_workspace),
                  'native_receipt': identity(result.stdout), 'independent_vm_full_buffers_compared': True,
                  'original_predicate_and_payload_compared': oracle is not None,
                  'source_unchanged': True, 'output_tail_exact': True}
        if returned not in (INVALID, SHORT, GROW):
            record['result_header'] = list(struct.unpack_from('<7Q', actual_output, 8))
        observations.append(record)
        if len(observations) % 50 == 0:
            print(json.dumps({'native_calls_so_far': len(observations)}, sort_keys=True), flush=True)
        return actual_output, actual_workspace

    for item in cases:
        execute(request(item['text'].encode(), item['integer_digits']), item['label'],
                'bounded_original_python_grammar_and_payload', oracle=oracle_results[(item['text'], item['integer_digits'])])
    for depth in (1, 2, 4):
        text = '[' * (depth + 1) + '-0' + ']' * (depth + 1)
        execute(request(text.encode(), depth=depth), f'depth-unclassified-{depth}', 'private_native_capacity_contract',
                status=2, reason=3, expected_payload=text.encode(), workspace_size=64 + depth * 8 + 19)
    for index, text in enumerate(['[-0,[NaN]]', '[NaN,[-0]]', '[[', '[[[bad', '{"a": {"b":-0}}']):
        execute(request(text.encode(), depth=1), f'depth-refusal-preserves-input-{index}', 'private_native_capacity_contract',
                status=2, reason=3, expected_payload=text.encode())
    for index, text in enumerate(['[x,[0]]', '{"x" [0]}']):
        execute(request(text.encode(), depth=1), f'syntax-before-depth-refusal-{index}', 'private_native_capacity_contract',
                status=1, reason=1, expected_payload=text.encode())
    exact_text = ' [-0, "-0", {"a":NaN,"a":1}] '
    normalized, _, _, _ = normalize_accepted(exact_text.strip())
    exact_required = 64 + len(normalized.encode())
    for name, capacity in [('zero', 0), ('header-short', 63), ('header-only', 64),
                           ('one-short', exact_required - 1), ('exact', exact_required), ('tail', exact_required + 19)]:
        expected = SHORT if capacity < 64 else GROW if capacity < exact_required else exact_required
        execute(request(exact_text.encode()), 'output-' + name, 'private_native_capacity_contract', expected=expected,
                status=2 if expected == GROW else 0 if expected != SHORT else None,
                reason=exact_required if expected == GROW else 0 if expected != SHORT else None,
                capacity=capacity, expected_payload=normalized.encode() if expected == exact_required else None)
    for amount in (0, 63, 64, 64 + 64 * 8 - 1, 64 + 64 * 8, 64 + 64 * 8 + 19):
        expected = GROW if amount < 64 + 64 * 8 else 65
        execute(request(b'-0'), f'workspace-{amount}', 'private_native_capacity_contract', expected=expected,
                workspace_size=amount, status=1 if expected == GROW else 0,
                reason=64 + 64 * 8 if expected == GROW else 0, expected_payload=b'0' if expected != GROW else None)
    invalid_utf8 = [b'\x80', b'\xbf', b'\xc0\x80', b'\xc1\xbf', b'\xc2', b'\xc2A',
                    b'\xe0', b'\xe0\xa0', b'\xe0\x80\x80', b'\xe0\x9f\xbf', b'\xed\xa0\x80',
                    b'\xed\xbf\xbf', b'\xe1A\x80', b'\xe1\x80A', b'\xef\xbf', b'\xf0',
                    b'\xf0\x90', b'\xf0\x90\x80', b'\xf0\x80\x80\x80', b'\xf0\x8f\xbf\xbf',
                    b'\xf4\x90\x80\x80', b'\xf5\x80\x80\x80', b'\xf8\x80\x80\x80\x80', b'\xff', b'\xfe']
    for index, raw in enumerate(invalid_utf8):
        try:
            raw.decode('utf-8', 'strict')
        except UnicodeDecodeError:
            pass
        else:
            raise AssertionError('invalid UTF-8 control was valid')
        execute(request(b' [0] ' + raw), f'invalid-utf8-{index}', 'private_frame_and_utf8_contract', expected=INVALID)
    malformed = [b'', b'NINPYQ01' + bytes(31), b'BADMAGIC' + Q(1, 4300, 64, 0),
                 b'NINPYQ01' + Q(0, 4300, 64, 0), b'NINPYQ01' + Q(2, 4300, 64, 0),
                 b'NINPYQ01' + Q(1, 1, 64, 0), b'NINPYQ01' + Q(1, 639, 64, 0),
                 b'NINPYQ01' + Q(1, 0xffff0000, 64, 0), b'NINPYQ01' + Q(1, (1 << 64) - 1, 64, 0),
                 b'NINPYQ01' + Q(1, 4300, 0, 0), b'NINPYQ01' + Q(1, 4300, 0xffff0000, 0),
                 b'NINPYQ01' + Q(1, 4300, (1 << 64) - 1, 0), b'NINPYQ01' + Q(1, 4300, 64, 1),
                 b'NINPYQ01' + Q(1, 4300, 64, (1 << 64) - 1), request(b'0') + b'x']
    for index, wire in enumerate(malformed):
        execute(wire, f'invalid-frame-{index}', 'private_frame_and_utf8_contract', expected=INVALID)
    execute(request(b'0', depth=0xfffeffff), 'large-depth-reports-exact-work', 'private_native_capacity_contract',
            expected=GROW, status=1, reason=64 + 0xfffeffff * 8)
    reuse_output, reuse_workspace = bytes([0xa5]) * 128, bytes([0x5a]) * (64 + 64 * 8 + 19)
    reuse = [(request(b'[-0,1e-0,-0.5e-0,NaN]'), None, 0, 0, b'[0,1e-0,-0.5e-0,NaN]'),
             (request(b'\xff'), INVALID, None, None, None),
             (request(b'[-0,[-0]]', depth=1), None, 2, 3, b'[-0,[-0]]'),
             (request(b'"' + b'a' * 100 + b'"'), GROW, 2, 166, None),
             (request(b' [ -0 , ] '), None, 1, 1, b'[ -0 , ]'),
             (request(b'-0e-0'), None, 0, 0, b'-0e-0')]
    for index, (wire, expected, status, reason, payload) in enumerate(reuse):
        reuse_output, reuse_workspace = execute(wire, f'reused-buffers-{index}', 'private_reused_buffer_contract',
                                                expected=expected, status=status, reason=reason,
                                                initial_output=reuse_output, initial_workspace=reuse_workspace, expected_payload=payload)
    for path, raw in captured.items():
        assert path.read_bytes() == raw
    report = {'schema': 'hepta.runtime.network-python-json-classifier.native-original-equivalence.v1', 'status': 'PASS',
              'native_calls': len(observations), 'native_vm_full_buffer_comparisons': len(observations),
              'original_predicate_cases': len(cases), 'original_accepted': sum(item['accepted'] for item in results),
              'original_fallback': sum(not item['accepted'] for item in results),
              'normalized_original_value_recomparisons': len(normalized_results),
              'python_whitespace_codepoints': [ord(value) for value in spaces],
              'original_profile_observation': identity(read(args.profile)),
              'original_resource_boundary_used_as_native_policy': False,
              'maximum_native_depth_for_original_comparisons': 64,
              'profile_deep_observations_are_not_native_equivalence_tests': True,
              'source_identity': build['source_identity'], 'image_identity': build['image_identity'],
              'source_unchanged_all_calls': True, 'all_native_output_and_workspace_compared_to_vm': True,
              'buffer_state_restored_byte_exact': True, 'same_physical_native_buffers_claimed': False,
              'private_refusal_cases_claim_original_collector_equivalence': False,
              'optimized_entry_refusals': refusals, 'observations': observations,
              'oracle_request': identity(original_request), 'oracle_stdout': identity(original.stdout),
              'normalized_request': identity(normalized_request), 'normalized_stdout': identity(normalized_run.stdout),
              'captured_files': {str(path): identity(raw) for path, raw in captured.items()},
              'complete_transitive_dependency_seal': False, 'in_memory_module_byte_identity_claimed': False,
              'python_value_construction_implemented': False, 'original_resource_exception_policy_implemented': False,
              'actual_os_text_decoding_qualified': False, 'actual_ssh_bootstrap_context_qualified': False,
              'thunderbolt_collection_implemented': False, 'actual_remote_commands_executed': False,
              'public_route_registered': False, 'native_remote_collection_qualified': False,
              'compiler_development_only': True, 'installed_qualified': False,
              'whole_runtime_replaced': False, 'production_activated': False, 'old_stack_removal_qualified': False}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'native_calls', 'original_predicate_cases',
                                                   'original_accepted', 'original_fallback', 'normalized_original_value_recomparisons')}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
