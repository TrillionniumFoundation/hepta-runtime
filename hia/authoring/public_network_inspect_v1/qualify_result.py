#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare actual native HIA network-result bytes with the unchanged Rust owner.

Every successful byte and error is produced independently by the original Rust
implementation with its locked serde_json/rmcp dependencies. This gate grants
component equivalence only, never remote collection or public-route admission.
"""

if not __debug__:
    raise SystemExit('optimized Python disables required development checks; run without -O/-OO')
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import random
import struct
import subprocess
import sys
import tomllib

MAXIMUM = 1 << 20
INVALID, SHORT, GROW = 0xffffffff, 0xfffffffe, 0xffffffd0
Q = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
U = lambda raw, at: struct.unpack_from('<Q', raw, at)[0]
PIN = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
ORIGINAL_SHA = 'b859a2b87e978a4c9a533970b38e21b301aeba796ab98ac47e888e25133a5f63'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'oracle', 'compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    for name in ('runtime', 'hepta', 'oracle', 'compiler'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    captured = {}

    def read(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        assert path not in captured or raw == captured[path]
        captured[path] = raw
        return raw

    read(Path(__file__))
    read(Path(__file__).with_name('author_result.py'))
    read(Path(__file__).with_name('result.pseudo'))
    original = read(args.runtime / 'src/mcp/runtime/inspection_result.rs')
    assert PIN(original)['sha256'] == ORIGINAL_SHA
    assert read(args.oracle / 'src/original_parent/inspection_result.rs').startswith(original)
    assert read(args.oracle / 'src/original_parent/inspection_result_tests.rs') == read(args.runtime / 'src/mcp/runtime/inspection_result_tests.rs')
    expected = {(row['name'], row['version'], row.get('checksum')) for row in tomllib.loads(read(args.runtime / 'Cargo.lock').decode())['package']}
    assert all((row['name'], row['version'], row.get('checksum')) in expected
               for row in tomllib.loads(read(args.oracle / 'Cargo.lock').decode())['package']
               if row['name'] != 'hia-network-original-oracle')
    binary = args.oracle / 'target/debug/hia-network-original-oracle'
    read(binary)
    build = json.loads(read(args.compiler / 'RESULT.json'))
    image = Path(build['component']['image'])
    raw_image = read(image)
    source = read(Path(build['component']['source']))
    receipt = build['component']['receipt']
    assert receipt['status'] == 'returned' and receipt['abi_status'] == 0
    assert PIN(raw_image)['sha256'] == receipt['produced_sha256']
    assert PIN(source)['sha256'] == receipt['input_sha256']
    assert receipt['source_unchanged'] and receipt['forbidden_compiler_modules_loaded'] == []
    assert receipt['limits']['output_capacity'] == receipt['limits']['workspace_bytes'] == MAXIMUM
    sys.path.insert(0, str(args.hepta))
    from tools.qualify_hia_selfhost import invoke
    child_source = read(args.hepta / 'tools/hia_selfhost_child.py')
    application_probe = Path(__file__).with_name('application_probe.py')
    application_source = read(application_probe)
    process = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    rows, counters = [], {'pretty': 0, 'compact': 0, 'refused': 0, 'abi_controls': 0}
    requests = gzip.open(args.output / 'original-requests.jsonl.gz', 'wb')
    results = gzip.open(args.output / 'original-results.jsonl.gz', 'wb')

    def reference(value, limit):
        request = json.dumps({'value': value, 'limit': limit}, ensure_ascii=False, separators=(',', ':')).encode() + b'\n'
        process.stdin.write(request)
        process.stdin.flush()
        response = process.stdout.readline()
        assert response, process.stderr.read().decode()
        requests.write(request)
        results.write(response)
        return json.loads(response)

    def execute(label, wire, output_capacity, workspace_capacity=64):
        directory = args.output / label
        directory.mkdir()
        if len(wire) <= MAXIMUM:
            observed, output = invoke(directory, 'native', image, wire, capacity=output_capacity,
                                      workspace_size=workspace_capacity, workspace_fill=0x5a,
                                      output_initial=bytes([0xa5]) * output_capacity)
            expected_runner = child_source
        else:
            (directory / 'native.input.bin').write_bytes(wire)
            request = {'format': 'flat-x86-64-application-v1', 'source': str(directory / 'native.input.bin'),
                       'source_sha256': PIN(wire)['sha256'], 'image': str(image),
                       'image_sha256': PIN(raw_image)['sha256'], 'capacity': output_capacity,
                       'workspace_size': workspace_capacity, 'output': str(directory / 'native.output.bin'),
                       'workspace': str(directory / 'native.workspace.bin')}
            (directory / 'native.request.json').write_text(json.dumps(request, sort_keys=True) + '\n')
            observation = subprocess.run([sys.executable, '-I', '-B', str(application_probe), str(directory / 'native.request.json')],
                                         capture_output=True, timeout=20)
            (directory / 'native.stdout.log').write_bytes(observation.stdout)
            (directory / 'native.stderr.log').write_bytes(observation.stderr)
            assert observation.returncode == 0, observation.stderr.decode()
            observed = json.loads(observation.stdout)
            (directory / 'native.receipt.json').write_text(json.dumps(observed, sort_keys=True, indent=2) + '\n')
            output = (directory / 'native.output.bin').read_bytes()
            assert (directory / 'native.workspace.bin').read_bytes()[32:] == bytes([0x5a]) * (workspace_capacity - 32)
            expected_runner = application_source
        assert observed['status'] == 'returned' and observed['abi_status'] == 0, observed
        assert observed['source_unchanged'] and observed['forbidden_compiler_modules_loaded'] == []
        assert observed['artifact_sha256'] == PIN(raw_image)['sha256']
        assert observed['runner_sha256'] == PIN(expected_runner)['sha256']
        assert len(output) == output_capacity
        return observed['core_u32'], output, observed

    def compare(label, value, limit, known=None):
        expected = reference(value, limit) if known is None else known
        compact = expected['compact'].encode()
        wire = b'NINJQ001' + Q(1, limit, len(compact)) + compact
        payload = expected['text'].encode()
        tail_size = min(71, MAXIMUM - 32 - len(payload))
        assert tail_size > 0
        capacity = 32 + len(payload) + tail_size
        code, output, observed = execute(label, wire, capacity)
        assert code == 32 and output[:8] == b'HRCFGM01', (label, code, output[:32])
        assert U(output, 8) == (0 if expected['success'] else 1)
        assert U(output, 16) == 0 and U(output, 24) == len(payload)
        assert output[32:32 + len(payload)] == payload, label
        assert output[32 + len(payload):] == bytes([0xa5]) * tail_size
        classification = 'refused' if not expected['success'] else 'pretty' if expected['text'] == expected['pretty'] else 'compact'
        counters[classification] += 1
        rows.append({'case': label, 'limit': limit, 'input': PIN(wire), 'expected': PIN(payload),
                     'output': PIN(output), 'classification': classification, 'native_elapsed_ns': observed['native_elapsed_ns'],
                     'full_result_exact': True, 'output_tail_unchanged': True})
        return wire, payload

    rng = random.Random(20261214)
    alphabet = ['a', 'z', '中', '🙂', '\n', '\r', '\t', '\u0000', '\u0001', '"', '\\', '/', '[', ']', '{', '}', ':', ',']

    def value(depth=0):
        kind = rng.randrange(7 if depth < 3 else 5)
        if kind == 0:
            return None
        if kind == 1:
            return bool(rng.randrange(2))
        if kind == 2:
            return rng.randrange(-(1 << 63), 1 << 64)
        if kind == 3:
            return rng.uniform(-1e30, 1e30)
        if kind == 4:
            return ''.join(rng.choice(alphabet) for _ in range(rng.randrange(20)))
        if kind == 5:
            return [value(depth + 1) for _ in range(rng.randrange(5))]
        return {str(i) + rng.choice(alphabet): value(depth + 1) for i in range(rng.randrange(5))}

    values = [None, True, False, 0, -1, (1 << 64) - 1, -(1 << 63), 1.25, 1e-80, 1e21,
              '', '\\"{[]}\n中文🙂', ''.join(map(chr, range(32))), [], {},
              {'x': '中文🙂\u0000\u0001\n\r\t\\"', 'numbers': [0, -1, 123, 1.25], 'empty': None},
              {'links': {'exit_code': 0, 'data': []}, 'routes': {'exit_code': 0, 'data': []},
               'listeners': {'exit_code': 0, 'data': '中文🙂\n'}, 'thunderbolt': []},
              {'listeners': '"\n\\' * 90}, {'routes': [{'a': 1, 'b': 2}] * 10}]
    values += [value() for _ in range(32)]
    try:
        for index, item in enumerate(values):
            initial = reference(item, MAXIMUM)
            limits = {0, MAXIMUM, initial['compact_wire_bytes'], initial['compact_wire_bytes'] - 1,
                      initial['pretty_wire_bytes'], initial['pretty_wire_bytes'] - 1}
            for limit in sorted(limit for limit in limits if 0 <= limit <= MAXIMUM):
                compare(f'value-{index:03d}-limit-{limit}', item, limit,
                        initial if limit == MAXIMUM else None)
        dense = {'routes': {'exit_code': 0, 'data': [{'dst': '198.18.0.0/24', 'dev': 'test0', 'metric': 1}] * 13000},
                 'links': [], 'listeners': 'quoted "value"'}
        dense_reference = reference(dense, MAXIMUM)
        assert dense_reference['pretty_wire_bytes'] > MAXIMUM >= dense_reference['compact_wire_bytes']
        assert dense_reference['success'] and dense_reference['text'] == dense_reference['compact']
        compare('dense-original-13000-routes', dense, MAXIMUM, dense_reference)
        compare('dense-exact-compact-boundary', dense, dense_reference['compact_wire_bytes'])
        compare('dense-one-below-compact-boundary', dense, dense_reference['compact_wire_bytes'] - 1)
        empty_string = reference({'x': ''}, MAXIMUM)
        allowance = MAXIMUM - empty_string['compact_wire_bytes']
        for delta in (-1, 0, 1):
            compare(f'public-one-mib-boundary-{delta}', {'x': 'a' * (allowance + delta)}, MAXIMUM)
        large = {'listeners': 'PRIVATE_UNRETURNED' * (MAXIMUM // 4)}
        refused = reference(large, MAXIMUM)
        assert not refused['success'] and 'PRIVATE_UNRETURNED' not in refused['text']
        compare('complete-oversized-value-refused', large, MAXIMUM, refused)
        base = reference({'x': 'boundary🙂'}, MAXIMUM)
        raw = base['compact'].encode()
        good = b'NINJQ001' + Q(1, MAXIMUM, len(raw)) + raw
        payload = base['text'].encode()
        malformed = [('wrong-magic', b'INVALID!' + good[8:]),
                     ('wrong-version', good[:8] + Q(2) + good[16:]),
                     ('wrong-length', good[:24] + Q(len(raw) + 1) + raw),
                     ('over-policy-limit', good[:16] + Q(MAXIMUM + 1) + good[24:]),
                     ('short-input', good[:31])]
        for label, incoming in malformed:
            code, output, _ = execute(label, incoming, 257)
            assert code == INVALID and output == bytes([0xa5]) * 257
            counters['abi_controls'] += 1
        for capacity in (0, 1, 7, 31):
            code, output, _ = execute(f'short-output-{capacity}', good, capacity)
            assert code == SHORT and output == bytes([0xa5]) * capacity
            counters['abi_controls'] += 1
        for capacity in (0, 1, 31, 63):
            code, output, _ = execute(f'workspace-growth-{capacity}', good, 257, capacity)
            assert code == GROW and output[:32] == b'HGRWS002' + Q(1, 64, 0)
            assert output[32:] == bytes([0xa5]) * (257 - 32)
            counters['abi_controls'] += 1
        for capacity in (32, 32 + len(payload) - 1):
            code, output, _ = execute(f'output-growth-{capacity}', good, capacity)
            assert code == GROW and output[:32] == b'HGRWS002' + Q(2, 32 + len(payload), 0)
            assert output[32:] == bytes([0xa5]) * (capacity - 32)
            counters['abi_controls'] += 1
    finally:
        requests.close()
        results.close()
        process.stdin.close()
        assert process.wait(timeout=10) == 0, process.stderr.read().decode()
    for path, original_bytes in captured.items():
        assert path.read_bytes() == original_bytes
    report = {'schema': 'hepta.runtime.network-result-native-equivalence.v1', 'status': 'PASS',
              'native_calls': len(rows) + counters['abi_controls'], 'comparisons': len(rows),
              'counts': counters, 'original_rust_source': PIN(original), 'native_source': PIN(source),
              'native_image': PIN(raw_image), 'oracle_binary': PIN(captured[binary.resolve()]),
              'locked_original_dependency_versions_exact': True, 'original_source_complete_prefix_exact': True,
              'original_test_source_exact': True, 'full_result_bytes_compared': True,
              'native_sdk_maximum_bytes': MAXIMUM, 'no_truncation': True, 'terminal_inputs_rechecked': True,
              'public_route_qualified': False, 'native_remote_collection_qualified': False,
              'installed_qualified': False, 'whole_runtime_replaced': False,
              'production_activated': False, 'old_stack_removal_qualified': False,
              'observations': rows, 'inputs': {str(path): PIN(raw) for path, raw in captured.items()}}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'native_calls', 'comparisons', 'counts', 'native_image')}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
