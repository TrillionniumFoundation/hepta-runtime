#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Measure the isolated original JSON decoder policy without a remote command."""
if not __debug__:
    raise SystemExit('optimized Python disables required development checks')
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def nested(kind, depth):
    opens, closes = [], []
    for index in range(depth):
        is_object = kind == 'object' or (kind == 'mixed' and index % 2 == 0)
        opens.append('{"k":' if is_object else '[')
        closes.append('}' if is_object else ']')
    return ''.join(opens) + '0' + ''.join(reversed(closes))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('oracle', 'original', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    args.oracle = args.oracle.resolve(strict=True)
    args.original = args.original.resolve(strict=True)
    args.output.mkdir(parents=True, exist_ok=False)
    depths = sorted({1, 32, 64, 128, 512, *range(max(1, sys.getrecursionlimit() - 30), sys.getrecursionlimit() + 21)})
    requests = [{'label': kind + '-' + str(depth), 'text': nested(kind, depth), 'integer_digits': sys.get_int_max_str_digits()}
                for kind in ('array', 'object', 'mixed') for depth in depths]
    request_bytes = b''.join(json.dumps(value, ensure_ascii=True).encode() + b'\n' for value in requests)
    result = subprocess.run([sys.executable, '-I', '-B', str(args.oracle), str(args.original)],
                            input=request_bytes, capture_output=True, timeout=90)
    (args.output / 'oracle.request.jsonl').write_bytes(request_bytes)
    (args.output / 'oracle.stdout.jsonl').write_bytes(result.stdout)
    (args.output / 'oracle.stderr.log').write_bytes(result.stderr)
    assert result.returncode == 0 and not result.stderr
    lines = [json.loads(line) for line in result.stdout.split(b'\n') if line]
    assert len(lines) == len(requests)
    by_label = {value['label']: value for value in lines}
    assert len(by_label) == len(lines) and all(value['profile'] == lines[0]['profile'] for value in lines)
    profile = lines[0]['profile']
    assert profile['recursion_limit'] == sys.getrecursionlimit()
    maximum = {}
    observations = []
    for kind in ('array', 'object', 'mixed'):
        accepted = [depth for depth in depths if by_label[kind + '-' + str(depth)]['accepted']]
        rejected = [depth for depth in depths if not by_label[kind + '-' + str(depth)]['accepted']]
        assert accepted and rejected and max(accepted) + 1 == min(rejected)
        assert all(depth <= max(accepted) for depth in accepted) and all(depth > max(accepted) for depth in rejected)
        maximum[kind] = max(accepted)
        observations.extend({'kind': kind, 'depth': depth, 'accepted': by_label[kind + '-' + str(depth)]['accepted']} for depth in depths)
    assert len(set(maximum.values())) == 1, maximum
    report = {'schema': 'hepta.runtime.network-json.isolated-original-profile.v1', 'status': 'PROFILE_ONLY',
              'profile': profile, 'maximum_accepted_open_containers': maximum['array'],
              'integer_digits': profile['default_integer_digits'], 'maximum_by_kind': maximum,
              'oracle': identity(args.oracle.read_bytes()), 'original': identity(args.original.read_bytes()),
              'driver': identity(Path(__file__).read_bytes()), 'requests': identity(request_bytes),
              'stdout': identity(result.stdout), 'observations': observations,
              'scope': 'isolated unchanged original run body at the recorded module call context',
              'actual_ssh_bootstrap_context_qualified': False, 'public_route_registered': False,
              'production_activated': False, 'whole_runtime_replaced': False, 'old_stack_removal_qualified': False}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'profile': profile, 'maximum_by_kind': maximum, 'observations': len(observations)}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
