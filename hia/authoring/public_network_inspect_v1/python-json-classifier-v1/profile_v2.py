#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe actual original JSON nesting transitions in one persistent process."""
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
        object_kind = kind == 'object' or (kind == 'mixed' and index % 2 == 0)
        opens.append('{"k":' if object_kind else '[')
        closes.append('}' if object_kind else ']')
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
    requests, responses, observations = [], [], []
    profile = None
    process = subprocess.Popen([sys.executable, '-I', '-B', str(args.oracle), str(args.original)],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        def ask(kind, depth):
            nonlocal profile
            request = {'label': str(len(requests)) + '-' + kind + '-' + str(depth),
                       'text': nested(kind, depth), 'integer_digits': sys.get_int_max_str_digits()}
            raw = json.dumps(request, ensure_ascii=True).encode() + b'\n'
            requests.append(raw)
            process.stdin.write(raw)
            process.stdin.flush()
            reply = process.stdout.readline()
            assert reply, ('original oracle terminated', process.poll())
            responses.append(reply)
            value = json.loads(reply)
            assert value['label'] == request['label']
            if profile is None:
                profile = value['profile']
            else:
                assert value['profile'] == profile
            observations.append({'kind': kind, 'depth': depth, 'accepted': value['accepted']})
            return value['accepted']

        maxima = {}
        for kind in ('array', 'object', 'mixed'):
            low, high = 0, 1
            while ask(kind, high):
                low = high
                high *= 2
                assert high <= 65536, 'no observed bound within diagnostic domain'
            while high - low > 1:
                mid = (low + high) // 2
                if ask(kind, mid):
                    low = mid
                else:
                    high = mid
            maxima[kind] = low
            for _ in range(2):
                for depth in range(max(1, low - 2), high + 3):
                    assert ask(kind, depth) == (depth <= low), (kind, low, depth)
        process.stdin.close()
        remainder = process.stdout.read()
        error = process.stderr.read()
        code = process.wait(timeout=15)
        assert code == 0 and not remainder and not error
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream and not stream.closed:
                stream.close()
        request_bytes, response_bytes = b''.join(requests), b''.join(responses)
        (args.output / 'oracle.request.jsonl').write_bytes(request_bytes)
        (args.output / 'oracle.stdout.jsonl').write_bytes(response_bytes)
    report = {'schema': 'hepta.runtime.network-json.isolated-original-profile.v2', 'status': 'PROFILE_ONLY',
              'profile': profile, 'maximum_by_kind': maxima, 'uniform_container_count_limit': len(set(maxima.values())) == 1,
              'maximum_common_observed_depth': min(maxima.values()), 'integer_digits': profile['default_integer_digits'],
              'one_persistent_original_oracle_process': True, 'transition_rechecked_twice': True,
              'oracle': identity(args.oracle.read_bytes()), 'original': identity(args.original.read_bytes()),
              'driver': identity(Path(__file__).read_bytes()), 'requests': identity(request_bytes),
              'stdout': identity(response_bytes), 'observations': observations,
              'actual_ssh_bootstrap_context_qualified': False, 'public_route_registered': False,
              'production_activated': False, 'whole_runtime_replaced': False, 'old_stack_removal_qualified': False}
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'profile': profile, 'maximum_by_kind': maxima, 'uniform_container_count_limit': report['uniform_container_count_limit'],
                      'observations': len(observations)}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
