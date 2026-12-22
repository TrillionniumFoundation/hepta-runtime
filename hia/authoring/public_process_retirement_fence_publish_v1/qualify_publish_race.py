#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Two actual processes race O_EXCL; exactly one immutable byte sequence wins."""
if not __debug__:
    raise SystemExit('optimized Python disables qualification checks')
import argparse
import errno
import json
import os
from pathlib import Path
import signal
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from qualify_publish_basic import Fixture, PIN, require, request, invoke, load_owner, original_target, descriptor_inventory


def race(owner, functions, fixture, payloads, implementation):
    start_reader, start_writer = os.pipe2(os.O_CLOEXEC)
    children = []
    deadline = time.monotonic() + 20
    try:
        for ordinal, raw in enumerate(payloads):
            reader, writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
            pid = os.fork()
            if pid == 0:
                try:
                    os.close(reader)
                    os.close(start_writer)
                    require(os.read(start_reader, 1) == b'x', 'race barrier missing')
                    before = descriptor_inventory(fixture.root)
                    function = owner if implementation == 'native' else original_target(functions, fixture, raw)
                    result = invoke(function, request(fixture, raw))
                    require(descriptor_inventory(fixture.root) == before, 'race owner leaked or closed a borrowed fd')
                    packet = json.dumps({'ordinal': ordinal, 'pid': os.getpid(), 'result': result}, sort_keys=True).encode()
                    require(len(packet) < 4096 and os.write(writer, packet) == len(packet), 'race report write failed')
                    os._exit(0)
                except BaseException as failure:
                    try:
                        os.write(writer, repr(failure).encode()[:3000])
                    finally:
                        os._exit(91)
            os.close(writer)
            children.append({'pid': pid, 'reader': reader, 'packet': bytearray(), 'status': None})
        os.close(start_reader)
        start_reader = None
        require(os.write(start_writer, b'xx') == 2, 'race barrier release failed')
        os.close(start_writer)
        start_writer = None
        while any(c['status'] is None for c in children):
            require(time.monotonic() < deadline, 'single original 20-second race deadline exceeded')
            for child in children:
                try:
                    child['packet'].extend(os.read(child['reader'], 65536))
                except BlockingIOError:
                    pass
                if child['status'] is None:
                    waited, status = os.waitpid(child['pid'], os.WNOHANG)
                    if waited:
                        child['status'] = status
            time.sleep(0.001)
        values = []
        for child in children:
            child['packet'].extend(os.read(child['reader'], 65536))
            require(os.WIFEXITED(child['status']) and os.WEXITSTATUS(child['status']) == 0,
                    ('race child failed', child['pid'], bytes(child['packet'])))
            value = json.loads(child['packet'])
            require(value['pid'] == child['pid'], 'race child identity differs')
            values.append(value)
        require(sorted((v['result']['code'], v['result']['errno']) for v in values) == [(0, 0), (3, errno.EEXIST)],
                'O_EXCL did not admit exactly one process')
        winner = next(v for v in values if v['result']['code'] == 0)
        require(fixture.path.read_bytes() == payloads[winner['ordinal']], 'concurrent loser overwrote or interleaved winning bytes')
        immutable = fixture.observation()
        retry_payload = b'refused independent second publication\n'
        retry_function = owner if implementation == 'native' else original_target(functions, fixture, retry_payload)
        retry = invoke(retry_function, request(fixture, retry_payload))
        require((retry['code'], retry['errno']) == (3, errno.EEXIST) and fixture.observation() == immutable,
                'later publication changed the immutable winner')
        return {'implementation': implementation, 'child_results': values, 'winner': winner['ordinal'],
                'winning_artifact': immutable, 'refused_later_publication': retry,
                'single_original_wall_deadline_seconds': 20, 'deadline_reset': False}
    finally:
        for child in children:
            if child['status'] is None:
                try:
                    os.kill(child['pid'], signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    os.waitpid(child['pid'], 0)
                except ChildProcessError:
                    pass
            os.close(child['reader'])
        for fd in (start_reader, start_writer):
            if fd is not None:
                os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, 'isolated -I -B required')
    os.umask(0o077)
    args.output.mkdir(parents=True, exist_ok=False)
    args.output = args.output.resolve(strict=True)
    build = json.loads((args.build / 'BUILD.json').read_bytes())
    require(build['status'] == 'PASS', 'build did not complete')
    library, owner = load_owner(build)
    functions = (args.build / 'authoring/reference_functions.py').read_bytes()
    captured = {Path(path): identity for path, identity in build['captured_inputs'].items()}
    for path in (Path(__file__).resolve(), HERE / 'qualify_publish_basic.py', args.build / 'BUILD.json'):
        captured[path] = PIN(path.read_bytes())
    for path, identity in captured.items():
        require(PIN(path.read_bytes()) == identity, 'race input changed')
    rows = []
    for lengths in ((1, 8192), (8192, 8192), (0, 127)):
        for implementation in ('native', 'original'):
            name = implementation + '-' + '-'.join(map(str, lengths))
            fixture = Fixture(args.output / name)
            try:
                payloads = [b'A' * lengths[0], b'B' * lengths[1]]
                result = race(owner, functions, fixture, payloads, implementation)
            finally:
                rollback = fixture.rollback()
            result['rollback'] = rollback
            result['lengths'] = list(lengths)
            rows.append(result)
            with (args.output / 'cases.jsonl').open('a') as stream:
                stream.write(json.dumps(result, sort_keys=True) + '\n')
    for path, identity in captured.items():
        require(PIN(path.read_bytes()) == identity, 'terminal race input changed')
    report = {'schema': 'hepta.runtime.retirement-fence-publish.real-process-races.v1', 'status': 'PASS',
              'actual_two_process_races': len(rows), 'observations': rows, 'native_owner': build['owner'],
              'inputs': {str(path): identity for path, identity in captured.items()}, 'terminal_inputs_rechecked': True,
              'exactly_one_native_and_original_publication_winner_checked': True, 'loser_and_later_attempt_preserve_winner': True,
              'all_private_fixtures_rolled_back': True, 'public_route_registered': False, 'production_qualified': False}
    (args.output / 'QUALIFICATION.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'actual_two_process_races': len(rows)}), flush=True)


if __name__ == '__main__':
    main()
