#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Two real management callers may create only their shared final job directory."""
if not __debug__:
    raise SystemExit('optimized Python disables qualification checks')
import argparse
import json
import os
from pathlib import Path
import signal
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from qualify_open_job_basic import Fixture, PIN, require, request, invoke, load_owner, original_target, inventory, identity


def race(owner, functions, fixture, implementation):
    start_reader, start_writer = os.pipe2(os.O_CLOEXEC)
    children = []
    deadline = time.monotonic() + 20
    try:
        for ordinal in range(2):
            reader, writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
            pid = os.fork()
            if pid == 0:
                try:
                    os.close(reader)
                    os.close(start_writer)
                    cwd_owner = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                    require(os.read(start_reader, 1) == b'x', 'directory race barrier missing')
                    before = inventory()
                    target = owner if implementation == 'native' else original_target(functions, fixture.raw, 1)
                    result = invoke(target, request(fixture.raw, 1))
                    after = inventory()
                    require(set(after) - set(before) == set(result['pins']), 'race pin vector differs from fd ownership')
                    require(all(after.get(fd) == value for fd, value in before.items()), 'race owner changed borrowed descriptors')
                    require(result['code'] == 0 and identity('.') == identity(fixture.job), 'race did not reach the retained job cwd')
                    result['job_identity'] = identity('.')
                    os.fchdir(cwd_owner)
                    for fd in reversed(result['pins']):
                        os.close(fd)
                    require(inventory() == before, 'race caller failed to release its own pin vector')
                    os.close(cwd_owner)
                    packet = json.dumps({'ordinal': ordinal, 'pid': os.getpid(), 'result': result}, sort_keys=True).encode()
                    require(len(packet) < 4096 and os.write(writer, packet) == len(packet), 'directory race report failed')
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
        require(os.write(start_writer, b'xx') == 2, 'directory race release failed')
        os.close(start_writer)
        start_writer = None
        while any(child['status'] is None for child in children):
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
                    ('directory race child failed', child['pid'], bytes(child['packet'])))
            value = json.loads(child['packet'])
            require(value['pid'] == child['pid'], 'directory race child identity changed')
            values.append(value)
        require(all((value['result']['code'], value['result']['errno']) == (0, 0) for value in values), 'one directory contender failed')
        require(sum(value['result']['words'][7] for value in values) == 1, 'directory race had multiple or no mkdir winners')
        require(sum(value['result']['words'][8] for value in values) == 1, 'directory creation durability step was skipped or duplicated')
        require(all(value['result']['job_identity'] == identity(fixture.job) for value in values), 'contenders retained different job identities')
        return {'implementation': implementation, 'child_results': values, 'filesystem': fixture.observe(),
                'exactly_one_actual_mkdir_and_parent_fsync': True, 'both_callers_own_the_same_directory_identity': True,
                'all_transferred_pins_closed_by_their_caller': True, 'single_wall_deadline_seconds': 20, 'deadline_reset': False}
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
    require(build['status'] == 'PASS', 'directory build incomplete')
    library, owner = load_owner(build)
    functions = (args.build / 'authoring/reference_functions.py').read_bytes()
    captured = {Path(path): digest for path, digest in build['captured_inputs'].items()}
    for path in (Path(__file__).resolve(), HERE / 'qualify_open_job_basic.py', args.build / 'BUILD.json'):
        captured[path] = PIN(path.read_bytes())
    for path, digest in captured.items():
        require(PIN(path.read_bytes()) == digest, 'directory race input changed')
    rows = []
    for implementation in ('native', 'original'):
        fixture = Fixture(args.output / implementation, 'missing')
        try:
            result = race(owner, functions, fixture, implementation)
        finally:
            rollback = fixture.rollback()
        result['rollback'] = rollback
        rows.append(result)
        with (args.output / 'cases.jsonl').open('a') as stream:
            stream.write(json.dumps(result, sort_keys=True) + '\n')
    for path, digest in captured.items():
        require(PIN(path.read_bytes()) == digest, 'terminal directory race input changed')
    report = {'schema': 'hepta.runtime.retirement-open-job.real-process-races.v1', 'status': 'PASS',
              'actual_two_process_races': len(rows), 'observations': rows, 'native_owner': build['owner'],
              'inputs': {str(path): digest for path, digest in captured.items()}, 'terminal_inputs_rechecked': True,
              'all_private_fixtures_rolled_back': True, 'public_route_registered': False, 'production_qualified': False}
    (args.output / 'QUALIFICATION.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'actual_two_process_races': len(rows)}), flush=True)


if __name__ == '__main__':
    main()
