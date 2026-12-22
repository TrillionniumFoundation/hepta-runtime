#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare real exclusive publication and resync with unchanged original statements."""
if not __debug__:
    raise SystemExit('optimized Python disables qualification checks')
import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
PIN = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
Q = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
U64 = 2**64 - 1


def require(value, message):
    if not value:
        raise AssertionError(message)


def descriptor_inventory(root):
    result = {}
    for name in os.listdir('/proc/self/fd'):
        try:
            target = os.readlink('/proc/self/fd/' + name)
            if target.startswith(str(root)):
                info = os.fstat(int(name))
                result[int(name)] = [info.st_dev, info.st_ino, info.st_mode, info.st_nlink]
        except FileNotFoundError:
            pass
    return result


def file_snapshot(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    result = {'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode,
              'uid': info.st_uid, 'nlink': info.st_nlink, 'size': info.st_size}
    if stat.S_ISREG(info.st_mode):
        result['bytes'] = PIN(path.read_bytes())
    elif stat.S_ISLNK(info.st_mode):
        result['symlink'] = os.readlink(path)
    return result


class Fixture:
    def __init__(self, root, kind='missing', resync=False):
        self.root, self.kind, self.resync = root, kind, resync
        root.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.directory = root / 'job'
        self.directory.mkdir(mode=0o700)
        self.path = self.directory / 'launch.json'
        self.witness = b'private workload witness must be unchanged\n'
        (root / 'workload').write_bytes(self.witness)
        self.old = b'pre-existing immutable retirement bytes\n'
        if resync or kind in ('existing', 'hardlink'):
            self.path.write_bytes(self.old)
            self.path.chmod(0o600)
        elif kind in ('symlink', 'dangling-symlink'):
            if kind == 'symlink':
                (root / 'target').write_bytes(self.old)
            self.path.symlink_to(root / 'target')
        elif kind == 'directory':
            self.path.mkdir(mode=0o700)
        elif kind == 'fifo':
            os.mkfifo(self.path, 0o600)
        if kind == 'hardlink':
            os.link(self.path, root / 'second-link')
        self.before = file_snapshot(self.path)
        self.job_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.retained_fd = self.lock_fd = None
        if resync:
            lock = self.directory / 'launch.lock'
            lock.write_bytes(b'lock identity remains unchanged\n')
            lock.chmod(0o600)
            self.retained_fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            self.lock_fd = os.open(lock, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            self.lock_before = file_snapshot(lock)
        self.request_job = U64 >> 33 if kind == 'invalid-job' else self.job_fd
        self.request_retained = U64 >> 33 if kind == 'invalid-retained' else (self.retained_fd or 0)
        self.request_lock = U64 >> 33 if kind == 'invalid-lock' else (self.lock_fd or 0)

    def observation(self):
        return {'fence': file_snapshot(self.path), 'names': sorted(p.name for p in self.directory.iterdir())}

    def rollback(self):
        require((self.root / 'workload').read_bytes() == self.witness, 'workload witness changed')
        if self.before is not None:
            require(file_snapshot(self.path) == self.before, 'pre-existing refusal artifact changed')
        if self.kind == 'symlink':
            require((self.root / 'target').read_bytes() == self.old, 'symlink target changed')
        if self.resync:
            require(file_snapshot(self.directory / 'launch.lock') == self.lock_before, 'resync changed lock bytes or identity')
        for fd in (self.retained_fd, self.lock_fd, self.job_fd):
            if fd is not None:
                os.close(fd)
        require(not descriptor_inventory(self.root), 'fixture descriptor leaked')
        shutil.rmtree(self.root)
        require(not self.root.exists(), 'private fixture rollback incomplete')
        return {'workload_witness_unchanged': True, 'preexisting_artifact_unchanged': self.before is not None,
                'caller_descriptors_closed_by_fixture_only': True, 'private_fixture_removed': True}


def request(fixture, raw):
    return b'HJFPOP01' + Q(1, int(fixture.resync), fixture.request_job,
                           fixture.request_retained, fixture.request_lock, len(raw), 0) + raw


def original_target(functions, fixture, raw, logical_events=None):
    def call(name, function):
        def wrapped(*args, **kwargs):
            if logical_events is not None:
                logical_events.append(name)
            return function(*args, **kwargs)
        return wrapped
    namespace = {'os': SimpleNamespace(**{name: getattr(os, name) for name in
                    ('O_WRONLY', 'O_CREAT', 'O_EXCL', 'O_NOFOLLOW', 'O_CLOEXEC')},
                    open=call('openat', os.open), write=call('write', os.write),
                    fsync=call('fsync', os.fsync), close=call('close', os.close)),
                 '_hepta_directory_pins': [fixture.request_job], 'RETIREMENT_MAX_BYTES': 8192,
                 '_retirement_fail': lambda code: (_ for _ in ()).throw(RuntimeError(code))}
    exec(compile(functions, '<unchanged-original-publication-statements>', 'exec'), namespace)
    def target(source, source_size, output, output_size, workspace, workspace_size):
        try:
            if fixture.resync:
                namespace['_retirement_resync_fence_raw'](fixture.request_retained, fixture.request_lock)
            else:
                namespace['_retirement_publish_fence_raw'](raw)
            code, error = 0, 0
        except OSError as failure:
            code, error = 3, failure.errno
        except RuntimeError as failure:
            require(str(failure) in ('RETIREMENT_SHORT_WRITE', 'RETIREMENT_FENCE_TOO_LARGE'), 'unknown original failure')
            code, error = (4 if str(failure) == 'RETIREMENT_SHORT_WRITE' else 2), 0
        ctypes.memmove(output, Q(0, code, error, 0, U64, 0, 0, 0, 0, 0, 0, 0, 9, code, error, 0), 128)
        return code
    return target


def invoke(function, wire):
    source = ctypes.create_string_buffer(wire, len(wire))
    output = ctypes.create_string_buffer(bytes([0xa5]) * 128, 128)
    workspace = ctypes.create_string_buffer(bytes([0x5a]) * 9216, 9216)
    code = function(source, len(wire), output, 128, workspace, 9216)
    require(bytes(source) == wire, 'owner changed request source')
    words = list(struct.unpack('<16Q', bytes(output)))
    require(words[0] == 0 and words[1] == code and words[12] == 9, 'terminal frame differs')
    return {'code': code, 'errno': words[2], 'words': words, 'input': PIN(wire),
            'output': PIN(bytes(output)), 'workspace': PIN(bytes(workspace))}


def load_owner(build):
    path = Path(build['owner_path'])
    require(PIN(path.read_bytes()) == build['owner'], 'native owner changed')
    library = ctypes.CDLL(str(path))
    owner = library.retirement_fence_publish_owner
    owner.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
                      ctypes.c_void_p, ctypes.c_size_t]
    owner.restype = ctypes.c_uint32
    return library, owner


def worker(args):
    os.umask(0o077)
    case = json.loads(args.case)
    build = json.loads((args.build / 'BUILD.json').read_bytes())
    library, owner = load_owner(build)
    functions = (args.build / 'authoring/reference_functions.py').read_bytes()
    raw = bytes(i % 251 for i in range(case['size']))
    outcomes = []
    for implementation in ('native', 'original'):
        fixture = Fixture(args.output / implementation, case['kind'], case['resync'])
        before = descriptor_inventory(fixture.root)
        events = []
        try:
            function = owner if implementation == 'native' else original_target(functions, fixture, raw, events)
            result = invoke(function, request(fixture, raw))
            require(descriptor_inventory(fixture.root) == before, 'publication changed caller fd ownership or leaked fd')
            result['filesystem'] = fixture.observation()
            result['logical_api_events'] = events if implementation == 'original' else None
            if result['code'] == 0:
                expected_raw = fixture.old if fixture.resync else raw
                require(fixture.path.read_bytes() == expected_raw, 'successful publication bytes differ')
                require(stat.S_IMODE(fixture.path.stat().st_mode) == 0o600, 'successful publication mode differs')
                if implementation == 'native':
                    expected = [0, 0, 0, 1, 1, 1] if fixture.resync else [1, len(raw), 1, 1, 0, 0]
                    require(result['words'][6:12] == expected, 'known successful effects differ')
                    require(result['words'][5] == (0 if fixture.resync else 3), 'successful close disposition differs')
            else:
                require(result['code'] == 3, 'unexpected basic refusal')
                require(file_snapshot(fixture.path) == fixture.before, 'refused open changed refusal artifact')
            result['caller_descriptor_inventory_unchanged'] = True
        finally:
            result_rollback = fixture.rollback()
        result['rollback'] = result_rollback
        outcomes.append(result)
    actual, expected = outcomes
    require((actual['code'], actual['errno']) == (expected['code'], expected['errno']), 'original/native result differs')
    require(actual['words'][3] == len(expected['logical_api_events']), 'original/native syscall issue count differs')
    return {'case': case, 'native': actual, 'original': expected, 'actual_original_filesystem_comparison': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--case')
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, 'isolated -I -B required')
    args.build = args.build.resolve(strict=True)
    if args.case:
        print(json.dumps(worker(args), sort_keys=True), flush=True)
        return
    args.output.mkdir(parents=True, exist_ok=False)
    args.output = args.output.resolve(strict=True)
    build = json.loads((args.build / 'BUILD.json').read_bytes())
    require(build['status'] == 'PASS', 'build was not complete')
    captured = {Path(path): identity for path, identity in build['captured_inputs'].items()}
    captured[Path(__file__).resolve()] = PIN(Path(__file__).read_bytes())
    captured[args.build / 'BUILD.json'] = PIN((args.build / 'BUILD.json').read_bytes())
    for path, identity in captured.items():
        require(PIN(path.read_bytes()) == identity, 'build/qualifier input changed')
    cases = []
    for size in (0, 1, 16, 127, 4096, 8192):
        cases.append(dict(label='publish-' + str(size), kind='missing', size=size, resync=False))
    for kind in ('existing', 'hardlink', 'symlink', 'dangling-symlink', 'directory', 'fifo', 'invalid-job'):
        cases.append(dict(label='publish-' + kind, kind=kind, size=127, resync=False))
    for kind in ('existing', 'invalid-job', 'invalid-retained', 'invalid-lock'):
        cases.append(dict(label='resync-' + kind, kind=kind, size=0, resync=True))
    rows = []
    for case in cases:
        output = args.output / case['label']
        output.mkdir()
        command = [sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--build', str(args.build),
                   '--output', str(output), '--case', json.dumps(case, sort_keys=True)]
        started = time.monotonic_ns()
        child = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        (output / 'stdout.log').write_bytes(child.stdout)
        (output / 'stderr.log').write_bytes(child.stderr)
        require(child.returncode == 0, (case['label'], child.returncode, child.stderr.decode(errors='replace')))
        row = json.loads(child.stdout)
        row['owner'] = {'command': command, 'exit_code': child.returncode, 'timeout_seconds': 20,
                        'elapsed_ns': time.monotonic_ns() - started, 'stdout': PIN(child.stdout), 'stderr': PIN(child.stderr)}
        rows.append(row)
        with (args.output / 'cases.jsonl').open('a') as stream:
            stream.write(json.dumps(row, sort_keys=True) + '\n')
        print(json.dumps({'completed_cases': len(rows), 'case': case['label']}), flush=True)
    for path, identity in captured.items():
        require(PIN(path.read_bytes()) == identity, 'terminal input changed')
    report = {'schema': 'hepta.runtime.retirement-fence-publish.basic-real-effects.v1', 'status': 'PASS',
              'cases': len(rows), 'observations': rows, 'source': build['source'], 'policy': build['policy'], 'owner': build['owner'],
              'inputs': {str(path): identity for path, identity in captured.items()}, 'terminal_inputs_rechecked': True,
              'actual_open_write_fsync_close_effects_executed': True, 'actual_three_borrowed_descriptor_resync_executed': True,
              'existing_artifact_preservation_and_no_fd_leak_checked': True, 'all_private_fixtures_rolled_back': True,
              'kernel_syscall_trace_qualified': False, 'kernel_fault_injection_qualified': False,
              'after_syscall_source_mutation_qualified': False, 'python_signal_callback_bridge_qualified': False,
              'public_route_registered': False, 'retirement_fence_owner_complete': False, 'production_qualified': False}
    (args.output / 'QUALIFICATION.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'basic_real_filesystem_cases': len(rows)}), flush=True)


if __name__ == '__main__':
    main()
