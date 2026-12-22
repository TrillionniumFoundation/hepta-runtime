#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual lock effects and fd handoff controls; kernel fault injection is separate."""
if not __debug__:
    raise SystemExit('optimized Python disables qualification checks')
import argparse
import ctypes
import errno
import fcntl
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


class Fixture:
    def __init__(self, root, kind, borrowed, holder):
        self.root = root
        self.kind = kind
        root.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.path = root / 'launch.lock'
        self.witness = b'private fixture payload must be unchanged\n'
        (root / 'payload').write_bytes(self.witness)
        self.lock_bytes = b'pre-existing lock bytes must be unchanged\n'
        self.original = None
        if kind not in ('missing', 'symlink', 'dangling-symlink', 'fifo', 'directory'):
            self.path.write_bytes(self.lock_bytes)
            self.path.chmod(0o600)
            self.original = self.path.stat()
        elif kind == 'symlink':
            (root / 'target').write_bytes(self.lock_bytes)
            self.path.symlink_to(root / 'target')
        elif kind == 'dangling-symlink':
            self.path.symlink_to(root / 'absent')
        elif kind == 'fifo':
            os.mkfifo(self.path, 0o600)
        elif kind == 'directory':
            self.path.mkdir(mode=0o700)
        self.job_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.request_job = self.job_fd
        self.borrowed_fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC) if borrowed else None
        self.holder_fd = None
        if holder:
            self.holder_fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC)
            fcntl.flock(self.holder_fd, (fcntl.LOCK_EX if holder == 'exclusive' else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        self.displaced = False
        if kind.startswith('mode-'):
            self.path.chmod(int(kind[5:], 8))
        elif kind == 'hardlink':
            os.link(self.path, root / 'second-link')
        elif kind.startswith('borrowed-') and kind != 'borrowed-invalid-fd':
            self.path.rename(root / 'retained-original')
            self.displaced = True
            if kind == 'borrowed-replaced':
                self.path.write_bytes(b'replacement\n')
                self.path.chmod(0o600)
            elif kind == 'borrowed-symlink':
                self.path.symlink_to(root / 'retained-original')
            elif kind != 'borrowed-missing':
                raise ValueError('unknown borrowed fixture')
        if kind == 'invalid-job-fd':
            self.request_job = 2**31 - 1
        self.request_borrowed = (2**31 - 1 if kind == 'borrowed-invalid-fd' else self.borrowed_fd) if borrowed else 0

    def rollback(self):
        if self.displaced:
            if self.path.exists() or self.path.is_symlink():
                self.path.unlink()
            (self.root / 'retained-original').rename(self.path)
        require((self.root / 'payload').read_bytes() == self.witness, 'workload witness changed')
        if self.original is not None:
            current = self.path.stat()
            require((current.st_dev, current.st_ino) == (self.original.st_dev, self.original.st_ino), 'original lock inode changed')
            if self.kind.startswith('mode-'):
                require(stat.S_IMODE(current.st_mode) == int(self.kind[5:], 8), 'owner changed test file mode')
                self.path.chmod(stat.S_IMODE(self.original.st_mode))
            require(self.path.read_bytes() == self.lock_bytes, 'original lock bytes changed')
        for descriptor in (self.borrowed_fd, self.holder_fd, self.job_fd):
            if descriptor is not None:
                os.close(descriptor)
        require(not descriptor_inventory(self.root), 'fixture descriptor leaked')
        result = {'workload_witness_unchanged': True, 'original_lock_bytes_and_inode_unchanged': self.original is not None,
                  'all_fixture_descriptors_closed': True, 'private_fixture_removed': True}
        shutil.rmtree(self.root)
        require(not self.root.exists(), 'private fixture cleanup incomplete')
        return result


def original(functions, fixture, create, exclusive, borrowed):
    events = []
    def call(name, function):
        def wrapped(*args, **kwargs):
            events.append(name)
            return function(*args, **kwargs)
        return wrapped
    namespace = {'stat': stat, '_hepta_directory_pins': [fixture.request_job],
                 '_retirement_fail': lambda code: (_ for _ in ()).throw(RuntimeError(code)),
                 'os': SimpleNamespace(**{name: getattr(os, name) for name in ('O_NOFOLLOW', 'O_CLOEXEC', 'O_NONBLOCK', 'O_RDWR', 'O_CREAT', 'O_RDONLY')},
                                       open=call('openat', os.open), fstat=call('fstat', os.fstat),
                                       stat=call('newfstatat', os.stat), geteuid=call('geteuid', os.geteuid), close=call('close', os.close)),
                 'fcntl': SimpleNamespace(LOCK_EX=fcntl.LOCK_EX, LOCK_SH=fcntl.LOCK_SH, LOCK_NB=fcntl.LOCK_NB,
                                          flock=call('flock', fcntl.flock))}
    exec(compile(functions, '<pinned-original-lock-functions>', 'exec'), namespace)
    try:
        if borrowed:
            namespace['_retirement_validate_live_lock'](fixture.request_borrowed)
            descriptor = fixture.request_borrowed
        else:
            descriptor = namespace['_retirement_open_lock'](create, exclusive)
        return {'code': 0, 'errno': 0, 'fd': descriptor, 'logical_api_events': events}
    except OSError as failure:
        return {'code': 3, 'errno': failure.errno, 'fd': U64, 'logical_api_events': events}
    except RuntimeError as failure:
        codes = {'RETIREMENT_UNSAFE_LAUNCH_LOCK': 4, 'RETIREMENT_LAUNCH_LOCK_REPLACED': 9}
        require(str(failure) in codes, 'unexpected original lock failure')
        return {'code': codes[str(failure)], 'errno': 0, 'fd': U64, 'logical_api_events': events}


def native(owner, fixture, create, exclusive, borrowed):
    request = b'HJLCOP01' + Q(1, 0 if borrowed else 1, fixture.request_job, fixture.request_borrowed,
                              int(create), int(exclusive), 0)
    source = ctypes.create_string_buffer(request, len(request))
    output = ctypes.create_string_buffer(bytes([0xa5]) * 96, 96)
    workspace = ctypes.create_string_buffer(bytes([0x5a]) * 1024, 1024)
    code = owner(source, len(request), output, 96, workspace, 1024)
    words = list(struct.unpack('<12Q', bytes(output)))
    require(bytes(source) == request, 'native owner modified source')
    require(words[0] == 0 and words[1] == code and words[7] == 10 and words[11] == 0, 'native terminal ABI differs')
    return {'code': code, 'errno': words[2], 'fd': words[4], 'words': words,
            'input': PIN(request), 'output': PIN(bytes(output)), 'workspace': PIN(bytes(workspace))}


CONTENDER = '''import errno,fcntl,json,os,sys
fd=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
try:
 try:fcntl.flock(fd,(fcntl.LOCK_EX if sys.argv[2]=='exclusive' else fcntl.LOCK_SH)|fcntl.LOCK_NB);result={'acquired':True,'errno':0}
 except OSError as failure:result={'acquired':False,'errno':failure.errno}
finally:os.close(fd)
print(json.dumps(result,sort_keys=True))
'''


def contend(path, mode):
    child = subprocess.run([sys.executable, '-I', '-B', '-c', CONTENDER, str(path), mode],
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    require(child.returncode == 0, ('contender failed', child.stderr.decode(errors='replace')))
    result = json.loads(child.stdout)
    require(result['acquired'] or result['errno'] in (errno.EAGAIN, errno.EACCES), 'unexpected contender outcome')
    return result


def worker(args):
    case = json.loads(args.case)
    build = json.loads((args.build / 'BUILD.json').read_bytes())
    path = Path(build['owner_path'])
    require(PIN(path.read_bytes()) == build['owner'], 'lock native image changed')
    library = ctypes.CDLL(str(path))
    owner = library.retirement_lock_owner
    owner.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
    owner.restype = ctypes.c_uint32
    functions = (args.build / 'authoring/reference_functions.py').read_bytes()
    outcomes = []
    for implementation in ('native', 'original'):
        fixture = Fixture(args.output / implementation, case['kind'], case['borrowed'], case.get('holder'))
        before = descriptor_inventory(fixture.root)
        handed = None
        try:
            result = (native(owner, fixture, case['create'], case['exclusive'], case['borrowed'])
                      if implementation == 'native' else original(functions, fixture, case['create'], case['exclusive'], case['borrowed']))
            after = descriptor_inventory(fixture.root)
            result['descriptor_inventory_before'] = before
            result['descriptor_inventory_after'] = after
            if result['code'] == 0:
                handed = result['fd']
                require(handed in after and set(before) <= set(after), 'successful fd ownership lost')
                require(not os.get_inheritable(handed), 'successful fd missing CLOEXEC')
                if case['borrowed']:
                    require(handed == fixture.borrowed_fd and before == after, 'borrowed validation changed descriptor ownership')
                    if implementation == 'native':
                        require(result['words'][5:7] == [1, 0], 'borrowed success claimed newly acquired lock')
                else:
                    require(set(after) - set(before) == {handed}, 'open owner did not hand off exactly one fd')
                    require(fcntl.fcntl(handed, fcntl.F_GETFL) & os.O_NONBLOCK, 'open owner lost NONBLOCK')
                    if implementation == 'native':
                        require(result['words'][5:7] == [2, 1], 'open success missing lock/fd handoff evidence')
                    result['contenders_while_held'] = {mode: contend(fixture.path, mode) for mode in ('shared', 'exclusive')}
                    require(not result['contenders_while_held']['exclusive']['acquired'], 'other process acquired exclusive lock during handoff')
                    require(result['contenders_while_held']['shared']['acquired'] is (not case['exclusive']), 'shared contender compatibility differs')
                    os.close(handed)
                    handed = None
                    if not case.get('holder'):
                        result['contender_after_caller_close'] = contend(fixture.path, 'exclusive')
                        require(result['contender_after_caller_close']['acquired'], 'caller close did not release handed-off lock')
            else:
                require(before == after, 'failed owner leaked or closed a caller descriptor')
                if implementation == 'native' and not case['borrowed'] and result['words'][3] > 1:
                    require(result['words'][5] == 3, 'opened descriptor failure lacks successful cleanup disposition')
            require(descriptor_inventory(fixture.root) == before, 'final caller descriptor inventory differs')
        finally:
            if handed is not None and not case['borrowed']:
                os.close(handed)
            rollback = fixture.rollback()
        result['rollback'] = rollback
        outcomes.append(result)
    actual, expected = outcomes
    require((actual['code'], actual['errno']) == (expected['code'], expected['errno']), 'original/native outcome differs')
    require(actual['words'][3] == len(expected['logical_api_events']), 'HIA issued count differs from original logical APIs')
    return {'case': case, 'native': actual, 'original': expected,
            'kernel_syscall_trace_claimed': False, 'actual_two_process_flock_controls': actual['code'] == 0 and not case['borrowed']}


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
    require(build['status'] == 'PASS' and build['actual_syscall_execution_qualified'] is False, 'unexpected build qualification domain')
    captured = {Path(path): identity for path, identity in build['captured_inputs'].items()}
    captured[Path(__file__).resolve()] = PIN(Path(__file__).read_bytes())
    captured[args.build / 'BUILD.json'] = PIN((args.build / 'BUILD.json').read_bytes())
    for path, identity in captured.items():
        require(PIN(path.read_bytes()) == identity, 'build/qualifier source changed')
    cases = []
    def add(label, kind='valid', create=False, exclusive=True, borrowed=False, holder=None):
        cases.append(dict(label=label, kind=kind, create=create, exclusive=exclusive, borrowed=borrowed, holder=holder))
    for create in (False, True):
        for exclusive in (False, True):
            add('existing-' + str(int(create)) + '-' + str(int(exclusive)), create=create, exclusive=exclusive)
            add('missing-' + str(int(create)) + '-' + str(int(exclusive)), kind='missing', create=create, exclusive=exclusive)
    for kind in ('mode-644', 'mode-000', 'mode-1600', 'hardlink', 'symlink', 'dangling-symlink', 'fifo', 'directory', 'invalid-job-fd'):
        add(kind, kind=kind)
    for holder in ('shared', 'exclusive'):
        for exclusive in (False, True):
            add('contended-' + holder + '-' + str(int(exclusive)), exclusive=exclusive, holder=holder)
    for kind in ('valid', 'mode-644', 'hardlink', 'borrowed-replaced', 'borrowed-symlink', 'borrowed-missing', 'borrowed-invalid-fd', 'invalid-job-fd'):
        add('validate-' + kind, kind=kind, borrowed=True, exclusive=False)
    rows = []
    for case in cases:
        directory = args.output / case['label']
        directory.mkdir()
        command = [sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--build', str(args.build),
                   '--output', str(directory), '--case', json.dumps(case, sort_keys=True)]
        started = time.monotonic_ns()
        child = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        (directory / 'stdout.log').write_bytes(child.stdout)
        (directory / 'stderr.log').write_bytes(child.stderr)
        require(child.returncode == 0, (case['label'], child.returncode, child.stderr.decode(errors='replace')))
        result = json.loads(child.stdout)
        result['owner'] = {'command': command, 'returncode': child.returncode, 'timeout_seconds': 20,
                           'elapsed_ns': time.monotonic_ns() - started, 'stdout': PIN(child.stdout), 'stderr': PIN(child.stderr)}
        rows.append(result)
        with (args.output / 'cases.jsonl').open('a') as stream:
            stream.write(json.dumps(result, sort_keys=True) + '\n')
    for path, identity in captured.items():
        require(PIN(path.read_bytes()) == identity, 'terminal source changed')
    report = {'schema': 'hepta.runtime.retirement-lock.basic-real-effects.v1', 'status': 'PASS',
              'cases': len(rows), 'observations': rows, 'source': build['source'], 'policy': build['policy'], 'owner': build['owner'],
              'inputs': {str(path): identity for path, identity in captured.items()}, 'terminal_inputs_rechecked': True,
              'actual_open_fstat_stat_flock_close_effects_executed': True,
              'successful_descriptor_handoff_and_caller_close_executed': True,
              'failure_descriptor_inventory_and_borrowed_ownership_compared': True,
              'two_process_flock_competition_executed': True, 'all_private_fixtures_rolled_back': True,
              'kernel_syscall_trace_qualified': False, 'kernel_fault_injection_qualified': False,
              'after_syscall_source_mutation_qualified': False, 'post_lock_replacement_qualified': False,
              'python_signal_callback_bridge_qualified': False, 'complete_lock_owner_qualification': False,
              'public_route_registered': False, 'retirement_fence_owner_complete': False, 'production_qualified': False}
    (args.output / 'QUALIFICATION.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'basic_real_filesystem_cases': len(rows), 'complete_lock_owner_qualification': False}), flush=True)


if __name__ == '__main__':
    main()
