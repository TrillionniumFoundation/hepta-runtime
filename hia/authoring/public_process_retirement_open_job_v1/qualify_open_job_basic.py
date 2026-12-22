#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real directory walks, final creation, retained pins and cwd effect comparisons."""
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
import pathlib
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


def extents(wire):
    return len(wire) * 8 - 120, len(wire) * 2 + 1024


def request(raw, mode):
    return b'HJJOPN01' + Q(1, mode, len(raw)) + raw


def inventory():
    result = {}
    for name in os.listdir('/proc/self/fd'):
        try:
            fd = int(name)
            info = os.fstat(fd)
            result[fd] = {'dev': info.st_dev, 'ino': info.st_ino, 'mode': info.st_mode,
                          'flags': fcntl.fcntl(fd, fcntl.F_GETFL), 'inheritable': os.get_inheritable(fd)}
        except OSError as failure:
            if failure.errno not in (errno.ENOENT, errno.EBADF):
                raise
    return result


def identity(path):
    info = os.stat(path)
    return [info.st_dev, info.st_ino]


class Fixture:
    def __init__(self, root, kind, mode=1):
        self.root, self.kind, self.mode = root, kind, mode
        root.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.witness = b'unrelated workload bytes remain unchanged\n'
        (root / 'workload').write_bytes(self.witness)
        shared = root / 'shared'
        shared.mkdir(mode=0o700)
        self.shared = shared
        self.state = shared / ('job' if kind == 'missing-same-leaf-ancestor' else 'state')
        self.jobs = self.state / 'jobs'
        leaf = 'job'
        if kind == 'unicode':
            leaf = '工作'
        elif kind == 'filesystem-byte':
            leaf = os.fsdecode(b'job-\xff')
        elif kind == 'long-component':
            leaf = 'x' * 256
        self.job = self.jobs / leaf
        if kind not in ('missing-state', 'missing-same-leaf-ancestor'):
            self.state.mkdir(mode=0o700)
        if kind not in ('missing-state', 'missing-same-leaf-ancestor', 'missing-jobs'):
            self.jobs.mkdir(mode=0o700)
        if kind not in ('missing', 'missing-state', 'missing-same-leaf-ancestor', 'missing-jobs', 'long-component', 'nul-leaf'):
            self.job.mkdir(mode=0o700)
        self.relocated = None
        self.changed_mode = None
        for suffix, path in (('shared', self.shared), ('state', self.state), ('jobs', self.jobs), ('job', self.job)):
            if kind == 'symlink-' + suffix:
                moved = path.with_name(path.name + '-original')
                path.rename(moved)
                path.symlink_to(moved, target_is_directory=True)
                self.relocated = (path, moved, 'symlink')
            elif kind == 'file-' + suffix:
                moved = path.with_name(path.name + '-original')
                path.rename(moved)
                path.write_bytes(b'regular file must not become a directory\n')
                self.relocated = (path, moved, 'file')
            elif kind == 'mode-' + suffix:
                path.chmod(0o755)
                self.changed_mode = (path, 0o700)
        if kind in ('shared-search-only', 'shared-unsearchable'):
            shared.chmod(0o111 if kind == 'shared-search-only' else 0)
            self.changed_mode = (shared, 0o700)
        if kind == 'special-job-mode':
            self.job.chmod(0o2700)
            self.changed_mode = (self.job, 0o700)
        self.raw = os.fsencode(str(self.job))
        if kind == 'repeated-slashes':
            self.raw = b'//' + self.raw.replace(b'/shared/', b'///shared///') + b'///'
        elif kind == 'maximum-slashes':
            self.raw = b'/' * (65536 - len(self.raw)) + self.raw
        elif kind == 'dot':
            self.raw = os.fsencode(str(self.jobs)) + b'/./job'
        elif kind == 'dotdot':
            self.raw = os.fsencode(str(self.state)) + b'/jobs/../jobs/job'
        elif kind == 'relative':
            self.raw = b'relative/state/jobs/job'
        elif kind == 'wrong-jobs':
            self.raw = os.fsencode(str(self.state)) + b'/other/job'
        elif kind == 'too-few':
            self.raw = b'/jobs/job'
        elif kind == 'nul-leaf':
            self.raw += b'\0suffix'
        self.original_job_exists = self._job_exists()

    def _job_exists(self):
        try:
            return self.job.is_dir()
        except OSError as failure:
            if failure.errno not in (errno.ENAMETOOLONG, errno.EACCES, errno.ENOTDIR):
                raise
            return False

    def observe(self):
        result = {'job_exists': self._job_exists()}
        if result['job_exists']:
            info = self.job.stat()
            result['job'] = {'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode, 'uid': info.st_uid}
        return result

    def rollback(self):
        if self.changed_mode is not None:
            self.changed_mode[0].chmod(self.changed_mode[1])
        if self.relocated is not None:
            path, moved, kind = self.relocated
            if kind == 'file':
                require(path.read_bytes() == b'regular file must not become a directory\n', 'pre-existing regular ancestor changed')
            path.unlink()
            moved.rename(path)
        require((self.root / 'workload').read_bytes() == self.witness, 'unrelated workload bytes changed')
        shutil.rmtree(self.root)
        require(not self.root.exists(), 'private fixture rollback incomplete')
        return {'workload_witness_unchanged': True, 'private_fixture_removed': True, 'existing_modes_not_repaired_by_owner': True}


def original_target(functions, raw, mode, events=None):
    pins = []
    effects = {'created': 0, 'synced': 0, 'cwd': 0}
    def call(name, function):
        def wrapped(*args, **kwargs):
            event = {'role': name, 'no_kernel_embedded_nul': name == 'openat' and '\0' in str(args[0])}
            if events is not None:
                events.append(event)
            result = function(*args, **kwargs)
            if name == 'mkdirat':
                effects['created'] += 1
            elif name == 'fsync':
                effects['synced'] += 1
            elif name == 'fchdir':
                effects['cwd'] = 1
            return result
        return wrapped
    proxy = SimpleNamespace(**{name: getattr(os, name) for name in ('O_PATH', 'O_RDONLY', 'O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC')},
                            open=call('openat', os.open), fstat=call('fstat', os.fstat),
                            geteuid=call('geteuid', os.geteuid), mkdir=call('mkdirat', os.mkdir),
                            fsync=call('fsync', os.fsync), fchdir=call('fchdir', os.fchdir))
    namespace = {'os': proxy, 'pathlib': pathlib, 'stat': stat, 'sys': sys, '_hepta_directory_pins': pins,
                 '_retirement_fail': lambda code: (_ for _ in ()).throw(RuntimeError(code))}
    exec(compile(functions, '<unchanged-original-directory-functions>', 'exec'), namespace)
    def target(source, source_size, output, output_size, workspace, workspace_size):
        detail = 0
        try:
            if mode:
                namespace['_retirement_open_job'](os.fsdecode(raw))
            else:
                namespace['private_job_directory'](os.fsdecode(raw))
            code, error = 0, 0
        except OSError as failure:
            code, error, detail = 3, failure.errno, 1
        except ValueError as failure:
            require('null' in str(failure), 'unexpected original value error')
            code, error, detail = 10, 0, 3
        except SystemExit as failure:
            codes = {'unsafe remote job path': 1,
                     'remote job path must name a dedicated state/jobs/job directory': 2,
                     'unsafe remote state/jobs/job directory; existing permissions are never repaired': 3}
            require(str(failure) in codes, 'unexpected original directory refusal')
            code, error, detail = 4, 0, codes[str(failure)]
        except RuntimeError as failure:
            require(str(failure) == 'RETIREMENT_UNSAFE_JOB_DIRECTORY', 'unexpected original fallback refusal')
            code, error, detail = 9, 0, 3
        ctypes.memset(output, 0, output_size)
        frame = Q(0, code, error, 0, len(pins), pins[-1] if pins else U64, pins[-2] if len(pins) >= 2 else U64,
                  effects['created'], effects['synced'], effects['cwd'], 0, 11, detail, 0, int(bool(pins)), 0, *pins)
        ctypes.memmove(output, frame, len(frame))
        return code
    return target


def invoke(function, wire):
    output_size, workspace_size = extents(wire)
    source = ctypes.create_string_buffer(wire, len(wire))
    output = ctypes.create_string_buffer(bytes([0xa5]) * output_size, output_size)
    workspace = ctypes.create_string_buffer(bytes([0x5a]) * workspace_size, workspace_size)
    code = function(source, len(wire), output, output_size, workspace, workspace_size)
    require(bytes(source) == wire, 'directory owner changed source')
    words = list(struct.unpack_from('<16Q', bytes(output)))
    require(words[0] == 0 and words[1] == code and words[11] == 11, 'directory terminal ABI differs')
    count = words[4]
    require(count <= (output_size - 128) // 8, 'directory pin count exceeds output')
    pins = list(struct.unpack_from('<' + 'Q' * count, bytes(output), 128))
    return {'code': code, 'errno': words[2], 'words': words, 'pins': pins,
            'source': PIN(bytes(source)), 'output': PIN(bytes(output)), 'workspace': PIN(bytes(workspace))}


def load_owner(build):
    path = Path(build['owner_path'])
    require(PIN(path.read_bytes()) == build['owner'], 'directory owner image changed')
    library = ctypes.CDLL(str(path))
    owner = library.retirement_open_job_owner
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
    observations = []
    for implementation in ('native', 'original'):
        fixture = Fixture(args.output / implementation, case['kind'], case['mode'])
        cwd_owner = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        before_cwd = identity('.')
        before = inventory()
        events = []
        result = None
        try:
            function = owner if implementation == 'native' else original_target(functions, fixture.raw, case['mode'], events)
            result = invoke(function, request(fixture.raw, case['mode']))
            after = inventory()
            require(all(after.get(fd) == info for fd, info in before.items()), 'owner closed or changed a borrowed fd')
            require(set(after) - set(before) == set(result['pins']), 'directory pin vector does not cover all and only newly owned fds')
            require(len(set(result['pins'])) == len(result['pins']), 'directory pin vector repeats an fd')
            parts = [p for p in fixture.raw.split(b'/') if p]
            for index, fd in enumerate(result['pins']):
                require(stat.S_ISDIR(after[fd]['mode']) and not after[fd]['inheritable'], 'pin is not a CLOEXEC directory')
                require(bool(after[fd]['flags'] & os.O_PATH) == (index == 0 or index < len(parts) - 2),
                        'shared/private directory open access differs')
            require(result['words'][14] == int(bool(result['pins'])), 'pin ownership transfer flag differs')
            if result['code'] == 0:
                require(len(result['pins']) == len(parts) + 1 and result['words'][9] == 1, 'successful walk lost pins or cwd effect')
                require(identity('.') == identity(fixture.job), 'successful cwd differs from opened job')
            else:
                require(identity('.') == before_cwd, 'ordinary refused walk changed cwd')
            result['filesystem'] = fixture.observe()
            result['cwd_changed_observed'] = identity('.') != before_cwd
            result['directory_pin_metadata'] = [after[fd] for fd in result['pins']]
            result['logical_api_events'] = events if implementation == 'original' else None
        finally:
            os.fchdir(cwd_owner)
            if result is not None:
                for fd in reversed(result['pins']):
                    os.close(fd)
            require(inventory() == before, 'caller cleanup did not release exactly the transferred pins')
            os.close(cwd_owner)
            rollback = fixture.rollback()
        result['rollback'] = rollback
        result['all_returned_pins_closed_by_caller'] = True
        observations.append(result)
    actual, expected = observations
    require((actual['code'], actual['errno'], actual['words'][12]) ==
            (expected['code'], expected['errno'], expected['words'][12]), 'original/native failure class differs')
    require(actual['words'][4] == expected['words'][4] and actual['words'][7:10] == expected['words'][7:10],
            'original/native pins or effects differ')
    require(actual['words'][3] == sum(not e['no_kernel_embedded_nul'] for e in expected['logical_api_events']),
            'native syscall issue count differs from original APIs reaching the kernel')
    return {'case': case, 'native': actual, 'original': expected, 'actual_original_directory_comparison': True}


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
    require(build['status'] == 'PASS', 'directory build incomplete')
    captured = {Path(path): identity for path, identity in build['captured_inputs'].items()}
    for path in (Path(__file__).resolve(), args.build / 'BUILD.json'):
        captured[path] = PIN(path.read_bytes())
    for path, digest in captured.items():
        require(PIN(path.read_bytes()) == digest, 'directory qualification input changed')
    cases = []
    for kind in ('existing', 'missing'):
        for mode in (0, 1):
            cases.append({'kind': kind, 'mode': mode})
    for kind in ('missing-state', 'missing-jobs', 'missing-same-leaf-ancestor',
                 'symlink-shared', 'symlink-state', 'symlink-jobs', 'symlink-job',
                 'file-shared', 'file-state', 'file-jobs', 'file-job',
                 'mode-state', 'mode-jobs', 'mode-job', 'special-job-mode',
                 'shared-search-only', 'shared-unsearchable', 'unicode', 'filesystem-byte',
                 'long-component', 'repeated-slashes', 'maximum-slashes',
                 'dot', 'dotdot', 'relative', 'wrong-jobs', 'too-few', 'nul-leaf'):
        cases.append({'kind': kind, 'mode': 1})
    rows = []
    for case in cases:
        label = case['kind'] + '-' + str(case['mode'])
        output = args.output / label
        output.mkdir()
        command = [sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--build', str(args.build),
                   '--output', str(output), '--case', json.dumps(case)]
        started = time.monotonic_ns()
        child = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        (output / 'stdout.log').write_bytes(child.stdout)
        (output / 'stderr.log').write_bytes(child.stderr)
        require(child.returncode == 0, (label, child.returncode, child.stderr.decode(errors='replace')))
        row = json.loads(child.stdout)
        row['owner'] = {'command': command, 'returncode': 0, 'timeout_seconds': 20,
                        'elapsed_ns': time.monotonic_ns() - started, 'stdout': PIN(child.stdout), 'stderr': PIN(child.stderr)}
        rows.append(row)
        with (args.output / 'cases.jsonl').open('a') as stream:
            stream.write(json.dumps(row, sort_keys=True) + '\n')
        print(json.dumps({'completed_cases': len(rows), 'case': label}), flush=True)
    for path, digest in captured.items():
        require(PIN(path.read_bytes()) == digest, 'terminal directory input changed')
    report = {'schema': 'hepta.runtime.retirement-open-job.basic-real-effects.v1', 'status': 'PASS',
              'cases': len(rows), 'observations': rows, 'source': build['source'], 'policy': build['policy'], 'owner': build['owner'],
              'inputs': {str(p): d for p, d in captured.items()}, 'terminal_inputs_rechecked': True,
              'actual_directory_open_mkdir_fsync_fchdir_effects_executed': True,
              'partial_and_successful_ancestor_pins_transferred_and_caller_closed': True,
              'missing_ancestor_never_created': True, 'all_private_fixtures_rolled_back': True,
              'kernel_syscall_trace_qualified': False, 'kernel_fault_injection_qualified': False,
              'public_route_registered': False, 'retirement_fence_owner_complete': False, 'production_qualified': False}
    (args.output / 'QUALIFICATION.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': 'PASS', 'basic_real_directory_cases': len(rows)}), flush=True)


if __name__ == '__main__':
    main()
