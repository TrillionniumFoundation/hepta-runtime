# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit NativeRead EXEC-stop custody under the original owner and deadlines."""
import ctypes as _nrc_ctypes
import errno as _nrc_errno
import fcntl as _nrc_fcntl
import hashlib as _nrc_hashlib
import json as _nrc_json
import os as _nrc_os
import platform as _nrc_platform
import select as _nrc_select
import signal as _nrc_signal
import stat as _nrc_stat
import sys as _nrc_sys
import threading as _nrc_threading
import time as _nrc_time
_NRC_PROTOCOL = 'hepta.hia.native-read-connected-exec.selection.v1'
_NRC_RECEIPT = 'hepta.hia.native-read-connected-exec-custody.v1'
_NRC_SEIZE, _NRC_DETACH = (16902, 17)
_NRC_OPTIONS, _NRC_EVENT_EXEC = (16 | 1048576, 4)
_NRC_SELECTION = None
_nrc_libc = _nrc_ctypes.CDLL(None, use_errno=True)
_nrc_libc.ptrace.argtypes = [_nrc_ctypes.c_ulong, _nrc_ctypes.c_ulong, _nrc_ctypes.c_void_p, _nrc_ctypes.c_void_p]
_nrc_libc.ptrace.restype = _nrc_ctypes.c_long

class NativeReadConnectedCancelled(RuntimeError):
    pass

def _nrc_require(value, message):
    if not value:
        raise ValueError('connected NativeRead v1: ' + message)

def _nrc_sha(value):
    return type(value) is str and len(value) == 64 and all((c in '0123456789abcdef' for c in value))

def bind_hia_native_read_connected_exec(selection):
    global _NRC_SELECTION
    fields = {'schema', 'protocol', 'source_sha256', 'reference_bundle_sha256', 'projected_process_sha256', 'projected_job_sha256', 'projected_start_sha256', 'original_start_sha256', 'manager_scope'}
    _nrc_require(type(selection) is dict and set(selection) == fields and (selection['schema'] == _NRC_PROTOCOL) and (type(selection['protocol']) is int) and (selection['protocol'] == 1) and (selection['manager_scope'] == 'none') and all((_nrc_sha(selection[key]) for key in fields if key.endswith('_sha256'))), 'compiled selection differs')
    _nrc_require(_NRC_SELECTION is None or _NRC_SELECTION == selection, 'compiled source was rebound')
    _NRC_SELECTION = dict(selection)

def _nrc_selection(request):
    _nrc_require(_NRC_SELECTION is not None, 'compiled source binding is absent')
    actual = request.get('hia_native_read_exec_protocol')
    _nrc_require(type(actual) is dict and actual == _NRC_SELECTION and (type(actual.get('protocol')) is int), 'explicit original execution selection differs')
    _nrc_require('hia_worker_exec_protocol' not in request, 'Legacy execution selection cannot enter NativeRead')
    _nrc_require(request.get('platform') == 'linux' and request.get('execution_mode') == 'operator' and (type(request.get('timeout_seconds')) is int) and (request['timeout_seconds'] == 20), 'original operator platform or outer deadline differs')
    return dict(actual)

def _nrc_pin(raw):
    return {'bytes': len(raw), 'sha256': _nrc_hashlib.sha256(raw).hexdigest()}

def _nrc_guard(deadline, cancelled):
    if cancelled():
        raise NativeReadConnectedCancelled('connected NativeRead v1: original cancellation before release')
    if _nrc_time.monotonic() >= deadline:
        raise TimeoutError('connected NativeRead v1: original execution deadline expired')

def _nrc_stamp(info):
    return tuple((getattr(info, key) for key in ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')))

def _nrc_identity(info):
    return {'device': info.st_dev, 'inode': info.st_ino, 'uid': info.st_uid, 'gid': info.st_gid, 'mode': _nrc_stat.S_IMODE(info.st_mode), 'links': info.st_nlink, 'bytes': info.st_size}

def _nrc_image(fd, expected_sha, deadline, cancelled, sealed=False):
    _nrc_guard(deadline, cancelled)
    before = _nrc_os.fstat(fd)
    _nrc_require(_nrc_stat.S_ISREG(before.st_mode) and before.st_uid == _nrc_os.geteuid() and (_nrc_stat.S_IMODE(before.st_mode) == 320) and (64 <= before.st_size <= 8 << 20), 'complete entry extent or custody differs')
    if sealed:
        _nrc_require(_nrc_fcntl.fcntl(fd, _nrc_fcntl.F_GET_SEALS) == 15, 'reference is not the complete original sealed image')
    else:
        _nrc_require(before.st_nlink == 1, 'connected image is not singly linked')
    raw = bytearray()
    while len(raw) < before.st_size:
        _nrc_guard(deadline, cancelled)
        part = _nrc_os.pread(fd, min(65536, before.st_size - len(raw)), len(raw))
        _nrc_require(bool(part), 'entry ended before its captured extent')
        raw.extend(part)
    _nrc_require(not _nrc_os.pread(fd, 1, before.st_size), 'entry grew beyond its extent')
    _nrc_require(_nrc_hashlib.sha256(raw).hexdigest() == expected_sha and _nrc_stamp(_nrc_os.fstat(fd)) == _nrc_stamp(before), 'complete entry bytes or physical identity changed')
    _nrc_guard(deadline, cancelled)
    return (bytes(raw), before)

def _nrc_proc_text(path, limit, deadline, cancelled):
    _nrc_guard(deadline, cancelled)
    fd = _nrc_os.open(path, _nrc_os.O_RDONLY | _nrc_os.O_CLOEXEC | _nrc_os.O_NOFOLLOW | _nrc_os.O_NONBLOCK)
    primary = None
    try:
        raw = bytearray()
        while len(raw) <= limit:
            _nrc_guard(deadline, cancelled)
            part = _nrc_os.read(fd, min(4096, limit + 1 - len(raw)))
            if not part:
                return bytes(raw).decode('utf-8')
            raw.extend(part)
        raise ValueError('connected NativeRead v1: kernel observation exceeded its bound')
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            _nrc_os.close(fd)
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note('kernel descriptor close: ' + repr(error))

def _nrc_context(pid, deadline, cancelled):
    _nrc_require(type(pid) is int and pid > 0, 'invalid owned child identifier')
    prefix = '/proc/' + str(pid)
    status = _nrc_proc_text(prefix + '/status', 16384, deadline, cancelled)
    fields = {}
    for line in status.splitlines():
        key, separator, value = line.partition(':')
        if separator:
            _nrc_require(key not in fields, 'duplicate kernel status field')
            fields[key] = value.strip()
    proc_stat = _nrc_proc_text(prefix + '/stat', 16384, deadline, cancelled)
    name, separator, rest = proc_stat.rpartition(') ')
    _nrc_require(separator and name.split(' (', 1)[0] == str(pid), 'kernel child identity differs')
    tail = rest.split()
    selected = ('Uid', 'Gid', 'NoNewPrivs', 'CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb', 'Seccomp')
    _nrc_require(len(tail) > 19 and all((key in fields for key in selected)), 'kernel custody fields are incomplete')
    namespaces = {}
    for key in ('user', 'mnt', 'pid', 'cgroup'):
        _nrc_guard(deadline, cancelled)
        namespaces[key] = _nrc_os.readlink(prefix + '/ns/' + key)
    return {'pid': pid, 'parent_pid': int(tail[1]), 'process_group': int(tail[2]), 'session': int(tail[3]), 'start_ticks': tail[19], 'status': {key: fields[key] for key in selected}, 'profile': _nrc_proc_text(prefix + '/attr/current', 4096, deadline, cancelled).strip(), 'namespaces': namespaces, 'cgroup': _nrc_proc_text(prefix + '/cgroup', 16384, deadline, cancelled)}

def _nrc_ptrace(operation, pid, options=0):
    _nrc_ctypes.set_errno(0)
    result = _nrc_libc.ptrace(operation, pid, None, _nrc_ctypes.c_void_p(options))
    if result == -1:
        code = _nrc_ctypes.get_errno()
        raise OSError(code, _nrc_os.strerror(code))
    _nrc_require(result == 0, 'kernel ptrace returned an unexpected result')

def _nrc_write(fd, raw, deadline, cancelled):
    pending = memoryview(raw)
    while pending:
        _nrc_guard(deadline, cancelled)
        count = _nrc_os.write(fd, pending)
        _nrc_require(type(count) is int and 0 < count <= len(pending), 'write made invalid progress')
        pending = pending[count:]

def _nrc_copy(reference, digest, directory, deadline, cancelled):
    raw, sealed = _nrc_image(reference, digest, deadline, cancelled, sealed=True)
    before = _nrc_os.fstat(directory)
    _nrc_require(_nrc_stat.S_ISDIR(before.st_mode) and before.st_uid == _nrc_os.geteuid() and (_nrc_stat.S_IMODE(before.st_mode) == 448), 'original pinned job directory is not private')
    name = 'native-read-connected-image.v1'
    writer = image = None
    primary = None
    try:
        writer = _nrc_os.open(name, _nrc_os.O_WRONLY | _nrc_os.O_CREAT | _nrc_os.O_EXCL | _nrc_os.O_NOFOLLOW | _nrc_os.O_CLOEXEC, 384, dir_fd=directory)
        _nrc_write(writer, raw, deadline, cancelled)
        _nrc_os.fchmod(writer, 320)
        _nrc_os.fsync(writer)
        written = _nrc_os.fstat(writer)
        _nrc_require(written.st_nlink == 1 and written.st_size == len(raw), 'new connected file differs')
        _nrc_os.close(writer)
        writer = None
        _nrc_os.fsync(directory)
        image = _nrc_os.open(name, _nrc_os.O_RDONLY | _nrc_os.O_NOFOLLOW | _nrc_os.O_CLOEXEC | _nrc_os.O_NONBLOCK, dir_fd=directory)
        actual, info = _nrc_image(image, digest, deadline, cancelled)
        _nrc_require(_nrc_stamp(info) == _nrc_stamp(written) and actual == raw, 'new connected descriptor differs from its complete write')
        after = _nrc_os.fstat(directory)
        _nrc_require((before.st_dev, before.st_ino, before.st_uid, before.st_mode) == (after.st_dev, after.st_ino, after.st_uid, after.st_mode), 'original job directory identity changed')
        selected, image = (image, None)
        return (selected, raw, info, sealed)
    except BaseException as error:
        primary = error
        raise
    finally:
        for fd in (writer, image):
            if fd is not None:
                try:
                    _nrc_os.close(fd)
                except BaseException as error:
                    if primary is None:
                        raise
                    primary.add_note('connected copy close: ' + repr(error))

def _nrc_wait_ready(fd, deadline, cancelled):
    while True:
        _nrc_guard(deadline, cancelled)
        ready, _, _ = _nrc_select.select([fd], [], [], min(0.02, max(0.0, deadline - _nrc_time.monotonic())))
        if ready:
            _nrc_require(ready == [fd] and _nrc_os.read(fd, 2) == b'R', 'owned child readiness differs')
            return

def _nrc_same_context(birth, stopped):
    _nrc_require(birth == stopped, 'exec changed original process custody or security context')

def _nrc_verify_exec(child, image, selected, original, raw, birth, deadline, cancelled):
    stopped = _nrc_context(child.pid, deadline, cancelled)
    _nrc_same_context(birth, stopped)
    _nrc_guard(deadline, cancelled)
    mapped = _nrc_os.open('/proc/' + str(child.pid) + '/exe', _nrc_os.O_RDONLY | _nrc_os.O_CLOEXEC | _nrc_os.O_NONBLOCK)
    primary = None
    try:
        observed, actual = _nrc_image(mapped, selected.entry_sha256, deadline, cancelled)
        held = _nrc_os.fstat(image)
        _nrc_require((actual.st_dev, actual.st_ino) == (held.st_dev, held.st_ino) == (original.st_dev, original.st_ino), 'kernel executed a different connected inode')
        _nrc_require(observed == raw, 'mapped entry differs from the original sealed reference')
        reference, _ = _nrc_image(selected.image, selected.entry_sha256, deadline, cancelled, sealed=True)
        _nrc_require(reference == raw, 'original sealed reference changed')
        denied = None
        _nrc_os.fchmod(image, 448)
        try:
            _nrc_guard(deadline, cancelled)
            try:
                writer = _nrc_os.open('/proc/' + str(child.pid) + '/exe', _nrc_os.O_WRONLY | _nrc_os.O_CLOEXEC)
            except OSError as error:
                denied = error.errno
            else:
                _nrc_os.close(writer)
        finally:
            _nrc_os.fchmod(image, 320)
        _nrc_require(denied == _nrc_errno.ETXTBSY, 'kernel has not established immutable execution bytes')
        final, info = _nrc_image(mapped, selected.entry_sha256, deadline, cancelled)
        _nrc_require(final == raw and _nrc_identity(info) == _nrc_identity(actual), 'mapped image changed during write-exclusion verification')
        _nrc_same_context(birth, _nrc_context(child.pid, deadline, cancelled))
        return {'child': stopped, 'mapped_image': {**_nrc_pin(final), **_nrc_identity(info)}, 'kernel_write_open_errno': denied, 'kernel_exec_stop': _NRC_EVENT_EXEC, 'first_business_instruction_released': False}
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            _nrc_os.close(mapped)
        except BaseException as error:
            if primary is None:
                raise
            primary.add_note('mapped image close: ' + repr(error))

class HiaNativeReadConnectedChild:
    """Original direct-child fields."""

    def __init__(self, stdout, stderr):
        self.pid = None
        self.stdout, self.stderr = (stdout, stderr)
        self.returncode = None
        self.connected_exec_receipt = None

def _nrc_child_setup(image, selected, stdin_fd, environment, preexec, pipes, deadline):
    try:
        _nrc_os.setsid()
        for name in ('SIGPIPE', 'SIGXFZ', 'SIGXFSZ'):
            number = getattr(_nrc_signal, name, None)
            if number is not None:
                _nrc_signal.signal(number, _nrc_signal.SIG_DFL)
        _nrc_os.dup2(stdin_fd, 0, inheritable=True)
        _nrc_os.dup2(pipes['stdout_write'], 1, inheritable=True)
        _nrc_os.dup2(pipes['stderr_write'], 2, inheritable=True)
        preexec()
        _nrc_os.set_inheritable(image, False)
        keep = {0, 1, 2, image, pipes['ready_write'], pipes['gate_read'], pipes['error_write']}
        with _nrc_os.scandir('/proc/self/fd') as entries:
            opened = []
            for entry in entries:
                _nrc_require(len(opened) < 4096 and entry.name.isascii() and entry.name.isdigit(), 'descriptor inventory differs')
                opened.append(int(entry.name))
        for fd in opened:
            if fd not in keep:
                try:
                    _nrc_os.close(fd)
                except OSError as error:
                    if error.errno != _nrc_errno.EBADF:
                        raise
        _nrc_require(_nrc_os.write(pipes['ready_write'], b'R') == 1, 'child readiness publication failed')
        _nrc_os.close(pipes['ready_write'])
        _nrc_require(_nrc_os.read(pipes['gate_read'], 2) == b'G', 'original parent did not release the exec gate')
        _nrc_os.close(pipes['gate_read'])
        if _nrc_time.monotonic() >= deadline:
            raise TimeoutError('connected NativeRead v1: original child deadline expired')
        executable = '/proc/self/fd/' + str(image)
        _nrc_os.execve(executable, [selected.executable, *selected.arguments], environment)
    except BaseException as error:
        raw = (_nrc_json.dumps({'type': type(error).__name__, 'errno': getattr(error, 'errno', None), 'message': str(error)}, sort_keys=True) + '\n').encode()
        try:
            _nrc_os.write(pipes['error_write'], raw[:4096])
        except BaseException:
            pass
        _nrc_os._exit(127)

def _nrc_exec_event(child, deadline, cancelled):
    while True:
        _nrc_guard(deadline, cancelled)
        event = _nrc_os.waitid(_nrc_os.P_PID, child.pid, _nrc_os.WSTOPPED | _nrc_os.WEXITED | _nrc_os.WNOHANG | _nrc_os.WNOWAIT)
        if event is not None:
            _nrc_require(event.si_pid == child.pid, 'observed a foreign child')
            _nrc_require(event.si_code == _nrc_os.CLD_TRAPPED and event.si_status == _nrc_signal.SIGTRAP | _NRC_EVENT_EXEC << 8, 'kernel EXEC stop was not obtained')
            consumed = _nrc_os.waitid(_nrc_os.P_PID, child.pid, _nrc_os.WSTOPPED | _nrc_os.WNOHANG)
            _nrc_require(consumed is not None and consumed.si_pid == child.pid and (consumed.si_code == event.si_code) and (consumed.si_status == event.si_status), 'original EXEC stop custody was lost')
            return {'code': event.si_code, 'status': event.si_status}
        _nrc_time.sleep(min(0.002, max(0.0, deadline - _nrc_time.monotonic())))

class NativeReadConnectedLaunch:
    """The original observer alone adopts, signals, reaps and retires this child."""

    def __init__(self, selected, request, environment, cwd_fd, pump, job_directory, publish, cancelled):
        selection = _nrc_selection(request)
        _nrc_require(type(selected) is HiaCapturedNativeReadEntry and selected.anchor is None, 'only the exact original NativeRead capture is accepted')
        _nrc_require(_nrc_sys.platform == 'linux' and _nrc_platform.machine() == 'x86_64' and (_nrc_os.getuid() == _nrc_os.geteuid() > 0), 'unsupported platform or privileged identity')
        with _nrc_os.scandir('/proc/self/task') as tasks:
            actual_tasks = [entry.name for entry in tasks]
        _nrc_require(actual_tasks == [str(_nrc_os.getpid())] and _nrc_threading.active_count() == 1 and (_nrc_signal.getsignal(_nrc_signal.SIGCHLD) == _nrc_signal.SIG_DFL), 'original single-threaded child custody is unavailable')
        _nrc_require(type(request.get('args')) is list and tuple(request['args']) == selected.arguments and all((type(x) is str for x in request['args'])) and (environment == selected.native_environment), 'original NativeRead invocation differs')
        _nrc_require(type(pump) is NativeReadInputPipe and pump is selected.input_pipe and (selected.native_started_monotonic is not None) and (selected.deadline <= selected.capture_deadline) and (selected.deadline <= selected.native_started_monotonic + 3), 'original NativeRead pipe or absolute deadline differs')
        _nrc_require(type(pump.read_fd) is int and _nrc_stat.S_ISFIFO(_nrc_os.fstat(pump.read_fd).st_mode), 'NativeRead stdin must remain the original actual pipe')
        self.selected, self.request, self.environment = (selected, request, environment)
        self.cwd_fd, self.pump = (cwd_fd, pump)
        self.directory, self.publish, self.cancelled = (job_directory, publish, cancelled)
        self.deadline = selected.deadline
        self.child = None
        self.image = self.pidfd = None
        self.pipes = {}
        self.group_ready = self.exec_stopped = self.released = False
        self.closed = False
        self.raw = self.original = None
        self.receipt = {'schema': _NRC_RECEIPT, 'selection': selection, 'job_id': request['job_id'], 'request_digest': request['request_digest'], 'subject_sha256': selected.subject_sha256, 'reference_entry_sha256': selected.entry_sha256, 'stdin_sha256': selected.stdin_sha256, 'stdin_transport': 'original-bytes-pipe-v1', 'protocol': 1, 'original_deadline_monotonic': self.deadline, 'native_process_seconds': 3, 'cleanup_seconds': 3, 'gate_opened': False, 'ptrace_seized': False, 'first_business_instruction_released': False, 'business_success_proved': False, 'lease_release_authorized': False, 'automatic_retry': False}

    def spawn(self, preexec):
        _nrc_guard(self.deadline, self.cancelled)
        parent = _nrc_context(_nrc_os.getpid(), self.deadline, self.cancelled)
        _nrc_require(parent['status']['NoNewPrivs'] == '1' and bool(parent['profile']), 'original NNP or LSM context is absent')
        _nrc_require(_nrc_os.fstat(self.cwd_fd).st_ino > 0, 'original cwd descriptor is unavailable')
        self.receipt['parent_security_context'] = parent
        self.image, self.raw, self.original, sealed = _nrc_copy(self.selected.image, self.selected.entry_sha256, self.directory, self.deadline, self.cancelled)
        self.receipt['sealed_reference'] = {**_nrc_pin(self.raw), **_nrc_identity(sealed), 'seals': 15}
        self.receipt['connected_image'] = {**_nrc_pin(self.raw), **_nrc_identity(self.original)}
        self.receipt['entry_capture_schema'] = 'hepta.hia.worker-release-entry-capture.v2'
        for label in ('ready', 'gate', 'error', 'stdout', 'stderr'):
            read, write = _nrc_os.pipe2(_nrc_os.O_CLOEXEC)
            self.pipes[label + '_read'], self.pipes[label + '_write'] = (read, write)
            _nrc_require(read >= 3 and write >= 3, 'standard descriptors are absent')
        _nrc_os.set_blocking(self.pipes['error_read'], False)
        self.streams = {}
        for label in ('stdout', 'stderr'):
            stream = _nrc_os.fdopen(self.pipes[label + '_read'], 'rb')
            self.pipes.pop(label + '_read')
            self.streams[label] = stream
        self.child = HiaNativeReadConnectedChild(self.streams['stdout'], self.streams['stderr'])
        _nrc_guard(self.deadline, self.cancelled)
        stdin_fd = self.pump.read_fd
        pid = _nrc_os.fork()
        if pid == 0:
            try:
                _nrc_child_setup(self.image, self.selected, stdin_fd, self.environment, preexec, self.pipes, self.deadline)
            finally:
                _nrc_os._exit(127)
        self.child.pid = pid
        for key in ('ready_write', 'gate_read', 'error_write', 'stdout_write', 'stderr_write'):
            _nrc_os.close(self.pipes.pop(key))
        self.pidfd = _nrc_os.pidfd_open(pid, 0)
        self.receipt['pidfd_opened'] = True
        return self.child

    def prepare_stop(self):
        _nrc_require(self.child is not None and type(self.child.pid) is int, 'original child was not created')
        _nrc_wait_ready(self.pipes['ready_read'], self.deadline, self.cancelled)
        birth = _nrc_context(self.child.pid, self.deadline, self.cancelled)
        _nrc_require(birth['parent_pid'] == _nrc_os.getpid() and birth['process_group'] == self.child.pid and (birth['session'] == self.child.pid), 'child is not the original direct session leader')
        for key in ('status', 'profile', 'namespaces', 'cgroup'):
            _nrc_require(birth[key] == self.receipt['parent_security_context'][key], 'child security context changed before exec')
        self.group_ready = True
        self.receipt['child_birth'] = birth
        _nrc_guard(self.deadline, self.cancelled)
        _nrc_ptrace(_NRC_SEIZE, self.child.pid, _NRC_OPTIONS)
        self.receipt.update(ptrace_seized=True, ptrace_options=_NRC_OPTIONS)
        _nrc_guard(self.deadline, self.cancelled)
        _nrc_require(_nrc_os.write(self.pipes['gate_write'], b'G') == 1, 'original child exec gate write failed')
        self.receipt['gate_opened'] = True
        _nrc_os.close(self.pipes.pop('gate_write'))
        try:
            self.receipt['exec_stop_wait'] = _nrc_exec_event(self.child, self.deadline, self.cancelled)
        except BaseException as primary:
            try:
                raw = _nrc_os.read(self.pipes['error_read'], 4097)
                _nrc_require(len(raw) <= 4096, 'trusted child error exceeded bound')
                self.receipt['trusted_child_error'] = raw.decode('utf-8', errors='replace')
            except BlockingIOError:
                pass
            except BaseException as second:
                primary.add_note('trusted child diagnostic: ' + repr(second))
            raise
        self.receipt.update(_nrc_verify_exec(self.child, self.image, self.selected, self.original, self.raw, birth, self.deadline, self.cancelled))
        self.exec_stopped = True
        self.receipt['capture_complete_monotonic'] = _nrc_time.monotonic()
        _nrc_guard(self.deadline, self.cancelled)
        self.publish('native-read-connected-exec.json', self.receipt)
        _nrc_guard(self.deadline, self.cancelled)
        self.child.connected_exec_receipt = self.receipt

    def release(self):
        _nrc_require(self.exec_stopped and (not self.released) and (self.receipt.get('kernel_exec_stop') == _NRC_EVENT_EXEC) and (self.receipt['first_business_instruction_released'] is False), 'verified EXEC-stop custody is absent or consumed')
        _nrc_guard(self.deadline, self.cancelled)
        self.receipt['release_submitted_monotonic'] = _nrc_time.monotonic()
        self.exec_stopped = False
        _nrc_ptrace(_NRC_DETACH, self.child.pid)
        self.released = True
        self.receipt.update(ptrace_detach_returned=True, first_business_instruction_released=True, release_returned_monotonic=_nrc_time.monotonic())
        _nrc_guard(self.deadline, self.cancelled)
        self.publish('native-read-connected-exec-release.json', self.receipt)
        _nrc_guard(self.deadline, self.cancelled)

    def signal_original(self):
        _nrc_require(self.child is not None and type(self.child.pid) is int and (self.child.pid > 0), 'original signal target is unavailable')
        event = _nrc_os.waitid(_nrc_os.P_PID, self.child.pid, _nrc_os.WEXITED | _nrc_os.WNOHANG | _nrc_os.WNOWAIT)
        if event is not None:
            _nrc_require(event.si_pid == self.child.pid, 'foreign signal custody')
        if self.group_ready:
            _nrc_os.killpg(self.child.pid, _nrc_signal.SIGKILL)
            return 'original_session_group'
        if self.pidfd is not None:
            _nrc_signal.pidfd_send_signal(self.pidfd, _nrc_signal.SIGKILL)
        else:
            _nrc_os.kill(self.child.pid, _nrc_signal.SIGKILL)
        return 'original_direct_child_before_session_admission'

    def close(self):
        if self.closed:
            return
        self.closed = True
        failures = []
        descriptors = list(self.pipes.values()) + [self.image, self.pidfd]
        self.pipes = {}
        self.image = self.pidfd = None
        for fd in descriptors:
            if fd is not None:
                try:
                    _nrc_os.close(fd)
                except BaseException as error:
                    failures.append(error)
        if self.child is None or self.child.pid is None:
            for stream in getattr(self, 'streams', {}).values():
                try:
                    stream.close()
                except BaseException as error:
                    failures.append(error)
        if failures:
            primary = failures[0]
            for error in failures[1:]:
                primary.add_note('connected descriptor close: ' + repr(error))
            raise primary
