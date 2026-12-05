#!/usr/bin/env python3
"""Check an admitted recovery ELF at its real fdatasync exit boundary.

This component regression uses only caller-owned fixture directories and
ptraces only its own children. It neither builds nor installs a candidate.
All artifact identities must come from the retained producer receipts.
"""
from pathlib import Path
import argparse
import ctypes
import hashlib
import json
import os
import signal
import stat
import struct
import sys
import time

class Registers(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        'r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax '
        'rip cs eflags rsp ss fs_base gs_base ds es fs gs').split()]

LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.ptrace.restype = ctypes.c_long

def ptrace(request, pid, address=0, data=0):
    ctypes.set_errno(0)
    value = ctypes.c_void_p(data) if isinstance(data, int) else data
    result = LIBC.ptrace(ctypes.c_uint(request), ctypes.c_uint(pid), ctypes.c_void_p(address), value)
    if result == -1:
        raise OSError(ctypes.get_errno(), 'ptrace ' + str(request))
    return result

def pin(path):
    raw = ordinary_bytes(path)
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def ordinary_bytes(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise ValueError('single-link ordinary input required: ' + str(path))
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    def identity(value):
        return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
                value.st_size, value.st_mtime_ns, value.st_ctime_ns)
    with os.fdopen(descriptor, 'rb') as stream:
        if identity(os.fstat(stream.fileno())) != identity(before):
            raise ValueError('input changed while opening: ' + str(path))
        raw = stream.read()
        if identity(os.fstat(stream.fileno())) != identity(before):
            raise ValueError('input changed during full read: ' + str(path))
    if identity(path.lstat()) != identity(before) or len(raw) != before.st_size:
        raise ValueError('input name changed during full read: ' + str(path))
    return raw

def admit_artifacts(args):
    """Bind physical source -> AUTHOR -> native image -> PACKAGE -> full ELF."""
    inventory = {}
    def read(path, expected_sha256, expected_bytes=None):
        path = path.absolute()
        if not isinstance(expected_sha256, str) or len(expected_sha256) != 64 or any(
                char not in '0123456789abcdef' for char in expected_sha256):
            raise ValueError('invalid expected SHA256: ' + str(path))
        raw = ordinary_bytes(path)
        actual = {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
        if actual['sha256'] != expected_sha256 or (
                expected_bytes is not None and actual['bytes'] != expected_bytes):
            raise ValueError('artifact identity differs: ' + str(path))
        if str(path) in inventory and inventory[str(path)] != actual:
            raise ValueError('inconsistent artifact bindings: ' + str(path))
        inventory[str(path)] = actual
        return raw
    author = json.loads(read(args.authored / 'AUTHOR.json', args.author_sha256))
    if author.get('schema') != 'hepta.runtime.jobs-audit-recovery-author.v1':
        raise ValueError('requires the original recovery author schema')
    required = {
        'authoring/jobs_audit_event/author_append.py',
        'authoring/jobs_audit_event/event.pseudo',
        'authoring/jobs_audit_recovery/author.py',
        'authoring/jobs_audit_recovery/kernel.S',
        'authoring/jobs_audit_recovery/recovery.pseudo',
        'authoring/public_publication_v1/source_support.py',
        'native/directory_errno.hepta',
    }
    if set(author['source_inputs']) != required or author.get('production_activated') is not False:
        raise ValueError('requires the complete recovery author input inventory')
    for relative, expected in author['source_inputs'].items():
        read(args.runtime / relative, expected['sha256'], expected['bytes'])
    recovery_pin = author['source_inputs']['authoring/jobs_audit_recovery/recovery.pseudo']
    if recovery_pin['sha256'] != args.source_sha256:
        raise ValueError('expected recovery source differs from the producer')
    manifest = json.loads(read(args.manifest, args.manifest_sha256))
    if tuple(manifest.get(name) for name in (
            'schema', 'abi', 'buffer_profile', 'qualification', 'target', 'image', 'standalone')) != (
            'hepta.runtime.native-module.v1', 'hepta.runtime.borrowed-bytes.linux-x86_64.v1',
            'history.v1', 'original_native_cold_admission', 'linux-x86_64', 'module.image.bin', None):
        raise ValueError('requires an admitted Linux x86-64 native callable module')
    source_pin = author['source']
    if source_pin['sha256'] != manifest['source_sha256']:
        raise ValueError('compiler source does not match the recovery author')
    read(args.authored / 'jobs_audit_recovery.hepta', source_pin['sha256'], source_pin['bytes'])
    source_name = manifest['source']
    if not isinstance(source_name, str) or Path(source_name).name != source_name:
        raise ValueError('compiler source must be an ordinary sibling name')
    read(args.manifest.parent / source_name, source_pin['sha256'], source_pin['bytes'])
    read(args.manifest.parent / 'module.image.bin', manifest['image_sha256'])
    package = json.loads(read(args.package / 'PACKAGE.json', args.package_sha256))
    if package.get('schema') != 'hepta.runtime.jobs-audit-recovery-executable.v1' or package.get('installed') is not False:
        raise ValueError('requires the original component package receipt')
    if package.get('read_only_intent_inspection') or package.get('sealed_intent_evidence_export'):
        raise ValueError('requires the recovery image, not a diagnostic image')
    if package['compiler_manifest_sha256'] != args.manifest_sha256:
        raise ValueError('package compiler manifest differs')
    for name in ('compiler_commit', 'compiler_sha256', 'source_sha256', 'image_sha256'):
        if package[name] != manifest[name]:
            raise ValueError('package/compiler binding differs: ' + name)
    kernel_pin = author['source_inputs']['authoring/jobs_audit_recovery/kernel.S']
    if package['kernel_sha256'] != kernel_pin['sha256']:
        raise ValueError('package syscall kernel differs from author input')
    read(args.package / 'kernel.S', kernel_pin['sha256'], kernel_pin['bytes'])
    read(args.package / 'module.image.bin', manifest['image_sha256'])
    if package['elf_sha256'] != args.elf_sha256:
        raise ValueError('expected ELF differs from package receipt')
    binary = args.package.absolute() / 'hia-audit-recover'
    elf = read(binary, args.elf_sha256, package['elf_bytes'])
    if elf[:7] != b'\x7fELF\x02\x01\x01' or struct.unpack_from('<HH', elf, 16) != (2, 62):
        raise ValueError('requires a Linux x86-64 executable ELF')
    phoff = struct.unpack_from('<Q', elf, 32)[0]
    entsize, count = struct.unpack_from('<HH', elf, 54)
    if entsize != 56 or count == 0 or phoff + entsize * count > len(elf):
        raise ValueError('invalid native ELF program headers')
    for index in range(count):
        kind, flags = struct.unpack_from('<II', elf, phoff + index * entsize)
        if kind == 3 or (kind == 1 and flags & 3 == 3):
            raise ValueError('unexpected interpreter or writable executable segment')
    if not os.access(binary, os.X_OK):
        raise ValueError('native ELF is not executable')
    return binary, inventory

def recheck_artifacts(inventory):
    for name, expected in inventory.items():
        if pin(Path(name)) != expected:
            raise ValueError('admitted artifact changed during controls: ' + name)

def packet(operation=0, receipt=None):
    value = bytearray(128 if receipt is None else receipt)
    value[:8] = b'HIARRQ01'
    struct.pack_into('<Q', value, 8, operation)
    return bytes(value)

def invoke(binary, expected_image, root, request, mutation, output, label):
    if pin(binary) != expected_image:
        raise ValueError('native path differs from admitted producer identity')
    audit = root / 'audit'
    sink = audit / 'events.jsonl'
    original_inode = (sink.stat().st_dev, sink.stat().st_ino)
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    request_r, request_w = os.pipe()
    output_r, output_w = os.pipe()
    error_r, error_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            os.dup2(request_r, 0); os.dup2(output_w, 1); os.dup2(error_w, 2)
            os.dup2(root_fd, 3); os.set_inheritable(3, True)
            os.closerange(4, 65536)
            ptrace(0, 0)
            os.execve(binary, [str(binary)], {'LANG': 'C', 'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'})
        except BaseException as error:
            os.write(2, (type(error).__name__ + ': ' + str(error)).encode())
            os._exit(125)
    for fd in (root_fd, request_r, output_w, error_w): os.close(fd)
    os.write(request_w, request); os.close(request_w)
    started = time.monotonic(); deadline = started + 20
    finished = False; events = []; changed = False; entry = True
    def wait():
        while time.monotonic() < deadline:
            got, status = os.waitpid(pid, os.WNOHANG)
            if got: return status
            time.sleep(0.001)
        raise TimeoutError('owned native trace exceeded the case deadline')
    try:
        status = wait()
        assert os.WIFSTOPPED(status) and os.WSTOPSIG(status) == signal.SIGTRAP, status
        ptrace(0x4200, pid, 0, 1 | 0x00100000)  # TRACESYSGOOD | EXITKILL
        # This PID is the child returned by our own fork, stopped by its
        # PTRACE_TRACEME exec. Read the kernel's executed file descriptor,
        # rather than trusting the executable pathname across the exec window.
        executed_path = Path('/proc') / str(pid) / 'exe'
        executed_fd = os.open(executed_path, os.O_RDONLY | os.O_CLOEXEC)
        with os.fdopen(executed_fd, 'rb') as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size != expected_image['bytes']:
                raise ValueError('executed image extent/type differs from admitted producer')
            executed_raw = stream.read()
            after = os.fstat(stream.fileno())
        attributes = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        if any(getattr(before, name) != getattr(after, name) for name in attributes):
            raise ValueError('actual executed image changed during full read')
        actual_pin = {'bytes': len(executed_raw), 'sha256': hashlib.sha256(executed_raw).hexdigest()}
        if actual_pin != expected_image:
            raise ValueError('actual executed image differs from admitted producer identity')
        actual_executed_elf = {**actual_pin, 'pid': pid, 'device': before.st_dev,
            'inode': before.st_ino, 'mode': stat.S_IMODE(before.st_mode),
            'link_count': before.st_nlink, 'observation': 'owned child initial exec SIGTRAP',
            'source': str(executed_path), 'matches_producer_identity': True}
        ptrace(24, pid)
        while True:
            status = wait()
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                finished = True; returncode = os.waitstatus_to_exitcode(status); break
            assert os.WIFSTOPPED(status), status
            stop = os.WSTOPSIG(status); delivered = 0
            if stop == (signal.SIGTRAP | 0x80):
                regs = Registers(); ptrace(12, pid, 0, ctypes.byref(regs))
                if not entry and regs.orig_rax == 75 and regs.rax == 0:
                    held = (Path('/proc') / str(pid) / 'fd' / str(regs.rdi)).stat()
                    if (held.st_dev, held.st_ino) == original_inode:
                        event = {'syscall': 'fdatasync', 'boundary': 'successful syscall exit',
                            'pid': pid, 'fd': regs.rdi, 'device': held.st_dev, 'inode': held.st_ino,
                            'extent_after_sync': held.st_size, 'mutation': mutation}
                        if mutation and not changed:
                            if mutation == 'sink_swap':
                                sink.rename(audit / 'retained-original.jsonl')
                                sink.write_bytes(b'torn'); sink.chmod(0o600)
                            elif mutation == 'directory_swap':
                                audit.rename(root / 'retained-audit'); audit.mkdir(mode=0o700)
                                sink.write_bytes(b'torn'); sink.chmod(0o600)
                            elif mutation == 'active_regular':
                                marker = audit / '.hia-intent.active'
                                marker.write_bytes(b'pending'); marker.chmod(0o600)
                            elif mutation == 'active_dangling':
                                (audit / '.hia-intent.active').symlink_to('missing-target')
                            elif mutation == 'inplace': sink.write_bytes(b'torn')
                            elif mutation in ('sidecar_remove', 'sidecar_swap'):
                                sidecars = list(audit.glob('.events-recovery-v1-*'))
                                assert len(sidecars) == 1
                                sidecar = sidecars[0]
                                if mutation == 'sidecar_remove':
                                    sidecar.unlink()
                                else:
                                    old = sidecar.read_bytes()
                                    sidecar.rename(audit / 'retained-original-sidecar')
                                    sidecar.write_bytes(old); sidecar.chmod(0o600)
                            else: raise ValueError(mutation)
                            changed = True
                        event['mutation_applied'] = changed; events.append(event)
                entry = not entry
            elif stop != signal.SIGTRAP: delivered = stop
            ptrace(24, pid, 0, delivered)
        stdout = os.read(output_r, 4096); stderr = os.read(error_r, 4096)
        assert len(stdout) == 128 and not stderr, (returncode, stdout, stderr)
        assert stdout[:8] == b'HIARRW01'
        if mutation: assert changed, 'actual audit fdatasync was not reached'
        if pin(binary) != expected_image:
            raise ValueError('native path changed after the actual invocation')
        row = {'label': label, 'binary': {'path': str(binary), **pin(binary)},
            'actual_executed_elf': actual_executed_elf,
            'returncode': returncode, 'status': struct.unpack_from('<Q', stdout, 8)[0],
            'receipt_words': list(struct.unpack('<16Q', stdout)), 'seconds': time.monotonic() - started,
            'actual_syscall_boundaries': events, 'current_named_bytes': sink.read_bytes().hex(),
            'current_named_inode': sink.stat().st_ino, 'original_inode': original_inode[1],
            'native_binary_executed': True, 'source_interpreter_used': False}
        for stream, raw in (('stdout', stdout), ('stderr', stderr), ('request', request)):
            (output / (label + '.' + stream)).write_bytes(raw)
            row[stream] = pin(output / (label + '.' + stream))
        return stdout, row
    finally:
        if not finished:
            try: os.kill(pid, signal.SIGKILL)
            except ProcessLookupError: pass
            try: os.waitpid(pid, 0)
            except ChildProcessError: pass
        os.close(output_r); os.close(error_r)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--source-sha256', required=True)
    parser.add_argument('--authored', type=Path, required=True)
    parser.add_argument('--author-sha256', required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--package', type=Path, required=True)
    parser.add_argument('--package-sha256', required=True)
    parser.add_argument('--elf-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if sys.flags.optimize or sys.platform != 'linux' or os.uname().machine != 'x86_64':
        raise ValueError('requires Linux x86-64 Python with assertions enabled')
    binary, inventory = admit_artifacts(args)
    expected_image = inventory[str(binary)]
    os.umask(0o077); output = args.output.absolute(); output.mkdir(mode=0o700); rows = []
    def fixture(name, raw):
        root = output / name; root.mkdir(mode=0o700); (root / 'audit').mkdir(mode=0o700)
        path = root / 'audit/events.jsonl'; path.write_bytes(raw); path.chmod(0o600)
        return root
    clean_cases = (
        ('clean', b'{}\n', None), ('empty', b'', None),
        ('clean-sink-swap', b'{}\n', 'sink_swap'),
        ('clean-directory-swap', b'{}\n', 'directory_swap'),
        ('clean-active-regular', b'{}\n', 'active_regular'),
        ('clean-active-dangling', b'{}\n', 'active_dangling'),
        ('clean-inplace', b'{}\n', 'inplace'), ('empty-sink-swap', b'', 'sink_swap'))
    for label, raw, mutation in clean_cases:
        root = fixture(label, raw); _, row = invoke(binary, expected_image, root, packet(), mutation, output, label)
        expected = (0, 0) if mutation is None else (2, 2)
        row['expected_returncode_status'] = list(expected)
        row['control_passed'] = (row['returncode'], row['status']) == expected; rows.append(row)
    commit_mutations = (None, 'sink_swap', 'directory_swap', 'active_regular',
                        'active_dangling', 'sidecar_remove', 'sidecar_swap')
    for mutation in commit_mutations:
        label = 'commit-' + (mutation or 'unchanged'); root = fixture(label, b'{}\ntorn')
        prepared, pre = invoke(binary, expected_image, root, packet(), None, output, label + '-prepare')
        pre['control_passed'] = (pre['returncode'], pre['status']) == (0, 3); rows.append(pre)
        assert pre['control_passed'], pre
        sidecars = list((root / 'audit').glob('.events-recovery-v1-*'))
        assert len(sidecars) == 1 and sidecars[0].read_bytes() == b'{}\ntorn'
        receipt, row = invoke(binary, expected_image, root, packet(1, prepared), mutation, output, label)
        expected = (0, 1) if mutation is None else (3, 4)
        row['expected_returncode_status'] = list(expected)
        row['prepared_provenance_preserved'] = receipt[16:] == prepared[16:]
        row['control_passed'] = ((row['returncode'], row['status']) == expected
                                 and row['prepared_provenance_preserved']); rows.append(row)
    recheck_artifacts(inventory)
    report = {'schema': 'hia.audit-recovery-native-terminal-boundary-controls.v2',
        'artifact_inventory': inventory, 'artifact_terminal_readback': True,
        'driver': {'path': str(Path(__file__).absolute()), **pin(Path(__file__))},
        'original_native_invocations': 18, 'added_sidecar_cases': 2, 'added_native_invocations': 4,
        'binary': {'path': str(binary), **pin(binary)},
        'controls': rows, 'passed': sum(row['control_passed'] for row in rows), 'total': len(rows),
        'actual_native_execution': True, 'source_interpreter_qualification': False,
        'product_terminal_boundary_passed': all(row['control_passed'] for row in rows),
        'observed_false_successes': sum(any(event['mutation_applied'] for event in row['actual_syscall_boundaries'])
                                       and row['status'] in (0, 1) for row in rows),
        'whole_qualified': False}
    (output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in (
        'passed', 'total', 'observed_false_successes', 'product_terminal_boundary_passed', 'whole_qualified')}, sort_keys=True))
    return 0 if report['passed'] == report['total'] else 1

if __name__ == '__main__':
    raise SystemExit(main())
