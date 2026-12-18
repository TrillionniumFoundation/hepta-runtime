#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Finite native fill differential through an explicit development HIA compiler.

Compiler owners retain 20 wall/10 CPU/3 cleanup/256 MiB. Target owners retain
5 wall/2 CPU/3 alarm/3 cleanup/256 MiB. Earlier compiler cold qualification is
not transferred to this projection or to complete production components.
"""
from __future__ import annotations
import argparse
import ctypes
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import resource
import signal
import struct
import sys
import time
import types


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(raw):
    return {'bytes': len(raw), 'sha256': digest(raw)}


def wire(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def save(path, raw):
    with Path(path).open('xb') as stream:
        stream.write(raw)


def source_module(path):
    path = path.resolve(strict=True)
    raw = path.read_bytes()
    module = types.ModuleType('_explicit_fill_projection')
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    require(path.read_bytes() == raw, 'projection author changed during import')
    return module, raw


def fixture(p, prefix):
    """Complete classic six-C f0; all parameter decoding is byte-only HIA."""
    args = p.typed_parameters('v', ['readbuf', 'mutbuf', 'mutbuf'])
    operations = []
    for label, base in (('offset', 0), ('count', 8)):
        operations.append(p.constant(label + '_acc0', 'u64', 0))
        for i in range(8):
            suffix = label + '_' + str(i)
            operations.extend([
                p.constant(suffix + '_at', 'usize', base + i),
                p.instruction('buffer.load', ['v0', suffix + '_at'], [(suffix + '_byte', 'u8')]),
                p.instruction('int.cast', [suffix + '_byte'], [(suffix + '_wide', 'u64')], mode='wrap'),
                p.constant(suffix + '_shift', 'u64', i * 8),
                p.instruction('int.shl.checked', [suffix + '_wide', suffix + '_shift'], [(suffix + '_part', 'u64')]),
                p.instruction('bit.or', [label + '_acc' + str(i), suffix + '_part'],
                              [(label + '_acc' + str(i + 1), 'u64')]),
            ])
        operations.append(p.instruction('int.cast', [label + '_acc8'], [(label, 'usize')], mode='wrap'))
    operations.extend([
        p.constant('value_at', 'usize', 16),
        p.instruction('buffer.load', ['v0', 'value_at'], [('value', 'u8')]),
        p.constant('zero_at', 'usize', 0), p.constant('entered', 'u8', 90),
        p.instruction('buffer.store', ['v2', 'zero_at', 'entered']),
    ])
    if prefix:
        operations.extend([p.constant('prior_value', 'u8', 137),
                           p.instruction('buffer.store', ['v1', 'zero_at', 'prior_value'])])
    operations.extend([
        p.instruction('buffer.fill_range', ['v1', 'offset', 'count', 'value']),
        p.constant('one_at', 'usize', 1),
        p.instruction('buffer.store', ['v2', 'one_at', 'value']),
        p.instruction('int.cast', ['value'], [('wide_result', 'u64')], mode='wrap'),
        p.instruction('int.cast', ['wide_result'], [('result', 'u32')], mode='wrap'),
    ])
    return {'schema': 'hepta.hia.program.v8', 'module': 'fill_range_native_' + str(int(prefix)),
        'functions': [{'name': 'f0', 'params': args, 'returns': ['u32'],
            'effects': ['read', 'write', 'trap'], 'entry': 'b0',
            'blocks': [p.block('b0', args, operations, {'op': 'ret', 'values': ['result']})]}]}


def cases():
    rows = set()
    values = (0, 1, 127, 128, 255)
    for length in (0, 1, 2, 8, 17, 64):
        offsets = sorted({0, 1, max(0, length - 1), length, length + 1, 1 << 32, (1 << 64) - 1})
        counts = sorted({0, 1, length, (1 << 64) - 1})
        for a, offset in enumerate(offsets):
            for b, count in enumerate(counts):
                rows.add((length, offset, count, values[(a + b) % len(values)]))
    rows.update((8, 3, 1, value) for value in values)
    return sorted(rows)


def oracle(case, prefix):
    length, offset, count, value = case
    source = struct.pack('<QQB', offset, count, value)
    initial = bytes((i * 29 + 197) % 256 for i in range(length))
    output, workspace = bytearray(initial), bytearray(b'\x6d' * 32)
    workspace[0] = 90
    trapped = prefix and length == 0
    if prefix and not trapped:
        output[0] = 137
    if not trapped:
        trapped = offset > length or count > length - offset
    if not trapped:
        output[offset:offset + count] = bytes([value]) * count
        workspace[1] = value
    return source, initial, bytes(output), bytes(workspace), trapped


def limits(cpu):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    require(libc.prctl(4, 0, 0, 0, 0) == 0 and libc.prctl(3, 0, 0, 0, 0) == 0,
            'disposable child core dumps were not disabled')


def run_child(request_path, expected):
    raw = request_path.read_bytes()
    require(digest(raw) == expected, 'child request differs')
    request = json.loads(raw)
    limits(10 if request['mode'] == 'compile' else 2)
    sys.path.insert(0, request['hepta'])
    from experiments.hia_compiler_modules_v5_workspace.owner_selection import capture_file
    captures = [capture_file(Path(path), 1 << 20) for path in request['authors']]
    require(all(pin(item.raw) == request['authors'][str(item.path)] for item in captures),
            'qualification or projection author differs')
    folder = request_path.parent
    image = capture_file(Path(request['image']), 1 << 20)
    require(pin(image.raw) == request['image_pin'], 'selected image differs')
    if request['mode'] == 'compile':
        source = capture_file(folder / 'input.hepta', 1 << 20)
        require(pin(source.raw) == request['source_pin'], 'complete HIA fixture differs')
        from tools.qualify_hia_selfhost import compile_stage
        produced, receipt = compile_stage(folder, 'fixture', image.path, source.raw)
        for captured in (*captures, image, source):
            captured.recheck()
        save(folder / 'compile.json', wire({'image': str(produced), 'receipt': receipt,
            'input': pin(source.raw), 'compiler': pin(image.raw), 'source_rechecked': True}))
        return
    require(request['mode'] == 'target', 'unknown qualification child mode')
    signal.alarm(3)
    from experiments.hia_compiler_modules_v5_workspace.owned_native import OwnedRegion, disjoint
    source = bytes.fromhex(request['input_hex'])
    output_initial = bytes.fromhex(request['output_hex'])
    workspace_initial = b'\x6d' * 32
    fd = os.memfd_create('hia-fill-range-exact-image', os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    address = None
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
    libc.mmap.restype = ctypes.c_void_p
    libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    libc.munmap.restype = ctypes.c_int
    try:
        at = 0
        while at < len(image.raw):
            written = os.write(fd, image.raw[at:])
            require(written > 0, 'incomplete native image copy')
            at += written
        fcntl.fcntl(fd, getattr(fcntl, 'F_ADD_SEALS', 1033), 15)
        require(fcntl.fcntl(fd, getattr(fcntl, 'F_GET_SEALS', 1034)) & 15 == 15
                and os.pread(fd, len(image.raw) + 1, 0) == image.raw,
                'exact native image sealing differs')
        address = libc.mmap(None, len(image.raw), mmap.PROT_READ | mmap.PROT_EXEC,
                            mmap.MAP_PRIVATE, fd, 0)
        require(address not in (None, ctypes.c_void_p(-1).value)
                and ctypes.string_at(address, len(image.raw)) == image.raw,
                'sealed RX mapping differs')
        entry = ctypes.CFUNCTYPE(ctypes.c_uint64, *([ctypes.c_void_p, ctypes.c_uint64] * 3))(address)
        with (OwnedRegion(folder, 'owned-workspace-000-output.bin', source, 65536) as src,
              OwnedRegion(folder, 'owned-workspace-001-output.bin', output_initial, 65536) as out,
              OwnedRegion(folder, 'owned-workspace-001-workspace.bin', workspace_initial, 65536) as scratch):
            disjoint([(src.pointer - 16, src.size, 'source'), (out.pointer - 16, out.size, 'output'),
                      (scratch.pointer - 16, scratch.size, 'workspace'),
                      (address, len(image.raw), 'sealed-RX-image')])
            save(folder / 'entry.json', wire({'image': pin(image.raw), 'seals': 15,
                'RX_exact_before_entry': True, 'physical_regions_disjoint': True,
                'storage': {region.path.name: region.identity for region in (src, out, scratch)}}))
            started = time.monotonic_ns()
            returned = entry(src.pointer, len(source), out.pointer, len(output_initial), scratch.pointer, 32)
            elapsed = time.monotonic_ns() - started
            for region in (src, out, scratch):
                region.check()
                region.flush()
            require(src.bytes()[16:-16] == source
                    and ctypes.string_at(address, len(image.raw)) == image.raw
                    and os.pread(fd, len(image.raw) + 1, 0) == image.raw
                    and fcntl.fcntl(fd, getattr(fcntl, 'F_GET_SEALS', 1034)) & 15 == 15,
                    'source, RX image or seals changed')
            for captured in (*captures, image):
                captured.recheck()
            save(folder / 'returned.json', wire({'returned_full_u64': returned,
                'native_elapsed_ns': elapsed, 'source_unchanged': True,
                'RX_bytes_unchanged': True, 'exact_image_seals_retained': True}))
    finally:
        if address not in (None, ctypes.c_void_p(-1).value):
            require(libc.munmap(address, len(image.raw)) == 0, 'native mapping cleanup failed')
        os.close(fd)


def owned(root, folder, request, seconds):
    from tools.hia_selfhost_process_owner import run_owned
    request['hepta'] = str(root)
    raw = wire(request)
    path = folder / 'request.json'
    save(path, raw)
    result = run_owned([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
        '--child', str(path), '--request-sha256', digest(raw)], cwd=folder,
        env={'PATH': os.defpath, 'PYTHONDONTWRITEBYTECODE': '1'},
        stdout_path=folder / 'stdout.raw', stderr_path=folder / 'stderr.raw',
        receipt_path=folder / 'owner.json', qualification_seconds=seconds, cleanup_seconds=3)
    cleanup = result.get('cleanup', {})
    require(result.get('qualification_seconds') == seconds and result.get('cleanup_seconds') == 3
            and result.get('event_overflow') is False and result.get('timed_out') is False
            and result.get('exit_observed_before_deadline') is True
            and cleanup.get('complete') is True and cleanup.get('observed_echild') is True
            and cleanup.get('leader_reaped') is True and cleanup.get('remaining_direct_children') == []
            and cleanup.get('errors') == [] and cleanup.get('deadline_exceeded') is False,
            'original bounded owner did not completely reap its target: ' + str(folder))
    return result


def qualify(root, compiler, output):
    root, compiler = root.resolve(strict=True), compiler.resolve(strict=True)
    output = output.resolve()
    require(not output.is_relative_to(root), 'evidence must be outside current source tree')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    sys.path.insert(0, str(root))
    from hepta.hia_program import verify_program
    from hepta.hia_agent_assembly import render_assembly
    from hepta.hia_agent_buffers import reference_observation
    from tools.hia_selfhost_contract import validated_snapshot
    from experiments.hia_compiler_modules_v5_workspace.owner_selection import capture_file
    _contract, source_map = validated_snapshot(root)
    p, author_raw = source_module(Path(__file__).with_name('project_buffer_fill_range.py'))
    authors = {str(Path(__file__).resolve()): pin(Path(__file__).read_bytes()),
               str(Path(p.__file__).resolve()): pin(author_raw)}
    compiler_capture = capture_file(compiler, 1 << 20)
    save(output / 'source-map.json', wire(source_map))
    save(output / 'input-identity.json', wire({'authors': authors, 'compiler': pin(compiler_capture.raw),
        'compiler_path': str(compiler), 'hepta': str(root),
        'compiler_profile': 'explicit-development-semantic-oracle', 'cold_qualification_transferred': False}))
    started, observations, compilations = time.monotonic(), [], []
    for prefix in (False, True):
        original = verify_program(fixture(p, prefix))
        lowered, proof = p.project(original)
        variant = output / ('prior-write' if prefix else 'plain')
        variant.mkdir(mode=0o700)
        save(variant / 'PROJECTION.json', wire(proof))
        for name, checked in (('original', original), ('projected', lowered)):
            folder = variant / name
            folder.mkdir(mode=0o700)
            source = render_assembly(checked).encode()
            save(folder / 'input.hepta', source)
            owner = owned(root, folder, {'mode': 'compile', 'authors': authors,
                'image': str(compiler), 'image_pin': pin(compiler_capture.raw), 'source_pin': pin(source)}, 20)
            require(owner['status'] == 'OWNED_PROCESS_COMPLETED' and owner['returncode'] == 0,
                    'native HIA compiler refused the complete finite fixture: ' + str(folder))
            record = json.loads((folder / 'compile.json').read_bytes())
            image = capture_file(Path(record['image']), 1 << 20)
            compilations.append({'prefix': prefix, 'variant': name, 'source': pin(source),
                'image': pin(image.raw), 'compiler': pin(compiler_capture.raw), 'owner': owner})
            for index, case in enumerate(cases()):
                inputs, initial, expected_out, expected_workspace, trapped = oracle(case, prefix)
                vm = reference_observation(checked, {'function': 'f0', 'arguments': [
                    {'bytes_hex': inputs.hex()}, {'bytes_hex': initial.hex()}, {'bytes_hex': (b'\x6d' * 32).hex()}]},
                    (('f0', 65536),), steps=100000, heap=0)
                require(vm['status'] == ('trapped' if trapped else 'returned')
                        and (vm.get('trap_code') == 'bounds' if trapped else vm['values'] == [case[3]])
                        and [row['sha256'] for row in vm['buffers']] ==
                            list(map(digest, (inputs, expected_out, expected_workspace))),
                        'independent complete Core VM/oracle differs')
                call = folder / ('case-' + str(index).zfill(3))
                call.mkdir(mode=0o700)
                result = owned(root, call, {'mode': 'target', 'authors': authors,
                    'image': str(image.path), 'image_pin': pin(image.raw),
                    'input_hex': inputs.hex(), 'output_hex': initial.hex()}, 5)
                expected_code = -signal.SIGILL if trapped else 0
                require(result['returncode'] == expected_code
                        and result['status'] == ('QUALIFICATION_FAILED' if trapped else 'OWNED_PROCESS_COMPLETED'),
                        'actual native result or bounds signal differs: ' + str(call))
                entry = json.loads((call / 'entry.json').read_bytes())
                require(entry['image'] == pin(image.raw) and entry['seals'] == 15
                        and entry['RX_exact_before_entry'] is True
                        and entry['physical_regions_disjoint'] is True, 'native entry evidence differs')
                full_buffers = []
                for leaf, expected_bytes in zip(('owned-workspace-000-output.bin',
                        'owned-workspace-001-output.bin', 'owned-workspace-001-workspace.bin'),
                        (inputs, expected_out, expected_workspace)):
                    storage = capture_file(call / leaf, 65568)
                    info = storage.path.stat()
                    actual_identity = {'dev': info.st_dev, 'ino': info.st_ino, 'mode': info.st_mode,
                        'uid': info.st_uid, 'gid': info.st_gid, 'nlink': info.st_nlink, 'size': info.st_size}
                    require(actual_identity == entry['storage'][leaf]
                            and storage.raw == b'\xa7' * 16 + expected_bytes + b'\x7a' * 16,
                            'full shared buffer, guards or physical backing changed: ' + str(call))
                    full_buffers.append(pin(storage.raw))
                if not trapped:
                    returned = json.loads((call / 'returned.json').read_bytes())
                    require(type(returned['returned_full_u64']) is int
                            and returned['returned_full_u64'] == case[3]
                            and all(returned[key] is True for key in ('source_unchanged',
                                'RX_bytes_unchanged', 'exact_image_seals_retained')), 'returned native evidence differs')
                else:
                    require(not (call / 'returned.json').exists(), 'trapping native target reported a return')
                image.recheck()
                compiler_capture.recheck()
                observations.append({'prefix': prefix, 'variant': name, 'case': list(case),
                    'status': 'SIGILL_bounds' if trapped else 'returned', 'buffers': full_buffers,
                    'owner_receipt': pin((call / 'owner.json').read_bytes()),
                    'complete_reaping': True, 'vm_full_buffer_match': True})
                if len(observations) % 32 == 0:
                    print(json.dumps({'native_calls': len(observations), 'last': str(call)}), flush=True)
    require(len(compilations) == 4 and len(observations) == 4 * len(cases()), 'fixed actual call inventory differs')
    require(validated_snapshot(root)[1] == source_map, 'complete current compiler source changed')
    require(all(pin(Path(path).read_bytes()) == identity for path, identity in authors.items()),
            'projection or qualification author changed')
    compiler_capture.recheck()
    report = {'schema': 'hepta.runtime.fill-range-native-differential.v1',
        'status': 'FILL_RANGE_NATIVE_DIFFERENTIAL_PASS', 'authors': authors,
        'compiler': pin(compiler_capture.raw), 'compiler_source_map': pin(wire(source_map)),
        'compiler_profile': 'explicit-development-semantic-oracle',
        'compilations': compilations, 'observations': observations,
        'native_compiler_entries': 4, 'native_target_entries': len(observations),
        'SIGILL_bounds_entries': sum(row['status'] == 'SIGILL_bounds' for row in observations),
        'all_full_buffers_and_guards_match': True, 'all_owners_completely_reaped': True,
        'source_before_after_identical': True, 'elapsed_seconds': time.monotonic() - started,
        'compiler_owner_limits': {'wall': 20, 'cpu': 10, 'cleanup': 3, 'address_bytes': 256 << 20},
        'target_owner_limits': {'wall': 5, 'cpu': 2, 'alarm': 3, 'cleanup': 3, 'address_bytes': 256 << 20},
        'cold_qualification_transferred': False, 'complete_service_components_qualified': False,
        'native_bulk_frontend_added': False, 'public_default_changed': False}
    save(output / 'REPORT.json', wire(report))
    print(json.dumps({key: report[key] for key in ('status', 'native_compiler_entries',
          'native_target_entries', 'SIGILL_bounds_entries', 'elapsed_seconds')}), flush=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hepta', type=Path)
    parser.add_argument('--development-compiler', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--child', type=Path)
    parser.add_argument('--request-sha256')
    args = parser.parse_args()
    require(not sys.flags.optimize, 'qualification requires a nonoptimized process')
    if args.child:
        run_child(args.child.resolve(strict=True), args.request_sha256)
        return 0
    require(args.hepta is not None and args.development_compiler is not None and args.output is not None,
            'exact Hepta source, explicit development compiler and new output are required')
    try:
        qualify(args.hepta, args.development_compiler, args.output)
    except BaseException as error:
        if args.output.is_dir() and not (args.output / 'FAILURE.json').exists():
            save(args.output / 'FAILURE.json', wire({'status': 'HOLD',
                 'error': {'type': type(error).__name__, 'message': str(error)},
                 'no_native_qualification_inferred': True}))
        raise
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
