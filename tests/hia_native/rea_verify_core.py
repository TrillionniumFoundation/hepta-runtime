#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise the actual closed HIA read/UniqueJson/verify owner on real files.

This is qualification transport only. It supplies no implementation of parsing,
file admission, canonicalization, hashing, numeric rendering or native results.
"""
from pathlib import Path
import argparse
import ctypes
import fcntl
import hashlib
import json
import mmap
import os
import struct
import sys
import tempfile
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from hia_native_loader import NativeModule
from rea_evidence_verify_cases import base_record

SHA = lambda raw: hashlib.sha256(raw).hexdigest()


class EmittedImage:
    def __init__(self, record):
        raw = Path(record['image']).read_bytes()
        assert len(raw) == record['image_bytes'] and SHA(raw) == record['image_sha256']
        descriptor = os.memfd_create('rea-verify-qualified-owner', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            with os.fdopen(os.dup(descriptor), 'wb') as handle:
                handle.write(raw)
            seals = 1 | 2 | 4 | 8
            fcntl.fcntl(descriptor, getattr(fcntl, 'F_ADD_SEALS', 1033), seals)
            assert fcntl.fcntl(descriptor, getattr(fcntl, 'F_GET_SEALS', 1034)) & seals == seals
            libc = ctypes.CDLL(None, use_errno=True)
            libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
            libc.mmap.restype = ctypes.c_void_p
            libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            libc.munmap.restype = ctypes.c_int
            self.address = libc.mmap(None, len(raw), mmap.PROT_READ | mmap.PROT_EXEC, mmap.MAP_PRIVATE, descriptor, 0)
            assert self.address not in (None, ctypes.c_void_p(-1).value)
            self.size = len(raw)
            self.libc = libc
        finally:
            os.close(descriptor)

    def close(self):
        assert self.libc.munmap(self.address, self.size) == 0


class Core:
    def __init__(self, manifest, expected):
        raw = Path(manifest).read_bytes()
        assert SHA(raw) == expected
        self.record = json.loads(raw)
        self.modules = {name: NativeModule(row['manifest'], manifest_sha256=row['manifest_sha256'])
                        for name, row in self.record['modules'].items()}
        self.owner = EmittedImage(self.record['owner'])
        self.descriptor = EmittedImage(self.record['descriptor'])
        self.sha = EmittedImage(self.record['sha'])
        code = {name: module._address for name, module in self.modules.items()}
        desc = {name: self.descriptor.address + offset for name, offset in zip(self.record['descriptor']['roles'], self.record['descriptor']['entries'])}
        pointers = [code[name] if name != 'sha' else self.sha.address
                    for name in ['flow', 'verify', 'canonical', 'sha', 'js', 'number', 'finish', 'unique', 'span_number', 'error', 'file']]
        pointers += [desc['create'], desc['step'], desc['destroy']]
        self.table = ctypes.create_string_buffer(struct.pack('<8s16Q', b'HRRVTB01', 1, *pointers, 0), 136)
        entries = {name: self.owner.address + offset for name, offset in zip(self.record['owner']['roles'], self.record['owner']['entries'])}
        self.create = ctypes.CFUNCTYPE(ctypes.c_int64, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p)(entries['create'])
        self.step = ctypes.CFUNCTYPE(ctypes.c_int64, ctypes.c_void_p)(entries['step'])
        self.state = ctypes.CFUNCTYPE(ctypes.c_int64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64)(entries['state'])
        self.result = ctypes.CFUNCTYPE(ctypes.c_int64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64)(entries['result'])
        self.read = ctypes.CFUNCTYPE(ctypes.c_int64, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64)(entries['read_text'])
        self.destroy = ctypes.CFUNCTYPE(ctypes.c_int64, ctypes.c_void_p)(entries['destroy'])

    def run(self, path, roots, hook=None):
        path = os.fsencode(path)
        roots = [os.fsencode(root) for root in roots]
        wire = struct.pack('<8s3Q', b'HREAFPL1', 1, len(path), len(roots)) + path
        wire += b''.join(struct.pack('<Q', len(root)) + root for root in roots)
        source = ctypes.create_string_buffer(wire, len(wire))
        table_before = bytes(self.table)
        context = self.create(source, len(wire), self.table)
        assert context > 0, ('create', context)
        steps = 0
        started = time.monotonic()
        try:
            while True:
                if hook is not None:
                    hook(context, steps)
                status = self.step(context)
                steps += 1
                assert status >= 0, ('step-error', status)
                if status:
                    break
                assert steps < 1000000, ('step bound', steps)
            state = ctypes.create_string_buffer(64)
            assert self.state(context, state, 64) == 64
            record = struct.unpack('<8s7Q', state.raw)
            frame = ctypes.create_string_buffer(128)
            count = self.result(context, frame, 128)
            if status not in (1, 2):
                raise AssertionError(dict(status=status, state=record, result=count,
                    frame=frame.raw.hex(), flow=ctypes.string_at(context + 4096, 704).hex(),
                    action=ctypes.string_at(context + 94208, 256).hex(),
                    request=ctypes.string_at(context + 24576, 256).hex()))
            assert count == 128
            result = struct.unpack('<8s15Q', frame.raw)
            assert result[0] == b'HRRVFR01' and result[2] == (0 if status == 1 else 2)
            text_size = result[14]
            assert text_size > 0
            parts = []
            offset = 0
            while offset < text_size:
                output = ctypes.create_string_buffer(min(65536, text_size - offset))
                count = self.read(context, offset, output, len(output))
                assert count == len(output)
                parts.append(output.raw)
                offset += count
            assert source.raw == wire and bytes(self.table) == table_before
            return status, b''.join(parts), dict(steps=steps, seconds=time.monotonic() - started,
                                                input_sha256=SHA(wire), result_sha256=SHA(frame.raw))
        finally:
            assert self.destroy(context) == 0

    def close(self):
        self.owner.close()
        self.descriptor.close()
        self.sha.close()
        for module in self.modules.values():
            module.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', type=Path, required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    core = Core(args.core, args.sha256)
    rows = []
    before_fds = sorted(os.listdir('/proc/self/fd'))
    before_tasks = sorted(os.listdir('/proc/self/task'))
    try:
        with tempfile.TemporaryDirectory(prefix='rea-verify-real-files-') as temporary:
            directory = Path(temporary)
            sample = directory / 'evidence.json'
            sample.write_text(json.dumps(base_record(), ensure_ascii=False, separators=(',', ':')))
            cases = [
                ('original-base', sample, [directory], None),
                ('relative-path', 'evidence.json', [directory], 'REA native inspection requires an absolute local path'),
                ('empty-roots', sample, [], 'REA inspection denied: no controller workspace roots configured'),
                ('relative-root', sample, ['relative', directory], 'REA inspection denied: configured workspace root must be absolute'),
                ('outside-root', sample, [directory / 'different'], 'REA inspection denied: path is outside controller workspace roots'),
                ('root-itself', directory, [directory], 'REA inspection requires a regular file, not a workspace root'),
                ('missing-file', directory / 'missing', [directory], 'REA inspection denied: unsafe or missing file component'),
                ('missing-root', directory / 'missing-root' / 'file', [directory / 'missing-root'], 'cannot open configured workspace ' + str(directory / 'missing-root')),
            ]
            for label, path, roots, expected in cases:
                status, text, row = core.run(path, roots)
                if expected is not None:
                    assert status == 2 and text == expected.encode(), (label, status, text)
                else:
                    parsed = json.loads(text)
                    assert status == 1 and parsed['status'] == 'subset_digest_verified'
                    assert parsed['evidence_id'] == base_record()['evidence_id']
                    assert parsed['rea_full_schema_qualified'] is False
                row.update(label=label, status=status, bytes=len(text), sha256=SHA(text))
                (args.output / (label + '.txt')).write_bytes(text)
                rows.append(row)
                print(json.dumps(row), flush=True)
            for label, payload, expected in [
                ('duplicate', b'{"x":1,"x":2}', 'REA evidence must have no duplicate JSON object keys'),
                ('nested-duplicate', b'{"x":{"k":0,"k":null}}', 'REA evidence must have no duplicate JSON object keys'),
                ('invalid-json', b'{"x":', 'REA evidence must have no duplicate JSON object keys'),
                ('rawvalue-is-ordinary', json.dumps({'$serde_json::private::RawValue': sample.read_text()}, separators=(',', ':')).encode(), 'REA Evidence requires field evidence_id (even when null)'),
            ]:
                target = directory / (label + '.json')
                target.write_bytes(payload)
                status, text, row = core.run(target, [directory])
                assert status == 2 and text == expected.encode(), (label, status, text)
                row.update(label=label, status=status, bytes=len(text), sha256=SHA(text))
                (args.output / (label + '.txt')).write_bytes(text)
                rows.append(row)
                print(json.dumps(row), flush=True)
        assert sorted(os.listdir('/proc/self/fd')) == before_fds
        assert sorted(os.listdir('/proc/self/task')) == before_tasks
        result = dict(state='PASS', cases=len(rows), core_sha256=args.sha256,
                      actual_file_unique_json_verify_executed=True, descriptors_and_threads_retired=True,
                      full_original_rust_differential_pass=False, public_gateway_qualified=False)
    except BaseException as error:
        result = dict(state='FAIL', cases=len(rows), error=repr(error), core_sha256=args.sha256)
        raise
    finally:
        core.close()
        (args.output / 'observations.json').write_text(json.dumps(rows, indent=2, sort_keys=True) + '\n')
        (args.output / 'terminal.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
        print(json.dumps(result), flush=True)


if __name__ == '__main__':
    main()
