#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise the actual Apple borrowed entry and refuse unsafe native metadata."""
from pathlib import Path
import argparse
import ctypes
import hashlib
import importlib.util
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from macho_boundary import inspect_dylib, host_profile
from macho_loader import loader_class

SHA = lambda raw: hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('runtime', 'manifest', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    args = parser.parse_args()
    host = host_profile()
    args.output.mkdir(parents=True, exist_ok=False)
    native = loader_class(args.runtime)(args.manifest, manifest_sha256=SHA(args.manifest.read_bytes()))
    before = native.image_path.read_bytes()
    rows = []
    # Real mappings behind overlapping cases make a failure observable without
    # pretending that the foreign ABI can validate arbitrary mapped addresses.
    buffers = [ctypes.create_string_buffer(4096) for _ in range(3)]
    pointers = [ctypes.addressof(b) for b in buffers]
    request = b'SVDOBS01' + struct.pack('<5Q', 1, 0, 0, 1, 1) + b'xoe'
    cases = []
    for i in range(3):
        values = [pointers[0], len(request), pointers[1], 512, pointers[2], 1024]
        values[i * 2] = 0
        cases.append(('nonnull-length-null-pointer-' + str(i), values))
        values = [pointers[0], len(request), pointers[1], 512, pointers[2], 1024]
        values[i * 2:i * 2 + 2] = [(1 << 64) - 16, 32]
        cases.append(('span-end-overflow-' + str(i), values))
    for a, b in ((0, 1), (0, 2), (1, 2)):
        for delta in (0, 1):
            values = [pointers[0], len(request), pointers[1], 512, pointers[2], 1024]
            values[b * 2] = values[a * 2] + delta
            cases.append(('overlap-' + str(a) + '-' + str(b) + '-' + str(delta), values))
    for name, values in cases:
        for b in buffers:
            ctypes.memset(b, 0xa7, 4096)
        ctypes.memmove(buffers[0], request, len(request))
        original = [b.raw for b in buffers]
        code = native._entry(*values)
        assert code == 0xffffffff and original == [b.raw for b in buffers], name
        rows.append({'case': name, 'passed': True, 'code': code, 'all_real_buffers_unchanged': True})
    assert native._entry(0, 0, 0, 0, 0, 0) == 0xffffffff
    rows.append({'case': 'empty-null-spans-reach-original-empty-frame-rejection', 'passed': True})
    spec = importlib.util.spec_from_file_location('retained_old_linux_loader', args.runtime / 'scripts/hia_native_loader.py')
    retained = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(retained)
    try:
        retained.NativeModule(args.manifest, manifest_sha256=SHA(args.manifest.read_bytes()))
    except ValueError as error:
        assert str(error) == 'native HIA module requires Linux x86-64 LP64'
    else:
        raise AssertionError('old Linux-only admission widened')
    rows.append({'case': 'old-linux-profile-still-refuses-Darwin', 'passed': True})
    controls, mutations = [], []
    for label, offset, value in [('x86-64-image', 4, 0x1000007), ('arm64e-subtype', 8, 2),
            ('executable-instead-of-dylib', 12, 2), ('truncated-command-size', 20, 0xffffffff),
            ('RPATH-load-command', 32, 0x8000001c)]:
        raw = bytearray(before)
        struct.pack_into('<I', raw, offset, value)
        mutations.append((label, bytes(raw)))
    raw = bytearray(before)
    assert struct.unpack_from('<I', raw, 32)[0] == 0x19
    struct.pack_into('<2I', raw, 32 + 56, 7, 7)
    mutations.append(('writable-executable-text', bytes(raw)))
    raw = bytearray(before)
    assert struct.unpack_from('<I', raw, 32 + 64)[0] > 0
    struct.pack_into('<I', raw, 32 + 72 + 64, 9)
    mutations.append(('constructor-section', bytes(raw)))
    # Mach-O may also spell f0 in the export trie. Mutate the one external
    # N_SECT symbol in LC_SYMTAB, leaving other records and all code intact.
    raw, at, changed = bytearray(before), 32, 0
    for _ in range(struct.unpack_from('<I', raw, 16)[0]):
        cmd, size = struct.unpack_from('<2I', raw, at)
        if cmd == 2:
            off, count, strings, extent = struct.unpack_from('<4I', raw, at + 8)
            for i in range(count):
                index, typ, section, desc, address = struct.unpack_from('<IBBHQ', raw, off + i * 16)
                if typ == 0xf and raw[strings + index:strings + index + 4] == b'_f0\0':
                    raw[strings + index:strings + index + 4] = b'_f1\0'
                    changed += 1
        at += size
    assert changed == 1
    mutations.append(('unknown-export', bytes(raw)))
    for name, raw in mutations:
        try:
            inspect_dylib(raw)
        except ValueError:
            controls.append({'case': name, 'passed': True})
        else:
            raise AssertionError(('invalid Mach-O admitted', name))
    assert native.image_path.read_bytes() == before
    native.close()
    report = dict(schema='hepta.runtime.macho-borrowed-boundary.qualification.v1', status='BOUNDARY_PASS',
        host=host, actual_native_abi_cases=rows, native_artifact_refusals=controls,
        image_sha256=SHA(before), manifest_sha256=SHA(args.manifest.read_bytes()),
        source_sha256=native.metadata['source_sha256'], native_apple_arm64_execution=True,
        kernel_sealed_image=False, code_owner='read-only ordinary file in private owned directory, dyld RX mapping',
        compiler_refinement_proved=False, full_selfhost_darwin_qualified=False,
        public_route_qualified=False, whole_runtime_replaced=False)
    (args.output / 'RESULT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
