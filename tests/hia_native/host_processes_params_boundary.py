#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the process parameter extent boundary against actual HIA outputs."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import types

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
U64 = (1 << 64) - 1
WRAPPER = r"""
.intel_syntax noprefix
.text
.global qualify_boundary
.type qualify_boundary,@function
qualify_boundary:
    push rbx
    push rbp
    push r12
    push r13
    sub rsp,80
    mov r13,rdi
    mov rbx,rsp
    lea r12,[rsp+64]
    mov [rbx+40],rsi
    mov [rbx+48],rdx
    mov qword ptr [rbx+56],0
    mov [r12+8],r8
    mov r11,rcx
    xor eax,eax
    mov [r11],rax
    mov [r11+8],rax
    mov [r11+16],rax
    mov [r11+24],rax
    mov rax,rdx
    mov ebp,85
    jmp runtime_grow_process_params_result
"""
EXITS = r"""
/* The extent admission is copied verbatim from the captured current engine. */
runtime_grow_extent_ready:
    cmp rax, [rbx + 40]
    ja runtime_grow_bad
    cmp qword ptr [r12 + 8], 0
    jne runtime_grow_bad
    mov [rbx + 56], rax
    mov rax, [rbx + 48]
    jmp runtime_grow_finish
/* Test-only exits observe decisions; they never perform engine allocation. */
runtime_grow_finish:
    mov qword ptr [r11],1
    mov rdx,[rbx+56]
    mov [r11+8],rdx
    mov [r11+16],rax
    jmp qualification_done
runtime_grow_resize_requested:
    mov qword ptr [r11],2
    mov [r11+8],rdx
    mov [r11+16],rsi
    jmp qualification_done
runtime_grow_resource:
    mov qword ptr [r11],3
    jmp qualification_done
runtime_grow_bad:
    mov qword ptr [r11],0
qualification_done:
    mov rax,[r11]
    add rsp,80
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
.section .note.GNU-stack,"",@progbits
"""


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'source', 'composition', 'image-manifest', 'corpus', 'engine', 'output'):
        ap.add_argument('--' + name, required=True, type=Path)
    args = ap.parse_args()
    root, out = args.runtime.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    captured = {}

    def read(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        captured[str(path)] = raw
        return raw

    src = read(args.source)
    proof = json.loads(read(args.composition))
    assert SHA(src) == proof['source']['sha256']
    assert proof['whole_original_boundary_inverse_exact']
    old = read(root / proof['original']['path'])
    assert SHA(old) == proof['original']['sha256']
    engine = read(args.engine)
    extent = EXITS.split('runtime_grow_extent_ready:\n', 1)[1].split('/* Test-only', 1)[0]
    assert ('runtime_grow_extent_ready:\n' + extent).encode() in engine
    corpus_raw = read(args.corpus)
    corpus = json.loads(corpus_raw)
    assert corpus['status'] == 'PASS_NATIVE_CANONICAL_MAP_PARAMS'
    assert corpus['exact_original_oracle_observations_bound']
    rows = corpus['corpus_rows']
    assert len(rows) == 110 and all(x['passed'] for x in rows)
    manifest_raw = read(args.image_manifest)
    manifest = json.loads(manifest_raw)
    image_path = args.image_manifest.resolve().parent / manifest['image']
    image_raw = read(image_path)
    assert SHA(image_raw) == manifest['image_sha256'] == corpus['image_sha256']
    helper_path = root / 'tests/hia_native/host_processes_params/qualify.py'
    helper = types.ModuleType('captured_params_qualifier')
    exec(compile(read(helper_path), str(helper_path), 'exec'), helper.__dict__)
    native = helper.Image(image_path, manifest['image_sha256'])
    libraries, built = {}, {}
    # The negative control changes only label/magic linkage; its original
    # prohibition of nonzero pagination is intentionally retained.
    baseline = old.replace(b'runtime_grow_host_params', b'runtime_grow_process_params')
    baseline = baseline.replace(b'0x3130305252504848 /* HHPRR001 */',
                                b'0x3130305252505048 /* HPPRR001 */')
    for name, body in [('candidate', src), ('old-pagination-control', baseline)]:
        assembly = WRAPPER.encode() + body + EXITS.encode()
        asm, obj, so = (out / (name + ext) for ext in ('.S', '.o', '.so'))
        asm.write_bytes(assembly)
        subprocess.run(['as', '--64', '-o', str(obj), str(asm)], check=True, capture_output=True)
        subprocess.run(['ld', '-shared', '-z', 'noexecstack', '-o', str(so), str(obj)], check=True, capture_output=True)
        lib = ctypes.CDLL(str(so))
        lib.qualify_boundary.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64,
                                        ctypes.c_void_p, ctypes.c_uint64]
        lib.qualify_boundary.restype = ctypes.c_uint64
        libraries[name] = lib
        built[name] = dict(assembly_sha256=SHA(assembly), elf_sha256=SHA(so.read_bytes()))

    def classify(raw, cap=None, code=256, pending=0, candidate=True):
        source = ctypes.create_string_buffer(raw)
        desc = (ctypes.c_uint64 * 4)()
        lib = libraries['candidate' if candidate else 'old-pagination-control']
        returned = lib.qualify_boundary(source, len(raw) if cap is None else cap,
                                         code, desc, pending)
        assert source.raw == raw + b'\0'
        result = list(desc)
        assert result[0] == returned and result[3] == 0
        return result[:3]

    def invoke(request, output=65536, workspace=None):
        if workspace is None:
            workspace = 65536 + max(512, len(request))
        source = ctypes.create_string_buffer(request)
        output_buffer = ctypes.create_string_buffer(output + 64)
        workspace_buffer = ctypes.create_string_buffer(workspace + 64)
        ctypes.memset(output_buffer, 0xa5, output + 64)
        ctypes.memset(workspace_buffer, 0x5a, workspace + 64)
        returned = native.entry(source, len(request), ctypes.addressof(output_buffer) + 32,
                                output, ctypes.addressof(workspace_buffer) + 32, workspace)
        assert source.raw == request + b'\0'
        for buffer, size, byte in [(output_buffer, output, b'\xa5'), (workspace_buffer, workspace, b'\x5a')]:
            assert buffer.raw[:32] == byte * 32 and buffer.raw[size + 32:] == byte * 32
        return returned, output_buffer.raw[32:32 + output]

    observations, controls, negative = [], [], []
    try:
        for row in rows:
            expected = row['expected']
            request = helper.wire(expected['canonical_json'].encode())
            code, raw = invoke(request)
            assert code == 256
            w = struct.unpack('<32Q', raw[:256])
            if expected['ok']:
                assert w[1] == 0
                value = dict(after_pid=w[3], limit=w[4], host=raw[256:256+w[7]].decode())
                assert value == expected['value']
                extent = 256 + w[7]
                # Original host boundary rejects any valid nonzero limit.
                assert classify(raw, candidate=False)[0] == 0
                negative.append(row['id'])
            else:
                assert w[1] == 1 and raw[256:256+w[9]].decode() == expected['error']
                extent = 256 + w[9]
            actual = classify(raw)
            assert actual == [1, extent, 256], row['id']
            assert classify(raw, cap=extent) == actual
            assert classify(raw, cap=extent-1)[0] == 0
            # These are actual HIA growth headers, not constructed promises.
            wc = 65536 + max(512, len(request))
            code2, wr = invoke(request, output=256, workspace=wc-1)
            assert code2 == 256 and classify(wr) == [2, wc, 1]
            if extent > 256:
                code3, gr = invoke(request, output=extent-1)
                assert code3 == 256 and classify(gr) == [2, extent, 2]
            observations.append(dict(id=row['id'], result=actual, output_sha256=SHA(raw),
                original_value_equal=True, actual_growth_admitted=True))
        success = struct.pack('<32Q', int.from_bytes(b'HPPRR001', 'little'), 0, 1, 0, 1,
                              *([0] * 27))
        assert classify(success) == [1, 256, 256]
        mutations = [(0, 0), (8, 5), (16, 0), (24, 1 << 32), (32, 0), (32, 129),
                     (56, U64), (72, 1), (80, 1)]
        mutations += [(offset, 1) for offset in [40, 48, 64, *range(88, 256, 8)]]
        for offset, value in mutations:
            b = bytearray(success);struct.pack_into('<Q', b, offset, value)
            assert classify(bytes(b))[0] == 0, (offset, value)
            controls.append(dict(offset=offset, value=value, rejected=True))
        for cap in (0, 1, 255):
            assert classify(success, cap=cap)[0] == 0
            controls.append(dict(capacity=cap, rejected=True))
        for code in (0, 255, 257, 0xffffffff):
            assert classify(success, code=code)[0] == 0
            controls.append(dict(code=code, rejected=True))
        assert classify(success, pending=1)[0] == 0
        controls.append(dict(outstanding_child=1, rejected=True))
        for status in (1, 2, 3, 4):
            b = bytearray(success);struct.pack_into('<Q', b, 8, status);struct.pack_into('<Q', b, 32, 0)
            for offset in (24, 32, 56):
                d = bytearray(b);struct.pack_into('<Q', d, offset, 1)
                assert classify(bytes(d))[0] == 0
                controls.append(dict(status=status, offset=offset, rejected=True))
        resource = bytearray(success);struct.pack_into('<Q', resource, 8, 4);struct.pack_into('<Q', resource, 32, 0)
        assert classify(bytes(resource)) == [3, 0, 0]
        assert negative
        for name, raw in captured.items():
            assert Path(name).read_bytes() == raw, name
        report = dict(schema='hepta.runtime.host-processes-params-boundary.qualification.v1',
            status='PASS', source_sha256=SHA(src), native_image_sha256=SHA(image_raw),
            corpus_sha256=SHA(corpus_raw), corpus_rows=observations, case_count=len(observations),
            controls=controls, negative_control_reproduced=negative, native_libraries=built,
            captured_inputs={p:dict(bytes=len(b),sha256=SHA(b)) for p,b in captured.items()},
            input_and_output_unchanged=True, actual_native_execution=True,
            original_extent_admission_exact=True, actual_engine_allocator_qualified=False,
            global_slots_assigned=False, public_registered=False)
        (out/'RESULT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        print(json.dumps(dict(status='PASS', cases=len(observations), controls=len(controls),
                             negative_control_cases=len(negative)),sort_keys=True))
    finally:
        native.close()


if __name__ == '__main__':
    main()
