#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build actual HIA components and emitted ownership for read-only REA verify."""
from pathlib import Path
import argparse
import hashlib
import json
import struct
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from hia_native_build import NativeBuild, digest, json_bytes, write_new
from hia_native_loader import NativeModule

COMPILER_SHA = 'bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
SOURCES = {
    'flow': 'public_rea_verify_flow', 'error': 'public_rea_verify_error',
    'owner_packer': 'public_rea_verify_engine_packer',
    'file': 'rea_file_actor', 'descriptor_packer': 'rea_descriptor_packer',
    'unique': 'rea_unique_json', 'finish': 'rea_value_finish',
    'verify': 'rea_evidence_verify', 'canonical': 'rea_evidence_canonical',
    'sha_base': 'rea_sha256_stream', 'sha_lowering': 'rea_sha256_stream_lowering',
    'js': 'rea_js_number', 'number': 'serde_json', 'span_number': 'serde_json_span',
}


def compile_component(builder, root, role, source, existing=None):
    path = root / 'native' / (source + '.hepta')
    before = path.read_bytes()
    name = 'rea-verify-' + role.replace('_', '-') + '-' + digest(before)[:12]
    manifest = Path(existing).resolve(strict=True) if existing is not None else builder.root / 'modules' / name / 'manifest.json'
    if not manifest.exists():
        manifest = builder.compile(name, path, standalone=None)
    raw = manifest.read_bytes()
    meta = json.loads(raw)
    image = (manifest.parent / meta['image']).read_bytes()
    if (meta['compiler_sha256'] != COMPILER_SHA or meta['source_sha256'] != digest(before)
            or (manifest.parent / meta['source']).read_bytes() != before
            or meta['image_sha256'] != digest(image) or meta['standalone'] is not None
            or path.read_bytes() != before):
        raise ValueError('exact component construction changed: ' + role)
    record = dict(manifest=str(manifest), manifest_sha256=digest(raw),
                  source=str(path.relative_to(root)), source_sha256=digest(before),
                  image=str(manifest.parent / meta['image']), image_bytes=len(image), image_sha256=digest(image))
    print(json.dumps(dict(component=role, **record)), flush=True)
    return record


def emit(builder, role, source_record, request, cap, work, expected, header=0):
    with NativeModule(source_record['manifest'], manifest_sha256=source_record['manifest_sha256']) as module:
        raw = module.invoke(request, output_capacity=cap, workspace_capacity=work)
    expected(raw)
    image = raw[header:]
    folder = builder.root / 'products' / ('rea-verify-' + role + '-' + digest(image)[:12])
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / 'module.image.bin'
    if path.exists():
        if path.read_bytes() != image:
            raise ValueError('immutable emitted image differs')
    else:
        write_new(path, image)
        write_new(folder / 'emitted-frame.bin', raw)
        write_new(folder / 'input.bin', request)
    return dict(image=str(path), image_bytes=len(image), image_sha256=digest(image),
                emitted_frame_sha256=digest(raw), emitted_frame_bytes=len(raw),
                request_sha256=digest(request), emitter=source_record,
                runtime_python_required=False, assembler_used_in_construction=False)


def build_core(builder, root, manifests=None):
    root = root.resolve(strict=True)
    manifests = {} if manifests is None else manifests
    if set(manifests) - set(SOURCES):
        raise ValueError('unknown reused REA component role')
    modules = {role: compile_component(builder, root, role, source, manifests.get(role))
               for role, source in SOURCES.items()}
    comp_raw = (root / 'native/public_rea_verify_engine_packer_composition.json').read_bytes()
    comp = json.loads(comp_raw)
    owner_header = struct.pack('<' + 'Q' * (5 + len(comp['entries'])),
                              int.from_bytes(b'HRRVPK01', 'little'), 1,
                              comp['header_bytes'], comp['flat']['bytes'], *comp['entries'], 0)
    def owner_expected(raw):
        if (raw[:len(owner_header)] != owner_header or len(raw) != len(owner_header) + comp['flat']['bytes']
                or digest(raw[len(owner_header):]) != comp['flat']['sha256']):
            raise ValueError('actual HIA owner emitter differs from closed complete binding')
    owner = emit(builder, 'owner', modules['owner_packer'], b'HRRVPQ01' + struct.pack('<QQ', 1, 0),
                 len(owner_header) + comp['flat']['bytes'], 0, owner_expected, len(owner_header))
    owner.update(roles=comp['roles'], entries=comp['entries'], composition_sha256=digest(comp_raw))
    def descriptor_expected(raw):
        if (len(raw) != 2115 or digest(raw) != '04398f038a64471a5b6dad3774ba03f469c5d8a3e41a4f8191d5c60dc7a8ea68'
                or raw[:8] != b'HREAPK01' or struct.unpack_from('<7Q', raw, 8) != (2115, 2051, 0, 154, 1744, 1831, 0)):
            raise ValueError('actual retained HIA descriptor owner differs')
    descriptor = emit(builder, 'descriptor', modules['descriptor_packer'], b'HREAPQ01' + struct.pack('<QQ', 1, 0),
                      2115, 0, descriptor_expected, 64)
    descriptor.update(roles=['create', 'step', 'take', 'destroy'], entries=[0, 154, 1744, 1831])
    base = Path(modules['sha_base']['image']).read_bytes()
    if len(base) != 72900 or digest(base) != '6bd1286795ebad907ea49ece9992613680046f963e37582c61e3a2b0efba5bff':
        raise ValueError('retained direct B3 SHA image differs')
    def sha_expected(raw):
        if digest(raw) != '4d2f81a56f1600cad1f27ebc99fdf8ed1445624839b0b887e45a104327929c5b':
            raise ValueError('actual retained HIA SHA lowering differs')
    sha = emit(builder, 'sha', modules['sha_lowering'], b'HRSHST01' + struct.pack('<Q', len(base)) + base,
               1 << 20, 65536, sha_expected)
    builder._recheck()
    return dict(schema='hepta.runtime.public-rea-verify.core-construction.v1',
                compiler_commit=builder.identity['commit'], compiler_sha256=COMPILER_SHA,
                modules=modules, owner=owner, descriptor=descriptor, sha=sha,
                public_route_qualified=False, whole_runtime_qualified=False,
                runtime_python_required=False, assembler_used_in_product_construction=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'build_root'):
        parser.add_argument('--' + name.replace('_', '-'), type=Path, required=True)
    parser.add_argument('--compiler', type=Path)
    args = parser.parse_args()
    builder = NativeBuild(args.hepta, args.build_root)
    if args.compiler is not None:
        compiler = args.compiler.resolve(strict=True)
        if digest(compiler.read_bytes()) != COMPILER_SHA:
            raise ValueError('recovered actual fixed compiler differs')
        builder.compiler = compiler
        builder.compiler_sha256 = COMPILER_SHA
    result = build_core(builder, args.runtime)
    raw = json_bytes(result)
    path = builder.root / ('rea-verify-core-' + digest(raw)[:12] + '.json')
    if not path.exists():
        write_new(path, raw)
    print(json.dumps(dict(core=str(path), sha256=digest(raw))), flush=True)


if __name__ == '__main__':
    main()
