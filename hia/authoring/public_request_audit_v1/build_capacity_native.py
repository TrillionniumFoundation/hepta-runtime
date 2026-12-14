#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Freshly construct the separate dynamic-capacity HIA root request-audit daemon.

All 21 policy/codec roles and their HIA ELF packer are compiled independently.
The current development compiler is explicit; original production compiler,
complete cold and installed admission rules are not changed or substituted.
"""
from __future__ import annotations

import argparse
import ast
import base64
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import tempfile
import types

HERE = 'authoring/public_request_audit_v1/'
UPSTREAM = 'authoring/public_hia_service_upstream/'
ROLES = ('session', 'files', 'records', 'archive', 'layout', 'retention', 'root', 'scan',
         'write', 'recovery', 'leases', 'open', 'response', 'metadata', 'intent', 'history',
         'archive_query', 'batch', 'index', 'index_tree', 'json')
CURRENT = '6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'
PRIOR = 'cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03'
OBSERVER = '830b80e8b1acf852cb7cb103abe453cfdd800b34d6f992e5396769cb6c7f8e30'
LOADER = 'authoring/public_process_wait_v1/diagnose_native.py'
LOADER_PIN = {'bytes': 28217, 'sha256': 'c9fdb41614b566f3b99fd832da61ec28c9e87fdb5673223ee9921a7fed14b56f'}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def module(path, raw):
    result = types.ModuleType('request_audit_daemon_' + path.stem)
    result.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), result.__dict__)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'compiler', 'compiler-source-report', 'observer', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            'isolated -I -B execution required')
    for name in ('runtime', 'hepta', 'compiler', 'compiler_source_report', 'observer'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    args.output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic_ns()
    captured = {}

    def read(path):
        path = Path(path).absolute()
        before = path.stat()
        require(path.resolve(strict=True) == path and path.is_file() and before.st_nlink == 1,
                'canonical single-link input required: ' + str(path))
        raw = path.read_bytes()
        after = path.stat()
        require(all(getattr(before, name) == getattr(after, name) for name in
                    ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')),
                'source changed during capture')
        require(path not in captured or captured[path] == raw, 'source changed during construction')
        captured[path] = raw
        return raw

    def git(*command):
        return subprocess.check_output(['git', '-C', str(args.hepta), *command], timeout=20)

    read(Path(__file__))
    observer_derivation = json.loads(read(args.runtime / 'authoring/public_request_audit_v1/CAPACITY_BUILD_DERIVATION.json'))
    original_builder = read(args.runtime / 'authoring/public_request_audit_v1/build_daemon_native.py')
    current_builder = read(Path(__file__))
    require(pin(original_builder) == {'bytes': 13807, 'sha256': '138d26291df0802bbaf2eb8d936f896f9c8cd1697f846b6a40fd024623c9b95a'} and pin(current_builder) == observer_derivation['current'],
            'complete root build observer source differs')
    restored_builder = current_builder.decode()
    for change in reversed(observer_derivation['changes']):
        require(restored_builder.count(change['after']) == change['count'], 'root observer inverse anchor differs')
        restored_builder = restored_builder.replace(change['after'], change['before'])
    require(restored_builder.encode() == original_builder, 'whole original build observer inverse differs')
    require(git('rev-parse', 'HEAD').decode().strip() == 'fc5e8e05c3b3d7f3d54cd5540014a4fd7d276562'
            and git('rev-parse', 'HEAD^{tree}').decode().strip() == '6ab49ee3de69690d7a2dd6e0827c2858e005cfb0'
            and git('status', '--porcelain', '--untracked-files=no') == b'', 'fixed invocation domain differs')
    compiler, observer = read(args.compiler), read(args.observer)
    require(pin(compiler) == {'bytes': 646696, 'sha256': CURRENT}
            and pin(observer)['sha256'] == OBSERVER, 'current development compiler/observer differs')
    provenance = json.loads(read(args.compiler_source_report))
    require(provenance['source_head'] == '8ed33852635c95d57d0f3460f93cf3d9f337c614'
            and provenance['source']['sha256'] == '0970f0d5fecf96f0e8fd206ff269202705760fcd8a484cde2776527b19435df2'
            and provenance['three_generations_byte_identical'] is True
            and provenance['whole_cold_qualified'] is False, 'current compiler provenance differs')
    require(pin(git('show', provenance['source_head'] + ':examples/hia_bootstrap/selfhost.hepta'))
            == provenance['source'], 'actual published compiler source differs')
    require([row['label'] for row in provenance['generations']] == ['B1', 'B2', 'B3'],
            'three actual generations required')
    for row in provenance['generations']:
        r = row['receipt']
        require(read(r['produced_image']) == compiler and r['status'] == 'returned'
                and r['abi_status'] == 0 and r['source_unchanged'] is True
                and r['forbidden_compiler_modules_loaded'] == []
                and r['produced_sha256'] == CURRENT and r['input_sha256'] == provenance['source']['sha256']
                and r['limits']['output_capacity'] == r['limits']['workspace_bytes'] == 1 << 20,
                'actual generation or original compiler limits differ')
    binding = json.loads(read(args.runtime / 'native/runtime_mcp_sources.json'))
    root_author_path = args.runtime / 'authoring/public_request_audit_v1/author_capacity.py'
    root_author = module(root_author_path, read(root_author_path))
    root_outputs = root_author.derive(args.runtime, args.hepta)
    for name, raw in root_outputs.items():
        require(read(args.runtime / 'authoring/public_request_audit_v1/capacity-generated' / name) == raw,
                'complete current root capacity author replay differs: ' + name)
    root_profile = json.loads(root_outputs['CAPACITY_COMPONENTS.json'])
    require(root_profile['original_21_role_sources_unchanged'] is True
            and root_profile['whole_original_source_inverse_exact'] is True
            and root_profile['root_initialization_magic'] == 'HRAAUD02'
            and root_profile['legacy_shared_ticket_rows'] == 0,
            'explicit separate root profile differs')

    def bound(name):
        raw = read(args.runtime / name)
        if name.startswith('authoring/public_request_audit_v1/capacity-generated/'):
            relative = name[len('authoring/public_request_audit_v1/capacity-generated/'):]
            require(relative in root_outputs and raw == root_outputs[relative], 'root generated source differs: ' + name)
        else:
            require(pin(raw) == binding['sources'][name], 'existing source binding differs: ' + name)
        return raw

    original = bound(LOADER)
    require(pin(original) == LOADER_PIN, 'complete original image loader differs')
    before = ("COMPILER_SHA = '" + PRIOR + "'").encode()
    after = ("COMPILER_SHA = '" + CURRENT + "'").encode()
    require(original.count(before) == 1, 'one current compiler selection required')
    derived = original.replace(before, after, 1)
    guards = lambda raw: [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(raw))
                          if isinstance(node, (ast.Assert, ast.Raise))]
    require(derived.replace(after, before, 1) == original and guards(derived) == guards(original),
            'complete original loader inverse/guards differ')
    loader_path = args.output / 'current_development_loader.py'
    loader_path.write_bytes(derived)
    loader = module(loader_path, read(loader_path))
    (args.output / 'LOADER_DERIVATION.json').write_bytes(encoded({
        'original': LOADER_PIN, 'current': pin(derived), 'sole_change': [before.decode(), after.decode()],
        'whole_original_inverse_exact': True, 'all_original_guards_retained': True,
        'production_loader_modified': False, 'native_qualification_transferred': False}))

    # Independent prefix and relocation evidence comes from the complete fixed
    # mechanical assembler source, never from slicing a previously built ELF.
    for name in ('tools/generate_hia_mcp_request_audit.py', 'tools/hia_mcp_service_syscalls.S',
                 'tools/hia_mcp_request_audit_syscalls.S'):
        bound(UPSTREAM + name)
    code = '''import base64,hashlib,json,sys
sys.path.insert(0,sys.argv[1])
from tools.generate_hia_mcp_request_audit import ROLES,PACK_MAGIC,template,packer_source,adapter_source
from tools.generate_hia_mcp_service import document
from hepta.hia_agent_assembly import render_assembly
prefix,holes=template();source=render_assembly(document(packer_source(),'mcp_request_audit_packer')).encode()
print(json.dumps({'roles':ROLES,'magic':PACK_MAGIC.decode(),'prefix':base64.b64encode(prefix).decode(),'holes':holes,'packer_source':{'bytes':len(source),'sha256':hashlib.sha256(source).hexdigest()},'adapter':{'bytes':len(adapter_source().encode()),'sha256':hashlib.sha256(adapter_source().encode()).hexdigest()}}))
'''
    run = subprocess.run([sys.executable, '-I', '-B', '-c', code, str(args.runtime / UPSTREAM)],
                         capture_output=True, timeout=45)
    (args.output / 'template.stdout').write_bytes(run.stdout)
    (args.output / 'template.stderr').write_bytes(run.stderr)
    require(run.returncode == 0, 'complete original packer/template replay failed')
    template = json.loads(run.stdout)
    root_template = json.loads(root_outputs['ROOT_TEMPLATE.json'])
    original_prefix = base64.b64decode(template['prefix'], validate=True)
    require(pin(original_prefix) == root_template['original_prefix'], 'original mechanical prefix differs')
    adapter_bytes = root_outputs['root_request_audit_syscalls_v1.S']
    adapter_file = args.output / 'root_adapter.S'
    adapter_file.write_bytes(adapter_bytes)
    subprocess.run(['as', '--64', str(adapter_file), '-o', str(args.output / 'root_adapter.o')],
                   check=True, capture_output=True)
    subprocess.run(['objcopy', '-O', 'binary', '-j', '.text', str(args.output / 'root_adapter.o'),
                    str(args.output / 'root_adapter.bin')], check=True, capture_output=True)
    symbols = {name: int(address, 16) for address, _, name in
               (line.split() for line in subprocess.check_output(['nm', '-n', str(args.output / 'root_adapter.o')], text=True).splitlines())}
    require(symbols['_start'] == 0 and 'R_X86_64' not in subprocess.check_output(
        ['objdump', '-r', str(args.output / 'root_adapter.o')], text=True), 'root mechanical adapter has unresolved relocations')
    root_prefix = original_prefix[:176] + read(args.output / 'root_adapter.bin')
    holes = {role: 176 + symbols['audit_' + role + '_hole'] for role in ROLES}
    require(root_prefix == base64.b64decode(root_template['prefix'], validate=True)
            and holes == root_template['holes'], 'independent complete root template differs')
    template = dict(roles=list(ROLES), magic='HIARAU05', prefix=root_template['prefix'], holes=holes,
        packer_source=pin(root_outputs['root_request_audit_packer_v1.hepta']), adapter=pin(adapter_bytes))
    (args.output / 'root-template.json').write_bytes(encoded(template))
    require(template['roles'] == list(ROLES) and template['magic'] == 'HIARAU05',
            'complete original audit role domain differs')
    require(template['adapter'] == pin(bound('authoring/public_request_audit_v1/capacity-generated/root_request_audit_syscalls_v1.S')),
            'complete mechanical adapter replay differs')
    prefix = base64.b64decode(template['prefix'], validate=True)
    sys.path.insert(0, str(args.hepta))
    from tools.qualify_hia_selfhost import compile_stage
    rows, pieces = {}, {}
    for role in (*ROLES, 'packer'):
        name = 'authoring/public_request_audit_v1/capacity-generated/root_request_audit_' + role + '_v1.hepta'
        raw = bound(name)
        if role == 'packer':
            require(pin(raw) == template['packer_source'], 'complete original packer source replay differs')
        folder = args.output / role
        folder.mkdir()
        image, receipt = compile_stage(folder, 'native', args.compiler, raw, flat_observer=observer)
        pieces[role] = read(image)
        rows[role] = {'source': str(args.runtime / name), 'source_sha256': pin(raw)['sha256'],
                      'image': str(image), 'image_sha256': receipt['produced_sha256'],
                      'compile_receipt': str(folder / 'native.receipt.json')}
        print(json.dumps({'fresh_role': role, 'image': pin(pieces[role])}), flush=True)
    (args.output / 'IMAGES.json').write_bytes(encoded(rows))
    inputs = loader.Inputs()
    images = {name: loader.Image(row, inputs) for name, row in rows.items()}
    try:
        pack_input = b'HIARAU05' + struct.pack('<21Q', *(len(pieces[role]) for role in ROLES))
        pack_input += b''.join(pieces[role] for role in ROLES)
        require(0 < len(pack_input) < 16 << 20, 'original complete pack input bound exceeded')
        final_size = len(prefix) + sum(len(pieces[role]) for role in ROLES)
        require(final_size <= 16 << 20, 'original complete pack output bound exceeded')
        source, output, work = loader.Buffer(len(pack_input)), loader.Buffer(final_size), loader.Buffer(4096)
        try:
            ctypes.memmove(source.address, pack_input, len(pack_input))
            ctypes.memset(output.address, 0x5a, final_size)
            ctypes.memset(work.address, 0, work.size)
            # The original ELF packer has its own 16 MiB packet/product bound.
            # Compiler-stage input/output/workspace limits above remain 1 MiB.
            result = images['packer'].entry(source.address, source.size, output.address,
                                             output.size, work.address, work.size)
            require(result == final_size and source.read() == pack_input,
                    'actual native packer result or borrowed input differs')
            actual = output.read()
        finally:
            source.close()
            output.close()
            work.close()
        expected = bytearray(prefix)
        struct.pack_into('<QQ', expected, 96, final_size, final_size)
        cursor = len(prefix)
        extents = {}
        for role in ROLES:
            hole = template['holes'][role]
            struct.pack_into('<I', expected, hole, cursor - hole - 4)
            extents[role] = {'offset': cursor, **pin(pieces[role])}
            cursor += len(pieces[role])
        expected += b''.join(pieces[role] for role in ROLES)
        require(actual == expected, 'entire HIA-produced ELF differs from independent source/role reconstruction')
        require(actual[:16] == b'\x7fELF\x02\x01\x01' + bytes(9)
                and struct.unpack_from('<HHI', actual, 16) == (2, 62, 1)
                and struct.unpack_from('<Q', actual, 24)[0] == 0x4000b0,
                'fixed native ELF identity differs')
        (args.output / 'packer.input.bin').write_bytes(pack_input)
        executable = args.output / 'audit-owner.elf'
        executable.write_bytes(actual)
        executable.chmod(0o755)
        require(read(executable) == actual, 'written executable readback differs')
        inputs.recheck()
        for path, raw in captured.items():
            require(read(path) == raw, 'source or artifact changed at terminal readback')
        report = {'schema': 'hepta.runtime.current-root-growing-request-audit-development-build.v1',
            'status': 'DEVELOPMENT_NATIVE_BUILD_PASS', 'fresh_compiles': 22,
            'roles': list(ROLES), 'compiler': pin(compiler), 'compiler_provenance': provenance['source_head'],
            'original_compile_seconds': 20, 'original_compile_output_and_workspace_bytes': 1 << 20,
            'original_packer_product_maximum': 16 << 20, 'native_packer_executed': True,
            'independent_complete_elf_readback': True, 'reused_old_role_images': 0,
            'actual_executable': {'path': str(executable), **pin(actual)},
            'component_extents': extents, 'packer_input': pin(pack_input), 'prefix': pin(prefix),
            'source_inputs': {str(path): pin(raw) for path, raw in captured.items()},
            'elapsed_ns': time.monotonic_ns() - started, 'daemon_protocol_executed': False,
            'kernel_lease_executed': False, 'public_route_registered': False,
            'root_dynamic_capacity_source': pin(root_outputs['CAPACITY_COMPONENTS.json']),
            'whole_original_source_inverse_exact': True, 'original_21_roles_modified': False,
            'initial_root_capacity': 32, 'root_initialization_magic': 'HRAAUD02',
            'ordinary_admission_capacity_executed': False,
            'root_audit_lifecycle_integrated': False, 'complete_cold_qualified': False,
            'installed_qualified': False, 'production_activated': False}
        (args.output / 'BUILD.json').write_bytes(encoded(report))
        print(json.dumps({key: report[key] for key in ('status', 'fresh_compiles', 'actual_executable',
               'independent_complete_elf_readback', 'complete_cold_qualified')}), flush=True)
    finally:
        for image in images.values():
            image.close()


if __name__ == '__main__':
    main()
