#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build all embedded HIA service roles from retained, exactly bound source.

The caller supplies an explicitly admitted native compiler. Every service,
job bridge and request audit image is freshly compiled by that same compiler.
Three freshly compiled original HIA packers compose the native executables;
Python independently checks the complete mechanical templates and every byte.
This build receipt does not qualify public behavior or replace the cold gate.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
from pathlib import Path
import stat
import struct
import subprocess
import sys
import types

UPSTREAM = 'authoring/public_hia_service_upstream'
MANIFEST = 'native/public_hia_service_external_sources.json'
STATE_AUTHOR = 'authoring/public_hia_worker_v1/author_inherited_state.py'
STATE_NAME = 'mcp_service_inherited_controller_state_v1'
SERVICE_ROLES = ('bootstrap', 'setup', 'stream', 'dispatch', 'transport',
    'response', 'scheduler', 'files', 'state', 'audit_transport', 'session',
    'reply', 'canonical', 'config', 'admission', 'catalog', 'input_schema',
    'controller_json', 'output_schema', 'sdk_request', 'json', 'sha', 'bridge', 'audit')
BRIDGE_ROLES = ('bootstrap', 'provider', 'registry', 'process', 'transport',
    'result', 'fence', 'files', 'audit', 'status', 'pages', 'replay', 'compat',
    'transactions', 'json', 'sha', 'terminal', 'canonical')
AUDIT_ROLES = ('session', 'files', 'records', 'archive', 'layout', 'retention',
    'root', 'scan', 'write', 'recovery', 'leases', 'open', 'response', 'metadata',
    'intent', 'history', 'archive_query', 'batch', 'index', 'index_tree', 'json')


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def unique(pairs):
    result = {}
    for name, value in pairs:
        require(name not in result, 'duplicate source manifest key: ' + name)
        result[name] = value
    return result


def read_regular(path, mode=0o644):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and stat.S_IMODE(before.st_mode) == mode, 'source file custody differs: ' + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
             before.st_ctime_ns, before.st_mode, before.st_nlink) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
             after.st_ctime_ns, after.st_mode, after.st_nlink),
            'source changed while reading: ' + str(path))
    return raw


def admit(root, manifest):
    upstream = root / UPSTREAM
    result = {}
    for relative, expected in manifest['files'].items():
        path = Path(relative)
        require(not path.is_absolute() and '..' not in path.parts,
                'invalid retained source path')
        physical = upstream / path
        require(not any(p.is_symlink() for p in (physical, *physical.parents)),
                'retained source path traverses a symlink')
        raw = read_regular(physical, expected['mode'])
        require(pin(raw) == {k: expected[k] for k in ('bytes', 'sha256')},
                'complete retained upstream source differs: ' + relative)
        result[relative] = raw
    for relative, expected in manifest['runtime_files'].items():
        raw = read_regular(root / relative, expected['mode'])
        require(pin(raw) == {k: expected[k] for k in ('bytes', 'sha256')},
                'inherited state source differs: ' + relative)
        result['runtime:' + relative] = raw
    return result


def load_module(name, path, raw):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = name.rpartition('.')[0]
    sys.modules[name] = module
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


def completed_prefix(prefix, holes, roles, parts, embedded=False):
    result = bytearray(prefix)
    total = len(prefix) + sum(map(len, parts))
    struct.pack_into('<2Q', result, 96, total, total)
    cursor = len(prefix)
    for role, part in zip(roles, parts, strict=True):
        at = holes[role]
        require(0 <= cursor-at-4 <= 0x7fffffff, 'native relative call is outside its extent')
        struct.pack_into('<I', result, at, cursor-at-4)
        cursor += len(part)
    if embedded:
        for role, part in zip(('bridge', 'audit'), parts[-2:], strict=True):
            struct.pack_into('<I', result, holes[role + '_size'], len(part))
            at = holes[role + '_pin']
            result[at:at+32] = hashlib.sha256(part).digest()
    return bytes(result)


def native_call(image, raw, capacity):
    from hepta.hia_json_preflight_native import NativeHiaJsonImage
    code = NativeHiaJsonImage(image, hashlib.sha256(image).hexdigest())
    source = ctypes.create_string_buffer(raw, max(1, len(raw)))
    output = ctypes.create_string_buffer(capacity)
    scratch = ctypes.create_string_buffer(4096)
    result = code._entry(source, len(raw), output, capacity, scratch, len(scratch))
    require(source.raw[:len(raw)] == raw, 'native packer changed its input')
    return result, output.raw[:result] if result <= capacity else b''


def compose(folder, label, template, roles, images, magic, capacity, embedded=False):
    parts = [images[role] for role in roles]
    require(all(0 < len(p) <= (16 << 20 if embedded and i >= len(parts)-2 else 1 << 20)
                for i, p in enumerate(parts)), 'native role exceeds original packer capacity')
    prefix, holes = template
    expected = completed_prefix(prefix, holes, roles, parts, embedded) + b''.join(parts)
    extra = b''.join(hashlib.sha256(p).digest() for p in parts[-2:]) if embedded else b''
    frame = struct.pack('<8s' + 'Q'*len(parts), magic, *map(len, parts)) + extra + b''.join(parts)
    result, elf = native_call(images['packer'], frame, capacity)
    require(result == len(elf) == len(expected) and elf == expected,
            'native composition differs from the complete independent template: ' + label)
    require(elf.startswith(b'\x7fELF\x02\x01\x01'), 'composite is not ELF64')
    # The template admits exactly RX PT_LOAD and RW GNU_STACK, with no interpreter.
    require(struct.unpack_from('<H', elf, 56)[0] == 2
            and struct.unpack_from('<II', elf, 64) == (1, 5)
            and struct.unpack_from('<II', elf, 120) == (0x6474e551, 6),
            'native mechanical executable layout differs')
    (folder / (label + '.packet')).write_bytes(frame)
    target = folder / ('hia-' + label)
    target.write_bytes(elf)
    target.chmod(0o500)
    refusals = []
    invalid = [('empty', b''), ('truncated', frame[:-1]), ('trailing', frame+b'\0'),
               ('wrong-magic', b'\0'*8+frame[8:])]
    for index, role in enumerate(roles):
        changed = bytearray(frame)
        struct.pack_into('<Q', changed, 8+index*8, 0)
        invalid.append(('empty-' + role, bytes(changed)))
    for case, packet in invalid:
        status, emitted = native_call(images['packer'], packet, capacity)
        require(status == 0xffffffff and not emitted, 'original native packer refusal differs: ' + case)
        refusals.append({'case': case, 'input': pin(packet), 'status': status, 'output': pin(emitted)})
    status, emitted = native_call(images['packer'], frame, len(expected)-1)
    require(status == 0xfffffffe and not emitted, 'original native packer growth refusal differs')
    refusals.append({'case': 'short-output', 'status': status, 'output': pin(emitted)})
    return target, elf, {'roles': list(roles), 'packet': pin(frame), 'packer': pin(images['packer']),
        'template': pin(prefix), 'executable': pin(elf), 'all_component_bytes_exact': True,
        'refusals': refusals}


def admit_authors(root, folder):
    """Reproduce the complete original authors in their bound private package."""
    root, folder = Path(root).resolve(strict=True), Path(folder)
    manifest_raw = read_regular(root / MANIFEST)
    manifest = json.loads(manifest_raw, object_pairs_hook=unique)
    before = admit(root, manifest)
    upstream = root / UPSTREAM
    sys.path.insert(0, str(upstream))
    sys.dont_write_bytecode = True
    from tools import generate_hia_mcp_service as service
    from tools import generate_hia_mcp_job_bridge as bridge
    from tools import generate_hia_mcp_request_audit as audit
    from tools import generate_hia_mcp_service_sealed_config as sealed
    require(tuple(service.ROLES) == SERVICE_ROLES and tuple(bridge.ROLES) == BRIDGE_ROLES
            and tuple(audit.ROLES) == AUDIT_ROLES, 'original role order differs')
    require(audit.adapter_source().encode() == before['tools/hia_mcp_request_audit_syscalls.S'],
            'complete original request audit adapter differs')
    for name, raw in sealed.outputs(upstream).items():
        require(raw == before[name], 'sealed bootstrap complete source inverse differs: ' + name)
    author = load_module('_hia_public_inherited_state', root / STATE_AUTHOR,
                         before['runtime:' + STATE_AUTHOR])
    for name, raw in author.outputs(upstream).items():
        require(raw == before['runtime:native/' + name], 'inherited state source inverse differs: ' + name)
    from hepta.hia_agent_assembly import render_assembly
    folder.mkdir(mode=0o700)
    result = {'schema': 'hepta.runtime.public-service-complete-authors.v1',
              'source_manifest': pin(manifest_raw), 'templates': {}, 'loaded_sources': {}}
    for label, module in (('service', service), ('job_bridge', bridge), ('request_audit', audit)):
        path = 'examples/hia_bootstrap/mcp_' + label + '_packer.hepta'
        document = bridge.document if label == 'job_bridge' else service.document
        raw = render_assembly(document(module.packer_source(), 'mcp_' + label + '_packer')).encode()
        require(raw == before[path], 'complete original HIA packer author differs: ' + label)
        prefix, holes = module.template()
        target = folder / (label + '.prefix.bin')
        target.write_bytes(prefix)
        result['templates'][label] = {'path': target.name, 'pin': pin(prefix), 'holes': holes}
    result['service_paths'] = {role: (sealed.SOURCE if role == 'bootstrap' else
        service.COMPANIONS.get(role, 'examples/hia_bootstrap/mcp_service_' + role + '.hepta'))
        for role in (*SERVICE_ROLES[:-2], 'packer')}
    result['bridge_paths'] = {role: bridge.COMPANIONS.get(role,
        'examples/hia_bootstrap/mcp_job_bridge_' + role + '.hepta') for role in (*BRIDGE_ROLES, 'packer')}
    for name, module in tuple(sys.modules.items()):
        if name == 'hepta' or name.startswith('hepta.') or name == 'tools' or name.startswith('tools.'):
            location = getattr(module, '__file__', None)
            if location:
                path = Path(location).resolve(strict=True)
                require(path.is_relative_to(upstream), 'an author imported an unbound package')
                relative = path.relative_to(upstream).as_posix()
                require(relative in before and path.read_bytes() == before[relative],
                        'an author imported an unbound source: ' + relative)
                result['loaded_sources'][relative] = pin(before[relative])
    require(admit(root, manifest) == before and read_regular(root/MANIFEST) == manifest_raw,
            'complete author source inputs changed')
    result.update(status='COMPLETE_ORIGINAL_AUTHORS_REPRODUCED',
                  sealed_bootstrap_inverse_exact=True, inherited_state_inverse_exact=True,
                  all_three_original_packers_exact=True)
    (folder/'authors.json').write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps({'status': result['status'], 'report': pin((folder/'authors.json').read_bytes())}))


def prepare_authors(root, folder, manifest_pin):
    """Keep retained author modules out of the caller's compiler environment."""
    target = folder/'authors'
    command = [sys.executable, '-I', '-B', str(Path(__file__).resolve()),
               '--admit-authors', str(root), str(target)]
    process = subprocess.run(command, capture_output=True, timeout=120, check=False)
    (folder/'authors.stdout').write_bytes(process.stdout)
    (folder/'authors.stderr').write_bytes(process.stderr)
    require(process.returncode == 0 and process.stderr == b'', 'complete isolated author admission failed')
    raw = (target/'authors.json').read_bytes()
    response = json.loads(process.stdout, object_pairs_hook=unique)
    result = json.loads(raw, object_pairs_hook=unique)
    require(response == {'status':'COMPLETE_ORIGINAL_AUTHORS_REPRODUCED', 'report':pin(raw)}
            and result['source_manifest'] == manifest_pin, 'actual author receipt differs')
    templates = {}
    require(set(result['templates']) == {'service', 'job_bridge', 'request_audit'},
            'complete template domain differs')
    for label, row in result['templates'].items():
        require(row['path'] == label+'.prefix.bin', 'template path differs')
        prefix = (target/row['path']).read_bytes()
        require(pin(prefix) == row['pin'], 'actual complete template bytes differ')
        templates[label] = (prefix, row['holes'])
    return result, templates


def build_service(root, build, folder):
    root = Path(root).resolve(strict=True)
    folder = Path(folder) / 'public-hia-service-fresh'
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    manifest_raw = read_regular(root / MANIFEST)
    manifest = json.loads(manifest_raw, object_pairs_hook=unique)
    require(manifest['schema'] == 'hepta.runtime.public-hia-service-external-sources.v1'
            and len(manifest['files']) == 126, 'external source closure domain differs')
    before = admit(root, manifest)
    upstream = root / UPSTREAM
    compiler = build.bootstrap()
    compiler_pin = pin(compiler.read_bytes())
    require(compiler_pin['sha256'] == build.compiler_sha256, 'caller compiler binding differs')
    report = {'schema': 'hepta.runtime.public-hia-service-fresh-build.v1',
        'status': 'INCOMPLETE', 'fresh_role_count': 0, 'runtime_hia_image_instances': 0,
        'source_manifest': pin(manifest_raw), 'upstream_reviewed_source': manifest['reviewed_source'],
        'compiler_dependency': build.identity, 'compiler': compiler_pin,
        'sources': {name: pin(raw) for name, raw in before.items()},
        'images': {}, 'composites': {}, 'reused_native_images': 0,
        'whole_cold_qualified': False, 'public_behavior_qualified': False}
    try:
        authors, templates = prepare_authors(root, folder, pin(manifest_raw))
        report['authors'] = authors

        prefix = 'public_service_' + hashlib.sha256(str(folder).encode()).hexdigest()[:10]
        def compile_role(group, role, path, relative):
            label = group + '-' + role
            receipt_path = build.compile(prefix + '-' + label, path,
                standalone=None, buffer_profile='history.v1')
            receipt = json.loads(receipt_path.read_bytes(), object_pairs_hook=unique)
            raw = (receipt_path.parent / receipt['image']).read_bytes()
            require(receipt['source_sha256'] == pin(path.read_bytes())['sha256']
                    and receipt['image_sha256'] == pin(raw)['sha256']
                    and receipt['compiler_sha256'] == compiler_pin['sha256']
                    and receipt['standalone'] is None and 0 < len(raw) <= 1 << 20,
                    'fresh native component receipt differs: ' + label)
            report['images'][label] = {'source': relative, 'source_pin': pin(path.read_bytes()),
                'image': pin(raw), 'manifest': str(receipt_path), 'manifest_pin': pin(receipt_path.read_bytes())}
            print('PUBLIC_SERVICE_FRESH', label, len(raw), flush=True)
            return raw

        bridge_images = {}
        for role in (*BRIDGE_ROLES, 'packer'):
            path = authors['bridge_paths'][role]
            require(path in before, 'unbound original bridge source')
            bridge_images[role] = compile_role('bridge', role, upstream/path, UPSTREAM+'/'+path)
        _, bridge_elf, report['composites']['bridge'] = compose(folder, 'mcp-job-bridge', templates['job_bridge'],
            BRIDGE_ROLES, bridge_images, b'HIAJBP01', 8 << 20)
        audit_images = {}
        for role in (*AUDIT_ROLES, 'packer'):
            path = 'examples/hia_bootstrap/mcp_request_audit_' + role + '.hepta'
            audit_images[role] = compile_role('audit', role, upstream/path, UPSTREAM+'/'+path)
        _, audit_elf, report['composites']['audit'] = compose(folder, 'mcp-request-audit', templates['request_audit'],
            AUDIT_ROLES, audit_images, b'HIARAU05', 16 << 20)
        images = {'bridge': bridge_elf, 'audit': audit_elf}
        for role in (*SERVICE_ROLES[:-2], 'packer'):
            path = authors['service_paths'][role]
            require(path in before, 'unbound original service source')
            relative = UPSTREAM + '/' + path
            physical = upstream/path
            if role == 'state':
                relative = 'native/' + STATE_NAME + '.hepta'
                physical = root/relative
            images[role] = compile_role('service', role, physical, relative)
        executable, elf, report['composites']['service'] = compose(folder, 'mcp-service', templates['service'],
            SERVICE_ROLES, images, b'HIAMSP03', 64 << 20, embedded=True)
        require(admit(root, manifest) == before and read_regular(root/MANIFEST) == manifest_raw
                and pin(compiler.read_bytes()) == compiler_pin, 'complete build inputs changed')
        build._recheck()
        require(len(report['images']) == 64, 'fresh compilation count differs')
        report.update(status='ACTUAL_COMPLETE_SOURCE_NATIVE_PASS', fresh_role_count=24,
            runtime_hia_image_instances=61, fresh_compile_count=64, executable=pin(elf),
            original_templates_and_packers_exact=True, inherited_state_inverse_exact=True,
            source_stable=True, runtime_python_required=False, runtime_libc_required=False)
        return executable, report
    finally:
        (folder/'build.json').write_text(json.dumps(report, indent=2, sort_keys=True)+'\n')


if __name__ == '__main__':
    require(len(sys.argv) == 4 and sys.argv[1] == '--admit-authors', 'explicit author admission required')
    admit_authors(Path(sys.argv[2]), Path(sys.argv[3]))
