#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build all embedded HIA service roles from retained, exactly bound source.

The caller supplies an explicitly admitted native compiler. Every service,
job bridge and request audit image is freshly compiled by that producer.
The current profile records cold B3 and recursive G3 custody separately;
the multi-owner compiler record is never treated as an executable image.
Three freshly compiled original HIA packers compose the native executables;
Python independently checks the complete mechanical templates and every byte.
This build receipt does not qualify public behavior or replace the cold gate.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import types

UPSTREAM = 'authoring/public_hia_service_upstream'
MANIFEST = 'native/public_hia_service_external_sources.json'
CURRENT_SCHEMA = 'hepta.runtime.public-hia-service-external-sources.v2'
CURRENT_PROFILE = 'current-core-twelve-tool-v1'
CURRENT_UPSTREAM = 'authoring/public_hia_service_current'
CURRENT_1420_UPSTREAM = 'authoring/public_hia_service_current_1420'
CURRENT_1420_SOURCE = '9a82b6d732ea3458b25f44ca1c5e7a611d092e07'
CURRENT_1420_TREE = '2db532e7d7aeb2adb1ca565801fc9e9afc00a695'
CURRENT_1420_CONTRACT_PIN = {'bytes': 46043, 'path': 'docs/HIA_MCP_CURRENT_AUTHOR_SOURCES_V1.json', 'sha256': '195e6ba42274411381ff7387002084558418f09e83cc886169cd0390234f2aa4'}
CURRENT_CONTRACT = 'docs/HIA_MCP_CURRENT_AUTHOR_SOURCES_V1.json'
CURRENT_STATE_AUTHOR = 'authoring/public_hia_worker_current/author_inherited_state.py'
CURRENT_STATE_NAME = 'mcp_service_inherited_controller_state_current_v1'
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
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    stamp = lambda info: tuple(getattr(info, name) for name in fields)
    # Metadata checks must describe the opened source, and a replacement FIFO
    # must fail before any blocking read or source execution.
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(descriptor)) == stamp(before),
                'source changed before reading: ' + str(path))
        remaining, chunks = before.st_size + 1, []
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b''.join(chunks)
        require(len(raw) == before.st_size
                and stamp(os.fstat(descriptor)) == stamp(before)
                and stamp(path.lstat()) == stamp(before),
                'source changed while reading: ' + str(path))
        return raw
    finally:
        os.close(descriptor)


def require_absent(path):
    require(not any(p.is_symlink() for p in (path, *path.parents)),
            'absent author input traverses a symlink: ' + str(path))
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise ValueError('an author input required to be absent exists: ' + str(path))


def source_profile(manifest):
    schema = manifest.get('schema')
    if schema == 'hepta.runtime.public-hia-service-external-sources.v1':
        require(manifest.get('retained_prefix') == UPSTREAM,
                'original retained source prefix differs')
        return None
    require(schema == CURRENT_SCHEMA and manifest.get('profile') == CURRENT_PROFILE,
            'explicit current service source profile differs')
    prefix = manifest.get('retained_prefix')
    if prefix != CURRENT_UPSTREAM:
        require(prefix == CURRENT_1420_UPSTREAM
                and manifest.get('reviewed_source') == CURRENT_1420_SOURCE
                and manifest.get('reviewed_source_tree') == CURRENT_1420_TREE
                and manifest.get('current_author_contract') == CURRENT_1420_CONTRACT_PIN,
                'explicit versioned current service source identity differs')
    return CURRENT_PROFILE


def source_prefix(manifest):
    return manifest['retained_prefix'] if source_profile(manifest) else UPSTREAM


def state_profile(manifest):
    return ((CURRENT_STATE_AUTHOR, CURRENT_STATE_NAME) if source_profile(manifest)
            else (STATE_AUTHOR, STATE_NAME))


def current_author_contract(manifest, before):
    """Bind the new author domain to a contract in the exact compiler source F.

    The legacy 215-member profile is separate. A current manifest cannot obtain
    admission by changing that count or by advertising a newer catalog alone.
    Its complete member set and all 64 role paths come from the current Hepta
    source contract; same-compiler admission also binds that contract's bytes.
    """
    require(source_profile(manifest) == CURRENT_PROFILE,
            'current author contract requires its explicit source profile')
    require(CURRENT_CONTRACT in before and manifest.get('current_author_contract')
            == {'path': CURRENT_CONTRACT, **pin(before[CURRENT_CONTRACT])},
            'current author contract binding differs')
    contract = json.loads(before[CURRENT_CONTRACT], object_pairs_hook=unique)
    require(contract.get('schema') == 'hepta.hia.mcp-current-author-sources.v1'
            and type(contract.get('files')) is dict,
            'current Hepta author contract schema differs')
    members = contract['files']
    require(type(contract.get('source_file_count')) is int
            and contract['source_file_count'] == len(members)
            and CURRENT_CONTRACT not in members
            and 'docs/HIA_SELFHOST_CORE_SUPPORT.json' not in members,
            'current author source member count or self-reference differs')
    require(contract.get('external_runtime_adapters') == sorted(UPSTREAM_ADAPTERS)
            and manifest.get('runtime_adapters') == sorted(UPSTREAM_ADAPTERS)
            and not (set(members) & UPSTREAM_ADAPTERS),
            'current source and Runtime adapter domains overlap or differ')
    require(set(manifest['files']) == set(members) | UPSTREAM_ADAPTERS | {CURRENT_CONTRACT}
            and type(manifest.get('source_file_count')) is int
            and manifest['source_file_count'] == len(manifest['files']),
            'complete current author member domain differs')
    for name, expected in members.items():
        require(type(expected) is dict and set(expected) == {'bytes', 'sha256', 'mode'}
                and expected == manifest['files'][name]
                and pin(before[name]) == {key: expected[key] for key in ('bytes', 'sha256')},
                'current Hepta author member differs: ' + name)
    require(contract.get('absent_inputs') == manifest.get('absent_inputs')
            == ['hepta/_data/native/default/full_cost/pin.json'],
            'current absent author input domain differs')
    closure = contract.get('author_closure', {})
    expected_roles = {'service:' + role for role in (*SERVICE_ROLES[:-2], 'packer')}
    expected_roles.update('bridge:' + role for role in (*BRIDGE_ROLES, 'packer'))
    expected_roles.update('audit:' + role for role in (*AUDIT_ROLES, 'packer'))
    require(closure.get('entry') == 'tools/hia_mcp_author_closure.py'
            and closure.get('function') == 'current_component_sources'
            and closure.get('canonical_role_count') == 64
            and closure.get('canonical_unique_sources') == 62
            and type(closure.get('roles')) is dict
            and set(closure['roles']) == expected_roles
            and len(set(closure['roles'].values())) == 62
            and set(closure['roles'].values()) <= set(members)
            and closure.get('supplemental_sources')
                == ['examples/hia_bootstrap/mcp_service_http_session.hepta']
            and set(closure['supplemental_sources']) <= set(members),
            'current complete role or supplemental source domain differs')
    state_author, state_name = state_profile(manifest)
    require(set(manifest['runtime_files']) == {
                state_author, PAIR_AUTHOR, PAIR_HELPER,
                'native/jobs_audit_inode_append_intent.hepta',
                *('native/' + state_name + suffix
                  for suffix in ('.hepta', '.pseudo', '.composition.json')),
            }, 'current Runtime author input domain differs')
    return contract


def admit(root, manifest):
    upstream = root / source_prefix(manifest)
    missing = manifest.get('absent_inputs', [])
    require(isinstance(missing, list) and missing == sorted(set(missing)),
            'absent author input domain differs')
    for relative in missing:
        path = Path(relative)
        require(not path.is_absolute() and '..' not in path.parts
                and relative not in manifest['files'], 'invalid absent author input path')
        require_absent(upstream / path)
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


class CapturedAuthors:
    """Import admitted source bytes directly, independent of bytecode caches."""
    def __init__(self, upstream, captured, missing):
        self.upstream, self.captured = upstream, captured
        self.missing = set(missing)
        self.module_paths, self.opened_inputs = {}, set()

    @staticmethod
    def owns(name):
        return name in ('hepta', 'tools') or name.startswith(('hepta.', 'tools.'))

    def find_spec(self, fullname, path=None, target=None):
        if not self.owns(fullname):
            return None
        from importlib.util import spec_from_loader
        relative = fullname.replace('.', '/')
        package = relative + '/__init__.py'
        if package in self.captured:
            relative, is_package = package, True
        elif relative + '.py' in self.captured:
            relative, is_package = relative + '.py', False
        elif fullname == 'tools':
            spec = spec_from_loader(fullname, loader=None, is_package=True)
            spec.submodule_search_locations = [str(self.upstream / 'tools')]
            return spec
        else:
            raise ModuleNotFoundError('unbound original author import: ' + fullname)
        require(target is None, 'original author reload is not admitted')
        self.module_paths[fullname] = relative
        return spec_from_loader(fullname, self, origin=str(self.upstream / relative),
                                is_package=is_package)

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        relative = self.module_paths[module.__name__]
        location = str(self.upstream / relative)
        module.__file__ = location
        exec(compile(self.captured[relative], location, 'exec', dont_inherit=True),
             module.__dict__)

    def audit(self, event, args):
        if event != 'open' or not isinstance(args[0], str):
            return
        physical = Path(args[0])
        if not physical.is_absolute() or not physical.is_relative_to(self.upstream):
            return
        relative = physical.relative_to(self.upstream).as_posix()
        mode, flags = args[1:3]
        require(not (isinstance(mode, str) and any(c in mode for c in 'wax+'))
                and not (isinstance(flags, int) and flags & 3),
                'an author attempted to mutate retained source: ' + relative)
        if relative in self.missing:
            require_absent(physical)
        else:
            require(relative in self.captured, 'an author opened unbound source data: ' + relative)
        self.opened_inputs.add(relative)

    def install(self):
        require(not any(self.owns(name) for name in sys.modules),
                'original author package was loaded before source admission')
        sys.meta_path.insert(0, self)
        sys.addaudithook(self.audit)


def original_component_sources():
    """Replay every canonical author used by the 64 compilation roles."""
    import importlib
    from hepta.hia_agent_assembly import render_assembly
    from tools import generate_hia_mcp_service as service
    from tools import generate_hia_mcp_job_bridge as bridge
    from tools import generate_hia_mcp_request_audit as audit

    result = {}
    def add(path, rendered):
        raw = rendered.encode() if isinstance(rendered, str) else rendered
        require(path not in result or result[path] == raw,
                'shared original component authors disagree: ' + path)
        result[path] = raw

    for label, module, roles in (
            ('service', service, (*service.COMPONENTS, 'json', 'packer')),
            ('job_bridge', bridge, (*bridge.COMPONENTS, 'json', 'packer')),
            ('request_audit', audit, (*audit.ROLES, 'packer'))):
        for role in roles:
            name = 'mcp_' + label + '_' + role
            if role == 'packer':
                source = module.packer_source()
            elif role == 'json':
                source = (bridge.json_source() if label == 'job_bridge'
                          else module.generic_json(wire_spans=True))
            else:
                source = importlib.import_module('tools.generate_hia_' + name).source()
            add('examples/hia_bootstrap/' + name + '.hepta',
                render_assembly(module.document(source, name)))

    for name, author in (
            ('mcp_service_session', 'mcp_service_session'),
            ('mcp_service_reply', 'mcp_service_reply'),
            ('mcp_canonical', 'mcp_canonical'),
            ('mcp_service_config', 'mcp_service_config'),
            ('mcp_service_admission', 'mcp_service_admission'),
            ('mcp_catalog_wire', 'mcp_catalog'),
            ('mcp_sdk_request', 'mcp_sdk_request'),
            ('job_terminal_receipt', 'job_terminal_receipt')):
        module = importlib.import_module('tools.generate_hia_' + author)
        add('examples/hia_bootstrap/' + name + '.hepta', module.render())

    from tools import generate_hia_mcp_input_diagnostic as diagnostic
    from tools import generate_hia_worker_config_json as controller
    from tools import generate_hia_agent_schema as schema
    from tools import generate_hia_sha256_stream as sha
    add('examples/hia_bootstrap/mcp_input_diagnostic.hepta',
        render_assembly(diagnostic.document(diagnostic.source_program(), 'mcp_input_diagnostic')))
    add('examples/hia_bootstrap/worker_config_json.hepta',
        render_assembly(controller.document(controller.source_program(), 'worker_config_json')))
    add('examples/hia_bootstrap/agent_response_schema.hepta',
        render_assembly(schema.document(profile='response')))
    add('examples/hia_bootstrap/sha256_stream.hepta', render_assembly(sha.document()))

    roles = {}
    for label, module, names in (
            ('service', service, (*SERVICE_ROLES[:-2], 'packer')),
            ('bridge', bridge, (*BRIDGE_ROLES, 'packer')),
            ('audit', audit, (*AUDIT_ROLES, 'packer'))):
        prefix = {'service': 'mcp_service_', 'bridge': 'mcp_job_bridge_',
                  'audit': 'mcp_request_audit_'}[label]
        companions = getattr(module, 'COMPANIONS', {})
        for role in names:
            path = companions.get(role, 'examples/hia_bootstrap/' + prefix + role + '.hepta')
            require(path in result, 'original component author is missing: ' + label + ':' + role)
            roles[label + ':' + role] = path
    require(len(roles) == 64 and set(result) == set(roles.values()),
            'complete original component author domain differs')
    return result, roles


def selected_manifest_path(root, name):
    require(type(name) is str
            and re.fullmatch(r'native/[a-z][a-z0-9_]{0,127}\.json', name) is not None,
            'external sources must be a named native manifest')
    path = Path(root) / name
    require(path.resolve(strict=True) == path, 'external source manifest alias differs')
    return path


def admit_authors(root, folder, *, external_sources=MANIFEST):
    """Reproduce the complete original authors in their bound private package."""
    root, folder = Path(root).resolve(strict=True), Path(folder)
    manifest_path = selected_manifest_path(root, external_sources)
    manifest_raw = read_regular(manifest_path)
    manifest = json.loads(manifest_raw, object_pairs_hook=unique)
    before = admit(root, manifest)
    profile = source_profile(manifest)
    contract = current_author_contract(manifest, before) if profile else None
    upstream = root / source_prefix(manifest)
    captured_authors = CapturedAuthors(upstream, before, manifest.get('absent_inputs', []))
    captured_authors.install()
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
    state_author, _ = state_profile(manifest)
    author = load_module('_hia_public_inherited_state', root / state_author,
                         before['runtime:' + state_author])
    for name, raw in author.outputs(upstream).items():
        require(raw == before['runtime:native/' + name], 'inherited state source inverse differs: ' + name)
    supplemental = {}
    if profile:
        from tools.hia_mcp_author_closure import (current_component_sources,
                                                 current_supplemental_sources)
        original_sources, original_roles = current_component_sources()
        supplemental = current_supplemental_sources()
        require(original_roles == contract['author_closure']['roles']
                and len(original_sources) == 62
                and set(original_sources) == set(original_roles.values()),
                'actual current canonical component domain differs')
        require(sorted(supplemental) == contract['author_closure']['supplemental_sources'],
                'actual current supplemental author domain differs')
        for relative, raw in supplemental.items():
            require(raw == before[relative], 'current supplemental author differs: ' + relative)
    else:
        original_sources, original_roles = original_component_sources()
    for relative, raw in original_sources.items():
        require(relative in before and raw == before[relative],
                'complete original component author differs: ' + relative)
    from hepta.hia_agent_assembly import render_assembly
    folder.mkdir(mode=0o700)
    result = {'schema': 'hepta.runtime.public-service-complete-authors.v1',
              'source_manifest': pin(manifest_raw), 'templates': {}, 'loaded_sources': {},
              'source_profile': profile, 'retained_prefix': source_prefix(manifest),
              'original_component_roles': original_roles,
              'original_components': {name: pin(raw) for name, raw in original_sources.items()}}
    if profile:
        result['current_author_contract'] = manifest['current_author_contract']
        result['supplemental_sources'] = {name: pin(raw) for name, raw in supplemental.items()}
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
    require(admit(root, manifest) == before and read_regular(manifest_path) == manifest_raw,
            'complete author source inputs changed')
    result.update(status=('COMPLETE_CURRENT_AUTHORS_REPRODUCED' if profile
                          else 'COMPLETE_ORIGINAL_AUTHORS_REPRODUCED'),
                  sealed_bootstrap_inverse_exact=True, inherited_state_inverse_exact=True,
                  all_three_original_packers_exact=True,
                  all_64_original_component_authors_exact=True,
                  opened_author_inputs=sorted(captured_authors.opened_inputs),
                  absent_author_inputs=manifest.get('absent_inputs', []),
                  source_bytes_executed_directly=True)
    (folder/'authors.json').write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps({'status': result['status'], 'report': pin((folder/'authors.json').read_bytes())}))


def prepare_authors(root, folder, manifest_pin, *, external_sources=MANIFEST, expected_profile=None):
    """Keep retained author modules out of the caller's compiler environment."""
    target = folder/'authors'
    command = [sys.executable, '-I', '-B', str(Path(__file__).resolve()),
               '--admit-authors', str(root), str(target)]
    if external_sources != MANIFEST:
        command += ['--external-sources', external_sources]
    process = subprocess.run(command, capture_output=True, timeout=120, check=False)
    (folder/'authors.stdout').write_bytes(process.stdout)
    (folder/'authors.stderr').write_bytes(process.stderr)
    require(process.returncode == 0 and process.stderr == b'', 'complete isolated author admission failed')
    raw = (target/'authors.json').read_bytes()
    response = json.loads(process.stdout, object_pairs_hook=unique)
    result = json.loads(raw, object_pairs_hook=unique)
    expected_status = ('COMPLETE_CURRENT_AUTHORS_REPRODUCED' if expected_profile
                       else 'COMPLETE_ORIGINAL_AUTHORS_REPRODUCED')
    require(expected_profile in (None, CURRENT_PROFILE)
            and response == {'status':expected_status, 'report':pin(raw)}
            and result['source_manifest'] == manifest_pin
            and result['source_profile'] == expected_profile, 'actual author receipt differs')
    templates = {}
    require(set(result['templates']) == {'service', 'job_bridge', 'request_audit'},
            'complete template domain differs')
    for label, row in result['templates'].items():
        require(row['path'] == label+'.prefix.bin', 'template path differs')
        prefix = (target/row['path']).read_bytes()
        require(pin(prefix) == row['pin'], 'actual complete template bytes differ')
        templates[label] = (prefix, row['holes'])
    return result, templates


PAIR_AUTHOR = 'authoring/jobs_audit_intent/author_current_inner.py'
PAIR_HELPER = 'scripts/hia_native_audit_intent.py'
PAIR_PROFILE = 'authoring/jobs_audit_intent/PROFILE.json'


def runtime_git_identity(root):
    command = ['/usr/bin/git', '--no-replace-objects', '-C', str(root)]
    values = []
    for arguments in (['rev-parse', 'HEAD'], ['rev-parse', 'HEAD^{tree}'],
                      ['status', '--porcelain=v1', '--untracked-files=all']):
        values.append(subprocess.check_output(command + arguments, timeout=30).decode().strip())
    require(not values[2], 'paired audit construction requires a clean runtime source')
    return {'commit': values[0], 'tree': values[1]}


def verify_paired_author_outputs(root, output, receipt, helper):
    """Admit all four original author outputs, including both author sources."""
    profile_path = root / PAIR_PROFILE
    profile_raw = helper.read_regular(profile_path)
    require(pin(profile_raw) == helper.INPUT_PINS[PAIR_PROFILE],
            'complete paired original profile differs')
    profile = json.loads(profile_raw, object_pairs_hook=unique)
    require(profile['schema'] == 'hepta.runtime.jobs-audit-intent-candidate.v1',
            'paired original profile schema differs')
    expected_outputs = profile['hepta_output']
    roles = ('audit', 'registry')
    expected_names = {
        prefix + role + suffix
        for role in roles
        for prefix, suffix in (('mcp_job_bridge_', '.hepta'),
                               ('generate_hia_mcp_job_bridge_', '.py'))
    }
    require(type(expected_outputs) is dict and set(expected_outputs) == expected_names
            and all(expected_outputs['mcp_job_bridge_' + role + '.hepta']
                    == helper.INNER_PINS[role] for role in roles),
            'complete paired original output profile differs')
    require(receipt['outputs'] == expected_outputs,
            'complete paired role output domain differs')
    for name, expected in expected_outputs.items():
        path = output / name
        require(stat.S_IMODE(path.lstat().st_mode) in (0o600, 0o644),
                'paired author output mode differs: ' + name)
        require(pin(helper.read_regular(path)) == expected,
                'complete paired author output bytes differ: ' + name)
    require(helper.read_regular(profile_path) == profile_raw,
            'paired original profile changed during output admission')
    return expected_outputs


def prepare_paired_inner(root, build, folder, before):
    """Reproduce both original intent roles from the same locked compiler F."""
    author = root / PAIR_AUTHOR
    helper = load_module('_hia_current_paired_audit', root / PAIR_HELPER,
                         before['runtime:' + PAIR_HELPER])
    author_raw = before['runtime:' + PAIR_AUTHOR]
    require(read_regular(author) == author_raw, 'paired inner author source differs')
    runtime_identity = runtime_git_identity(root)
    source_identity = {'commit': build.identity['commit'], 'tree': build.identity['tree']}
    output = folder / 'current-audit-intent-inner'
    command = [sys.executable, '-I', '-S', '-B', str(author),
        '--runtime', str(root), '--hepta', str(build.hepta), '--output', str(output),
        '--expected-runtime-commit', runtime_identity['commit'],
        '--expected-runtime-tree', runtime_identity['tree'],
        '--expected-hepta-commit', source_identity['commit'],
        '--expected-hepta-tree', source_identity['tree']]
    process = subprocess.run(command, capture_output=True, timeout=120, check=False)
    (folder / 'current-audit-intent-inner.stdout').write_bytes(process.stdout)
    (folder / 'current-audit-intent-inner.stderr').write_bytes(process.stderr)
    require(process.returncode == 0 and process.stderr == b'',
            'complete current paired inner author failed')
    receipt_path = output / 'CURRENT-SOURCE-RELATION.json'
    receipt_mode = stat.S_IMODE(receipt_path.stat().st_mode)
    require(receipt_mode in (0o600, 0o644), 'paired author receipt mode differs')
    receipt_raw = read_regular(receipt_path, mode=receipt_mode)
    receipt = json.loads(receipt_raw, object_pairs_hook=unique)
    require(receipt['schema'] == 'hepta.runtime.current-source-audit-intent-inner-author.v1'
            and receipt['runtime_source'] == runtime_identity
            and receipt['hepta_source'] == source_identity
            and receipt['role_count'] == 2 and receipt['upstream_role_input_count'] == 4
            and all(receipt[key] is True for key in (
                'complete_original_author_inverse_exact', 'all_original_role_inputs_unchanged',
                'all_original_native_role_outputs_byte_exact', 'outer_pair_required'))
            and all(receipt[key] is False for key in (
                'paired_native_execution_qualified', 'service_image_built',
                'production_activated', 'whole_runtime_replaced', 'old_stack_removed')),
            'complete current paired inner source receipt differs')
    sources = {role: output / ('mcp_job_bridge_' + role + '.hepta')
               for role in ('audit', 'registry')}
    verify_paired_author_outputs(root, output, receipt, helper)
    require(receipt['loaded_author_inputs'], 'paired inner author source closure is empty')
    for relative, expected in receipt['loaded_author_inputs'].items():
        require(relative in build.sources
                and expected == {key: build.sources[relative][key] for key in ('bytes', 'sha256')},
                'paired inner author differs from the admitted compiler source: ' + relative)
    pins = helper.verify_paired_sources(root, sources)
    require(read_regular(author) == author_raw
            and runtime_git_identity(root) == runtime_identity,
            'paired runtime source changed during original authoring')
    return sources, {'schema': 'hepta.runtime.current-paired-audit-inner-build.v1',
        'runtime_source': runtime_identity, 'hepta_source': source_identity,
        'author_source': {'path': PAIR_AUTHOR, **pin(author_raw)},
        'author_receipt': {'path': str(receipt_path), **pin(receipt_raw)},
        'source_pins': pins, 'roles': {}, 'fresh_compile_count': 0,
        'outer_pair_required': True, 'paired_native_execution_qualified': False,
        'production_activated': False, 'whole_runtime_replaced': False}


UPSTREAM_ADAPTERS = frozenset({
    'docs/HIA_MCP_SEALED_CONFIG_BOOTSTRAP_V1.json',
    'examples/hia_bootstrap/mcp_service_sealed_config_bootstrap_v1.hepta',
    'tools/generate_hia_mcp_service_sealed_config.py',
})


def read_pinned_record(row, label):
    """Read the exact ordinary file named by one explicit producer receipt."""
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}
            and type(row['path']) is str and type(row['bytes']) is int
            and row['bytes'] > 0 and type(row['sha256']) is str
            and re.fullmatch(r'[0-9a-f]{64}', row['sha256']) is not None,
            'complete producer record binding differs: ' + label)
    path = Path(row['path'])
    require(path.is_absolute() and path.resolve(strict=True) == path,
            'producer record path is not canonical: ' + label)
    mode = stat.S_IMODE(path.lstat().st_mode)
    require(mode in (0o600, 0o644, 0o700, 0o755), 'producer record mode differs: ' + label)
    raw = read_regular(path, mode=mode)
    require(pin(raw) == {key: row[key] for key in ('bytes', 'sha256')},
            'actual producer record differs: ' + label)
    return raw


def admit_compiler_bootstrap(build, profile):
    """Keep a multi-owner compiler descriptor distinct from a B3 executable."""
    compiler = build.bootstrap()
    if profile is None:
        require(isinstance(compiler, Path), 'original compiler must name its B3 executable')
        compiler_pin = pin(compiler.read_bytes())
        require(compiler_pin['sha256'] == build.compiler_sha256, 'caller compiler binding differs')
        return {'path': compiler, 'pin': compiler_pin}
    require(profile == CURRENT_PROFILE and type(compiler) is dict
            and set(compiler) == {'schema', 'record', 'pin'}
            and compiler['schema'] == 'hepta.runtime.current-service-compiler-bootstrap.v2'
            and type(compiler['pin']) is dict and set(compiler['pin']) == {'bytes', 'sha256'},
            'current service requires its explicit compiler custody descriptor')
    descriptor = json.loads(json.dumps(compiler, allow_nan=False), object_pairs_hook=unique)
    raw = read_pinned_record({'path': descriptor['record'], **descriptor['pin']}, 'compiler custody')
    custody = json.loads(raw, object_pairs_hook=unique)
    require(type(custody) is dict
            and custody.get('schema') == 'hepta.runtime.current-service-compiler-custody.v2'
            and custody.get('mode') == 'cold-b3-and-recursive-bool-g3.v1'
            and custody.get('source_identity') == {key: build.identity[key] for key in ('commit', 'tree')}
            and custody.get('source_manifest') == build.sources,
            'current compiler custody source domain differs')
    require(type(custody.get('owners')) is dict
            and set(custody['owners']) == {'graph', 'frontend', 'object', 'linker'}
            and all(type(row) is dict and row for row in custody['owners'].values())
            and all(type(custody.get(key)) is dict and custody[key]
                    for key in ('cold_compiler', 'baseline', 'generations', 'slot_packer')),
            'complete current compiler producer domain differs')
    return {'descriptor': descriptor, 'raw': raw, 'pin': descriptor['pin']}


def admit_component_receipt(receipt, source, image, compiler, profile, build):
    """Check a role receipt without granting it public behavior parity."""
    require(type(receipt) is dict
            and receipt.get('source_sha256') == pin(source)['sha256']
            and receipt.get('image_sha256') == pin(image)['sha256']
            and receipt.get('standalone', False) is None and 0 < len(image) <= 1 << 20,
            'fresh native component source or image receipt differs')
    if profile is None:
        require(receipt.get('compiler_sha256') == compiler['pin']['sha256'],
                'fresh original compiler receipt differs')
        return {}
    require(receipt.get('schema') == 'hepta.runtime.native-module.v2'
            and receipt.get('compiler_custody') == compiler['descriptor']
            and receipt.get('compiler_custody_sha256') == compiler['pin']['sha256']
            and 'compiler_sha256' not in receipt
            and receipt.get('compiler_commit') == build.identity['commit']
            and receipt.get('abi') == 'hepta.runtime.borrowed-bytes.linux-x86_64.v1'
            and receipt.get('target') == 'linux-x86_64'
            and type(receipt.get('entry_offset')) is int and receipt['entry_offset'] == 0
            and receipt.get('buffer_profile') == 'history.v1'
            and [receipt.get(key) for key in ('input_capacity', 'output_capacity', 'workspace_capacity')]
                == [128 << 20, 128 << 20, 256 << 20]
            and not image.startswith(b'\x7fELF'),
            'current native module custody or original ABI differs')
    producer = receipt.get('producer_path')
    require(producer in ('cold-b3', 'recursive-bool-g3'),
            'explicit current module producer is required')
    records = receipt.get('producer_receipts')
    expected = ({'compilation'} if producer == 'cold-b3'
                else {'compilation', 'projection', 'bridge'})
    require(type(records) is dict and set(records) == expected,
            'complete actual module producer receipt domain differs')
    for key, row in records.items():
        json.loads(read_pinned_record(row, producer + ':' + key), object_pairs_hook=unique)
    return {'compiler_custody': compiler['descriptor'], 'producer_path': producer,
            'producer_receipts': records}


def recheck_compiler_bootstrap(build, compiler, profile):
    if profile is None:
        require(pin(compiler['path'].read_bytes()) == compiler['pin'],
                'original compiler changed during the complete service build')
    else:
        require(build.bootstrap() == compiler['descriptor']
                and read_pinned_record({'path': compiler['descriptor']['record'], **compiler['pin']},
                                       'final compiler custody') == compiler['raw'],
                'current compiler custody changed during the complete service build')
    build._recheck()


def admit_same_compiler_source(manifest, before, build):
    """Keep all retained original authors and roles in the compiler's exact F."""
    require(manifest.get('pending_upstream_correction', {}) == {},
            'unpublished upstream source corrections cannot enter a native build')
    require(manifest['reviewed_source'] == build.identity['commit']
            and manifest.get('reviewed_source_tree') == build.identity['tree'],
            'service sources and compiler do not have the same source commit/tree')
    require(set(manifest.get('runtime_adapters', [])) == UPSTREAM_ADAPTERS,
            'complete runtime service adapter domain differs')
    if source_profile(manifest):
        current_author_contract(manifest, before)
    checked = {}
    for relative, expected in manifest['files'].items():
        if relative in UPSTREAM_ADAPTERS:
            continue
        actual = build.sources.get(relative)
        require(actual is not None
                and pin(before[relative]) == {key: actual[key] for key in ('bytes', 'sha256')}
                and {key: expected[key] for key in ('bytes', 'sha256')} == pin(before[relative]),
                'retained service source differs from the admitted compiler source: ' + relative)
        checked[relative] = actual
    require(len(checked) == len(manifest['files']) - len(UPSTREAM_ADAPTERS),
            'same-source service member coverage differs')
    return {'source_identity': {'commit': build.identity['commit'], 'tree': build.identity['tree']},
            'original_source_members': checked,
            'runtime_adapter_members': sorted(UPSTREAM_ADAPTERS),
            'all_original_sources_from_compiler_commit': True}


def build_service(root, build, folder, *, external_sources=MANIFEST):
    root = Path(root).resolve(strict=True)
    folder = Path(folder) / 'public-hia-service-fresh'
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    manifest_path = selected_manifest_path(root, external_sources)
    manifest_raw = read_regular(manifest_path)
    manifest = json.loads(manifest_raw, object_pairs_hook=unique)
    profile = source_profile(manifest)
    require(profile or len(manifest['files']) == 215, 'external source closure domain differs')
    before = admit(root, manifest)
    prefix_path = source_prefix(manifest)
    upstream = root / prefix_path
    _, state_name = state_profile(manifest)
    source_relation = admit_same_compiler_source(manifest, before, build)
    compiler = admit_compiler_bootstrap(build, profile)
    report = {'schema': ('hepta.runtime.public-hia-service-fresh-build.v2' if profile
                         else 'hepta.runtime.public-hia-service-fresh-build.v1'),
        'status': 'INCOMPLETE', 'fresh_role_count': 0, 'runtime_hia_image_instances': 0,
        'source_manifest': pin(manifest_raw), 'upstream_reviewed_source': manifest['reviewed_source'],
        'source_profile': profile, 'retained_prefix': prefix_path,
        'compiler_dependency': build.identity,
        'source_compiler_relation': source_relation,
        'sources': {name: pin(raw) for name, raw in before.items()},
        'images': {}, 'composites': {}, 'reused_native_images': 0,
        'whole_cold_qualified': False, 'public_behavior_qualified': False}
    if profile:
        report['compiler_custody'] = compiler['descriptor']
    else:
        report['compiler'] = compiler['pin']
    try:
        authors, templates = prepare_authors(root, folder, pin(manifest_raw),
                                             external_sources=external_sources,
                                             expected_profile=profile)
        report['authors'] = authors
        paired_sources, paired = prepare_paired_inner(root, build, folder, before)
        report['paired_audit_intent'] = paired

        prefix = 'public_service_' + hashlib.sha256(str(folder).encode()).hexdigest()[:10]
        def compile_role(group, role, path, relative):
            label = group + '-' + role
            source = read_regular(path)
            receipt_path = build.compile(prefix + '-' + label, path,
                standalone=None, buffer_profile='history.v1')
            receipt_raw = read_regular(receipt_path)
            receipt = json.loads(receipt_raw, object_pairs_hook=unique)
            image_name = receipt.get('image')
            require(type(image_name) is str and image_name not in ('', '.', '..')
                    and Path(image_name).name == image_name,
                    'fresh native component image must be a direct output member')
            raw = read_regular(receipt_path.parent / image_name)
            producer = admit_component_receipt(receipt, source, raw, compiler, profile, build)
            require(read_regular(path) == source and read_regular(receipt_path) == receipt_raw,
                    'fresh native component inputs changed: ' + label)
            report['images'][label] = {'source': relative, 'source_pin': pin(source),
                'image': pin(raw), 'manifest': str(receipt_path), 'manifest_pin': pin(receipt_raw),
                **producer}
            print('PUBLIC_SERVICE_FRESH', label, len(raw), flush=True)
            return raw

        bridge_images = {}
        for role in (*BRIDGE_ROLES, 'packer'):
            path = authors['bridge_paths'][role]
            require(path in before, 'unbound original bridge source')
            physical, relative = upstream/path, prefix_path+'/'+path
            if role in paired_sources:
                physical = paired_sources[role]
                relative = 'derived/current-audit-intent-inner/' + physical.name
            bridge_images[role] = compile_role('bridge', role, physical, relative)
            if role in paired_sources:
                paired['roles'][role] = {**report['images']['bridge-' + role],
                    'source_path': str(physical)}
                paired['fresh_compile_count'] += 1
        _, bridge_elf, report['composites']['bridge'] = compose(folder, 'mcp-job-bridge', templates['job_bridge'],
            BRIDGE_ROLES, bridge_images, b'HIAJBP01', 8 << 20)
        audit_images = {}
        for role in (*AUDIT_ROLES, 'packer'):
            path = 'examples/hia_bootstrap/mcp_request_audit_' + role + '.hepta'
            audit_images[role] = compile_role('audit', role, upstream/path, prefix_path+'/'+path)
        _, audit_elf, report['composites']['audit'] = compose(folder, 'mcp-request-audit', templates['request_audit'],
            AUDIT_ROLES, audit_images, b'HIARAU05', 16 << 20)
        images = {'bridge': bridge_elf, 'audit': audit_elf}
        for role in (*SERVICE_ROLES[:-2], 'packer'):
            path = authors['service_paths'][role]
            require(path in before, 'unbound original service source')
            relative = prefix_path + '/' + path
            physical = upstream/path
            if role == 'state':
                relative = 'native/' + state_name + '.hepta'
                physical = root/relative
            images[role] = compile_role('service', role, physical, relative)
        executable, elf, report['composites']['service'] = compose(folder, 'mcp-service', templates['service'],
            SERVICE_ROLES, images, b'HIAMSP03', 64 << 20, embedded=True)
        require(admit(root, manifest) == before and read_regular(manifest_path) == manifest_raw,
                'complete build inputs changed')
        recheck_compiler_bootstrap(build, compiler, profile)
        require(len(report['images']) == 64, 'fresh compilation count differs')
        require(set(paired['roles']) == {'audit', 'registry'}
                and paired['fresh_compile_count'] == 2,
                'both paired inner roles must be freshly compiled')
        report.update(status='ACTUAL_COMPLETE_SOURCE_NATIVE_PASS', fresh_role_count=24,
            runtime_hia_image_instances=61, fresh_compile_count=64, executable=pin(elf),
            original_templates_and_packers_exact=True, inherited_state_inverse_exact=True,
            source_stable=True, runtime_python_required=False, runtime_libc_required=False)
        return executable, report
    finally:
        (folder/'build.json').write_text(json.dumps(report, indent=2, sort_keys=True)+'\n')


if __name__ == '__main__':
    require(len(sys.argv) in (4, 6) and sys.argv[1] == '--admit-authors'
            and (len(sys.argv) == 4 or sys.argv[4] == '--external-sources'),
            'explicit author admission required')
    admit_authors(Path(sys.argv[2]), Path(sys.argv[3]),
                  external_sources=MANIFEST if len(sys.argv) == 4 else sys.argv[5])
