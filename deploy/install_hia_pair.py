#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Install a qualified Linux x86_64 pair into a new private operator directory.

The package, complete fixed Git sources, and an already completed local source
MCP/cold qualification are explicit inputs. Original wheel/image bytes are
consumed. Local native build receipts remain distinct from historical package
receipts. No host authorization, active Runtime configuration or service is
changed. A profile candidate is written only after the original installed gate.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys
import tarfile
import time
import traceback
from types import SimpleNamespace

SCHEMA = 'hepta.runtime.private-operator-installation.v1'
PAIR_SCHEMA = 'hepta.runtime.private-hia-release-pair.v1'
PROFILE = 'private-local-ssh-v1'
QUALIFICATION_SECONDS = 2700
FINAL_CLEANUP_RESERVE_SECONDS = 30
MODULES = ('package_private_release', 'mcp_tool_contract', 'package_hia_release_pair',
           'hia_installed_worker_entry', 'qualify_hia_installed_mcp', 'prepare_hia_private_python')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def document(raw):
    def pairs(items):
        value = {}
        for name, item in items:
            require(name not in value, 'duplicate JSON member')
            value[name] = item
        return value
    def nonfinite(value):
        raise ValueError('non-finite JSON number: ' + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)


def relative(value):
    require(type(value) is str and value and '\\' not in value
            and not any(ord(c) < 32 for c in value), 'invalid package member name')
    path = PurePosixPath(value)
    require(not path.is_absolute() and str(path) == value
            and all(part not in {'', '.', '..'} for part in value.split('/')), 'unsafe package member path')
    return value


def capture(path, maximum=512 << 20):
    """Bootstrap a fixed manifest before importing any package-owned Python."""
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, 'package input traverses a symlink')
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size <= maximum
                and not before.st_mode & 0o7022, 'input is not a bounded protected ordinary file')
        raw = bytearray()
        while len(raw) <= before.st_size:
            part = os.read(fd, min(1 << 20, before.st_size + 1 - len(raw)))
            if not part:
                break
            raw.extend(part)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
                  'st_size', 'st_mtime_ns', 'st_ctime_ns')
        state = lambda value: tuple(getattr(value, field) for field in fields)
        require(state(before) == state(os.fstat(fd)) == state(path.stat(follow_symlinks=False))
                and len(raw) == before.st_size, 'input changed during capture')
        raw = bytes(raw)
        return raw, {'sha256': digest(raw), 'bytes': len(raw), 'mode': format(stat.S_IMODE(before.st_mode), '04o')}
    finally:
        os.close(fd)


def sha256_value(value):
    require(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None,
            'a complete lowercase SHA256 is required')
    return value


def validate_manifest(raw, expected_sha):
    require(digest(raw) == sha256_value(expected_sha), 'pair manifest differs from the independent expected digest')
    value = document(raw)
    require(value.get('schema') == PAIR_SCHEMA and value.get('status') == 'SOURCE_PAIR_AND_INSTALLED_MCP_PASS'
            and value.get('target') == 'linux-x86_64-lp64' and value.get('hia_tool_count') == 12
            and type(value.get('hia_tool_count')) is int and value.get('qualification_artifact_only') is True,
            'a complete qualified Linux x86_64 twelve-tool pair is required')
    scope = value.get('scope', {})
    require(all(scope.get(key) is True for key in ('same_binary_source_MCP_verified', 'same_source_cold_rebuild_verified',
            'current_author_source_contract_verified', 'complete_current_author_source_replay_verified',
            'relocatable_native_component_bytes_packaged', 'installed_fresh_process_discovery_verified', 'installed_MCP_verified'))
        and all(scope.get(key) is False for key in ('installed_cold_rebuild_verified',
            'complete_pipeline_or_Typed_combined_profile_verified', 'whole_worker_native',
            'production_activated', 'mac_activation_authorized')), 'package qualification scope changed')
    installation = value.get('installed_discovery')
    require(type(installation) is dict and set(installation) == {
        'worker_sha256', 'backend_sha256', 'catalog_sha256', 'native_helpers_sha256'},
        'installed discovery must contain only the four original public identities')
    for item in installation.values():
        sha256_value(item)
    require(value.get('catalog_sha256') == installation['catalog_sha256'], 'package catalog identities disagree')
    files = value.get('files')
    require(type(files) is dict and bool(files), 'package has no complete member inventory')
    for name, item in files.items():
        relative(name)
        require(name != 'manifest.json' and type(item) is dict and set(item) == {'sha256', 'bytes', 'mode'}
            and type(item['bytes']) is int and 0 <= item['bytes'] <= 512 << 20
            and type(item['mode']) is str and re.fullmatch('0[0-7]{3}', item['mode']) is not None
            and not int(item['mode'], 8) & 0o22, 'invalid package member identity')
        sha256_value(item['sha256'])
    return value


def manifest_document(root, expected_sha):
    root = Path(root).absolute()
    require(root.resolve(strict=True) == root and root.is_dir(), 'pair root must be a canonical existing directory')
    row = root.stat()
    require(row.st_uid == os.getuid() and not row.st_mode & 0o7022, 'pair root must be operator-owned and protected')
    raw = capture(root / 'manifest.json', maximum=16 << 20)[0]
    return root, validate_manifest(raw, expected_sha), raw


class BoundedArchiveInfo(tarfile.TarInfo):
    """Bound raw headers before tarfile consumes implicit extension payloads."""
    def _proc_member(self, archive):
        state = getattr(archive, '_hia_install_header_state', None)
        if state is None:
            state = {'headers': 0, 'metadata_bytes': 0, 'file_bytes': 0, 'metadata_depth': 0}
            archive._hia_install_header_state = state
        state['headers'] += 1
        require(state['headers'] <= 100000, 'archive raw header count exceeds its bound')
        require(type(self.size) is int and 0 <= self.size <= 512 << 20,
                'archive raw member declared size is outside its bound')
        require(not self.isdir() or self.size == 0, 'archive raw directory declares a payload')
        metadata = self.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
                                tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)
        require(metadata or (self.isfile() or self.isdir()) and self.type != tarfile.GNUTYPE_SPARSE,
                'archive raw header is not ordinary or supported metadata')
        if metadata:
            require(self.size <= 64 << 10, 'archive metadata member exceeds its bound')
            state['metadata_bytes'] += self._block(self.size)
            require(state['metadata_bytes'] <= 16 << 20, 'archive cumulative metadata exceeds its bound')
            require(state['metadata_depth'] < 8, 'archive metadata nesting exceeds its bound')
            state['metadata_depth'] += 1
            try:
                return super()._proc_member(archive)
            finally:
                state['metadata_depth'] -= 1
        if self.isfile():
            state['file_bytes'] += self.size
            require(state['file_bytes'] <= 8 << 30, 'archive raw file bytes exceed the expansion bound')
        return super()._proc_member(archive)

    def _apply_pax_info(self, headers, encoding, errors):
        require(not any(name.startswith('GNU.sparse.') for name in headers),
                'archive PAX sparse metadata is not supported')
        if 'size' in headers:
            value = headers['size']
            require(type(value) is str and value.isascii() and value.isdecimal()
                    and len(value) <= 10 and int(value) <= 512 << 20,
                    'archive PAX size override is outside its bound')
        super()._apply_pax_info(headers, encoding, errors)
        require(type(self.size) is int and 0 <= self.size <= 512 << 20,
                'archive effective member size is outside its bound')
        require(not self.isdir() or self.size == 0, 'archive effective directory declares a payload')

    def _proc_gnusparse_00(self, *args):
        raise ValueError('archive PAX sparse metadata is not supported')

    def _proc_gnusparse_01(self, *args):
        raise ValueError('archive PAX sparse metadata is not supported')

    def _proc_gnusparse_10(self, *args):
        raise ValueError('archive PAX sparse metadata is not supported')


def unpack_pair(archive_path, output, expected_manifest_sha256):
    """Reuse the packager's closed member contract; never call tar.extractall."""
    archive_raw, archive_identity = capture(archive_path)
    output = Path(output).absolute()
    parent = output.parent
    require(parent.resolve(strict=True) == parent and not output.exists(),
            'unpack destination must be new under a canonical parent')
    parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    created_fd = None
    try:
        before = os.fstat(parent_fd)
        require(stat.S_ISDIR(before.st_mode) and before.st_uid == os.getuid()
                and not before.st_mode & 0o7022, 'unpack parent must be operator-owned and protected')
        require(relative(output.name) == output.name, 'unpack output name is invalid')
        with tarfile.open(fileobj=io.BytesIO(archive_raw), mode='r:gz', tarinfo=BoundedArchiveInfo) as archive:
            members, names = [], set()
            declared_file_bytes = 0
            for member in archive:
                # Advancing tarfile may seek/decompress the preceding payload.
                # Reject its declared size while still at this header.
                require(type(member.size) is int and 0 <= member.size <= 512 << 20,
                        'archive member declared size is outside its bound')
                require(not member.isdir() or member.size == 0, 'archive directory declares a payload')
                if member.isfile():
                    declared_file_bytes += member.size
                    require(declared_file_bytes <= 8 << 30, 'archive declared file bytes exceed the expansion bound')
                require(len(members) < 50000 and member.name not in names
                        and relative(member.name) == member.name and not member.mode & 0o7022
                        and (member.isfile() or member.isdir()) and not member.issparse(),
                        'archive has duplicate, unsafe or non-ordinary members')
                names.add(member.name)
                require(member.name == 'hepta-runtime' or member.name.startswith('hepta-runtime/'),
                        'archive member escaped the fixed root')
                members.append(member)
            manifest_rows = [row for row in members if row.name == 'hepta-runtime/manifest.json']
            require(len(manifest_rows) == 1 and manifest_rows[0].isfile()
                    and manifest_rows[0].size <= 16 << 20, 'archive has no unique bounded manifest')
            raw = archive.extractfile(manifest_rows[0]).read(manifest_rows[0].size + 1)
            manifest = validate_manifest(raw, expected_manifest_sha256)
            expected = {**manifest['files'], 'manifest.json': {'sha256': digest(raw), 'bytes': len(raw),
                'mode': format(manifest_rows[0].mode, '04o')}}
            require(sum(item['bytes'] for item in expected.values()) <= 8 << 30, 'archive expanded inventory exceeds its bound')
            files = {row.name.removeprefix('hepta-runtime/'): row for row in members if row.isfile()}
            require(set(files) == set(expected), 'archive file inventory differs from its manifest')
            allowed_dirs = {'hepta-runtime'}
            for name in expected:
                allowed_dirs.update('hepta-runtime/' + str(path) for path in PurePosixPath(name).parents if str(path) != '.')
            require(all(row.name in allowed_dirs for row in members if row.isdir()), 'archive has an undeclared directory')
            for name, member in files.items():
                require(member.size == expected[name]['bytes'] and format(member.mode, '04o') == expected[name]['mode'],
                        'archive member length or mode differs from its manifest')
            parent_state = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_uid, row.st_gid)
            require(parent_state(before) == parent_state(os.fstat(parent_fd)) == parent_state(parent.stat()),
                    'unpack parent changed before creation')
            os.mkdir(output.name, 0o700, dir_fd=parent_fd)
            created_fd = os.open(output.name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent_fd)
            created = os.fstat(created_fd)
            for name, member in files.items():
                payload = archive.extractfile(member).read(member.size + 1)
                require(len(payload) == expected[name]['bytes'] and digest(payload) == expected[name]['sha256'],
                        'archive payload differs from its manifest')
                path = output / name
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
                with os.fdopen(descriptor, 'wb') as stream:
                    stream.write(payload)
                    os.fchmod(stream.fileno(), member.mode)
            require(parent_state(before) == parent_state(os.fstat(parent_fd)) == parent_state(parent.stat())
                    and parent_state(created) == parent_state(os.fstat(created_fd)) == parent_state(output.stat())
                    and output.resolve(strict=True) == output, 'unpack directory identity changed')
        verify_pair_members(output, manifest)
        require(capture(archive_path)[1] == archive_identity, 'original archive changed during unpacking')
        return output, archive_identity
    finally:
        if created_fd is not None:
            os.close(created_fd)
        os.close(parent_fd)


def verify_pair_members(root, manifest):
    actual = {}
    for path in sorted(root.rglob('*')):
        require(not path.is_symlink(), 'package directory contains a symbolic link')
        if path.is_dir():
            require(not path.stat().st_mode & 0o7022, 'package directory has unsafe permissions')
            continue
        name = path.relative_to(root).as_posix()
        if name != 'manifest.json':
            actual[name] = capture(path)[1]
    require(actual == manifest['files'], 'package files, modes or bytes differ from the complete manifest')
    return actual


def new_output(path, protected):
    output = Path(path).absolute()
    require(output.resolve() == output and not output.exists() and not output.is_symlink(),
            'output must be a new canonical private path')
    for root in protected:
        root = Path(root).absolute()
        require(not output.is_relative_to(root) and not root.is_relative_to(output), 'new output overlaps an input root')
    return output


def load_source(name, path, expected):
    require(name not in sys.modules, 'package module name is already occupied: ' + name)
    raw, identity = capture(path, maximum=4 << 20)
    require(identity['sha256'] == expected, 'package Python source changed')
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, 'package source has no import metadata')
    module = importlib.util.module_from_spec(spec)
    original_path = list(sys.path)
    sys.modules[name] = module
    try:
        exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    finally:
        sys.path[:] = original_path
    return module


def controllers(root, manifest):
    loaded = {name: load_source(name, root / 'deploy' / (name + '.py'),
                               manifest['files']['deploy/' + name + '.py']['sha256']) for name in MODULES}
    return SimpleNamespace(base=loaded['package_private_release'], pair=loaded['package_hia_release_pair'],
        entry=loaded['hia_installed_worker_entry'], gate=loaded['qualify_hia_installed_mcp'],
        directories=loaded['prepare_hia_private_python'],
        expected_entry_sha256=manifest['files']['deploy/hia_installed_worker_entry.py']['sha256'])


class PreviewStage:
    def __init__(self, base):
        self.base, self.files = base, {}

    def bytes(self, name, raw, mode=0o600):
        self.base.relative(name)
        require(name != 'manifest.json' and name not in self.files and type(raw) is bytes
            and type(mode) is int and 0 <= mode <= 0o777 and not mode & 0o22, 'invalid native preview member')
        self.files[name] = {'sha256': digest(raw), 'bytes': len(raw), 'mode': format(mode, '04o')}
        return self.files[name]


def match_native_payload(pair, root, manifest, preview, components):
    """Only current build receipts may differ; selected executable bytes cannot."""
    require(components['relocated_bundle_sha256'] == manifest['native_components']['relocated_bundle_sha256']
            == manifest['installed_discovery']['native_helpers_sha256'], 'local and packaged helper bundles differ')
    historical, local = {}, {}
    names = {'native/native-helpers.json'}
    for role, _, _, _, _ in pair.COMPONENTS:
        prefix = 'native/' + role + '/'
        package_manifest = document(capture(root / (prefix + 'manifest.json'))[0])
        image = relative(package_manifest['image_path'])
        require('/' not in image, 'native image escaped its component directory')
        names.update({prefix + 'manifest.json', prefix + image})
        original = manifest['native_components']['components'][role]
        current = components['components'][role]
        require(all(original[key] == current[key] for key in ('manifest_sha256', 'image_sha256', 'source_sha256')),
                'current native source/manifest/image differs from the package')
        historical[role] = {'path': prefix + 'build.json', **manifest['files'][prefix + 'build.json']}
        local[role] = {'path': prefix + 'build.json', **preview.files[prefix + 'build.json']}
        require(historical[role]['sha256'] == original['build_sha256']
                and local[role]['sha256'] == current['build_sha256'], 'native build receipt provenance differs')
    expected = names | {item['path'] for item in local.values()}
    require(set(preview.files) == expected, 'local native preview has missing or extra members')
    for name in names:
        # Copy package bytes at their original mode; a local build may use a
        # different protected mode, but it must produce precisely these bytes.
        actual = capture(root / name)[1]
        require(actual == manifest['files'][name]
                and all(actual[key] == preview.files[name][key] for key in ('sha256', 'bytes')),
                'native package member differs from the local source qualification')
    return {'executable_and_manifest_members': sorted(names),
        'historical_package_build_receipts': historical, 'local_source_build_receipts': local,
        'selected_native_executable_and_manifest_bytes_from_package': True,
        'historical_build_receipts_not_relabelled_as_local': True}


def admit_inputs(args, api, root, manifest, manifest_raw):
    base, pair, gate = api.base, api.pair, api.gate
    for value in (args.expected_runtime_source, args.expected_hepta_source):
        require(type(value) is str and re.fullmatch('[0-9a-f]{40}', value) is not None, 'complete source commits are required')
    require(args.expected_hepta_source == pair.HEPTA_SOURCE
            and manifest['sources']['hepta'] == {'commit': pair.HEPTA_SOURCE, 'tree': pair.HEPTA_TREE}
            and manifest['sources']['runtime']['commit'] == args.expected_runtime_source,
            'installer/package/requested source pair differs')
    snapshots = {name: base.source_snapshot(path, commit) for name, path, commit in (
        ('runtime', args.runtime_source, args.expected_runtime_source), ('hepta', args.hepta, args.expected_hepta_source))}
    require({name: {key: value[key] for key in ('commit', 'tree')} for name, value in snapshots.items()}
            == manifest['sources'], 'complete Git sources differ from the package')
    for name in (*MODULES, 'install_hia_pair'):
        path = 'deploy/' + name + '.py'
        require(snapshots['runtime']['files'][path]['sha256'] == manifest['files'][path]['sha256'],
                'installer/controller source differs from packaged Runtime source')
    require(capture(Path(__file__).absolute())[1]['sha256'] == manifest['files']['deploy/install_hia_pair.py']['sha256'],
            'running installer differs from the bound package')
    binary = capture(root / 'bin/hepta-runtime')[1]
    require(binary == manifest['runtime_build']['binaries']['hepta-runtime']
            == manifest['files']['bin/hepta-runtime']
            and binary['sha256'] == sha256_value(args.expected_runtime_sha256), 'Runtime executable identity differs')
    require(manifest['installed_discovery']['catalog_sha256'] == pair.CATALOG_SHA256
            and manifest['installed_discovery']['native_helpers_sha256'] == sha256_value(args.expected_native_helpers_sha256),
            'catalog/native helper expectation differs')
    client_name = 'tests/hia_native_helper_mcp_integration.py'
    helper = load_source('install_pair_original_common', args.runtime_source / client_name,
                         snapshots['runtime']['files'][client_name]['sha256'])
    compiler, cold_raw, cold_binding = helper.admit_cold_compiler(args.hepta, args.cold_report)
    common_raw = capture(args.common / 'report.json', maximum=64 << 20)[0]
    require(digest(common_raw) == sha256_value(args.expected_source_mcp_sha256), 'local source MCP report changed')
    common = document(common_raw)
    fixture_sha = snapshots['runtime']['files'][helper.PRIVATE_LOCAL_FIXTURE]['sha256']
    gate.admit_private_source_mcp(common, fixture_sha256=fixture_sha,
        runtime_identity=snapshots['runtime'], hepta_identity=snapshots['hepta'], binary_sha256=binary['sha256'],
        client_sha256=snapshots['runtime']['files'][client_name]['sha256'], cold_sha256=digest(cold_raw), catalog_sha256=pair.CATALOG_SHA256)
    require(canonical(common['cold_source_binding']) == canonical(cold_binding), 'local cold/source binding differs')
    catalog = load_source('install_pair_original_catalog', args.runtime_source / 'deploy/hia_mcp_catalog.py',
                         snapshots['runtime']['files']['deploy/hia_mcp_catalog.py']['sha256'])
    catalog.verify_native(common['tools_list'])
    require(catalog.freeze() == document(capture(root / 'contracts/hepta-hia-agent-native-v1.json')[0])
            and len(catalog.TOOL_NAMES) == 12, 'complete current tool contract differs')
    preview = PreviewStage(base)
    components = pair.native_components(preview, args.common, args.hepta, document(cold_raw), cold_binding['compiler_sha256'], common)
    native = match_native_payload(pair, root, manifest, preview, components)
    require(capture(root / 'native/cold-compiler.bin')[1]['sha256'] == cold_binding['compiler_sha256']
            == capture(compiler)[1]['sha256'], 'local qualified compiler differs from the package')
    original_install = document(capture(root / 'provenance/installation.json', maximum=16 << 20)[0])
    require(original_install.get('status') == 'PASS' and original_install['source_commit'] == pair.HEPTA_SOURCE
            and original_install['source_tree'] == pair.HEPTA_TREE
            and original_install['discovery']['installation'] == manifest['installed_discovery'],
            'original package installation record changed')
    wheel_name, solver_name = relative(original_install['wheel']['name']), relative(original_install['solver']['filename'])
    require('/' not in wheel_name + solver_name and wheel_name.endswith('.whl') and solver_name.endswith('.whl'),
            'package wheel paths must be single basenames')
    wheel, solver = root / 'python' / wheel_name, root / 'python' / solver_name
    wheel_identity = pair.verify_wheel(wheel, args.hepta, snapshots['hepta'])
    dependency = pair.dependency_wheel(solver)
    require(all(wheel_identity[key] == original_install['wheel'][key] for key in ('sha256', 'bytes', 'mode', 'source_owned_files'))
        and dependency['sha256'] == sha256_value(args.expected_solver_sha256)
        and all(dependency[key] == original_install['solver'][key] for key in ('sha256', 'bytes', 'mode')),
        'packaged original wheel/solver bytes differ')
    owner_name = 'tools/hia_selfhost_process_owner.py'
    owner = load_source('install_pair_original_owner', args.hepta / owner_name, snapshots['hepta']['files'][owner_name]['sha256'])
    return SimpleNamespace(snapshots=snapshots, binary=binary, helper=helper, owner=owner,
        cold_raw=cold_raw, cold_binding=cold_binding, compiler=compiler, common_raw=common_raw,
        common=common, fixture_sha=fixture_sha, components=components, native=native,
        wheel=wheel, solver=solver, wheel_identity=wheel_identity, dependency=dependency,
        original_install=original_install, manifest_sha256=digest(manifest_raw))


def write_native_instance(api, admitted, pair_root, output):
    stage = api.base.Stager(output)
    for name in admitted.native['executable_and_manifest_members']:
        stage.file(pair_root / name, name.removeprefix('native/'))
    for role, directory, _, _, _ in api.pair.COMPONENTS:
        expected = admitted.native['local_source_build_receipts'][role]
        raw, identity = capture(admitted.common_root / directory / 'build.json')
        require(all(identity[key] == expected[key] for key in ('sha256', 'bytes')),
                'local native build receipt changed before copying')
        # Match the original packager's protected output mode. The source file's
        # mode is observed separately; its captured receipt bytes are unchanged.
        stage.bytes(role + '/build.json', raw, int(expected['mode'], 8))
    return stage.files


def wheel_child(receipt_path, expected_sha):
    raw = capture(receipt_path, maximum=16 << 20)[0]
    require(digest(raw) == sha256_value(expected_sha), 'private installation input receipt changed')
    record = document(raw)
    require(record.get('schema') == SCHEMA + '.inputs', 'unknown wheel child input contract')
    root, manifest, _ = manifest_document(Path(record['pair_root']), record['pair_manifest_sha256'])
    api = controllers(root, manifest)
    base, pair = api.base, api.pair
    output = Path(record['installation'])
    require(output.resolve(strict=True) == output and output.parent == Path(receipt_path).parent,
            'wheel child output escaped the selected new instance')
    source = document(capture(Path(record['hepta_snapshot']), maximum=16 << 20)[0])
    wheel, solver, native = Path(record['wheel']), Path(record['solver']), Path(record['native'])
    wheel_identity = pair.verify_wheel(wheel, Path(record['hepta']), source)
    solver_identity = pair.dependency_wheel(solver)
    require(wheel_identity == record['wheel_identity'] and solver_identity == record['solver_identity']
            and api.entry.inventory(native) == record['native_inventory'], 'wheel child inputs changed')
    installed = output / 'installed'
    require(not installed.exists(), 'wheel installation target must be new')
    subprocess.run([sys.executable, '-I', '-B', '-m', 'pip', 'install', '--no-index', '--no-deps', '--no-compile',
                    '--target', str(installed), str(solver), str(wheel)], check=True)
    before = pair.installed_inventory(installed)
    retained = pair.verify_installed_files(wheel_identity, before)
    cwd = output / 'empty-cwd'
    cwd.mkdir(mode=0o700)
    bundle = native / 'native-helpers.json'
    command = [sys.executable, '-I', '-B', '-c', pair.DISCOVERY_CODE, str(installed), str(bundle), record['native_helpers_sha256']]
    observed = subprocess.run(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    base.write_new(output / 'installed-discovery.stdout.json', observed.stdout)
    base.write_new(output / 'installed-discovery.stderr', observed.stderr)
    require(observed.returncode == 0 and not observed.stderr, 'fresh installed Worker discovery failed')
    discovery = document(observed.stdout)
    require(discovery['installation'] == record['expected_installation'] and discovery.get('isolated') is True
            and discovery.get('dont_write_bytecode') is True and discovery.get('fresh_worker_process') is True
            and discovery.get('installed_MCP_executed') is False, 'installed discovery differs from the package')
    after = pair.installed_inventory(installed)
    require(before == after and api.entry.inventory(native) == record['native_inventory'], 'installed/native payload changed')
    pair.verify_installed_files(wheel_identity, after)
    base.write_json(output / 'wheel-installation.json', {'schema': 'hepta.runtime.private-wheel-installation.v1',
        'status': 'PASS', 'source_commit': source['commit'], 'source_tree': source['tree'],
        'installation_mode': 'consume_exact_packaged_wheels_without_building', 'package_manifest_sha256': record['pair_manifest_sha256'],
        'wheel': {'name': wheel.name, **wheel_identity}, 'solver': {'filename': solver.name, **solver_identity},
        'installed_files': after, 'discovery': discovery, 'installed_payload_preserved': True,
        'source_owned_installed_files_equal_wheel': True, 'retained_installation_files': retained,
        'installed_cold_rebuild_verified': False, 'installed_MCP_verified': False, 'production_activated': False})
    return 0


def qualifier_arguments(args, output, root):
    return ['--runtime', str(root / 'bin/hepta-runtime'), '--runtime-source', str(args.runtime_source),
        '--expected-runtime-source', args.expected_runtime_source, '--hepta', str(args.hepta),
        '--installed-root', str(output / 'wheel-installation/installed'), '--native-root', str(output / 'native'),
        '--common', str(args.common), '--cold-report', str(args.cold_report),
        '--installation-report', str(output / 'wheel-installation/wheel-installation.json'),
        '--output', str(output / 'installed-mcp'), '--environment-profile', PROFILE,
        '--allow-private-local-sshd', '--private-local-root', str(output)]


def write_candidate(api, args, output, wheel, native_files, installation, binding):
    """Produce an inactive local profile, with no copied or new host authority."""
    require(binding.get('installed_MCP_verified') is True
            and type(binding.get('all_original_positive_and_refusal_controls')) is int
            and binding['all_original_positive_and_refusal_controls'] == len(api.pair.REQUIRED_CHECKS | api.gate.EXTRA_CHECKS),
            'a complete actual installed qualification is required before an entry candidate')
    application = output / 'application'
    application.mkdir(mode=0o700)
    cwd, observations, inputs = application / 'cwd', application / 'entry-observations', application / 'inputs'
    for directory in (cwd, observations, inputs):
        directory.mkdir(mode=0o700)
    configuration = {'schema': api.entry.SCHEMA, 'installed_root': str(output / 'wheel-installation/installed'),
        'native_root': str(output / 'native'), 'cwd': str(cwd), 'observation_root': str(observations),
        'installed_files': wheel['installed_files'], 'native_files': native_files,
        'forbidden_source_roots': [str(args.runtime_source), str(args.hepta)],
        'bundle': str(output / 'native/native-helpers.json'), 'bundle_sha256': installation['native_helpers_sha256'],
        'state_root': str(application / 'worker-state'), 'artifact_root': str(inputs)}
    entries = {kind: api.gate.make_launcher(application / ('installed-' + kind),
        {**configuration, 'mode': kind}, sys.executable) for kind in ('worker', 'consumer')}
    require(all(row['template_sha256'] == api.expected_entry_sha256 for row in entries.values()),
            'local entry template differs from the admitted package')
    # No host object is emitted. The selected existing operator host must be
    # supplied separately by its administrator; this fragment grants no SSH access.
    profile = {'python_executable': entries['worker']['path'], 'working_directory': str(cwd),
        'state_root': configuration['state_root'], 'artifact_roots': [str(inputs)], **installation,
        'native_helpers_manifest': configuration['bundle'], 'timeout_seconds': 120, 'memory_max_bytes': 1073741824}
    candidate = {'schema': SCHEMA + '.profile-candidate', 'status': 'EXPLICIT_HOST_BINDING_REQUIRED',
        'hia_worker_without_host': profile, 'entries': entries, 'host_configuration_written': False,
        'service_activated': False, 'copied_CI_launcher': False,
        'new_candidate_MCP_executed': False}
    return candidate


def candidate_discovery(api, output, candidate, installation, remaining):
    """Check the newly bound paths without borrowing the qualifier's launchers."""
    require(remaining > 0, 'installer budget exhausted before candidate discovery')
    launcher = candidate['entries']['worker']
    configuration = launcher['configuration']
    command = [launcher['path'], *api.entry.WORKER_PREFIX, '--installation-manifest',
        '--native-helpers-manifest', configuration['bundle'],
        '--expected-native-helpers-sha256', configuration['bundle_sha256']]
    result = subprocess.run(command, cwd=configuration['cwd'], env=api.pair.wheel_environment(
        Path(sys.executable).resolve(strict=True), output / 'wheel-installation/home', output / 'wheel-installation/tmp'),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=min(30, remaining))
    api.base.write_new(output / 'candidate-discovery.stdout.json', result.stdout)
    api.base.write_new(output / 'candidate-discovery.stderr', result.stderr)
    require(result.returncode == 0 and not result.stderr and document(result.stdout) == installation,
            'new local candidate entry does not discover the qualified installed payload')
    require(capture(Path(launcher['path']))[1] == launcher['identity'], 'new candidate launcher changed during discovery')
    candidate['fresh_local_entry_discovery_verified'] = True
    return {'command': command, 'returncode': result.returncode, 'stdout_sha256': digest(result.stdout),
            'stderr_sha256': digest(result.stderr), 'new_candidate_MCP_executed': False}


def qualifier_process(command, cwd, output, deadline):
    """Own only this subprocess group; a forced cleanup never qualifies MCP."""
    receipt = {'command': command, 'returncode': None, 'timed_out': False,
               'interrupted': False, 'signals': [], 'process_reaped': False,
               'worker_cleanup_qualified': False}
    process = None
    try:
        remaining = deadline - FINAL_CLEANUP_RESERVE_SECONDS - time.monotonic()
        require(remaining > 0, 'installer budget exhausted before installed qualification')
        with (output / 'installed-mcp.stdout').open('xb') as stdout, (output / 'installed-mcp.stderr').open('xb') as stderr:
            process = subprocess.Popen(command, cwd=cwd, stdout=stdout, stderr=stderr, start_new_session=True)
            receipt['pid'] = process.pid
            try:
                receipt['returncode'] = process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                receipt['timed_out'] = True
            except BaseException:
                receipt['interrupted'] = True
                raise
    finally:
        if process is not None:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGINT)
                    receipt['signals'].append('SIGINT')
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=max(0.001, min(FINAL_CLEANUP_RESERVE_SECONDS, deadline - time.monotonic())))
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                        receipt['signals'].append('SIGKILL')
                    except ProcessLookupError:
                        pass
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        receipt['terminal_observation'] = 'UNKNOWN'
            receipt['returncode'] = process.returncode
            receipt['process_reaped'] = process.returncode is not None
        # A receipt remains available even for an interrupt or spawn failure.
        raw = json.dumps(receipt, indent=2, sort_keys=True).encode() + b'\n'
        with (output / 'installed-process.json').open('xb') as target:
            target.write(raw)
    return receipt


def install(args):
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, 'installer requires Python -I -B')
    require(sys.platform == 'linux' and os.uname().machine == 'x86_64' and os.getuid() != 0,
            'private operator installation requires non-root Linux x86_64')
    require(args.environment_profile == PROFILE and args.allow_private_local_sshd is True,
            'private operator qualification requires its explicit profile and authorization')
    require(not any(key in os.environ for key in ('GITHUB_ACTIONS', 'RUNNER_ENVIRONMENT'))
            and not any(key.startswith(('HEPTA_HIA_', 'HIA_TRANSPORT_', 'LD_')) for key in os.environ),
            'operator installer refuses CI provenance and ambient selection/loader overrides')
    python = Path(sys.executable).resolve(strict=True)
    require(capture(python)[1] == capture(Path('/proc/self/exe').resolve(strict=True))[1],
            'actual Python executable differs from its selected protected path')
    started = time.monotonic()
    args.runtime_source, args.hepta, args.common, args.cold_report = (
        value.resolve(strict=True) for value in (args.runtime_source, args.hepta, args.common, args.cold_report))
    protected = (args.runtime_source, args.hepta, args.common, args.cold_report.parent)
    archive_identity = None
    if args.archive is not None:
        require(args.unpack_root is not None, 'an explicit new unpack root is required with an archive')
        require(not args.check_inputs, 'check-inputs is read-only and requires an already unpacked pair root')
        new_output(args.unpack_root, (*protected, args.output.absolute(), args.archive.resolve(strict=True)))
        args.pair_root, archive_identity = unpack_pair(args.archive, args.unpack_root, args.expected_manifest_sha256)
    else:
        require(args.unpack_root is None, 'unpack-root requires an explicit archive')
    root, manifest, manifest_raw = manifest_document(args.pair_root, args.expected_manifest_sha256)
    verify_pair_members(root, manifest)
    api = controllers(root, manifest)
    admitted = admit_inputs(args, api, root, manifest, manifest_raw)
    admitted.common_root = args.common
    output = new_output(args.output, (root, *protected))
    if args.check_inputs:
        return {'schema': SCHEMA, 'status': 'INPUTS_ADMITTED', 'new_product_execution': False,
            'package_manifest_sha256': digest(manifest_raw), 'native_provenance': admitted.native,
            'sources': manifest['sources'], 'runtime_binary': admitted.binary,
            'source_mcp_report_sha256': digest(admitted.common_raw), 'installed_MCP_verified': False}
    os.umask(0o077)
    parent = api.directories.DirectoryBinding(output.parent)
    try:
        owned = api.directories.DirectoryBinding(output, fd=parent.mkdir(output.name))
    except BaseException:
        parent.close()
        raise
    report = {'schema': SCHEMA, 'status': 'HOLD', 'stage': 'installation', 'sources': manifest['sources'],
        'runtime_binary': admitted.binary, 'pair_manifest_sha256': digest(manifest_raw),
        'original_archive': archive_identity,
        'source_mcp_report_sha256': digest(admitted.common_raw), 'cold_report_sha256': digest(admitted.cold_raw),
        'source_mcp_elapsed_ns': admitted.common.get('elapsed_ns'), 'source_MCP_reexecuted': False,
        'native_provenance': admitted.native, 'qualification_seconds': QUALIFICATION_SECONDS,
        'final_cleanup_reserved_within_budget_seconds': FINAL_CLEANUP_RESERVE_SECONDS,
        'python': {'selected_path': str(python), 'actual_executable': str(Path('/proc/self/exe').resolve(strict=True)),
            'identity': capture(python)[1], 'version': sys.version},
        'scope': {'installed_MCP_verified': False, 'installed_cold_rebuild_verified': False,
            'complete_pipeline_or_Typed_combined_profile_verified': False, 'whole_worker_native': False,
            'single_combined_source_and_install_execution': False, 'production_activated': False}}
    try:
        native_files = write_native_instance(api, admitted, root, output / 'native')
        for name, snapshot in admitted.snapshots.items():
            api.base.write_json(output / (name + '-source-before.json'), snapshot)
        installation = output / 'wheel-installation'
        installation.mkdir(mode=0o700)
        home, temporary = installation / 'home', installation / 'tmp'
        home.mkdir(mode=0o700)
        temporary.mkdir(mode=0o700)
        receipt = {'schema': SCHEMA + '.inputs', 'pair_root': str(root), 'pair_manifest_sha256': digest(manifest_raw),
            'installation': str(installation), 'hepta': str(args.hepta), 'hepta_snapshot': str(output / 'hepta-source-before.json'),
            'wheel': str(admitted.wheel), 'solver': str(admitted.solver), 'wheel_identity': admitted.wheel_identity,
            'solver_identity': admitted.dependency, 'native': str(output / 'native'), 'native_inventory': native_files,
            'native_helpers_sha256': args.expected_native_helpers_sha256, 'expected_installation': manifest['installed_discovery']}
        receipt_path = output / 'installation-inputs.json'
        api.base.write_json(receipt_path, receipt)
        command = [sys.executable, '-I', '-B', str(Path(__file__).absolute()), '--wheel-child', str(receipt_path),
                   '--wheel-child-sha256', capture(receipt_path)[1]['sha256']]
        require(time.monotonic() - started + 63 < QUALIFICATION_SECONDS - FINAL_CLEANUP_RESERVE_SECONDS,
                'installer budget exhausted before the original wheel owner')
        owner = admitted.owner.run_owned(command, cwd=installation, env=api.pair.wheel_environment(python, home, temporary),
            stdout_path=installation / 'package.stdout', stderr_path=installation / 'package.stderr',
            receipt_path=installation / 'package-process-owner.json', qualification_seconds=60, cleanup_seconds=3)
        report['wheel_owner'] = owner
        require(owner.get('status') == 'OWNED_PROCESS_COMPLETED' and owner.get('exit_observed_before_deadline') is True
            and owner.get('timed_out') is False and type(owner.get('returncode')) is int and owner['returncode'] == 0
            and owner.get('cleanup', {}).get('complete') is True, 'original 60+3 wheel installation owner did not complete')
        wheel_raw = capture(installation / 'wheel-installation.json', maximum=16 << 20)[0]
        wheel = document(wheel_raw)
        report['wheel_installation_report_sha256'] = digest(wheel_raw)
        report['stage'] = 'installed-mcp'
        original_argv = qualifier_arguments(args, output, root)
        command = [sys.executable, '-I', '-B', str(root / 'deploy/qualify_hia_installed_mcp.py'), *original_argv]
        report['installed_qualifier_argv'] = command
        process = qualifier_process(command, installation / 'empty-cwd', output, started + QUALIFICATION_SECONDS)
        report['installed_process'] = process
        require(type(process['returncode']) is int and process['returncode'] == 0
            and process['timed_out'] is False and process['interrupted'] is False
            and process['process_reaped'] is True,
            'installed MCP did not complete; original failure/owner records remain retained')
        installed_raw = capture(output / 'installed-mcp/report.json', maximum=64 << 20)[0]
        installed = document(installed_raw)
        binding = api.gate.admit_report(installed, sources=admitted.snapshots, binary=admitted.binary,
            client_sha256=manifest['files']['deploy/qualify_hia_installed_mcp.py']['sha256'], wheel=wheel, wheel_raw=wheel_raw,
            source_mcp_raw=admitted.common_raw, cold_raw=admitted.cold_raw, native_files=api.entry.inventory(output / 'native'),
            environment_profile=PROFILE, private_fixture_sha256=admitted.fixture_sha, operator_controller=api.gate.controller_inventory())
        report['installed_process']['worker_cleanup_qualified'] = True
        require(api.entry.inventory(output / 'native') == native_files, 'native instance changed during qualification')
        for name, path in (('runtime', args.runtime_source), ('hepta', args.hepta)):
            after = api.base.source_snapshot(path, admitted.snapshots[name]['commit'])
            require(after == admitted.snapshots[name], 'source changed during installation')
            api.base.write_json(output / (name + '-source-after.json'), after)
        require(capture(args.common / 'report.json', maximum=64 << 20)[0] == admitted.common_raw
            and capture(args.cold_report)[0] == admitted.cold_raw and capture(root / 'manifest.json')[0] == manifest_raw,
            'original qualification input changed during installation')
        verify_pair_members(root, manifest)
        parent.check()
        owned.check()
        candidate = write_candidate(api, args, output, wheel, native_files, installed['installation'], binding)
        report['candidate_discovery'] = candidate_discovery(api, output, candidate, installed['installation'],
            QUALIFICATION_SECONDS - (time.monotonic() - started))
        require(api.entry.inventory(output / 'native') == native_files
            and api.pair.installed_inventory(installation / 'installed') == wheel['installed_files'],
            'local candidate discovery changed the qualified payload')
        verify_pair_members(root, manifest)
        parent.check()
        owned.check()
        require(time.monotonic() - started < QUALIFICATION_SECONDS, 'installer qualification budget exceeded')
        api.base.write_json(output / 'profile-candidate.json', candidate)
        report.update(status='INSTALLED_MCP_PASS_PROFILE_CANDIDATE', stage='complete',
            installed_report_sha256=digest(installed_raw), installed_binding=binding,
            profile_candidate_sha256=capture(output / 'profile-candidate.json')[1]['sha256'],
            profile_status=candidate['status'], inputs_before_after_equal=True)
        report['scope']['installed_MCP_verified'] = True
    except BaseException as error:
        report['error'] = {'type': type(error).__name__, 'message': str(error), 'traceback': traceback.format_exc()}
    finally:
        report['elapsed_seconds'] = time.monotonic() - started
        try:
            api.base.write_json(output / 'installation-report.json', report)
        finally:
            owned.close()
            parent.close()
    return report


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if '--wheel-child' in argv:
        parser = argparse.ArgumentParser()
        parser.add_argument('--wheel-child', type=Path, required=True)
        parser.add_argument('--wheel-child-sha256', required=True)
        selected = parser.parse_args(argv)
        require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, 'wheel child requires Python -I -B')
        return wheel_child(selected.wheel_child, selected.wheel_child_sha256)
    parser = argparse.ArgumentParser(description=__doc__)
    archive_selection = parser.add_mutually_exclusive_group(required=True)
    archive_selection.add_argument('--pair-root', type=Path)
    archive_selection.add_argument('--archive', type=Path)
    parser.add_argument('--unpack-root', type=Path)
    for name in ('runtime-source', 'hepta', 'common', 'cold-report', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('manifest-sha256', 'runtime-source', 'hepta-source', 'runtime-sha256',
                 'native-helpers-sha256', 'solver-sha256', 'source-mcp-sha256'):
        parser.add_argument('--expected-' + name, required=True)
    parser.add_argument('--environment-profile', choices=(PROFILE,), required=True)
    parser.add_argument('--allow-private-local-sshd', action='store_true')
    parser.add_argument('--check-inputs', action='store_true')
    args = parser.parse_args(argv)
    def interrupted(signum, frame):
        raise InterruptedError('operator installation received signal ' + str(signum))
    previous = signal.signal(signal.SIGTERM, interrupted)
    try:
        report = install(args)
    finally:
        signal.signal(signal.SIGTERM, previous)
    print(json.dumps({key: report[key] for key in ('schema', 'status', 'scope') if key in report}, sort_keys=True))
    return 0 if report['status'] in {'INPUTS_ADMITTED', 'INSTALLED_MCP_PASS_PROFILE_CANDIDATE'} else 1


if __name__ == '__main__':
    raise SystemExit(main())
