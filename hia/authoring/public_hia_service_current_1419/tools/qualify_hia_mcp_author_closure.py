#!/usr/bin/env python3
"""Reproduce complete current MCP authors from captured Hepta source bytes.

Run as a script in a fresh interpreter. Runtime sealed adapters are explicitly
external. This source qualification executes no generated HIA target.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import time

SCHEMA = 'hepta.hia.mcp-current-author-sources.v1'
MANIFEST = 'docs/HIA_MCP_CURRENT_AUTHOR_SOURCES_V1.json'
ENTRY = 'tools/hia_mcp_author_closure.py'
SELF = 'tools/qualify_hia_mcp_author_closure.py'
ABSENT = ['hepta/_data/native/default/full_cost/pin.json']
EXTERNAL_ADAPTERS = [
    'docs/HIA_MCP_SEALED_CONFIG_BOOTSTRAP_V1.json',
    'examples/hia_bootstrap/mcp_service_sealed_config_bootstrap_v1.hepta',
    'tools/generate_hia_mcp_service_sealed_config.py',
]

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

def read_regular(path, mode=0o644, limit=8 << 20):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and stat.S_IMODE(before.st_mode) == mode and 0 <= before.st_size <= limit, 'source file custody differs: ' + str(path))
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

class CapturedAuthors:
    """Import admitted source bytes directly, independent of bytecode caches."""
    def __init__(self, upstream, captured, missing):
        self.upstream, self.captured = upstream, captured
        self.active = False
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
            raise ModuleNotFoundError('unbound current author import: ' + fullname)
        require(target is None, 'current author reload is not admitted')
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
        if not self.active or event != 'open' or not isinstance(args[0], (str, bytes)):
            return
        physical = Path(os.fsdecode(args[0]))
        if not physical.is_absolute():
            physical = Path.cwd() / physical
        if not physical.is_absolute() or not physical.is_relative_to(self.upstream):
            return
        require('..' not in physical.parts, 'author input traverses a parent')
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
                'current author package was loaded before source admission')
        self.active = True
        sys.meta_path.insert(0, self)
        sys.addaudithook(self.audit)


def relative_path(name):
    require(type(name) is str and name and '\\' not in name, 'invalid source member')
    path = Path(name)
    require(not path.is_absolute() and '..' not in path.parts
            and path.as_posix() == name, 'invalid source member')
    return path


def source_stamp(path):
    value = path.lstat()
    return tuple(getattr(value, name) for name in (
        'st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))


def unaliased(path):
    require(not any(p.is_symlink() for p in (path, *path.parents)),
            'source path traverses a symlink')


def source_domain(root):
    unaliased(root / ENTRY)
    tree = ast.parse(read_regular(root / ENTRY))
    values = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name) \
                and node.targets[0].id in ('SOURCE_FILES', 'ROLE_PATHS'):
            require(node.targets[0].id not in values, 'duplicate author domain declaration')
            values[node.targets[0].id] = ast.literal_eval(node.value)
    files, roles = values.get('SOURCE_FILES'), values.get('ROLE_PATHS')
    require(type(files) is tuple and files == tuple(sorted(set(files)))
            and {ENTRY, SELF} <= set(files), 'complete author source domain differs')
    for name in files:
        relative_path(name)
    require(not (set(files) & (set(EXTERNAL_ADAPTERS) |
                {MANIFEST, 'docs/HIA_SELFHOST_CORE_SUPPORT.json'})),
            'author domain overlaps an external or self-referential manifest')
    require(type(roles) is dict and len(roles) == 64
            and len(set(roles.values())) == 62 and set(roles.values()) <= set(files),
            'canonical role path domain differs')
    return files, roles


def build_manifest(root):
    files, roles = source_domain(root)
    pins = {}
    for name in files:
        path = root / name
        unaliased(path)
        raw = read_regular(path)
        pins[name] = {**pin(raw), 'mode': 0o644}
    return {
        'schema': SCHEMA, 'source_file_count': len(files), 'files': pins,
        'absent_inputs': ABSENT, 'external_runtime_adapters': EXTERNAL_ADAPTERS,
        'author_closure': {'entry': ENTRY, 'function': 'current_component_sources',
            'canonical_role_count': 64, 'canonical_unique_sources': 62, 'roles': roles,
            'supplemental_sources': ['examples/hia_bootstrap/mcp_service_http_session.hepta']},
        'scope': 'Current Hepta author input identity; no native or production qualification.',
        'canonical_role_provenance': {
            'repository': 'TrillionniumFoundation/Hepta',
            'commit': 'f66983d12272b84e296554135e2b40dc64bba64c',
            'runtime_semantic_author': '71dbc550f9566cece05fbed72c2b5e17019b0bd5'},
    }


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def capture(root, manifest):
    require(not any(key.startswith('HEPTA_HIA_') and key.endswith('_MANIFEST')
                    for key in os.environ),
            'native selection is not admitted in the source-only author profile')
    require(manifest == build_manifest(root), 'complete current author manifest differs')
    for name in ABSENT:
        require_absent(root / name)
    captured, stamps = {}, {}
    for name, expected in manifest['files'].items():
        path = root / name
        unaliased(path)
        before = source_stamp(path)
        raw = read_regular(path)
        require(source_stamp(path) == before
                and pin(raw) == {key: expected[key] for key in ('bytes', 'sha256')},
                'complete current source differs: ' + name)
        captured[name], stamps[name] = raw, before
    return captured, stamps


def recheck(root, captured, stamps):
    for name, expected in captured.items():
        path = root / name
        unaliased(path)
        require(read_regular(path) == expected and source_stamp(path) == stamps[name],
                'current source custody changed: ' + name)
    for name in ABSENT:
        require_absent(root / name)


def shape(raw):
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    checked = assemble_program(raw)
    document = checked.as_dict()
    # The renderer independently rechecks these canonical bytes and its full
    # round trip; passing the immutable wire avoids a second mutable snapshot.
    require(render_assembly(checked).encode() == raw, 'complete Core round trip differs')
    functions = document['functions']
    blocks = [block for function in functions for block in function['blocks']]
    return {'schema': document['schema'], 'functions': len(functions),
            'blocks': len(blocks), 'operations': sum(len(block['ops']) for block in blocks)}


def perform_qualification(root, output):
    started = time.monotonic()
    unaliased(root / MANIFEST)
    manifest_stamp = source_stamp(root / MANIFEST)
    manifest_raw = read_regular(root / MANIFEST, limit=1 << 20)
    manifest = json.loads(manifest_raw, object_pairs_hook=unique)
    captured, stamps = capture(root, manifest)
    toolchain = {}
    for name in ('as', 'nm', 'objcopy', 'objdump'):
        found = shutil.which(name)
        require(found is not None, 'source template tool is absent: ' + name)
        path = Path(found).resolve(strict=True)
        identity = source_stamp(path)
        raw = read_regular(path, stat.S_IMODE(path.stat().st_mode), 32 << 20)
        require(source_stamp(path) == identity, 'template tool changed during capture')
        toolchain[name] = {'path': str(path), **pin(raw), 'stamp': identity}
    # A private copy gives assembly subprocesses the exact same admitted bytes
    # as the Python import loader. Both the original and copy are rechecked.
    with tempfile.TemporaryDirectory(prefix='hia-current-mcp-authors-') as temporary:
        materialized = Path(temporary)
        for name, raw in captured.items():
            target = materialized / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            target.chmod(0o644)
        copies, copy_stamps = capture(materialized, manifest)
        require(copies == captured, 'complete source materialization differs')
        guard = CapturedAuthors(materialized, captured, ABSENT)
        guard.install()
        try:
            from tools.hia_mcp_author_closure import (
                current_component_sources, current_supplemental_sources)
            from tools import generate_hia_mcp_request_audit as audit
            from tools.hia_mcp_service_tool_ordinals import public_tool_names
            sources, roles = current_component_sources()
            supplemental = current_supplemental_sources()
            require(roles == manifest['author_closure']['roles'], 'full canonical role map differs')
            require(sorted(supplemental) == manifest['author_closure']['supplemental_sources'],
                    'full supplemental source map differs')
            require(audit.adapter_source().encode() == captured['tools/hia_mcp_request_audit_syscalls.S'],
                    'complete audit syscall adapter regeneration differs')
            results = {}
            for name, raw in {**sources, **supplemental}.items():
                require(raw == captured[name], 'complete current author output differs: ' + name)
                results[name] = {**pin(raw), **shape(raw)}
                target = output / 'generated' / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
            public_tools = list(public_tool_names())
            recheck(materialized, copies, copy_stamps)
            loaded = {name: pin(captured[name]) for name in sorted(set(guard.module_paths.values()))}
            opened = sorted(guard.opened_inputs)
        finally:
            guard.active = False
            sys.meta_path.remove(guard)
    recheck(root, captured, stamps)
    require(read_regular(root / MANIFEST, limit=1 << 20) == manifest_raw
            and source_stamp(root / MANIFEST) == manifest_stamp,
            'current author manifest changed')
    for name, info in toolchain.items():
        path = Path(info['path'])
        found = shutil.which(name)
        require(found is not None and Path(found).resolve(strict=True) == path,
                'template tool selection changed: ' + name)
        raw = read_regular(path, stat.S_IMODE(path.stat().st_mode), 32 << 20)
        require(source_stamp(path) == info['stamp']
                and pin(raw) == {key: info[key] for key in ('bytes', 'sha256')},
                'template tool changed: ' + name)
    result = {
        'schema': 'hepta.hia.mcp-current-author-replay.v1', 'status': 'CURRENT_AUTHORS_REPRODUCED',
        'source_manifest': pin(manifest_raw), 'source_members': len(captured),
        'canonical_roles': roles, 'canonical_role_count': len(roles),
        'canonical_unique_source_count': len(sources), 'supplemental_source_count': len(supplemental),
        'sources': results, 'public_tools': public_tools, 'public_tool_count': len(public_tools),
        'private_ordinals': {'sdk_slot': 15, 'service_slot': 16, 'bridge_slot': 13,
                             'resource_service': 12, 'metadata_service': [13, 14, 15]},
        'loaded_sources': loaded, 'opened_inputs': opened, 'template_toolchain': toolchain,
        'all_current_sources_rechecked': True, 'all_materialized_inputs_rechecked': True,
        'all_outputs_complete_core_round_trip': True,
        'elapsed_seconds': time.monotonic() - started,
        'external_runtime_adapters': EXTERNAL_ADAPTERS,
        'native_target_entries': 0, 'native_compiler_qualified': False, 'cold_qualified': False,
        'public_route_qualified': False, 'default_route_enabled': False,
    }
    (output / 'REPORT.json').write_bytes(encoded(result))
    return result


def qualify(root, output):
    root = Path(root).resolve(strict=True)
    output = Path(output).resolve()
    require(not output.is_relative_to(root), 'author evidence must be outside source')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    started = time.monotonic()
    try:
        return perform_qualification(root, output)
    except BaseException as error:
        (output / 'FAILURE.json').write_bytes(encoded({
            'schema': 'hepta.hia.mcp-current-author-replay.v1', 'status': 'FAILED',
            'error': {'type': type(error).__name__, 'message': str(error)},
            'elapsed_seconds': time.monotonic() - started,
            'native_execution_qualified': False,
        }))
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument('--output', type=Path)
    actions.add_argument('--check-contract', action='store_true')
    actions.add_argument('--update-contract', action='store_true')
    args = parser.parse_args()
    root = args.root.resolve(strict=True)
    if args.check_contract or args.update_contract:
        raw = encoded(build_manifest(root))
        target = root / MANIFEST
        unaliased(target)
        if args.check_contract:
            require(read_regular(target, limit=1 << 20) == raw,
                    'checked-in current author contract differs')
        else:
            target.write_bytes(raw)
            target.chmod(0o644)
        print(json.dumps({'source_contract': MANIFEST, **pin(raw)}))
        return 0
    result = qualify(root, args.output)
    print(json.dumps({key: result[key] for key in (
        'status', 'source_members', 'canonical_role_count', 'canonical_unique_source_count',
        'supplemental_source_count', 'public_tool_count', 'native_target_entries', 'elapsed_seconds')},
        sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
