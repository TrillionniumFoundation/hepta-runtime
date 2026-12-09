#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit a native-v2 cold campaign from its original physical evidence.

The unchanged HIA final gate remains mandatory. This current successor also
binds source, bootstrap and toolchain identities, all sixty plans, archives and
journals, every imported byte string, and the original 180/3-second owner receipt.
It never rewrites a legacy report or grants Worker/installation qualification.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from hashlib import sha256
import fcntl
import io
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import time
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
CONTRACT = 'docs/HIA_SELFHOST_CORE_SUPPORT.json'
AUTHORITY = 'docs/HIA_NATIVE_SOURCE_AUTHORITY.json'
CATALOG = 'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json'
BOOTSTRAP = 'native/bootstrap/linux-x86_64/manifest.json'
RECIPE = 'examples/hia_bootstrap/cold_front_word_c2/cold_bundle_recipe.hiadat'
SOURCE_PROFILE = 'hepta.runtime.native-cold-source.v1'
REPORT_SCHEMA = 'hepta.runtime.native-cold-admission.v1'
FIXED_READERS = {
    'hia_native_cold_report_v2.py': (8026, '4e9107350c283f566e7e9f15f747444b2194d001389b005e19d90739839c2994'),
    'hia_native_cold_stream_reader.py': (18654, '15c6877382830bf99aa5cbac29959649e90adfac93248e8ff803c276482714aa'),
}
BOOTSTRAP_NAMES = frozenset(('hia-cold-build', 'hia-cold-process-owner',
    'hia-cold-qualification-driver', 'hia-independent-subprocess', 'hia-seed-assembly',
    'hia-seed-backend', 'hia-seed-filter-pack', 'hia-seed-projector'))
U64_MAX = (1 << 64) - 1


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    require(type(raw) is bytes, 'complete byte input required')
    return {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def read_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'duplicate JSON field: ' + key)
            result[key] = value
        return result
    def invalid(token):
        raise ValueError('non-JSON numeric token: ' + token)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def digest(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def relative(value):
    require(type(value) is str and 0 < len(value) <= 4095
            and re.fullmatch('[A-Za-z0-9_./-]+', value) is not None
            and all(part not in ('', '.', '..', '.git', '__pycache__') for part in value.split('/')),
            'invalid relative evidence path')
    return value


def file_identity(info):
    return tuple(getattr(info, field) for field in ('st_dev', 'st_ino', 'st_mode',
        'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))


def open_regular(path):
    """Open every component without following a caller-controlled symlink."""
    path = Path(path).absolute()
    require('..' not in path.parts, 'parent traversal in evidence path')
    parent = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    fd = None
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW,
                     dir_fd=parent)
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == os.geteuid() and not stat.S_IMODE(info.st_mode) & 0o022,
                'evidence must be an owned independent regular file without public writers: ' + str(path))
        require(file_identity(info) == file_identity(os.stat(path.name, dir_fd=parent,
                                                            follow_symlinks=False)),
                'evidence changed while opening')
        selected, fd = fd, None
        return path, selected, info
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)


class DescriptorPath:
    """Give the fixed readback code an already captured descriptor, never a path lookup."""
    def __init__(self, path, fd):
        self.path, self.fd = path, fd
        self.readers = []

    def __str__(self):
        return str(self.path)

    def stat(self):
        return os.fstat(self.fd)

    def open(self, mode):
        require(mode == 'rb', 'evidence reader attempted a write')
        # Opening this process-owned descriptor gives an independent file offset.
        # The original path has already passed descriptor-relative NOFOLLOW.
        stream = open('/proc/self/fd/' + str(self.fd), 'rb')
        self.readers.append(stream)
        require(file_identity(os.fstat(stream.fileno())) == file_identity(os.fstat(self.fd)),
                'captured evidence descriptor differs')
        return stream

    def close_readers(self):
        # The frozen diagnostic can raise while constructing its Journal.
        # This outer custody owner still closes every descriptor it issued.
        for stream in self.readers:
            stream.close()


class Capture:
    def __init__(self):
        self.observed = {}

    @contextmanager
    def file(self, path, maximum=None):
        path, fd, before = open_regular(path)
        held = DescriptorPath(path, fd)
        try:
            require(maximum is None or before.st_size <= maximum, 'evidence extent exceeds its original domain')
            old = self.observed.get(str(path))
            require(old is None or old == file_identity(before), 'evidence changed between observations')
            yield held
            require(file_identity(os.fstat(fd)) == file_identity(before), 'evidence changed during capture')
            _, check, after = open_regular(path)
            try:
                require(file_identity(after) == file_identity(before), 'evidence path changed during capture')
            finally:
                os.close(check)
            self.observed[str(path)] = file_identity(before)
        finally:
            held.close_readers()
            os.close(fd)

    def read(self, path, maximum=64 << 20):
        with self.file(path, maximum) as held, held.open('rb') as stream:
            raw = stream.read(maximum + 1)
            require(len(raw) == held.stat().st_size, 'short or growing evidence read')
            return raw

    def hash(self, path):
        with self.file(path) as held, held.open('rb') as stream:
            h, size = sha256(), 0
            while block := stream.read(1 << 20):
                h.update(block)
                size += len(block)
            require(size == held.stat().st_size, 'incomplete physical evidence read')
            return {'bytes': size, 'sha256': h.hexdigest()}

    def unchanged(self):
        for name, expected in self.observed.items():
            _, fd, info = open_regular(name)
            try:
                require(file_identity(info) == expected, 'captured evidence changed after admission: ' + name)
            finally:
                os.close(fd)


def fixed_reader(name, capture):
    raw = capture.read(ROOT / name, 1 << 20)
    size, expected = FIXED_READERS[name]
    require(pin(raw) == {'bytes': size, 'sha256': expected}, 'fixed admission/readback source changed: ' + name)
    namespace = {'__name__': '_hepta_runtime_fixed_' + name.removesuffix('.py'),
                 '__file__': str(ROOT / name)}
    exec(compile(raw, namespace['__file__'], 'exec'), namespace)
    return SimpleNamespace(**namespace)


def source_profile(repo, commit):
    """Freeze four source identities from an exact Git object, not Git status hints."""
    require(type(commit) is str and re.fullmatch('[0-9a-f]{40}', commit) is not None,
            'an exact full source commit is required')
    def git(*args):
        return subprocess.check_output(['/usr/bin/git', '--no-replace-objects', '-C', str(repo), *args],
            env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'GIT_OPTIONAL_LOCKS': '0', 'GIT_NO_LAZY_FETCH': '1'},
            timeout=30)
    require(git('rev-parse', commit + '^{commit}').decode().strip() == commit,
            'source commit did not resolve exactly')
    rows = {name: pin(git('show', commit + ':' + name))
            for name in (CONTRACT, AUTHORITY, CATALOG, BOOTSTRAP)}
    return {'schema': SOURCE_PROFILE, 'repository': 'TrillionniumFoundation/Hepta',
            'commit': commit, 'tree': git('rev-parse', commit + '^{tree}').decode().strip(),
            'files': rows, 'cold_qualification_claimed': False}


def checked_profile(value):
    require(type(value) is dict and set(value) == {'schema', 'repository', 'commit', 'tree',
            'files', 'cold_qualification_claimed'} and value['schema'] == SOURCE_PROFILE
            and value['repository'] == 'TrillionniumFoundation/Hepta'
            and value['cold_qualification_claimed'] is False
            and all(type(value[k]) is str and re.fullmatch('[0-9a-f]{40}', value[k])
                    for k in ('commit', 'tree'))
            and type(value['files']) is dict and set(value['files']) == {CONTRACT, AUTHORITY, CATALOG, BOOTSTRAP},
            'source profile is not the exact fixed Git-derived identity shape')
    for row in value['files'].values():
        require(type(row) is dict and set(row) == {'bytes', 'sha256'}
                and type(row['bytes']) is int and 0 < row['bytes'] <= 64 << 20
                and digest(row['sha256']), 'invalid source profile byte identity')
    return value


def manifest(raw):
    """HIASXM01, with the unchanged complete native source/tool manifest bounds."""
    require(len(raw) >= 32 and raw[:8] == b'HIASXM01', 'native manifest magic')
    count, version, reserved = struct.unpack_from('<3Q', raw, 8)
    require(1 <= count <= 4096 and version == 1 and reserved == 0, 'native manifest header')
    rows, at, previous = {}, 32, b''
    for _ in range(count):
        require(at + 48 <= len(raw), 'partial manifest row')
        length, size = struct.unpack_from('<2Q', raw, at)
        require(1 <= length <= 4095 and size <= 64 << 20 and at + 48 + length <= len(raw),
                'manifest row extent')
        hash_bytes, name = raw[at + 16:at + 48], raw[at + 48:at + 48 + length]
        require(name > previous and hash_bytes != bytes(32), 'manifest order or zero digest')
        path = relative(name.decode('ascii'))
        rows[path] = {'bytes': size, 'sha256': hash_bytes.hex()}
        previous, at = name, at + 48 + length
    require(at == len(raw), 'manifest trailing bytes')
    return rows


def owner_receipt(raw):
    """The unchanged native owner limits/shape, independently checked from its bytes."""
    require(len(raw) >= 256 and raw[:8] == b'HIACOR01', 'native owner receipt header')
    w = struct.unpack_from('<32Q', raw)
    require(w[16] <= 16384 and w[18] <= 4096
            and len(raw) == 256 + w[16] * 40 + w[18] * 48, 'native owner receipt extent')
    require(w[6:8] == (180, 3_000_000_000) and w[8] >= 2 and w[1] == w[9] == 0
            and w[11:14] == (1, 1, 1) and w[10] == w[14] == w[15] == w[17] == 0
            and w[21] == w[24] == 0 and w[22] == 1
            and w[25:32] == (4096, 16384, 65536, 1, 0, 0, 0),
            'native owner was incomplete, failed, or used different original bounds')
    require(w[5] == w[4] + 180_000_000_000 and w[4] <= w[19] <= w[5]
            and w[20] == w[19] + 3_000_000_000 and w[19] <= w[23] <= w[20],
            'native owner exceeded its original 180/3-second deadline')
    return {'body_ns': w[19] - w[4], 'cleanup_ns': w[23] - w[19],
            'process_count': w[18], 'event_count': w[16], **pin(raw)}


def descriptor(recipe, source_raw, tool_rows, source_rows):
    """Replay only the fixed descriptor's byte-fill operation; preserve all topology."""
    require(len(recipe) >= 256 and recipe[:8] == b'HIAQBT01', 'native bundle recipe magic')
    roots, phases, bindings = struct.unpack_from('<3Q', recipe, 16)
    end = 256 + (roots + phases) * 384 + bindings * 288
    require(4 <= roots <= 512 and phases == 60 and 1 <= bindings <= 2048
            and len(recipe) == end and struct.unpack_from('<2Q', recipe, 96) == (end, end),
            'native bundle complete topology extent')
    out = bytearray(recipe + source_raw)
    out[:8] = b'HIAQBD01'
    struct.pack_into('<2Q', out, 40, len(source_raw), len(source_rows))
    struct.pack_into('<Q', out, 104, len(out))
    out[128:160] = sha256(source_raw).digest()
    root_rows, phase_rows = [], []
    for i in range(roots):
        at = 256 + i * 384
        size, alias_len, path_len, kind = struct.unpack_from('<4Q', recipe, at)
        require(size == 0 and recipe[at + 32:at + 64] == bytes(32) and kind in (0, 1)
                and 1 <= alias_len <= 127 and 1 <= path_len <= 191, 'native root recipe row')
        path = relative(recipe[at + 192:at + 192 + path_len].decode('ascii'))
        rows = tool_rows if kind == 0 else source_rows
        require(path in rows, 'native root is absent from its source/toolchain manifest')
        row = rows[path]
        struct.pack_into('<Q', out, at, row['bytes'])
        out[at + 32:at + 64] = bytes.fromhex(row['sha256'])
        root_rows.append({'kind': kind, 'path': path, **row})
    for i in range(phases):
        at = 256 + (roots + i) * 384
        id_size, path_size = struct.unpack_from('<2Q', recipe, at + 168)
        require(1 <= id_size <= 63 and 1 <= path_size <= 127
                and struct.unpack_from('<Q', recipe, at + 96)[0] == 0
                and recipe[at + 112:at + 144] == bytes(32), 'native phase recipe row')
        identity = recipe[at:at + id_size].decode('ascii')
        require(re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,62}', identity) is not None,
                'invalid native phase identifier')
        path = relative(recipe[at + 256:at + 256 + path_size].decode('ascii'))
        require(path in source_rows, 'native phase plan is not in the source inventory')
        row = source_rows[path]
        struct.pack_into('<Q', out, at + 96, row['bytes'])
        out[at + 112:at + 144] = bytes.fromhex(row['sha256'])
        first, count = struct.unpack_from('<2Q', recipe, at + 144)
        require(2 <= count <= 64 and first + count <= bindings, 'native binding range')
        selected = {}
        for j in range(first, first + count):
            b = 256 + (roots + phases) * 384 + j * 288
            kind, index, name_size, alias_size = struct.unpack_from('<4Q', recipe, b)
            require(kind in (0, 1) and 1 <= alias_size <= 127, 'native binding kind/alias')
            alias = recipe[b + 160:b + 160 + alias_size]
            require(alias not in selected, 'duplicate native phase binding')
            if kind == 0:
                require(index < roots and name_size == 0, 'native root binding index')
                selected[alias] = ('root', root_rows[index])
            else:
                require(index < i and 1 <= name_size <= 127, 'native predecessor binding index')
                name = recipe[b + 32:b + 32 + name_size].decode('ascii')
                require('/' not in name and relative(name) == name, 'native predecessor member path')
                selected[alias] = ('phase', index, name)
        phase_rows.append({'id': identity, 'path': path, 'nodes': struct.unpack_from('<Q', recipe, at + 104)[0],
                           'bindings': selected, **row})
    require(len({row['id'] for row in phase_rows}) == 60, 'duplicate phase identifier')
    return bytes(out), root_rows, phase_rows


def journal_plan(reader, held, plan, bindings):
    """Bind all logged operations/imports to the original plan, without rerunning it."""
    require(len(plan) >= 32 and plan[:8] == b'HIAQPL01'
            and struct.unpack_from('<2Q', plan, 16) == (0, 0), 'native phase plan header')
    count = struct.unpack_from('<Q', plan, 8)[0]
    require(1 <= count <= 65536, 'native plan node bound')
    journal = reader.Journal(held)
    at, p, imported, calls = 0, 32, 0, 0
    try:
        require(journal.partial_physical is None, 'partial journal physical frame')
        for node in range(count):
            require(p + 32 <= len(plan) and at + 64 <= journal.logical_size, 'partial plan/journal node')
            op, identity, argc, data_bytes = struct.unpack_from('<4Q', plan, p)
            require(1 <= op <= 17 and argc <= 128 and data_bytes <= 1 << 20, 'unknown/bounded plan operation')
            words = struct.unpack('<8Q', journal.read(at, 64))
            require(words[:6] == (int.from_bytes(b'HIAQJL01', 'little'), node, op, identity, argc, data_bytes)
                    and words[7] == 0, 'journal node is not the complete successful original plan node')
            amount = argc * 8 + data_bytes
            require(p + 32 + amount <= len(plan), 'partial plan arguments')
            require(journal.read(at + 64, amount) == plan[p + 32:p + 32 + amount],
                    'journal arguments/payload differ from the original source plan')
            start, size = at + 64 + amount, words[6]
            require(size <= journal.logical_size - start, 'partial journal result')
            if op == 1:
                alias = plan[p + 32 + argc * 8:p + 32 + amount]
                require(alias in bindings, 'journal imported an unbound image/source')
                expected = bindings[alias]
                require(size == expected['bytes'], 'loaded image/source extent differs from its bound input')
                h, offset = sha256(), 0
                while offset < size:
                    block = journal.read(start + offset, min(65504, size - offset))
                    h.update(block)
                    offset += len(block)
                require(h.hexdigest() == expected['sha256'], 'loaded image/source bytes differ from their bound input')
                imported += 1
            if op == 5:
                require(size >= 64, 'partial native child result')
                result = struct.unpack('<8Q', journal.read(start, 64))
                require(result[0] == int.from_bytes(b'HIAQRR01', 'little') and result[7] == 0
                        and result[5] in (0, 1) and 64 + sum(result[1:5]) + result[6] == size
                        and result[3] <= 4 << 20, 'native child result extent')
                receipt = reader.child_receipt(journal.read(start + 64, result[3]))
                if receipt['kind'] == 'HIASBR01':
                    require(receipt['complete'] is True and receipt['output_closed'] is True,
                            'native child result is incomplete')
                calls += 1
            p += 32 + amount
            at = start + size
        require(p == len(plan) and at == journal.logical_size, 'journal/plan missing or extra nodes')
        # Original readback indexed these frames. Decode each physical payload as
        # well, so malformed compressed bytes cannot hide in an unvisited result.
        for i, reference in enumerate(journal.references):
            if reference == U64_MAX:
                journal.decoded(i)
        return {'nodes': count, 'imports': imported, 'child_calls': calls,
                'physical_bytes': journal.before[2], 'sha256': journal.sha256,
                'logical_bytes': journal.logical_size, 'physical_frames': len(journal.physical),
                'all_physical_frames_decoded': True, 'all_plan_nodes_and_imports_bound': True,
                'all_result_payload_semantics_reproved': False}
    finally:
        journal.close()


class NativeAdmissionRefusal(ValueError):
    def __init__(self, evidence):
        super().__init__('original native final admission refused the exact current cold inputs')
        self.evidence = evidence


def native_admit(image, cold_raw, contract_raw, sources, compiler_raw):
    """Execute the original source-bound native final gate with its original wire."""
    require(image[:4] == b'\x7fELF', 'native admission executable is not ELF')
    inventory = b'HIASPI01' + struct.pack('<Q', len(sources)) + b''.join(
        struct.pack('<Q', len(name.encode('ascii'))) + bytes.fromhex(value) + name.encode('ascii')
        for name, value in sorted(sources.items()))
    compiler_hash = sha256(compiler_raw).digest()
    wire = (b'HIACLD01' + struct.pack('<3Q', len(cold_raw), len(inventory), len(contract_raw))
            + compiler_hash + cold_raw + inventory + contract_raw)
    fd = os.memfd_create('hia-current-cold-admission', os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    process = None
    started = time.monotonic_ns()
    try:
        view = memoryview(image)
        while view:
            written = os.write(fd, view)
            require(written > 0, 'short native admission image capture')
            view = view[written:]
        os.fchmod(fd, 0o500)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, 15)
        require(fcntl.fcntl(fd, fcntl.F_GET_SEALS) == 15, 'native admission image is not sealed')
        process = subprocess.Popen(['/proc/self/fd/' + str(fd), 'build'], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=(fd,), env={'PATH': ''},
            start_new_session=True)
        try:
            stdout, stderr = process.communicate(wire, timeout=30)
        except subprocess.TimeoutExpired as error:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate(timeout=3)
            raise ValueError('native final admission deadline; no qualification granted') from error
        expected = b'HIAADC01' + compiler_hash + struct.pack('<Q', len(sources))
        if process.returncode != 0 or stderr or stdout != expected:
            raise NativeAdmissionRefusal({'image': pin(image), 'request': pin(wire),
                'stdout': pin(stdout), 'stdout_hex': stdout.hex(), 'stderr': pin(stderr),
                'stderr_hex': stderr.hex(), 'returncode': process.returncode,
                'wall_elapsed_ns': time.monotonic_ns() - started,
                'process_terminal_observed': True})
        return {'image': pin(image), 'request': pin(wire), 'receipt': pin(stdout),
                'receipt_hex': stdout.hex(), 'returncode': process.returncode,
                'wall_elapsed_ns': time.monotonic_ns() - started}
    finally:
        os.close(fd)


def exact_files(root):
    """Read directory membership without accepting symlink directories or files."""
    root = Path(root).absolute()
    def walk(directory):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for name in sorted(os.listdir(fd)):
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                path = directory / name
                require(not stat.S_ISLNK(info.st_mode), 'symlink in physical evidence inventory')
                if stat.S_ISDIR(info.st_mode):
                    yield from walk(path)
                else:
                    require(stat.S_ISREG(info.st_mode), 'special member in physical evidence inventory')
                    yield path.relative_to(root).as_posix()
        finally:
            os.close(fd)
    return set(walk(root))


def admit(source, cold, toolchain, bootstrap, profile, *, expected_toolchain_manifest_sha256,
          expected_cold_report_sha256):
    require(digest(expected_toolchain_manifest_sha256), 'explicit original toolchain manifest pin required')
    require(digest(expected_cold_report_sha256), 'explicit original cold observer report pin required')
    profile = checked_profile(profile)
    source, cold, toolchain, bootstrap = map(lambda p: Path(p).absolute(), (source, cold, toolchain, bootstrap))
    captured = Capture()
    report_reader = fixed_reader('hia_native_cold_report_v2.py', captured)
    evidence_reader = fixed_reader('hia_native_cold_stream_reader.py', captured)
    contract_raw = captured.read(source / CONTRACT)
    authority_raw = captured.read(source / AUTHORITY)
    catalog_raw = captured.read(source / CATALOG)
    bootstrap_raw = captured.read(bootstrap / 'manifest.json')
    for name, raw in ((CONTRACT, contract_raw), (AUTHORITY, authority_raw), (CATALOG, catalog_raw), (BOOTSTRAP, bootstrap_raw)):
        require(pin(raw) == profile['files'][name], 'selected source identity differs: ' + name)
    contract, authority = read_json(contract_raw), read_json(authority_raw)
    require(type(contract) is dict and contract.get('schema') == 'hepta.hia.selfhost-core-support.v1'
            and type(contract.get('native_cold_qualification')) is dict
            and contract['native_cold_qualification'].get('schema') == 'hepta.hia.selfhost-cold-replay.v2',
            'native source-domain contract required')
    sources = {**contract['source_identity']['files'], CONTRACT: sha256(contract_raw).hexdigest()}
    require(type(authority) is dict and set(authority) == {'schema', 'paths'}
            and authority['schema'] == 'hepta.hia.native-source-authority.v1'
            and type(authority['paths']) is list and len(set(authority['paths'])) == len(authority['paths'])
            and set(authority['paths']) == set(sources), 'complete native source authority differs')
    source_rows = {}
    for name, expected in sources.items():
        relative(name)
        require(digest(expected), 'native source digest type')
        row = captured.hash(source / name)
        require(row['sha256'] == expected, 'actual current source file differs: ' + name)
        source_rows[name] = row
    require(exact_files(cold / 'source') == set(sources), 'cold export has missing or additional sources')
    for name, expected in source_rows.items():
        require(captured.hash(cold / 'source' / name) == expected, 'cold export bytes differ from selected source')
    tool_raw = captured.read(toolchain / 'toolchain.manifest.hiasxm', 1 << 20)
    require(sha256(tool_raw).hexdigest() == expected_toolchain_manifest_sha256,
            'original toolchain manifest identity differs')
    tool_rows = manifest(tool_raw)
    source_raw = captured.read(toolchain / 'source.manifest.hiasxm', 1 << 20)
    require(manifest(source_raw) == source_rows, 'toolchain was built from a different complete source inventory')
    for name, expected in tool_rows.items():
        require(captured.hash(toolchain / name) == expected, 'actual toolchain/root bytes differ: ' + name)
    initial = read_json(bootstrap_raw)
    require(initial.get('schema') == 'hepta.hia.native-bootstrap-distribution.v1'
            and initial.get('target') == 'linux-x86_64' and type(initial.get('executables')) is dict
            and set(initial['executables']) == BOOTSTRAP_NAMES, 'original bootstrap root inventory differs')
    for name, row in initial['executables'].items():
        require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}
                and row['path'] == 'bin/' + name and type(row['bytes']) is int and row['bytes'] > 0
                and digest(row['sha256']), 'bootstrap root identity shape')
        expected = {'bytes': row['bytes'], 'sha256': row['sha256']}
        require(captured.hash(bootstrap / row['path']) == expected and tool_rows.get(name) == expected,
                'bootstrap/current loaded root identity differs: ' + name)
    build = captured.read(toolchain / 'build.receipt', 128)
    require(len(build) == 128 and build[:8] == b'HIATBOK1'
            and struct.unpack_from('<7Q', build, 8) == (1, 7, len(sources), len(tool_rows), len(source_raw), len(tool_raw), 0)
            and build[64:96] == sha256(source_raw).digest() and build[96:128] == sha256(tool_raw).digest(),
            'native toolchain receipt does not bind its complete source/toolchain manifests')
    build_owner = owner_receipt(captured.read(toolchain / 'process-owner.receipt', 4 << 20))
    recipe = captured.read(source / RECIPE)
    profile_size = struct.unpack_from('<Q', recipe, 56)[0]
    require(1 <= profile_size <= 95 and recipe[160:160 + profile_size].decode('ascii') == contract['profile'],
            'selected native bundle recipe belongs to a different complete profile')
    descriptor_raw, roots, phases = descriptor(recipe, source_raw, tool_rows, source_rows)
    require(captured.read(toolchain / 'cold-bundle.hiadat', 2 << 20) == descriptor_raw
            and captured.read(cold / 'bundle.descriptor', 2 << 20) == descriptor_raw,
            'loaded bundle descriptor differs from the complete source/toolchain recipe')
    cold_raw = captured.read(cold / 'final-cold.json', 16 << 20)
    require(sha256(cold_raw).hexdigest() == expected_cold_report_sha256,
            'original cold observer report identity differs')
    report = read_json(cold_raw)
    generations = {name: captured.read(cold / 'qualification/base' / (name + '.flat'), 1 << 20)
                   for name in ('B0', 'B1', 'B2', 'B3', 'M1', 'M2', 'M3')}
    observer = captured.read(cold / 'qualification/base/native-observer.elf', 1107)
    report_reader.admit_native_report(generations['B3'], cold_raw, contract=contract,
                                     sources=sources, observer_bytes=observer)
    require(report['seed_sha256'] == sha256(generations['B0']).hexdigest()
            and report['modified_generation_sha256'] == [sha256(generations[n]).hexdigest() for n in ('M1', 'M2', 'M3')],
            'actual native generations differ from the report')
    owner = owner_receipt(captured.read(cold / 'process-owner.receipt', 4 << 20))
    require(owner['body_ns'] == report['nested_wall_elapsed_ns']
            and owner['cleanup_ns'] == report['cleanup_wall_elapsed_ns'], 'native owner/report deadline evidence differs')
    catalog = contract['native_cold_qualification']['phase_plan_catalog']
    require([p['id'] for p in phases] == [p['id'] for p in catalog]
            and [p['id'] for p in report['phases']] == [p['id'] for p in catalog],
            'complete ordered sixty-phase source/report catalog differs')
    admitted = native_admit(captured.read(toolchain / 'hia-cold-report-admit', 1 << 20),
                            cold_raw, contract_raw, sources, generations['B3'])
    archives, evidence = [], []
    for phase, declared, actual in zip(phases, catalog, report['phases']):
        identity = phase['id']
        require(phase['sha256'] == declared['plan_sha256'] and phase['nodes'] == declared['node_count'],
                'native phase plan source hash/count differs')
        folder = cold / 'qualification' / identity
        with captured.file(cold / 'qualification' / (identity + '.hiaqar')) as held:
            archive = evidence_reader.archive_summary(held)
        members = {row['name']: {'bytes': row['bytes'], 'sha256': row['sha256']} for row in archive['members']}
        require(len(members) == archive['member_count'] and 'evidence.hiaqj' in members
                and exact_files(folder) == set(members), 'native phase archive/member inventory differs')
        require(archive['sha256'] == actual['archive_sha256'] and archive['plan_sha256'] == phase['sha256']
                and archive['plan_bytes'] == phase['bytes'] and archive['node_count'] == phase['nodes'],
                'native phase archive does not bind the complete source plan')
        for name, expected in members.items():
            require('/' not in name and relative(name) == name, 'invalid native archive member name')
            require(captured.hash(folder / name) == expected, 'retained native member differs from its sealed archive')
        bindings = {}
        for alias, value in phase['bindings'].items():
            if value[0] == 'root':
                bindings[alias] = {k: value[1][k] for k in ('bytes', 'sha256')}
            else:
                require(value[2] in archives[value[1]], 'native predecessor publication is missing')
                bindings[alias] = archives[value[1]][value[2]]
        plan = captured.read(source / phase['path'])
        with captured.file(folder / 'evidence.hiaqj') as held:
            journal = journal_plan(evidence_reader, held, plan, bindings)
        require(journal['sha256'] == actual['journal_sha256'] == members['evidence.hiaqj']['sha256']
                and journal['physical_bytes'] == members['evidence.hiaqj']['bytes']
                and journal['nodes'] == actual['nodes_retained'], 'native journal/report/archive binding differs')
        archives.append(members)
        evidence.append({'id': identity, 'plan_sha256': phase['sha256'],
                         'archive': {'bytes': archive['bytes'], 'sha256': archive['sha256']}, 'journal': journal})
    captured.unchanged()
    return {'schema': REPORT_SCHEMA, 'passed': True, 'scope': 'EXACT_NATIVE_V2_COLD_ARTIFACT_ADMISSION',
            'source_profile': profile, 'source_profile_value_sha256': sha256(encoded(profile)).hexdigest(),
            'source_count': len(sources), 'toolchain_count': len(tool_rows), 'bootstrap_count': len(BOOTSTRAP_NAMES),
            'root_count': len(roots), 'phase_count': len(evidence), 'native_final_admission': admitted,
            'cold_report': pin(cold_raw), 'compiler': pin(generations['B3']), 'toolchain_manifest': pin(tool_raw),
            'source_manifest': pin(source_raw), 'build_owner': build_owner, 'cold_owner': owner,
            'phases': evidence, 'complete_captured_inputs_unchanged': True,
            'native_cold_execution_repeated': False, 'all_result_payload_semantics_reproved': False,
            'whole_worker_native_qualified': False, 'whole_native_delivery_qualified': False,
            'production_activated': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    freeze = commands.add_parser('freeze-source')
    freeze.add_argument('--repo', type=Path, required=True)
    freeze.add_argument('--commit', required=True)
    freeze.add_argument('--output', type=Path, required=True)
    check = commands.add_parser('admit')
    for name in ('source', 'cold', 'toolchain', 'bootstrap', 'source-profile', 'output'):
        check.add_argument('--' + name, type=Path, required=True)
    check.add_argument('--expected-source-profile-sha256', required=True)
    check.add_argument('--expected-toolchain-manifest-sha256', required=True)
    check.add_argument('--expected-cold-report-sha256', required=True)
    args = parser.parse_args()
    if args.command == 'freeze-source':
        result = source_profile(args.repo, args.commit)
    else:
        held = Capture()
        raw = held.read(args.source_profile, 1 << 20)
        require(digest(args.expected_source_profile_sha256)
                and sha256(raw).hexdigest() == args.expected_source_profile_sha256,
                'administrator-selected source profile identity differs')
        result = admit(args.source, args.cold, args.toolchain, args.bootstrap, read_json(raw),
                       expected_toolchain_manifest_sha256=args.expected_toolchain_manifest_sha256,
                       expected_cold_report_sha256=args.expected_cold_report_sha256)
        result['source_profile_file'] = pin(raw)
        held.unchanged()
    payload = json.dumps(result, sort_keys=True, indent=2).encode() + b'\n'
    with args.output.open('xb') as stream:
        stream.write(payload)
    print(json.dumps({'output': str(args.output), **pin(payload),
                      'scope': result.get('scope', 'SOURCE_IDENTITY_ONLY')}))


if __name__ == '__main__':
    main()
