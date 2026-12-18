#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reproduce the explicit current137 HIA owner from its bound source inputs."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import types

SELF = 'authoring/current_catalog137_composition_v1/replay_pipeline.py'
AUTHOR = 'authoring/current_catalog137_composition_v1/author_pipeline.py'
METADATA = 'authoring/current_catalog137_composition_v1/runtime_metadata_inputs.json'
ASSET = 'authoring/current_catalog137_composition_v1/declarations.json'
DECLARATION = 'native/public_current_catalog137_declarations_v1.json'
OWNER = 'native/public_current_catalog137_pipeline_v1.hepta'
COMPOSITION = 'native/public_current_catalog137_pipeline_v1.json'
PSEUDO = 'authoring/current_catalog137_composition_v1/pipeline137.pseudo'
BINDING = 'native/runtime_mcp_sources.json'
TARGET = {'commit': 'ffce39e100f3d6d1faae7868f36de835e13ecd9e',
          'tree': '83afe9c8e142b3e931080639ec8490ac9a89eab9'}
METADATA_PIN = {'bytes': 78232, 'sha256': 'cfce7138c44e196d05adc8e92a600803d140aec8cb55004944851fdefe225fa3'}
AUTHOR_PIN = {'bytes': 16466, 'sha256': '041e8b8ad7afdd9b9696073f2b0e424dede031c7c4d51d533d322ed8480c11ff'}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def unique(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, 'duplicate JSON key')
        out[key] = value
    return out


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique,
        parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False,
                       allow_nan=False) + '\n').encode()


def stamp(info):
    return tuple(getattr(info, key) for key in ('st_dev', 'st_ino', 'st_mode', 'st_nlink',
                 'st_size', 'st_mtime_ns', 'st_ctime_ns'))


def physical(path):
    path = Path(path).absolute()
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1, 'canonical single regular source required')
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(fd)) == stamp(before), 'source changed before open')
        pieces, left = [], before.st_size + 1
        while left:
            part = os.read(fd, min(left, 1 << 20))
            if not part:
                break
            pieces.append(part)
            left -= len(part)
        raw = b''.join(pieces)
        require(len(raw) == before.st_size and stamp(os.fstat(fd)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), 'source changed during read')
        return raw, stamp(before)
    finally:
        os.close(fd)


class Capture:
    def __init__(self):
        self.files = {}

    def take(self, path, expected=None):
        path = Path(path).absolute()
        raw, identity = physical(path)
        old = self.files.get(path)
        require(old is None or old == (raw, identity), 'captured source changed on repeated read')
        require(expected is None or pin(raw) == expected, 'selected source bytes differ')
        self.files.setdefault(path, (raw, identity))
        return raw

    def recheck(self):
        for path, expected in self.files.items():
            require(physical(path) == expected, 'retained source changed: ' + str(path))


def git(root, *args):
    return subprocess.check_output(['git', '--no-replace-objects', '-C', str(root), *args],
        env=dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_OPTIONAL_LOCKS='0',
                 GIT_TERMINAL_PROMPT='0'), timeout=30)


def source_module(name, path, raw):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


def metadata_inputs(root, raw, capture):
    """Require all 597 original Rust build inputs, not only the name list."""
    require(pin(raw) == METADATA_PIN, 'whole actual metadata source inventory differs')
    value = parse(raw)
    require(value['target_commit'] == TARGET['commit'] and value['target_tree'] == TARGET['tree']
            and value['original_functions_unchanged'] is True
            and type(value['originals']) is dict and len(value['originals']) == 597,
            'actual complete current metadata source domain differs')
    files = value['originals']
    require({'Cargo.toml', 'Cargo.lock', 'build.rs', 'src/mcp/server.rs',
             'src/mcp/hia_contract.rs', 'src/mcp/hia_tool_catalog.json'} <= files.keys(),
            'current metadata source inventory omits a mandatory input')
    for name in files:
        path = Path(name)
        require(not path.is_absolute() and '..' not in path.parts and path.as_posix() == name,
                'canonical metadata source member required')
    rows = {}
    for row in filter(None, git(root, 'ls-tree', '-rz', 'HEAD', '--',
                    *(':(literal)' + name for name in sorted(files))).split(b'\0')):
        meta, name = row.split(b'\t', 1)
        mode, kind, oid = meta.decode().split()
        require(kind == 'blob' and mode in ('100644', '100755'), 'ordinary metadata Git source required')
        rows[name.decode()] = (mode, oid)
    require(rows.keys() == files.keys(), 'current Git tree omits an actual metadata source input')
    for name, expected in files.items():
        source = capture.take(root / name, expected)
        mode, oid = rows[name]
        require(hashlib.sha1(b'blob ' + str(len(source)).encode() + b'\0' + source).hexdigest() == oid
                and stat.S_IMODE((root / name).stat().st_mode) == (0o755 if mode == '100755' else 0o644),
                'metadata input differs from the actual current Git bytes or mode')
    return {'metadata_target': TARGET, 'files': len(files), 'source_inventory': pin(raw),
            'all_original_metadata_build_inputs_match_current_runtime': True,
            'new_rust_processes': 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('source', 'hepta', 'output'):
        parser.add_argument('--' + key, required=True, type=Path)
    args = parser.parse_args()
    root, hepta, output = args.source.resolve(strict=True), args.hepta.resolve(strict=True), args.output.absolute()
    require(sys.flags.optimize == 0 and not output.exists(), 'original assertions and fresh author output required')
    capture = Capture()
    own = capture.take(Path(__file__).absolute())
    require(globals().get('__hia_current137_replay_executed_raw__') == own,
            'replay must execute its complete captured source')
    binding_raw = capture.take(root / BINDING)
    binding = parse(binding_raw)
    require(binding['schema'] == 'hepta.runtime.public-source-closure.v2', 'whole current Runtime binding required')
    def bound(name):
        require(name in binding['sources'], 'replay source is outside the complete binding: ' + name)
        return capture.take(root / name, binding['sources'][name])
    require(bound(SELF) == own, 'actual replay source differs from complete binding')
    author_raw = bound(AUTHOR)
    require(pin(author_raw) == AUTHOR_PIN, 'complete current137 author differs')
    author = source_module('_current137_bound_pipeline_author', root / AUTHOR, author_raw)
    for field, suffix in (('commit', 'HEAD'), ('tree', 'HEAD^{tree}')):
        require(git(hepta, 'rev-parse', suffix).decode().strip() == dict(zip(('commit','tree'), author.HEPTA))[field],
                'source author requires its explicitly selected Hepta tuple')
    require(not git(hepta, 'status', '--porcelain=v1', '--untracked-files=all'), 'clean Hepta source required')
    for row in filter(None, git(hepta, 'ls-tree', '-rz', 'HEAD').split(b'\0')):
        meta, name = row.split(b'\t', 1)
        mode, kind, oid = meta.decode().split()
        require(kind == 'blob' and mode in ('100644','100755'), 'ordinary full Hepta source required')
        raw = capture.take(hepta / name.decode())
        require(hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == oid
                and bool((hepta / name.decode()).stat().st_mode & 0o111) == (mode == '100755'),
                'complete selected Hepta bytes or executable mode differs')
    metadata = metadata_inputs(root.parent, bound(METADATA), capture)
    sources = {name: bound(name) for name in author.PINS}
    for name, (size, digest) in author.PINS.items():
        require(pin(sources[name]) == {'bytes': size, 'sha256': digest}, 'whole original author input differs')
    declaration, asset = bound(DECLARATION), parse(bound(ASSET))
    require(asset['target_commit'] == TARGET['commit'] and len(asset['raw_tool_wires']) == 137
            and len(asset['hia_tool_names']) == 12 and 'hia_slot_status' in asset['hia_tool_names'],
            'complete 137/12 original metadata observations required')
    require(declaration == ('[' + ','.join(asset['raw_tool_wires']) + ']').encode(),
            'unmodified actual Tool declaration strings required')
    names = parse(bound(author.NAMES))
    require([parse(raw)['name'] for raw in asset['raw_tool_wires']] == names['tool_names']
            and len(set(names['tool_names'])) == 137, 'complete current metadata names/order differs')
    support = source_module('_current137_bound_pipeline_support', root / author.SUPPORT, sources[author.SUPPORT])
    generated, pseudo, proof = author.generated(support.tools(hepta), support, sources, declaration)
    expected, expected_raw = parse(bound(COMPOSITION)), bound(OWNER)
    require(generated == expected_raw and pseudo == bound(PSEUDO), 'complete current HIA or pseudo replay differs')
    require(all(key in expected and encode(value) == encode(expected[key]) for key, value in proof.items()),
            'complete HIA author proof replay differs')
    require(expected['metadata_target'] == TARGET and expected['runtime_source'] == TARGET
            and expected['author_source'] == pin(author_raw)
            and expected['declaration'] == pin(declaration), 'original actual author provenance differs')
    output.mkdir(parents=True)
    for name, raw in ((Path(OWNER).name, generated), (Path(COMPOSITION).name, bound(COMPOSITION))):
        target = output / name
        target.write_bytes(raw)
        require(capture.take(target) == raw, 'whole published replay output differs')
    capture.recheck()
    report = {'schema':'hepta.runtime.current137-source-replay.v1', 'status':'PASS',
        'source_binding':pin(binding_raw), 'metadata_inputs':metadata, 'owner':pin(generated),
        'previous_complete_owner_reproduced':True, 'current_complete_owner_reproduced':True,
        'physical_inputs_unchanged':True, 'new_native_calls':0, 'new_rust_processes':0}
    print(json.dumps(report,sort_keys=True),flush=True)


if __name__ == '__main__':
    main()
