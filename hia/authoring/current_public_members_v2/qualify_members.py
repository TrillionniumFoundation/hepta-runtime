#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile all 166 original public members under one explicit current owner.

This gate preserves the ordinary source table, seven capacity profiles, complete
producer custody and sealed loader. Opening an image does not invoke its target.
Public tool behavior, packing, installation and default selection remain separate.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import traceback
import types

SELF = 'authoring/current_public_members_v2/qualify_members.py'
MEMBERS = 'scripts/public_nine_build.py'
COMPILER = 'scripts/public_current_member_compiler.py'
COUNT = 166


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def read(path):
    path = Path(path)
    before = path.lstat()
    require(path.is_absolute() and path.resolve(strict=True) == path
            and stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            'canonical ordinary source required: ' + str(path))
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    stamp = lambda info: tuple(getattr(info, name) for name in fields)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        require(stamp(os.fstat(fd)) == stamp(before), 'source changed before read')
        chunks, remaining = [], before.st_size + 1
        while remaining:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b''.join(chunks)
        require(len(raw) == before.st_size and stamp(os.fstat(fd)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), 'source changed during read')
        return raw
    finally:
        os.close(fd)


def git(root, *args):
    return subprocess.check_output(['/usr/bin/git', '--no-replace-objects', '-C', str(root), *args],
        env=dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_OPTIONAL_LOCKS='0',
                 GIT_TERMINAL_PROMPT='0'), timeout=30)


def source_identity(root, commit, tree):
    require(root.resolve(strict=True) == root
            and git(root, 'rev-parse', 'HEAD').decode().strip() == commit
            and git(root, 'rev-parse', 'HEAD^{tree}').decode().strip() == tree
            and not git(root, 'status', '--porcelain=v1', '--untracked-files=all'),
            'exact clean qualification source tuple required')
    return {'commit': commit, 'tree': tree}


def git_file(root, commit, name):
    raw = read(root / name)
    row = git(root, 'ls-tree', '-z', commit, '--', ':(literal)' + name)
    require(row.count(b'\0') == 1, 'single actual Git source required: ' + name)
    metadata, actual = row[:-1].split(b'\t', 1)
    mode, kind, oid = metadata.split()
    require(actual.decode() == name and kind == b'blob' and mode in (b'100644', b'100755')
            and hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == oid.decode()
            and stat.S_IMODE((root / name).stat().st_mode) == (0o755 if mode == b'100755' else 0o644),
            'physical source differs from actual Git: ' + name)
    return raw, {**pin(raw), 'git_blob': oid.decode(), 'mode': mode.decode()}


def captured_module(name, path, raw):
    require(name not in sys.modules, 'captured current compiler is already loaded')
    value = types.ModuleType(name)
    value.__file__ = str(path)
    sys.modules[name] = value
    try:
        exec(compile(raw, str(path), 'exec', dont_inherit=True), value.__dict__)
    except BaseException:
        if sys.modules.get(name) is value:
            del sys.modules[name]
        raise
    return value


def members(raw, profiles):
    rows = [ast.literal_eval(node.value) for node in ast.parse(raw).body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == 'MEMBERS' for target in node.targets)]
    require(len(rows) == 1 and type(rows[0]) in (list, tuple) and len(rows[0]) == COUNT,
            'complete original 166-member table required')
    selected = rows[0]
    require(all(type(row) in (list, tuple) and len(row) == 3
                and all(type(value) is str for value in row) and row[2] in profiles
                and Path(row[1]).name == row[1] and row[1] not in ('', '.', '..')
                for row in selected)
            and len({row[0] for row in selected}) == COUNT,
            'original public member names, paths or capacity profiles differ')
    return selected


def qualify(args):
    author = Path(__file__).resolve().parents[2]
    producer = source_identity(author, args.producer_commit, args.producer_tree)
    own_raw, own_pin = git_file(author, args.producer_commit, SELF)
    runtime, output = args.runtime.absolute(), args.output.absolute()
    source_identity(runtime, args.expected_runtime_commit, args.expected_runtime_tree)
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_relative_to(runtime) and not output.is_relative_to(args.hepta.absolute()),
            'fresh independent complete-member output required')
    output.mkdir(mode=0o700)
    report = {'schema': 'hepta.runtime.current-public166-native-compilation.v1', 'status': 'INCOMPLETE',
        'qualification_author': {**producer, 'source': own_pin}, 'expected_members': COUNT,
        'members': [], 'native_target_calls': 0, 'public_behavior_qualified': False,
        'whole_public_graph_current': False, 'production_activated': False,
        'original_per_owner_budgets_unchanged': True}
    started = time.monotonic()
    def save():
        raw = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()
        temporary = output / 'REPORT.next.json'
        with temporary.open('xb') as stream:
            stream.write(raw)
        temporary.replace(output / 'REPORT.json')
    try:
        compiler_raw, compiler_pin = git_file(runtime, args.expected_runtime_commit, COMPILER)
        table_raw, table_pin = git_file(runtime, args.expected_runtime_commit, MEMBERS)
        sys.path.insert(0, str(runtime / 'scripts'))
        current = captured_module('public_current_member_compiler', runtime / COMPILER, compiler_raw)
        selected = members(table_raw, current.BUFFER_PROFILES)
        owner = current.CurrentPublicCompiler(runtime, args.hepta, args.cold, output / 'compiler',
            expected_runtime_commit=args.expected_runtime_commit, expected_runtime_tree=args.expected_runtime_tree,
            expected_hepta_commit=args.expected_hepta_commit, expected_hepta_tree=args.expected_hepta_tree,
            compiler_profile=args.compiler_profile, g3_baseline=args.g3_baseline,
            g3_generations=args.g3_generations)
        require(owner._v2 is True and owner.binding['sources'][COMPILER] == pin(compiler_raw)
                and owner.binding['sources'][MEMBERS] == pin(table_raw),
                'actual selected public compiler and complete source table must be bound')
        report.update(runtime_source=owner.runtime_tuple, compiler_dependency=owner.identity,
            compiler_custody=owner.bootstrap(), source_binding=pin(owner.binding_raw),
            source_inputs={COMPILER: compiler_pin, MEMBERS: table_pin})
        save()
        for name, source, profile in selected:
            row_started = time.monotonic()
            path = runtime / 'native' / (source + '.hepta')
            original = read(path)
            manifest = owner.compile('current-public166-' + name, path, standalone=None,
                                     buffer_profile=profile)
            metadata = owner.admit_member(manifest)
            record = owner.manifests[str(manifest)]
            require(metadata['buffer_profile'] == profile and record['buffer_profile'] == profile
                    and record['source'] == pin(original)
                    and metadata['source_sha256'] == pin(original)['sha256'],
                    'actual member source or original capacity projection differs')
            with owner.open_module(manifest):
                pass
            require(read(path) == original and owner.admit_member(manifest) == metadata,
                    'actual member changed after sealed loader admission')
            row = {'name': name, 'source': path.relative_to(runtime).as_posix(),
                'buffer_profile': profile, 'producer_path': metadata['producer_path'],
                'manifest': {'path': str(manifest), **pin(read(manifest))},
                'complete_registered_member': record,
                'original_source': pin(original), 'sealed_loader_opened': True,
                'native_target_executed': False, 'elapsed_seconds': time.monotonic() - row_started}
            report['members'].append(row)
            save()
            print(json.dumps({'completed': len(report['members']), 'name': name,
                'producer_path': row['producer_path'], 'elapsed_seconds': row['elapsed_seconds']}), flush=True)
        require(len(report['members']) == COUNT
                and [row['name'] for row in report['members']] == [row[0] for row in selected]
                and all(row['sealed_loader_opened'] is True and row['native_target_executed'] is False
                        for row in report['members']), 'complete actual public member domain differs')
        owner._recheck()
        require(source_identity(author, args.producer_commit, args.producer_tree) == producer
                and git_file(author, args.producer_commit, SELF) == (own_raw, own_pin)
                and read(runtime / COMPILER) == compiler_raw and read(runtime / MEMBERS) == table_raw,
                'qualification author or executed Runtime inputs changed')
        report['status'] = 'ALL_166_CURRENT_PUBLIC_MEMBERS_NATIVE_COMPILED_AND_SEALED'
        return report
    except BaseException:
        report['error'] = traceback.format_exc()
        raise
    finally:
        report['elapsed_seconds'] = time.monotonic() - started
        save()


def main():
    sys.dont_write_bytecode = True
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'cold', 'output', 'g3-baseline', 'g3-generations'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('runtime-commit', 'runtime-tree', 'hepta-commit', 'hepta-tree'):
        parser.add_argument('--expected-' + name, required=True)
    for name in ('producer-commit', 'producer-tree', 'compiler-profile'):
        parser.add_argument('--' + name, required=True)
    report = qualify(parser.parse_args())
    print(json.dumps({'status': report['status'], 'members': len(report['members']),
        'native_target_calls': 0, 'production_activated': False}), flush=True)


if __name__ == '__main__':
    main()
