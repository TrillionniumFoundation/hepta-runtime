#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive one named serial read profile with a complete fixed-profile inverse.

This author changes only read scheduling. It retains the original cold, G3,
source, compiler, capacity, budget, and physical report bindings. The output
does not grant native authority or a session to a forked child.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import stat
import sys

BASE_COMMIT = '9979c0fc0ef6404120f31d13a9b6d51718d37ca8'
BASE_PROFILE = 'native/public_hia_service_compiler_1419_v1.json'
BASE_PIN = {'bytes': 1496, 'sha256': 'd443780115bdbd8888b572b1aa925418a9e31bdcafac28d52888c09ab271167e'}
BASE_BLOB = '723a60db3923291937ce9215a2a3931934526d0a'
PROFILE = 'native/public_hia_service_compiler_1419_serial_v1.json'
SELF = 'authoring/current_g3_read_policy_v1/generate_profile.py'


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    require(type(raw) is bytes, 'immutable complete profile bytes required')
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def unique(pairs):
    value = {}
    for name, item in pairs:
        require(name not in value, 'duplicate profile key')
        value[name] = item
    return value


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()


def original(raw):
    require(pin(raw) == BASE_PIN and hashlib.sha1(
        b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == BASE_BLOB,
        'complete reviewed original profile differs')
    value = json.loads(raw, object_pairs_hook=unique)
    require(type(value) is dict and 'evidence_read_workers' not in value
            and encode(value) == raw, 'original profile representation differs')
    return value


def restore(raw):
    pin(raw)
    value = json.loads(raw, object_pairs_hook=unique)
    require(type(value) is dict and encode(value) == raw,
            'canonical complete serial profile required')
    require(type(value.get('evidence_read_workers')) is int
            and value['evidence_read_workers'] == 1,
            'exactly one explicit complete reader required')
    del value['evidence_read_workers']
    restored = encode(value)
    original(restored)
    return restored


def derive(raw):
    value = original(raw)
    value['evidence_read_workers'] = 1
    current = encode(value)
    require(restore(current) == raw, 'whole original profile inverse differs')
    return current


def capture(path):
    path = Path(path)
    before = path.lstat()
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
              'st_size', 'st_mtime_ns', 'st_ctime_ns')
    stamp = lambda value: tuple(getattr(value, field) for field in fields)
    require(path.is_absolute() and path.resolve(strict=True) == path
            and stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            'canonical ordinary author input required')
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(fd)) == stamp(before), 'author input changed before reading')
        chunks, remaining = [], before.st_size + 1
        while remaining:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b''.join(chunks)
        require(len(raw) == before.st_size and stamp(os.fstat(fd)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), 'author input changed while reading')
    finally:
        os.close(fd)
    return raw, stamp(before)


def generate(root, write=False):
    root = Path(root).absolute()
    require(root.resolve(strict=True) == root, 'canonical Runtime HIA source required')
    source, source_identity = capture(root / BASE_PROFILE)
    author, author_identity = capture(root / SELF)
    result = derive(source)
    target = root / PROFILE
    if target.exists() or target.is_symlink():
        actual, target_identity = capture(target)
        require(actual == result, 'named serial profile differs from its original author')
    else:
        require(write, 'named serial profile is missing')
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(result)
            stream.flush()
            os.fsync(stream.fileno())
        actual, target_identity = capture(target)
        require(actual == result, 'named serial profile publication differs')
    require(capture(root / BASE_PROFILE) == (source, source_identity)
            and capture(root / SELF) == (author, author_identity)
            and capture(target) == (actual, target_identity), 'complete author inputs changed')
    return {'schema': 'hepta.runtime.current-g3-read-policy-author.v1',
            'status': 'COMPLETE_ORIGINAL_PROFILE_INVERSE_PASS',
            'base_commit': BASE_COMMIT, 'original': {'path': BASE_PROFILE, **pin(source), 'git_blob': BASE_BLOB},
            'profile': {'path': PROFILE, **pin(result)}, 'author': pin(author),
            'changed_fields': ['evidence_read_workers'], 'selected_read_workers': 1,
            'original_profile_unchanged': True, 'all_original_owner_budgets_unchanged': True,
            'child_native_session_authorized': False, 'native_qualification_transferred': False,
            'complete_authority_qualified': False, 'production_activated': False}


if __name__ == '__main__':
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            'isolated nonoptimized bytecode-free author required')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--write', action='store_true')
    choice.add_argument('--check', action='store_true')
    args = parser.parse_args()
    print(json.dumps(generate(args.root, args.write), sort_keys=True, indent=2))
