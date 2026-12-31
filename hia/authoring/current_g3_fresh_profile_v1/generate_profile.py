#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive explicit external-author recipes while preserving the full old profile.

The named recipes contain a fixed source-domain declaration. Actual fresh cold
and G3 report records come only from the existing complete profile author and
are admitted separately by the real current compiler. This author does not
compile, execute, transfer native qualification, or rewrite those products.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import sys
import types

SELF = 'authoring/current_g3_fresh_profile_v1/generate_profile.py'
CAPTURE = 'authoring/current_g3_read_policy_v1/generate_profile.py'
CAPTURE_PIN = {'bytes': 6228, 'sha256': '8b8bbc2f4ab9b2165aa88635937580ed6bab73f3e26d403f6387cf0ef0cca4cf'}
G3 = 'scripts/public_hia_service_g3.py'


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def load(name, path, raw):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


def generate(root, write=False):
    root = Path(root).absolute()
    if root.resolve(strict=True) != root:
        raise ValueError('canonical Runtime HIA source required')
    reader_raw = (root / CAPTURE).read_bytes()
    if pin(reader_raw) != CAPTURE_PIN:
        raise ValueError('complete original nine-field profile reader differs')
    reader = load('_fresh_profile_original_reader', root / CAPTURE, reader_raw)
    captured = {name: reader.capture(root / name) for name in (SELF, CAPTURE, G3)}
    reader.require(captured[CAPTURE][0] == reader_raw,
                   'original profile reader changed during source capture')
    g3 = load('_fresh_profile_source_domain', root / G3, captured[G3][0])
    original_name = g3.FRESH_PROFILE_BASE['path']
    captured[original_name] = reader.capture(root / original_name)
    original = captured[original_name][0]
    published = {}
    for workers in (4, 1):
        result = g3.fresh_profile_recipe(original, workers)
        reader.require(g3.restore_fresh_profile_recipe(result) == (original, workers),
                       'complete predecessor inverse differs')
        name = g3.FRESH_PROFILE_NAMES[workers]
        target = root / name
        if target.exists() or target.is_symlink():
            raw, identity = reader.capture(target)
            reader.require(raw == result, 'named external profile recipe differs')
        else:
            reader.require(write, 'named external profile recipe is missing')
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         os.O_CLOEXEC | os.O_NOFOLLOW, 0o644)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(result)
                stream.flush()
                os.fsync(stream.fileno())
            raw, identity = reader.capture(target)
            reader.require(raw == result, 'named external profile recipe publication differs')
        published[name] = (raw, identity)
    for name, witness in {**captured, **published}.items():
        reader.require(reader.capture(root / name) == witness,
                       'complete fresh-profile author input or output changed: ' + name)
    return {
        'schema': 'hepta.runtime.current-g3-fresh-profile-recipe-author.v1',
        'status': 'COMPLETE_ORIGINAL_PROFILE_INVERSE_PASS',
        'inputs': {name: pin(raw) for name, (raw, _identity) in sorted(captured.items())},
        'outputs': {name: pin(raw) for name, (raw, _identity) in sorted(published.items())},
        'original_profile_unchanged': True,
        'actual_original_profile_author_required': True,
        'native_qualification_transferred': False,
        'whole_runtime_qualified': False,
        'production_activated': False,
    }


if __name__ == '__main__':
    if sys.flags.isolated != 1 or not sys.dont_write_bytecode or sys.flags.optimize:
        raise SystemExit('isolated nonoptimized bytecode-free author required')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--write', action='store_true')
    choice.add_argument('--check', action='store_true')
    args = parser.parse_args()
    print(json.dumps(generate(args.root, args.write), sort_keys=True, indent=2))
