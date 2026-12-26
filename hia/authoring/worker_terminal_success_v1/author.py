# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reproduce/check the explicit success HIA policy and its fixed Runtime bundle.

All failure inputs are referenced in the repository. The image pin identifies
the separately compiled finite component; authoring does not execute that image.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import author_success as policy
import prepare_success_sources as bundle
import start_source
from qualification_io import retained_file

SOURCE_SHA = '794c8001fc6c26d8f3c0184d61ecac36ab4ac5bbeefcc986713a727c1bb2e632'
IMAGE_SHA = '1be709704664768c64d5ae4e5b27e24b8020bc05be95cba7399ec6a6a5c2d872'
SOURCE_PATH = 'hia/native/worker_terminal_success_policy_v1.hepta'
AUTHOR_PATH = 'hia/authoring/worker_terminal_failure_v1/author.py'
FAILURE_PATH = 'hia/native/worker_terminal_failure_policy_v1.hepta'
RUNTIME = 'src/mcp/runtime/'
OUTPUT_PINS = {
    SOURCE_PATH: (45983, SOURCE_SHA),
    RUNTIME+'hia_native_read_success_protocol.py': (18478, '68e4df4917084f8032c6b48c2402f51b18dfdb136ce92b71a206028999827331'),
    RUNTIME+'hia_native_read_success_policy.py': (13031, 'b54c54c03ef1c9a57f9f0ca8d8f12acf3353f47340ce85ef8ee89507b534799b'),
    RUNTIME+'hia_native_read_success_manager.py': (59884, '860e0a1409fa88f18a19a9c4a28caa9324a4c53fd36cc046005fb783a0db61f0'),
    RUNTIME+'hia_native_read_success_custody.py': (51737, '5df9e447efce8af99b3b1e338da3833e7f714efb16eaa4209885d8156fbba314'),
    RUNTIME+'hia_native_read_success_policy.source.sha256': (64, hashlib.sha256(SOURCE_SHA.encode()).hexdigest()),
    RUNTIME+'hia_native_read_success_policy.image.sha256': (64, hashlib.sha256(IMAGE_SHA.encode()).hexdigest()),
}


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def inputs(runtime):
    rows = {AUTHOR_PATH: policy.fixed_source(runtime/AUTHOR_PATH, policy.AUTHOR_BYTES, policy.AUTHOR_SHA),
            FAILURE_PATH: policy.fixed_source(runtime/FAILURE_PATH, policy.FAILURE_SOURCE_BYTES, policy.FAILURE_SOURCE_SHA)}
    for name, (size, digest) in bundle.PINS.items():
        path = bundle.REPOSITORY_INPUTS[name]
        rows[path] = policy.fixed_source(runtime/path, size, digest)
    native_start, originals = start_source.capture(runtime)
    rows.update(originals)
    return rows, native_start


def captured_core_imports(core):
    result = {}
    for name, module in sorted(sys.modules.copy().items()):
        if name not in ('hepta', 'tools') and not name.startswith(('hepta.', 'tools.')):
            continue
        expected = core/Path(*name.split('.'))
        filename = getattr(module, '__file__', None)
        if filename is None:
            # The existing generator inserts the same Core path again. Repeated
            # identical entries do not add a source; any foreign entry does.
            policy.require(name == 'tools' and set(module.__path__) == {str(expected)},
                           'foreign namespace in author input: '+name)
            continue
        path = Path(filename)
        policy.require(path in (expected.with_suffix('.py'), expected/'__init__.py'),
                       'author module originated outside explicit Core: '+name)
        result[str(path.relative_to(core))] = retained_file(path.parent, path.name, 16 << 20)
    return result


def generate(runtime, hepta):
    runtime, hepta = Path(runtime).resolve(strict=True), Path(hepta).resolve(strict=True)
    old, native_start = inputs(runtime)
    sys.path.insert(0, str(hepta))
    importlib.import_module('hepta.hia_agent_assembly')
    importlib.import_module('tools.generate_hia_selfhost')
    captured_core_imports(hepta)
    # Warm only pure source authors before freezing their complete import set.
    first = policy.generate(old[AUTHOR_PATH], old[FAILURE_PATH])
    before = captured_core_imports(hepta)
    hia = policy.generate(old[AUTHOR_PATH], old[FAILURE_PATH])
    policy.require(hia == first, 'source author is not deterministic')
    generated = {SOURCE_PATH: hia}
    generated.update({RUNTIME+name: raw for name, raw in bundle.prepare(runtime,
        source_sha256=SOURCE_SHA, image_sha256=IMAGE_SHA,
        start_sha256=start_source.START_SHA).items()})
    generated[RUNTIME+'hia_native_read_success_policy.source.sha256'] = SOURCE_SHA.encode()
    generated[RUNTIME+'hia_native_read_success_policy.image.sha256'] = IMAGE_SHA.encode()
    validate_outputs(generated)
    policy.require(inputs(runtime) == (old, native_start), 'fixed Runtime author inputs changed')
    policy.require(captured_core_imports(hepta) == before, 'Core source/import set changed while authoring')
    return generated, {'runtime_inputs': {p:pin(b) for p,b in old.items()},
                       'core_author_inputs': {p:pin(b) for p,b in before.items()},
                       'native_start': pin(native_start)}


def validate_outputs(generated):
    policy.require(set(generated) == set(OUTPUT_PINS), 'complete seven-output inventory required')
    for path, raw in generated.items():
        size, digest = OUTPUT_PINS[path]
        policy.require(type(raw) is bytes and pin(raw) == {'bytes': size, 'sha256': digest},
                       'complete generated output differs: '+path)


def check_outputs(runtime, generated):
    validate_outputs(generated)
    for path, raw in generated.items():
        size, digest = OUTPUT_PINS[path]
        policy.require(policy.fixed_source(runtime/path, size, digest) == raw,
                       'tracked success output differs: '+path)


def write_outputs(runtime, generated):
    validate_outputs(generated)
    for name, raw in generated.items():
        path = runtime/name
        policy.require(path.parent.is_dir() and not path.parent.is_symlink(), 'output parent must exist')
        if path.exists() or path.is_symlink():
            info = path.lstat()
            policy.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                           'refuse non-regular tracked output')
            if retained_file(path.parent, path.name, 1 << 20) == raw:
                continue
        fd, temporary = tempfile.mkstemp(prefix='.'+path.name+'.', dir=path.parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
                os.fchmod(stream.fileno(), 0o644)
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary): os.unlink(temporary)
    check_outputs(runtime, generated)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--hepta', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--write', action='store_true')
    args = parser.parse_args()
    policy.require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
                   'use the isolated source author with -I -B and assertions enabled')
    runtime = args.runtime.resolve(strict=True)
    generated, relation = generate(runtime, args.hepta)
    if args.write: write_outputs(runtime, generated)
    else: check_outputs(runtime, generated)
    result = {'schema': 'hepta.runtime.worker-terminal-success.source-author.v1', 'passed': True,
        'operation': 'write' if args.write else 'check', 'outputs': {p:pin(b) for p,b in generated.items()},
        'source_relation': relation, 'native_target_entries': 0, 'manager_invoked': False,
        'lease_release_authorized': False, 'live_qualified': False, 'whole_stack_closure': False,
        'rust_start_golden_verified': False, 'cross_catalog_release_qualified': False}
    print(json.dumps(result, sort_keys=True, separators=(',', ':')))


if __name__ == '__main__': main()
