#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run the separate std-only oracle with exact Rust 1.95 and original wall budgets.

No Cargo invocation, native substitute or handwritten policy reference is used.
This driver is prepared but cannot run where the exact compiler is unavailable.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import time

BASE = '17ad19473e54624f2acde224a7e4fed66b24b0b6'
COMMIT_HASH = '59807616e1fa2540724bfbac14d7976d7e4a3860'


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def bounded(argv, directory, label, seconds, *, stdin=None):
    started = time.monotonic_ns()
    process = subprocess.Popen(argv, cwd=directory, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    timeout = False
    try:
        stdout, stderr = process.communicate(stdin, timeout=seconds)
    except subprocess.TimeoutExpired:
        timeout = True
        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate()
    (directory / (label + '.stdout')).write_bytes(stdout)
    (directory / (label + '.stderr')).write_bytes(stderr)
    result = {'argv': argv, 'pid': process.pid, 'returncode': process.returncode,
              'wall_limit_seconds': seconds, 'timeout': timeout,
              'wall_elapsed_ns': time.monotonic_ns() - started,
              'stdout': pin(stdout), 'stderr': pin(stderr)}
    (directory / (label + '.json')).write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    require(not timeout and process.returncode == 0, 'original oracle bounded child failed: ' + label)
    return stdout, stderr, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--prepared', type=Path, required=True)
    parser.add_argument('--rustc', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and __debug__, 'use Python -I -B without optimization')
    prepared = args.prepared.resolve(strict=True)
    rustc = args.rustc.resolve(strict=True)
    runtime = args.runtime.resolve(strict=True)
    require(rustc.is_file() and os.access(rustc, os.X_OK), 'exact standalone rustc executable is unavailable')
    meta_raw = (prepared / 'PREPARED.json').read_bytes()
    meta = json.loads(meta_raw)
    require(meta['original_commit'] == BASE and meta['unchanged_production_bodies'] is True,
            'oracle original owner binding changed')
    original = {}
    for path, expected in meta['original_sources'].items():
        raw = subprocess.check_output(['git', '-C', str(runtime), 'show', BASE + ':' + path], timeout=15)
        require(pin(raw) == expected, 'original source bytes differ: ' + path)
        original[path] = raw
    source = (prepared / 'oracle.rs').read_bytes()
    payload = (prepared / 'oracle-input.bin').read_bytes()
    require(pin(source) == meta['oracle_source'] and pin(payload) == meta['oracle_input'],
            'prepared original oracle inputs changed')
    for name, expected in meta['original_functions'].items():
        body = (prepared / 'original-production-parts' / (name + '.rs.txt')).read_bytes()
        require(pin(body) == expected and body in source and any(body in raw for raw in original.values()),
                'original production function was altered: ' + name)
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    owner = {'schema': 'hepta.runtime.pending-v2.original-oracle-owner.v1',
             'nonce': secrets.token_hex(16), 'uid': os.getuid(), 'pid': os.getpid(),
             'start_unix_ns': time.time_ns(), 'source_commit': BASE,
             'prepared_receipt': pin(meta_raw), 'runtime_source_mutated': False,
             'cargo_invoked': False, 'compile_wall_seconds': 60, 'oracle_wall_seconds': 30}
    (output / 'OWNER.json').write_text(json.dumps(owner, sort_keys=True, indent=2) + '\n')
    compiler_bytes = rustc.read_bytes()
    version, _, version_receipt = bounded([str(rustc), '-Vv'], output, 'compiler-version', 10)
    require(version.startswith(b'rustc 1.95.0 (')
            and ('commit-hash: ' + COMMIT_HASH + '\n').encode() in version
            and b'host: x86_64-unknown-linux-gnu\n' in version,
            'oracle requires the original exact Rust 1.95.0 x86_64 compiler')
    binary = output / 'oracle'
    _, _, build_receipt = bounded([str(rustc), '--edition=2021', '-C', 'opt-level=0',
        '-C', 'overflow-checks=yes', str(prepared / 'oracle.rs'), '-o', str(binary)],
        output, 'build', 60)
    binary_bytes = binary.read_bytes()
    require(binary_bytes[:4] == b'\x7fELF' and binary_bytes[4:6] == b'\x02\x01',
            'oracle compiler did not emit the expected Linux ELF64 executable')
    result, diagnostics, execute_receipt = bounded([str(binary)], output, 'oracle', 30, stdin=payload)
    require(len(result) == meta['cases'] * 176, 'original oracle did not return every complete v2 response')
    require((prepared / 'oracle.rs').read_bytes() == source
            and (prepared / 'oracle-input.bin').read_bytes() == payload
            and (prepared / 'PREPARED.json').read_bytes() == meta_raw
            and rustc.read_bytes() == compiler_bytes and binary.read_bytes() == binary_bytes,
            'oracle source, compiler, binary or typed inputs changed during execution')
    for path, before in original.items():
        after = subprocess.check_output(['git', '-C', str(runtime), 'show', BASE + ':' + path], timeout=15)
        require(before == after, 'original production source changed: ' + path)
    (output / 'oracle-output.bin').write_bytes(result)
    receipt = {'schema': 'hepta.runtime.pending-transition.original-rust-oracle.v2', 'status': 'PASS',
        'owner': owner, 'cases': meta['cases'], 'response_bytes': 176,
        'original_sources': meta['original_sources'], 'original_functions': meta['original_functions'],
        'unchanged_production_bodies': True, 'source_owner_unchanged': True,
        'prepared_receipt': pin(meta_raw), 'oracle_source': pin(source), 'input': pin(payload),
        'output': pin(result), 'diagnostics': pin(diagnostics),
        'rustc_path': str(rustc), 'rustc_executable': pin(compiler_bytes),
        'rustc_version': version.decode(), 'oracle_binary': pin(binary_bytes),
        'version_child': version_receipt, 'build_child': build_receipt, 'execute_child': execute_receipt,
        'native_comparison_granted': False, 'json_redb_consumer_qualified': False,
        'production_activated': False}
    (output / 'ORACLE.json').write_text(json.dumps(receipt, sort_keys=True, indent=2) + '\n')
    print(json.dumps(receipt, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
