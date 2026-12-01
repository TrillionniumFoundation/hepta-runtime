#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the unchanged Rust file/UniqueJson verifier as an explicit QA oracle.

All four original source files remain byte-identical. The harness supplies the
original schemars re-export and configured-root fixture only. It does not stand
in for execution of the original MCP service or the real configuration service.
Every registry dependency must retain its original Cargo.lock version/checksum.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import subprocess
import time
import tomllib

HERE = Path(__file__).resolve().parent
ORIGINAL = {
    'rea_evidence.rs': '6586a51457a711ede1ce44c64a61f77b39d9fecffa460260d35951bbd53e7b18',
    'rea_evidence_stream.rs': '473e1e4b35d315d2632560fb9e795b24b68702ef5b9089e27801b1962d33832f',
    'rea_evidence_creation.rs': '571b60e4121d434af5902eeb2813a04bc461bb17f08d47c87966dffeb1c858e7',
    'rea_files.rs': 'a4c920dd16647f3a61cbf1f9e68b9510ae123d2d7b2a8fd6b72f13ec147f0d11',
}
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def pin(path):
    raw = Path(path).read_bytes()
    return dict(bytes=len(raw), sha256=SHA(raw))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'output', 'cargo', 'rustc'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--cargo-home', type=Path)
    parser.add_argument('--offline', action='store_true')
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    (output / 'src').mkdir()
    inputs = {}
    for name, expected in ORIGINAL.items():
        source = root / 'src/mcp' / name
        raw = source.read_bytes()
        assert SHA(raw) == expected, ('original verifier source changed', name)
        inputs['src/mcp/' + name] = pin(source)
        (output / 'src' / name).write_bytes(raw)
    for template, destination in (
        ('original_oracle.rs', 'src/main.rs'),
        ('original_oracle.Cargo.toml', 'Cargo.toml'),
        ('original_oracle.Cargo.lock', 'Cargo.lock'),
    ):
        inputs['authoring/rea_verify/' + template] = pin(HERE / template)
        (output / destination).write_bytes((HERE / template).read_bytes())
    inputs['Cargo.lock'] = pin(root / 'Cargo.lock')
    inputs['authoring/rea_verify/build_original_oracle.py'] = pin(Path(__file__))
    original_lock = tomllib.loads((root / 'Cargo.lock').read_text())
    original = {(row['name'], row['version']): row for row in original_lock['package']}
    reduced = tomllib.loads((output / 'Cargo.lock').read_text())
    dependencies = []
    for row in reduced['package']:
        if 'source' not in row:
            assert row['name'] == 'rea-verify-original-oracle'
            continue
        reference = original[(row['name'], row['version'])]
        assert row['source'] == reference['source'] and row['checksum'] == reference['checksum']
        dependencies.append({key: row[key] for key in ('name', 'version', 'source', 'checksum')})
    toolchain = {}
    for name, path in (('rustc', args.rustc), ('cargo', args.cargo)):
        path = path.resolve(strict=True)
        version = subprocess.check_output([str(path), '--version'], text=True).strip()
        assert version.split()[:2] == [name, '1.95.0'], (name, version)
        toolchain[name] = dict(path=str(path), version=version, **pin(path))
    environment = dict(os.environ)
    environment['RUSTC'] = toolchain['rustc']['path']
    environment['CARGO_HOME'] = str(args.cargo_home.absolute() if args.cargo_home else output / 'cargo-home')
    environment['CARGO_TARGET_DIR'] = str(output / 'target')
    command = [toolchain['cargo']['path'], 'build', '--locked', '--manifest-path', str(output / 'Cargo.toml')]
    if args.offline:
        command.append('--offline')
    started = time.monotonic()
    with (output / 'build.stdout').open('xb') as stdout, (output / 'build.stderr').open('xb') as stderr:
        run = subprocess.run(command, env=environment, cwd=output, stdin=subprocess.DEVNULL,
                             stdout=stdout, stderr=stderr, timeout=180)
    elapsed = time.monotonic() - started
    assert run.returncode == 0, ('oracle build failed', str(output / 'build.stderr'))
    assert all(pin(root / name) == record for name, record in inputs.items())
    assert (output / 'Cargo.lock').read_bytes() == (HERE / 'original_oracle.Cargo.lock').read_bytes()
    assert all((output / 'src' / name).read_bytes() == (root / 'src/mcp' / name).read_bytes() for name in ORIGINAL)
    executable = output / 'target/debug/rea-verify-original-oracle'
    result = dict(schema='hepta.runtime.rea-verify-original-oracle-build.v1',
                  passed=True, source_inputs=inputs, dependencies=dependencies, toolchain=toolchain,
                  command=command, build_seconds=elapsed,
                  executable=dict(path=str(executable), **pin(executable)),
                  four_original_source_files_byte_identical=True,
                  all_original_dependency_versions_and_checksums=True,
                  runtime_roots_fixture=True, schemars_reexport_fixture=True,
                  original_mcp_service_executed=False, native_runtime_dependency=False)
    (output / 'manifest.json').write_bytes(ENCODE(result))
    print(json.dumps(dict(passed=True, manifest=str(output / 'manifest.json'),
                         dependencies=len(dependencies), executable=result['executable'])))


if __name__ == '__main__':
    main()
