#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the explicit borrowed ABI on actual Apple arm64; never relabel ELF."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('macho_boundary', HERE / 'macho_boundary.py')
boundary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boundary)
SHA, require = boundary.SHA, boundary.require
ENC = lambda obj: (json.dumps(obj, sort_keys=True, indent=2) + '\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    host = boundary.host_profile()
    args.output.mkdir(parents=True, exist_ok=False)
    logs = []
    report = dict(schema='hepta.runtime.macho-borrowed-build.v1', status='RUNNING',
        host=host, commands=logs, native_execution_qualified=False,
        full_selfhost_darwin_qualified=False, public_route_qualified=False)
    started = time.monotonic()

    def run(argv):
        start = time.monotonic()
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        row = dict(argv=[str(x) for x in argv], returncode=p.returncode,
            stdout=p.stdout.decode('utf-8', 'backslashreplace'), stderr=p.stderr.decode('utf-8', 'backslashreplace'),
            elapsed_seconds=time.monotonic() - start, timeout_seconds=30)
        logs.append(row)
        require(len(p.stdout) <= 1000000 and len(p.stderr) <= 1000000, 'tool output outside original capture bound')
        require(p.returncode == 0, 'native tool failed: ' + repr(row))
        return p.stdout

    try:
        clang = Path(run(['/usr/bin/xcrun', '--find', 'clang']).decode().strip()).resolve(strict=True)
        ld = Path(run(['/usr/bin/xcrun', '--find', 'ld']).decode().strip()).resolve(strict=True)
        tools = {str(p): {'bytes': p.stat().st_size, 'sha256': SHA(p.read_bytes())}
            for p in [clang, ld, Path('/usr/bin/codesign')]}
        report['tools'] = tools
        report['clang_version'] = run([str(clang), '--version']).decode()
        report['sdk'] = run(['/usr/bin/xcrun', '--show-sdk-path']).decode().strip()
        require(run([str(clang), '-dumpmachine']).decode().strip().startswith('arm64-apple-darwin'),
            'compiler is not a native Apple arm64 driver')
        inputs = args.inputs.resolve(strict=True)
        batch_raw = boundary.read_regular(inputs / 'EMISSION.json', 65536)
        batch = json.loads(batch_raw)
        require(batch['status'] == 'VERIFIED_IR_EMITTED', 'missing verified emission')
        report['emission_sha256'] = SHA(batch_raw)
        members = {}
        for row in batch['components']:
            require(row['abi'] == boundary.ABI and row['target'] == boundary.TARGET
                and row['old_target_gate_unchanged'] and row['original_verifier_reexecuted'], 'emission profile differs')
            name = Path(row['source_name']).stem
            require(row['source_name'] == name + '.hepta' and row['llvm_name'] == name + '.ll'
                and name.replace('_', '').isalnum(), 'invalid component names')
            source, ir = [boundary.read_regular(inputs / row[k], 16 << 20) for k in ('source_name', 'llvm_name')]
            require(SHA(source) == row['source_sha256'] and SHA(ir) == row['llvm_sha256'], 'source or LLVM changed')
            out = args.output / name
            out.mkdir()
            (out / 'source.hepta').write_bytes(source)
            (out / 'source.ll').write_bytes(ir)
            (out / 'emission.json').write_bytes(ENC(row))
            obj, image = out / 'component.o', out / 'component.dylib'
            run([str(clang), '-target', boundary.TARGET, '-O2', '-fno-stack-protector',
                '-fno-builtin', '-c', str(out / 'source.ll'), '-o', str(obj)])
            run([str(clang), '-arch', 'arm64', '-mmacosx-version-min=11.0', '-dynamiclib', str(obj),
                '-Wl,-dead_strip', '-Wl,-exported_symbol,_f0',
                '-Wl,-install_name,@rpath/' + name + '-' + row['source_sha256'][:16] + '.dylib', '-o', str(image)])
            raw = boundary.read_regular(image)
            inspection = boundary.inspect_dylib(raw)
            run(['/usr/bin/codesign', '--verify', '--strict', '--verbose=2', str(image)])
            require(boundary.read_regular(image) == raw, 'image changed across signature verification')
            image.chmod(0o444)
            (out / 'source.hepta').chmod(0o444)
            metadata = dict(schema='hepta.runtime.macho-borrowed-module.experimental.v1',
                abi=boundary.ABI, target=boundary.TARGET, source='source.hepta', image='component.dylib',
                source_sha256=SHA(source), image_sha256=SHA(raw), image_bytes=len(raw),
                llvm_sha256=SHA(ir), compiler_commit=row['compiler_commit'],
                verified_program_sha256=row['verified_program_sha256'],
                emission=row, inspection=inspection, host=host, tools=tools,
                input_capacity=128 << 20, output_capacity=128 << 20, workspace_capacity=256 << 20,
                buffer_profile='history.v1', original_profile_capacities_unchanged=True,
                native_execution_qualified=False, full_selfhost_darwin_qualified=False)
            manifest = ENC(metadata)
            (out / 'manifest.json').write_bytes(manifest)
            members[name] = dict(manifest=str(out / 'manifest.json'), manifest_sha256=SHA(manifest),
                image_bytes=len(raw), image_sha256=SHA(raw), inspection=inspection)
            require(boundary.read_regular(inputs / row['source_name'], 16 << 20) == source
                and boundary.read_regular(inputs / row['llvm_name'], 16 << 20) == ir, 'inputs changed during build')
        require(boundary.read_regular(inputs / 'EMISSION.json', 65536) == batch_raw, 'batch changed during build')
        require(all(SHA(Path(p).read_bytes()) == row['sha256'] for p, row in tools.items()), 'native tool changed')
        report.update(status='MACHO_COMPONENT_BUILD_PASS', members=members)
    except BaseException:
        report.update(status='FAIL', failure=traceback.format_exc())
        raise
    finally:
        report['elapsed_seconds'] = time.monotonic() - started
        (args.output / 'BUILD.json').write_bytes(ENC(report))
        print(json.dumps(report, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
