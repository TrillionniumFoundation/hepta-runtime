#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build only the exact original record schema with its locked Rust codecs.

This test oracle is outside the native product.  It compiles no Runtime owner,
uses no network, and does not replace an original Runtime qualification gate.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tomllib

HERE = Path(__file__).resolve().parent


def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def exact_block(text, first, after):
    if text.count(first) != 1:
        raise ValueError('complete original schema extraction anchor differs')
    start = text.index(first)
    found = text.find(after, start)
    if found < 0:
        raise ValueError('complete original schema extraction delimiter differs')
    end = found + len(after)
    return text[start:end]


MAIN = r'''
fn main() {
    use std::io::{BufRead, Write};
    let input = std::io::stdin();
    let mut output = std::io::BufWriter::new(std::io::stdout().lock());
    for line in input.lock().lines() {
        let line = line.unwrap();
        assert!(line.len() % 2 == 0);
        let raw: Vec<u8> = line.as_bytes().chunks_exact(2).map(|pair| {
            let digits = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(digits, 16).unwrap()
        }).collect();
        let answer = match serde_json::from_slice::<JobRecord>(&raw) {
            Ok(record) => serde_json::json!({"ok": true,
                "record_json": serde_json::to_string(&record).unwrap()}),
            Err(error) => serde_json::json!({"ok": false, "error": error.to_string()}),
        };
        serde_json::to_writer(&mut output, &answer).unwrap();
        output.write_all(b"\n").unwrap();
        output.flush().unwrap();
    }
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cargo', type=Path, default=Path('/home/qian-qi/.cargo/bin/cargo'))
    parser.add_argument('--registry', type=Path,
        default=Path('/home/qian-qi/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f'))
    a = parser.parse_args()
    pins = json.loads((HERE.parents[1] / 'ORACLE_REFERENCE_PINS.json').read_bytes())
    original = {}
    for name, expected in pins.items():
        raw = (a.runtime / name).read_bytes()
        if identity(raw) != expected:
            raise ValueError('complete original oracle input differs: ' + name)
        original[name] = raw
    jobs = original['src/mcp/runtime/jobs.rs'].decode()
    config = original['src/mcp/runtime/config.rs'].decode()
    schema = exact_block(jobs, 'macro_rules! job_record_schema {',
                         'job_record_schema!(JobRecord, String);')
    execution = exact_block(config,
        '#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]\n'
        '#[serde(rename_all = "snake_case")]\npub enum ExecutionMode {', '\n}\n')
    # The end marker above occurs throughout config; select the first closing
    # delimiter after the exact enum anchor without changing any original byte.
    launch_start = jobs.index('fn default_launch_state() -> String {')
    launch = jobs[launch_start:jobs.index('\n}', launch_start) + 2]
    sources = 'use serde::{Deserialize, Serialize};\n' + execution + '\n' + schema + '\n' + launch + '\n' + MAIN
    lock = tomllib.loads(original['Cargo.lock'].decode())
    packages = {(p['name'], p['version']): p for p in lock['package']}
    selected = {}
    def retain(name, version=None):
        candidates = [p for (n, v), p in packages.items() if n == name and (version is None or v == version)]
        if len(candidates) != 1:
            raise ValueError('original locked dependency is ambiguous: ' + name)
        package = candidates[0]
        key = (package['name'], package['version'])
        if key in selected:
            return
        selected[key] = package
        for dependency in package.get('dependencies', []):
            parts = dependency.split(' ')
            retain(parts[0], parts[1] if len(parts) > 1 else None)
    retain('serde', '1.0.229')
    retain('serde_json', '1.0.151')
    cached = {}
    for (name, version), package in sorted(selected.items()):
        folder = a.registry / (name + '-' + version)
        archive = a.registry.parent.parent / 'cache' / a.registry.name / (name + '-' + version + '.crate')
        archive_raw = archive.read_bytes()
        if hashlib.sha256(archive_raw).hexdigest() != package['checksum']:
            raise ValueError('complete cached crate differs from original lock: ' + name)
        files = set()
        with tarfile.open(archive, 'r:gz') as retained:
            for member in retained.getmembers():
                if member.isdir():
                    continue
                if not member.isfile():
                    raise ValueError('original crate contains a nonregular source')
                parts = Path(member.name).parts
                if parts[0] != folder.name or '..' in parts:
                    raise ValueError('original crate path escaped its source domain')
                relative = Path(*parts[1:])
                raw = retained.extractfile(member).read()
                path = folder / relative
                if path.is_symlink() or path.read_bytes() != raw:
                    raise ValueError('cached original crate source changed: ' + name + '/' + str(relative))
                files.add(str(relative))
        actual_files = {str(path.relative_to(folder)) for path in folder.rglob('*') if path.is_file()}
        if actual_files - files - {'.cargo-ok', '.cargo-checksum.json'}:
            raise ValueError('cached crate contains additional unbound source files: ' + name)
        cached[name + '@' + version] = {'checksum': package['checksum'], 'files': len(files)}
    a.output.mkdir(parents=True, exist_ok=False)
    (a.output / 'src').mkdir()
    (a.output / 'src/main.rs').write_text(sources)
    manifest = '[package]\nname = "original-process-record-oracle"\nversion = "0.0.0"\nedition = "2021"\n\n[dependencies]\n'
    for name, version in sorted(selected):
        features = ', features = ["derive"]' if name == 'serde' else (
            ', features = ["float_roundtrip", "raw_value"]' if name == 'serde_json' else '')
        manifest += name + ' = { version = "=' + version + '"' + features + ' }\n'
    (a.output / 'Cargo.toml').write_text(manifest)
    (a.output / 'Cargo.lock').write_bytes(original['Cargo.lock'])
    env = {**os.environ, 'CARGO_NET_OFFLINE': 'true', 'CARGO_TARGET_DIR': str(a.output / 'target')}
    command = [str(a.cargo), '+1.95.0', 'build', '--offline', '--manifest-path', str(a.output / 'Cargo.toml')]
    with (a.output / 'build.stdout').open('xb') as out, (a.output / 'build.stderr').open('xb') as err:
        result = subprocess.run(command, stdout=out, stderr=err, env=env, timeout=180)
    if result.returncode:
        raise ValueError('minimal original-codec oracle build failed; see build.stderr')
    used = tomllib.loads((a.output / 'Cargo.lock').read_text())['package']
    actual = {(p['name'], p['version']): p for p in used if p['name'] != 'original-process-record-oracle'}
    if set(actual) != set(selected):
        raise ValueError('oracle changed the complete original codec dependency closure')
    for key, expected in selected.items():
        for field in ('source', 'checksum'):
            if actual[key].get(field) != expected.get(field):
                raise ValueError('oracle changed an original dependency identity')
    executable = a.output / 'target/debug/original-process-record-oracle'
    rust = a.cargo.with_name('rustc')
    compiler = subprocess.check_output([str(rust), '+1.95.0', '-vV'], text=True)
    for name, raw in original.items():
        if (a.runtime / name).read_bytes() != raw:
            raise ValueError('original Runtime source changed during oracle construction')
    report = {'schema': 'hepta.runtime.process-original-record-oracle.v1',
        'status': 'ORIGINAL_SCHEMA_CODEC_BUILD_PASS', 'source_references': pins,
        'original_schema_fragments': {'record_macro': identity(schema.encode()),
            'execution_mode': identity(execution.encode()), 'launch_default': identity(launch.encode())},
        'fragments_preserved_byte_for_byte': True, 'compiler': compiler,
        'codec_features': {'serde': ['derive'], 'serde_json': ['float_roundtrip', 'raw_value']},
        'cached_crates': cached, 'actual_lock': identity((a.output / 'Cargo.lock').read_bytes()),
        'oracle_source': identity(sources.encode()), 'oracle_executable': identity(executable.read_bytes()),
        'runtime_full_test_gate': False, 'production_runtime': False}
    (a.output / 'oracle.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': report['status'], 'executable': str(executable), 'packages': len(cached)}))


if __name__ == '__main__':
    main()
