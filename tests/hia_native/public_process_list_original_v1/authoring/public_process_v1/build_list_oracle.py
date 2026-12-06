#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build an isolated original inventory oracle, including the real rmcp codec.

The exact original read, row scan and final response functions are retained.
Only the selected library dependency closure is compiled; no Runtime owner or
production target is built. Every used package must match the original lock.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tomllib

HERE = Path(__file__).resolve().parent
BASE_AUTHOR = {'bytes': 9216, 'sha256': 'ee4e99b8d7829beaf454f93dbe40731053f27162163f5c52cea77316420b2b02'}


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


MAIN = r'''
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::{Read, BufRead, Write};
use std::path::{Path, PathBuf};
use std::os::unix::ffi::OsStringExt;
const MAX_JOB_RECORD_BYTES: u64 = 4 * 1024 * 1024;

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len()%2,0);
    text.as_bytes().chunks_exact(2).map(|pair|
        u8::from_str_radix(std::str::from_utf8(pair).unwrap(),16).unwrap()).collect()
}

fn one(request: &Value) -> Result<String> {
    let host = request["host"].as_str();
    let rows = if request["kind"] == "records" {
        let mut rows = Vec::new();
        for raw in request["records"].as_array().unwrap() {
            let record: JobRecord = serde_json::from_slice(&unhex(raw.as_str().unwrap()))?;
            if host.is_none_or(|host| record.host == host) {
                rows.push(InventoryRow {
                    id: record.id,
                    host: record.host,
                    created_unix_ms: record.created_unix_ms,
                    execution_mode: record.execution_mode,
                    launch_state: record.launch_state,
                });
            }
        }
        rows.sort_by_key(|record| record.created_unix_ms);
        rows
    } else {
        let dir = PathBuf::from(std::ffi::OsString::from_vec(unhex(request["path_hex"].as_str().unwrap())));
        if request["create"] == true { std::fs::create_dir_all(&dir)?; }
        list_job_rows_in(&dir, host)?
    };
    job_inventory_rows_response(&rows)
}

fn main() {
    let input = std::io::stdin();
    let mut output = std::io::BufWriter::new(std::io::stdout().lock());
    for line in input.lock().lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let answer = match std::panic::catch_unwind(|| one(&request)) {
            Ok(Ok(text)) => {
                let wire = serde_json::to_string(&rmcp::model::CallToolResult::success(vec![
                    rmcp::model::ContentBlock::text(text.clone()),
                ])).unwrap();
                json!({"ok":true,"text":text,"wire":wire,"wire_bytes":wire.len()})
            },
            Ok(Err(error)) => json!({"ok":false,"error":error.to_string(),
                "chain":format!("{error:#}"),
                "errno":error.downcast_ref::<std::io::Error>().and_then(|e|e.raw_os_error()),
                "panic":false}),
            Err(_) => json!({"ok":false,"error":"Durable job inventory worker unavailable", "panic":true}),
        };
        serde_json::to_writer(&mut output,&answer).unwrap();
        output.write_all(b"\n").unwrap();output.flush().unwrap();
    }
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cargo', type=Path, default=Path('/home/qian-qi/.cargo/bin/cargo'))
    a = parser.parse_args()
    base_path = HERE / 'build_record_oracle.py'
    if pin(base_path.read_bytes()) != BASE_AUTHOR:
        raise ValueError('complete original schema extraction builder differs')
    specification = importlib.util.spec_from_file_location('retained_original_schema_builder', base_path)
    base = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(base)
    pins = json.loads((HERE.parents[1] / 'ORACLE_REFERENCE_PINS.json').read_bytes())
    original = {}
    for name, expected in pins.items():
        raw = (a.runtime / name).read_bytes()
        if pin(raw) != expected:
            raise ValueError('complete original inventory reference differs: ' + name)
        original[name] = raw
    jobs = original['src/mcp/runtime/jobs.rs'].decode()
    config = original['src/mcp/runtime/config.rs'].decode()
    fragments = {}
    fragments['record_macro'] = base.exact_block(jobs, 'macro_rules! job_record_schema {',
                                               'job_record_schema!(JobRecord, String);')
    fragments['execution_mode'] = base.exact_block(config,
        '#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]\n'
        '#[serde(rename_all = "snake_case")]\npub enum ExecutionMode {', '\n}\n')
    fragments['launch_default'] = base.exact_block(jobs, 'fn default_launch_state() -> String {', '\n}')
    fragments['record_reader'] = base.exact_block(jobs,
        'fn read_record_at(path: &Path, expected_id: &str) -> Result<JobRecord> {',
        'job_record_reader!(read_record_at_into, JobRecord);')
    fragments['inventory_rows_and_scan'] = base.exact_block(jobs,
        '#[derive(Serialize)]\nstruct InventoryRow {', '\n\tOk(rows)\n}')
    fragments['final_response'] = base.exact_block(jobs,
        'fn job_inventory_rows_response(records: &[InventoryRow]) -> Result<String> {', '\n\tOk(text)\n}')
    source = 'use serde::{Deserialize, Serialize};\n' + '\n'.join(fragments.values()) + MAIN
    lock = tomllib.loads(original['Cargo.lock'].decode())
    packages = {(p['name'], p['version']): p for p in lock['package']}
    direct = ('serde', 'serde_json', 'anyhow', 'libc', 'rmcp')
    manifest = '[package]\nname = "original-process-list-oracle"\nversion = "0.0.0"\nedition = "2021"\n\n[dependencies]\n'
    for name in direct:
        candidates = [p for (n, v), p in packages.items() if n == name]
        if len(candidates) != 1:
            raise ValueError('ambiguous original direct dependency: ' + name)
        version = candidates[0]['version']
        extra = ', features = ["derive"]' if name == 'serde' else (
            ', features = ["float_roundtrip", "raw_value"]' if name == 'serde_json' else (
            ', default-features = false' if name == 'rmcp' else ''))
        manifest += f'{name} = {{ version = "={version}"{extra} }}\n'
    a.output.mkdir(parents=True, exist_ok=False)
    (a.output / 'src').mkdir()
    (a.output / 'src/main.rs').write_text(source)
    (a.output / 'Cargo.toml').write_text(manifest)
    (a.output / 'Cargo.lock').write_bytes(original['Cargo.lock'])
    env = {**os.environ, 'CARGO_NET_OFFLINE': 'true', 'CARGO_TARGET_DIR': str(a.output / 'target')}
    common = [str(a.cargo), '+1.95.0']
    command = common + ['metadata', '--offline', '--format-version', '1',
        '--filter-platform', 'x86_64-unknown-linux-gnu', '--manifest-path', str(a.output / 'Cargo.toml')]
    metadata = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=env, timeout=60, check=False)
    (a.output / 'metadata.stderr').write_bytes(metadata.stderr)
    if metadata.returncode:
        raise ValueError('original minimal inventory dependency resolution failed')
    metadata = json.loads(metadata.stdout)
    resolved = {node['id'] for node in metadata['resolve']['nodes']}
    used = [p for p in metadata['packages'] if p['id'] in resolved and p['name'] != 'original-process-list-oracle']
    cached = {}
    cache_files = {}
    for package in sorted(used, key=lambda p: (p['name'], p['version'])):
        key = (package['name'], package['version'])
        expected = packages.get(key)
        if expected is None or expected.get('source') != package['source']:
            raise ValueError('inventory oracle changed an original dependency: ' + repr(key))
        folder = Path(package['manifest_path']).parent
        archive = folder.parent.parent.parent / 'cache' / folder.parent.name / (folder.name + '.crate')
        raw = archive.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected['checksum']:
            raise ValueError('original inventory crate checksum differs: ' + folder.name)
        files = {}
        with tarfile.open(archive, 'r:gz') as retained:
            for member in retained.getmembers():
                if member.isdir():
                    continue
                if not member.isfile():
                    raise ValueError('original crate member is not an ordinary file')
                parts = Path(member.name).parts
                if parts[0] != folder.name or '..' in parts:
                    raise ValueError('original crate escaped its path domain')
                relative = str(Path(*parts[1:]))
                data = retained.extractfile(member).read()
                path = folder / relative
                if path.is_symlink() or path.read_bytes() != data:
                    raise ValueError('original inventory codec source differs: ' + str(path))
                files[relative] = pin(data)
        actual = {str(path.relative_to(folder)) for path in folder.rglob('*') if path.is_file()}
        if actual - set(files) - {'.cargo-ok', '.cargo-checksum.json'}:
            raise ValueError('original dependency has an unbound additional source')
        cached[folder.name] = {'checksum': expected['checksum'], 'files': len(files)}
        cache_files[folder] = files
    command = common + ['build', '--offline', '--locked', '--manifest-path', str(a.output / 'Cargo.toml')]
    with (a.output / 'build.stdout').open('xb') as out, (a.output / 'build.stderr').open('xb') as err:
        result = subprocess.run(command, stdout=out, stderr=err, env=env, timeout=180)
    if result.returncode:
        raise ValueError('minimal original inventory library build failed; see build.stderr')
    for folder, files in cache_files.items():
        for name, expected in files.items():
            if pin((folder / name).read_bytes()) != expected:
                raise ValueError('original inventory dependency changed during construction')
    for name, raw in original.items():
        if (a.runtime / name).read_bytes() != raw:
            raise ValueError('complete original inventory reference changed during construction')
    executable = a.output / 'target/debug/original-process-list-oracle'
    compiler = subprocess.check_output([str(a.cargo.with_name('rustc')), '+1.95.0', '-vV'], text=True)
    report = {'schema': 'hepta.runtime.process-original-inventory-oracle.v1',
        'status': 'ORIGINAL_INVENTORY_ORACLE_BUILD_PASS', 'source_references': pins,
        'original_source_fragments': {name: pin(raw.encode()) for name, raw in fragments.items()},
        'fragments_preserved_byte_for_byte': True, 'compiler': compiler,
        'cached_crates': cached, 'actual_lock': pin((a.output / 'Cargo.lock').read_bytes()),
        'original_rmcp_model_codec': True, 'codec_features': {'rmcp': [],
            'serde': ['derive'], 'serde_json': ['float_roundtrip', 'raw_value']},
        'oracle_source': pin(source.encode()), 'oracle_executable': pin(executable.read_bytes()),
        'configured_host_lookup_included': False, 'runtime_full_test_gate': False,
        'production_runtime': False}
    (a.output / 'oracle.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'status': report['status'], 'packages': len(cached),
                     'executable': report['oracle_executable']}, sort_keys=True))


if __name__ == '__main__':
    main()
