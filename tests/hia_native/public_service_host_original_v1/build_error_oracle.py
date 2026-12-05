#!/usr/bin/env python3
"""Compile original service pre-transport errors and the original rmcp codec.

The host table is supplied by a private fixture. Configuration installation,
unrelated provider schemas and SSH execution are explicitly outside this oracle.
The unchanged original service method must return before the transport sentinel.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import tarfile
import tomllib

PIN = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
ENC = lambda value: (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
BASE = 'b9ae25390dae3cd673a4b5dcff6ee293903cc0d3'
NAMES = ('src/mcp/runtime/config.rs', 'src/mcp/runtime/inspect.rs', 'src/mcp/server.rs',
         'src/mcp/runtime/service_inspect.py', 'Cargo.toml', 'Cargo.lock')

MAIN = r'''
use rmcp::handler::server::tool::IntoCallToolResult;
use rmcp::handler::server::wrapper::Parameters;
use serde_json::{json, Value};
use std::future::Future;
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
static TRANSPORT_ENTERED: AtomicUsize = AtomicUsize::new(0);

fn completed<T>(future: impl Future<Output=T>) -> T {
    let mut future = Box::pin(future);
    match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("original pre-transport error unexpectedly awaited"),
    }
}

fn main() {
    let input = std::io::stdin();
    let mut lines = input.lock().lines();
    let fixture: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    if fixture["enabled"] == true {
        runtime::config::install_fixture(fixture["hosts"].clone());
    }
    let mut output = std::io::BufWriter::new(std::io::stdout().lock());
    for line in lines {
        let params: runtime::inspect::ServiceStatusParams = serde_json::from_str(&line.unwrap()).unwrap();
        let result = completed(Server.service_status(Parameters(params)));
        assert!(result.is_err(), "oracle is restricted to original pre-transport errors");
        assert_eq!(TRANSPORT_ENTERED.load(Ordering::SeqCst), 0);
        let error = result.clone().unwrap_err();
        let wire = match result.into_call_tool_result().unwrap() {
            rmcp::model::CallToolResponse::Complete(result) => serde_json::to_string(&result).unwrap(),
            _ => panic!("original String error converted to a non-complete response"),
        };
        serde_json::to_writer(&mut output, &json!({"error":error, "wire":wire,
            "transport_entered":0, "original_server_method_executed":true})).unwrap();
        output.write_all(b"\n").unwrap(); output.flush().unwrap();
    }
}
'''


def exact(text, start, end):
    assert text.count(start) == 1, start
    at = text.index(start)
    stop = text.index(end, at + len(start)) + len(end)
    return text[at:stop]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cargo', type=Path, default=Path('/home/qian-qi/.cargo/bin/cargo'))
    a = parser.parse_args()
    original = {}
    source_blobs = {}
    for name in NAMES:
        raw = (a.runtime / name).read_bytes()
        reference = subprocess.check_output(['/usr/bin/git', '-C', str(a.runtime), 'show', BASE + ':' + name])
        assert raw == reference, 'original reference differs: ' + name
        original[name] = raw
        source_blobs[name] = subprocess.check_output(['/usr/bin/git', '-C', str(a.runtime),
            'rev-parse', BASE + ':' + name], text=True).strip()
    cfg = original['src/mcp/runtime/config.rs'].decode()
    inspect = original['src/mcp/runtime/inspect.rs'].decode()
    server = original['src/mcp/server.rs'].decode()
    fragments = {}
    derived = '#[derive(Debug, Clone, Deserialize, Serialize)]\n'
    enum_derive = '#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]\n#[serde(rename_all = "snake_case")]\n'
    for name in ('Platform', 'ExecutionMode'):
        fragments[name] = exact(cfg, enum_derive + 'pub enum ' + name + ' {', '\n}\n')
    for name in ('PrivilegedAction', 'HostConfig'):
        fragments[name] = exact(cfg, derived + 'pub struct ' + name + ' {', '\n}\n')
    for name in ('NativeJobPin', 'NativeJobEntries'):
        fragments[name] = exact(cfg, derived + '#[serde(deny_unknown_fields)]\npub struct ' + name + ' {', '\n}\n')
    fragments['default_action_timeout'] = exact(cfg, 'fn default_action_timeout() -> u64 {', '\n}\n')
    fragments['host'] = exact(cfg, '\tpub fn host(&self, name: &str) -> Result<&HostConfig> {', '\n\t}')
    fragments['runtime_config'] = exact(cfg, "pub fn runtime_config() -> Result<&'static RuntimeConfig> {", '\n}\n')
    fragments['valid_name'] = exact(cfg, 'pub fn valid_name(value: &str) -> bool {', '\n}\n')
    fragments['service_params'] = exact(inspect,
        '#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]\n#[serde(deny_unknown_fields)]\npub struct ServiceStatusParams {', '\n}\n')
    fragments['service_code_declaration'] = exact(inspect, 'const SERVICE_CODE: &str = include_str!', ';')
    fragments['service_entry'] = exact(inspect, 'pub async fn service_status(params: ServiceStatusParams) -> Result<String> {', '\n}\n')
    fragments['server_method'] = exact(server, '\tasync fn service_status(\n', '\n\t}')
    config_parts = [fragments[name] for name in ('Platform', 'ExecutionMode', 'PrivilegedAction',
        'NativeJobPin', 'NativeJobEntries', 'HostConfig', 'default_action_timeout')]
    fixture_types = r'''
#[derive(Debug)]
pub struct RuntimeConfig { pub hosts: BTreeMap<String, HostConfig> }
struct InstalledRuntimeConfig { config: RuntimeConfig }
static RUNTIME_CONFIG: OnceLock<InstalledRuntimeConfig> = OnceLock::new();
pub fn install_fixture(value: serde_json::Value) {
    let hosts = serde_json::from_value(value).unwrap();
    assert!(RUNTIME_CONFIG.set(InstalledRuntimeConfig { config: RuntimeConfig { hosts } }).is_ok());
}
'''
    source = 'mod runtime { pub mod config {\nuse anyhow::{anyhow, Result};\nuse serde::{Deserialize, Serialize};\nuse std::collections::BTreeMap;\nuse std::sync::OnceLock;\n'
    source += '\n'.join(config_parts) + fixture_types + '\nimpl RuntimeConfig {\n' + fragments['host'] + '\n}\n'
    source += fragments['runtime_config'] + fragments['valid_name'] + '\n}\n'
    source += r'''
mod ssh {
    pub async fn run_python_json(_: &super::config::HostConfig, _: &str,
        _: &serde_json::Value, _: std::time::Duration) -> anyhow::Result<serde_json::Value> {
        crate::TRANSPORT_ENTERED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        panic!("the original service entry crossed the excluded SSH boundary");
    }
}
pub mod inspect {
use anyhow::{bail, Result};
use rmcp::schemars;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use super::config::{runtime_config, valid_name, Platform};
use super::ssh::run_python_json;
'''
    source += '\n'.join(fragments[name] for name in ('service_params', 'service_code_declaration', 'service_entry')) + '\n}\n}\n'
    source += '\nstruct Server;\nimpl Server {\n' + fragments['server_method'] + '\n}\n' + MAIN
    packages = {(p['name'], p['version']): p for p in tomllib.loads(original['Cargo.lock'].decode())['package']}
    manifest = '[package]\nname = "original-service-error-oracle"\nversion = "0.0.0"\nedition = "2021"\n\n[dependencies]\n'
    features = {'serde': ', features = ["derive"]',
                'serde_json': ', features = ["float_roundtrip", "raw_value"]',
                'rmcp': ', default-features = false, features = ["server"]', 'anyhow': ''}
    for name, extra in features.items():
        matches = [p for (n, _), p in packages.items() if n == name]
        assert len(matches) == 1, name
        manifest += name + ' = { version = "=' + matches[0]['version'] + '"' + extra + ' }\n'
    a.output.mkdir(parents=True, exist_ok=False)
    (a.output / 'src').mkdir()
    (a.output / 'src/main.rs').write_text(source)
    (a.output / 'src/service_inspect.py').write_bytes(original['src/mcp/runtime/service_inspect.py'])
    (a.output / 'Cargo.toml').write_text(manifest)
    (a.output / 'Cargo.lock').write_bytes(original['Cargo.lock'])
    (a.output / 'fragments.json').write_bytes(ENC(fragments))
    env = dict(os.environ, CARGO_NET_OFFLINE='true', CARGO_TARGET_DIR=str(a.output / 'target'))
    common = [str(a.cargo), '+1.95.0']
    command = common + ['metadata', '--offline', '--format-version', '1', '--filter-platform',
        'x86_64-unknown-linux-gnu', '--manifest-path', str(a.output / 'Cargo.toml')]
    resolved = subprocess.run(command, capture_output=True, env=env, timeout=60, check=False)
    (a.output / 'metadata.stderr').write_bytes(resolved.stderr)
    assert resolved.returncode == 0, 'see metadata.stderr'
    metadata = json.loads(resolved.stdout)
    node_ids = {node['id'] for node in metadata['resolve']['nodes']}
    used = [p for p in metadata['packages'] if p['id'] in node_ids and p['name'] != 'original-service-error-oracle']
    cached = {}
    cache_files = {}
    for package in sorted(used, key=lambda p: (p['name'], p['version'])):
        original_package = packages[(package['name'], package['version'])]
        assert original_package['source'] == package['source']
        folder = Path(package['manifest_path']).parent
        archive = folder.parent.parent.parent / 'cache' / folder.parent.name / (folder.name + '.crate')
        assert hashlib.sha256(archive.read_bytes()).hexdigest() == original_package['checksum']
        files = {}
        with tarfile.open(archive, 'r:gz') as retained:
            for member in retained.getmembers():
                if member.isdir():
                    continue
                assert member.isfile()
                parts = Path(member.name).parts
                assert parts[0] == folder.name and '..' not in parts
                name = str(Path(*parts[1:]))
                raw = retained.extractfile(member).read()
                path = folder / name
                assert not path.is_symlink() and path.read_bytes() == raw
                files[name] = PIN(raw)
        actual = {str(path.relative_to(folder)) for path in folder.rglob('*') if path.is_file()}
        assert not actual - set(files) - {'.cargo-ok', '.cargo-checksum.json'}
        cached[folder.name] = {'checksum': original_package['checksum'], 'files': len(files)}
        cache_files[folder] = files
    with (a.output / 'build.stdout').open('xb') as stdout, (a.output / 'build.stderr').open('xb') as stderr:
        built = subprocess.run(common + ['build', '--offline', '--locked', '--manifest-path',
            str(a.output / 'Cargo.toml')], stdout=stdout, stderr=stderr, env=env, timeout=180, check=False)
    assert built.returncode == 0, 'see build.stderr'
    for folder, files in cache_files.items():
        assert all(PIN((folder / name).read_bytes()) == expected for name, expected in files.items())
    assert all((a.runtime / name).read_bytes() == raw for name, raw in original.items())
    executable = a.output / 'target/debug/original-service-error-oracle'
    report = {'schema': 'hepta.runtime.original-service-error-oracle.v1',
              'status': 'ORIGINAL_SERVICE_ERROR_ORACLE_BUILD_PASS', 'reference_commit': BASE,
              'source_references': {name: PIN(raw) for name, raw in original.items()},
              'source_git_blobs': source_blobs,
              'original_source_fragments': {name: PIN(raw.encode()) for name, raw in fragments.items()},
              'fragments_preserved_byte_for_byte': True, 'oracle_source': PIN(source.encode()),
              'oracle_executable': PIN(executable.read_bytes()), 'cached_crates': cached,
              'actual_lock': PIN((a.output / 'Cargo.lock').read_bytes()),
              'compiler': subprocess.check_output([str(a.cargo.with_name('rustc')), '+1.95.0', '-vV'], text=True),
              'original_host_lookup_and_service_method': True, 'original_server_error_method': True,
              'original_sdk_result_conversion': True, 'fixture_host_map': True,
              'configuration_installation_executed': False, 'complete_config_schema_included': False,
              'original_ssh_executed': False, 'runtime_full_test_gate': False, 'production_runtime': False}
    (a.output / 'oracle.json').write_bytes(ENC(report))
    print(json.dumps({'status': report['status'], 'packages': len(cached), 'executable': report['oracle_executable']}, sort_keys=True))


if __name__ == '__main__':
    main()
