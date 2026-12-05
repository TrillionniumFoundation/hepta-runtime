#!/usr/bin/env python3
"""Compile original service, SSH custody, remote helper and rmcp result semantics.

The host table is supplied by a private fixture. Configuration installation and
unrelated provider schemas remain outside this oracle. The original service and
SSH functions are copied byte for byte, and the complete original SSH child
owner is compiled as its own unchanged module. Nothing substitutes a capture.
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
BASE = '0d476425ac7ff264b8522477d96149442db59008'
NAMES = ('src/mcp/runtime/config.rs', 'src/mcp/runtime/inspect.rs', 'src/mcp/server.rs',
         'src/mcp/runtime/service_inspect.py', 'src/mcp/runtime/ssh.rs',
         'src/mcp/runtime/ssh_direct.rs', 'Cargo.toml', 'Cargo.lock')

MAIN = r'''
use rmcp::handler::server::tool::IntoCallToolResult;
use rmcp::handler::server::wrapper::Parameters;
use serde_json::{json, Value};
use std::io::{BufRead, Write};

fn main() {
    let input = std::io::stdin();
    let mut lines = input.lock().lines();
    let fixture: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
    if fixture["enabled"] == true {
        runtime::config::install_fixture(fixture["hosts"].clone());
    }
    let executor = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let owner = runtime::ssh::start_direct_transport().unwrap();
    let mut output = std::io::BufWriter::new(std::io::stdout().lock());
    for line in lines {
        let params: runtime::inspect::ServiceStatusParams = serde_json::from_str(&line.unwrap()).unwrap();
        let result = executor.block_on(Server.service_status(Parameters(params)));
        let text = result.as_ref().ok().cloned();
        let error = result.as_ref().err().cloned();
        let wire = match result.into_call_tool_result().unwrap() {
            rmcp::model::CallToolResponse::Complete(result) => serde_json::to_string(&result).unwrap(),
            _ => panic!("original String result converted to a non-complete response"),
        };
        serde_json::to_writer(&mut output, &json!({"text":text, "error":error, "wire":wire,
            "original_server_method_executed":true})).unwrap();
        output.write_all(b"\n").unwrap(); output.flush().unwrap();
    }
    executor.block_on(owner.shutdown()).unwrap();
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
    ssh = original['src/mcp/runtime/ssh.rs'].decode()
    for name, anchor in (
        ('start_direct_transport', 'pub fn start_direct_transport() -> Result<DirectTransportGuard> {'),
        ('shell_quote', 'pub fn shell_quote(value: &str) -> String {'),
        ('ssh_base', 'pub fn ssh_base(host: &HostConfig) -> Command {'),
        ('read_bounded', 'async fn read_bounded(mut reader: impl AsyncRead + Unpin) -> Result<Vec<u8>> {'),
        ('run_capture_until', 'async fn run_capture_until(\n'),
        ('run_python_json', 'pub async fn run_python_json<I, O>(\n'),
        ('validate_python_interpreter', 'pub(crate) fn validate_python_interpreter(interpreter: &str) -> Result<()> {'),
        ('python_json_command', 'fn python_json_command(interpreter: &str, code: &str) -> Result<String> {'),
        ('run_python_json_with_interpreter', 'pub async fn run_python_json_with_interpreter<I, O>(\n'),
        ('decode_remote_json', 'fn decode_remote_json<O: DeserializeOwned>(\n'),
    ):
        fragments['ssh_' + name] = exact(ssh, anchor, '\n}\n')
    fragments['ssh_capture_limit'] = exact(ssh, 'const MAX_CAPTURE_BYTES:', ';')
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
pub mod ssh {
use anyhow::{anyhow, bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::path::{Component, Path};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use super::config::HostConfig;
#[path = "ssh_direct.rs"]
mod direct;
pub use direct::Guard as DirectTransportGuard;
'''
    source += '\n'.join(value for name, value in fragments.items() if name.startswith('ssh_'))
    source += r'''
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
    manifest = '[package]\nname = "original-service-success-oracle"\nversion = "0.0.0"\nedition = "2021"\n\n[dependencies]\n'
    features = {'serde': ', features = ["derive"]',
                'serde_json': ', features = ["float_roundtrip", "raw_value"]',
                'rmcp': ', default-features = false, features = ["server"]', 'anyhow': '',
                'tokio': ', features = ["io-util", "macros", "process", "rt-multi-thread", "sync", "time"]',
                'tokio-util': ', features = ["rt"]', 'libc': ''}
    for name, extra in features.items():
        matches = [p for (n, _), p in packages.items() if n == name]
        assert len(matches) == 1, name
        manifest += name + ' = { version = "=' + matches[0]['version'] + '"' + extra + ' }\n'
    a.output.mkdir(parents=True, exist_ok=False)
    (a.output / 'src').mkdir()
    (a.output / 'src/main.rs').write_text(source)
    (a.output / 'src/service_inspect.py').write_bytes(original['src/mcp/runtime/service_inspect.py'])
    direct_source = a.output / 'src/runtime/ssh/ssh_direct.rs'
    direct_source.parent.mkdir(parents=True)
    direct_source.write_bytes(original['src/mcp/runtime/ssh_direct.rs'])
    assert all(fragment in source for fragment in fragments.values())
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
    used = [p for p in metadata['packages'] if p['id'] in node_ids and p['name'] != 'original-service-success-oracle']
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
    executable = a.output / 'target/debug/original-service-success-oracle'
    report = {'schema': 'hepta.runtime.original-service-success-oracle.v1',
              'status': 'ORIGINAL_SERVICE_SSH_ORACLE_BUILD_PASS', 'reference_commit': BASE,
              'source_references': {name: PIN(raw) for name, raw in original.items()},
              'source_git_blobs': source_blobs,
              'original_source_fragments': {name: PIN(raw.encode()) for name, raw in fragments.items()},
              'fragments_preserved_byte_for_byte': True, 'oracle_source': PIN(source.encode()),
              'oracle_executable': PIN(executable.read_bytes()), 'cached_crates': cached,
              'actual_lock': PIN((a.output / 'Cargo.lock').read_bytes()),
              'compiler': subprocess.check_output([str(a.cargo.with_name('rustc')), '+1.95.0', '-vV'], text=True),
              'original_host_lookup_and_service_method': True, 'original_server_method': True,
              'original_ssh_functions_preserved': True,
              'whole_original_ssh_owner': PIN(direct_source.read_bytes()),
              'whole_original_ssh_owner_preserved': direct_source.read_bytes() == original['src/mcp/runtime/ssh_direct.rs'],
              'original_sdk_result_conversion': True, 'fixture_host_map': True,
              'configuration_installation_executed': False, 'complete_config_schema_included': False,
              'ssh_execution_observed_by_builder': False, 'runtime_full_test_gate': False, 'production_runtime': False}
    (a.output / 'oracle.json').write_bytes(ENC(report))
    print(json.dumps({'status': report['status'], 'packages': len(cached), 'executable': report['oracle_executable']}, sort_keys=True))


if __name__ == '__main__':
    main()
