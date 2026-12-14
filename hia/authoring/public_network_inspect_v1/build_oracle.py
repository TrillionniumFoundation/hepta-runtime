#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build and test the unchanged Rust network-result owner as a development oracle."""

if not __debug__:
    raise SystemExit('optimized Python disables required development checks; run without -O/-OO')
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ORIGINAL_SHA = 'b859a2b87e978a4c9a533970b38e21b301aeba796ab98ac47e888e25133a5f63'
MANIFEST = '''[package]
name = "hia-network-original-oracle"
version = "0.0.0"
edition = "2021"
[dependencies]
anyhow = "=1.0.104"
serde = "=1.0.229"
serde_json = { version = "=1.0.151", features = ["float_roundtrip", "raw_value"] }
rmcp = { version = "=3.9.0", default-features = false }
[profile.dev]
debug = 0
'''
MAIN = '''use std::io::{self, BufRead};
mod operation_crypto { pub const MAX_PAYLOAD_BYTES: usize = 1024 * 1024; }
mod original_parent { pub mod inspection_result; }
fn main() {
 for line in io::stdin().lock().lines() {
  let line=line.unwrap();
  let request: serde_json::Value=serde_json::from_str(&line).unwrap();
  let value=&request["value"];
  let limit=request["limit"].as_u64().unwrap_or(1024*1024) as usize;
  println!("{}",serde_json::to_string(&original_parent::inspection_result::diagnostic(value,limit)).unwrap());
 }
}
'''
WRAPPER = '''
pub fn diagnostic(value: &Value, limit: usize) -> Value {
 let compact=serde_json::to_string(value).unwrap();
 let pretty=serde_json::to_string_pretty(value).unwrap();
 let compact_wire=serde_json::to_vec(&CallToolResult::success(vec![ContentBlock::text(&compact)])).unwrap();
 let pretty_wire=serde_json::to_vec(&CallToolResult::success(vec![ContentBlock::text(&pretty)])).unwrap();
 let result=network_result_with_limit(value,limit);
 serde_json::json!({"compact":compact,"pretty":pretty,
  "compact_wire_bytes":compact_wire.len(),"pretty_wire_bytes":pretty_wire.len(),
  "empty_wire":serde_json::to_string(&CallToolResult::success(vec![ContentBlock::text("")])).unwrap(),
  "success":result.is_ok(),"text":match result {Ok(text)=>text,Err(error)=>error.to_string()}})
}
'''


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'output', 'cargo'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--allow-download', action='store_true')
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    runtime = args.runtime.resolve(strict=True)
    # rustup proxies depend on their executable name; do not resolve this symlink.
    cargo = args.cargo.absolute()
    assert cargo.is_file()
    args.output.mkdir(parents=True, exist_ok=False)
    output = args.output.resolve(strict=True)
    inputs = {}

    def read(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        inputs[path] = raw
        return raw

    read(Path(__file__))
    original = read(runtime / 'src/mcp/runtime/inspection_result.rs')
    assert pin(original)['sha256'] == ORIGINAL_SHA
    tests = read(runtime / 'src/mcp/runtime/inspection_result_tests.rs')
    limit_owner = read(runtime / 'src/mcp/runtime/operation_crypto.rs')
    assert re.search(rb'const MAX_PAYLOAD_BYTES\s*:\s*usize\s*=\s*1024\s*\*\s*1024\s*;', limit_owner)
    lock = read(runtime / 'Cargo.lock')
    source = output / 'src/original_parent'
    source.mkdir(parents=True)
    (output / 'Cargo.toml').write_text(MANIFEST)
    (output / 'Cargo.lock').write_bytes(lock)
    (output / 'src/main.rs').write_text(MAIN)
    (source / 'inspection_result.rs').write_bytes(original + WRAPPER.encode())
    (source / 'inspection_result_tests.rs').write_bytes(tests)
    environment = dict(os.environ, CARGO_BUILD_JOBS='2', CARGO_TARGET_DIR=str(output / 'target'))
    commands = []

    def run(label, arguments):
        command = [str(cargo), '+1.95.0', *arguments]
        commands.append(command)
        completed = subprocess.run(command, cwd=output, env=environment, capture_output=True, timeout=240)
        (output / (label + '.stdout.log')).write_bytes(completed.stdout)
        (output / (label + '.stderr.log')).write_bytes(completed.stderr)
        assert completed.returncode == 0, completed.stderr.decode(errors='replace')
        return completed.stdout

    version = run('toolchain', ['--version']).decode().strip()
    assert version.startswith('cargo 1.95.0 '), version
    offline = [] if args.allow_download else ['--offline']
    # The original complete lock is pruned to this small oracle; every resolved
    # dependency must keep exactly the original name, version and checksum.
    run('build', ['build', *offline])
    original_dependencies = {(r['name'], r['version'], r.get('checksum'))
                             for r in tomllib.loads(lock.decode())['package']}
    resolved = (output / 'Cargo.lock').read_bytes()
    dependencies = tomllib.loads(resolved.decode())['package']
    assert all((r['name'], r['version'], r.get('checksum')) in original_dependencies
               for r in dependencies if r['name'] != 'hia-network-original-oracle')
    tested = run('original-tests', ['test', '--locked', *offline, '--', '--nocapture'])
    assert b'7 passed; 0 failed; 1 ignored' in tested, tested.decode(errors='replace')
    binary = output / 'target/debug/hia-network-original-oracle'
    reference = subprocess.run([str(binary)], input=b'{"value":{},"limit":1048576}\n',
                               capture_output=True, timeout=10, check=True)
    envelope_reference = json.loads(reference.stdout)
    assert envelope_reference['empty_wire'] == '{"resultType":"complete","content":[{"type":"text","text":""}],"isError":false}'
    assert len(envelope_reference['empty_wire'].encode()) == 79
    (output / 'empty-envelope-reference.json').write_bytes(reference.stdout)
    for path, raw in inputs.items():
        assert path.read_bytes() == raw
    report = {'schema': 'hepta.runtime.network-result-original-reference.v1', 'status': 'PASS',
              'original_source': pin(original), 'original_tests': pin(tests),
              'original_source_complete_prefix_exact': True, 'original_test_source_exact': True,
              'original_tests_passed': 7, 'original_tests_ignored': 1,
              'ignored_original_test_requires_explicit_private_sample': True,
              'locked_original_dependency_versions_exact': True, 'resolved_lock': pin(resolved),
              'toolchain': version, 'binary': str(binary), 'binary_identity': pin(binary.read_bytes()),
              'wrapper': pin(WRAPPER.encode()), 'manifest': pin(MANIFEST.encode()), 'main': pin(MAIN.encode()),
              'native_sdk_maximum_bytes': 1048576, 'empty_native_sdk_envelope': envelope_reference['empty_wire'],
              'commands': commands, 'terminal_inputs_rechecked': True,
              'inputs': {str(path): pin(raw) for path, raw in inputs.items()},
              'public_route_qualified': False, 'native_remote_collection_qualified': False}
    (output / 'REFERENCE.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'original_tests_passed', 'original_tests_ignored', 'binary_identity')}, sort_keys=True), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
