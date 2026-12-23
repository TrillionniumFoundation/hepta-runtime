# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build and invoke the unchanged Rust render_with_lease function."""
from __future__ import annotations
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tomllib

ORIGINALS = {
    'Cargo.toml': '5610647667dc60b1e7eca791260787dcdfb11c81',
    'Cargo.lock': '19c470805311f974156071d9b6aa7eb73c38cc63',
    'src/mcp/runtime/config.rs': '12d30defaaa7f1348cbc664d67cbb8a1f0d06f1b',
    'src/mcp/runtime/jobs.rs': 'ea8699e69bb654988a78eb70e4a04bd4e2ac4aaa',
    'src/mcp/runtime/jobs_inventory_cache.rs': '6fa95c6e46d831f64068b1fe6f3781a7d7f30d8f',
    'src/mcp/runtime/jobs_inventory_source.rs': 'a4701b81bdb8d9d475acdc71e8e2c8a5e4837e52',
    'src/mcp/runtime/jobs_inventory_capture.rs': 'c2e9c8a8c302d820015cd9a98d4111044209a3b2',
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def block(text, marker):
    start = text.index(marker)
    opening = text.index('{', start)
    depth = 0
    for at in range(opening, len(text)):
        if text[at] == '{':
            depth += 1
        elif text[at] == '}':
            depth -= 1
            if depth == 0:
                return text[start:at + 1]
    raise ValueError('unterminated original definition: ' + marker)


def build(runtime, companion, output, template):
    originals = {name: (runtime / name).read_bytes() for name in ORIGINALS}
    for name, raw in originals.items():
        actual = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
        require(actual == ORIGINALS[name], 'complete original source Git object differs: ' + name)
    package = {name: (companion / 'wire_reference' / name).read_bytes() for name in ('Cargo.toml', 'Cargo.lock')}
    require(pin(package['Cargo.toml'])['sha256'] == '6f0f82f56d72afe612262e27ac5695caed272fc8775a183634937091de2ce591',
            'qualified SDK reference manifest differs')
    require(pin(package['Cargo.lock'])['sha256'] == '532f4ada3efcf49b00af0e4284297050df2a6ce2dd09550b6751a38c1ac38245',
            'qualified SDK reference lock differs')
    original_manifest = tomllib.loads(originals['Cargo.toml'].decode())
    selected_manifest = tomllib.loads(package['Cargo.toml'].decode())
    for name in ('serde', 'serde_json', 'rmcp'):
        expected = original_manifest['dependencies'][name]
        selected = selected_manifest['dependencies'][name]
        require(selected['version'] == '=' + expected['version']
                and selected.get('features', []) == expected.get('features', [])
                and selected.get('default-features', True) == expected.get('default-features', True),
                'original SDK dependency configuration differs: ' + name)
    def key(value):
        return tuple(value.get(name) for name in ('name', 'version', 'source', 'checksum'))
    upstream = {key(value) for value in tomllib.loads(originals['Cargo.lock'].decode())['package']}
    selected = tomllib.loads(package['Cargo.lock'].decode())['package']
    dependencies = [value for value in selected if value['name'] != 'hia-page-wire-reference']
    require(all(key(value) in upstream for value in dependencies), 'original SDK dependency lock differs')
    definitions = {}
    for label, name, marker in (
        ('EXECUTION_MODE', 'config.rs', 'pub enum ExecutionMode'),
        ('INVENTORY_ROW', 'jobs.rs', 'struct InventoryRow'),
        ('OBSERVATION', 'jobs_inventory_cache.rs', 'struct ObservationInterval'),
        ('CONTENT', 'jobs_inventory_source.rs', 'struct ContentObservation'),
        ('CAPTURE', 'jobs_inventory_capture.rs', 'struct CaptureInterval'),
        ('RENDER_WITH_LEASE', 'jobs_inventory_cache.rs', 'fn render_with_lease('),
    ):
        definitions[label] = block(originals['src/mcp/runtime/' + name].decode(), marker)
    source = template.decode()
    for label, definition in definitions.items():
        marker = '__ORIGINAL_' + label + '__'
        require(source.count(marker) == 1, 'original reference marker differs: ' + label)
        source = source.replace(marker, definition)
    require('__ORIGINAL_' not in source, 'original reference contains an unresolved definition')
    source = source.encode()
    oracle = output / 'rust-reference'
    (oracle / 'src').mkdir(parents=True)
    for name, raw in package.items():
        (oracle / name).write_bytes(raw)
    (oracle / 'src/main.rs').write_bytes(source)
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    rustc = shutil.which('rustc') or str(Path.home() / '.cargo/bin/rustc')
    version = subprocess.run([rustc, '+1.95.0', '--version'], check=True,
                             capture_output=True, text=True, timeout=30).stdout.strip()
    require(version.startswith('rustc 1.95.0 '), 'original Rust 1.95.0 required')
    result = subprocess.run([cargo, '+1.95.0', 'build', '--locked', '--offline',
                             '--manifest-path', str(oracle / 'Cargo.toml')],
                            capture_output=True, text=True, timeout=120)
    (output / 'rust-build.stdout').write_text(result.stdout)
    (output / 'rust-build.stderr').write_text(result.stderr)
    require(result.returncode == 0, 'unchanged original renderer build failed: ' + result.stderr)
    require((oracle / 'Cargo.lock').read_bytes() == package['Cargo.lock'], 'reference build changed the exact lock')
    binary = oracle / 'target/debug/hia-page-wire-reference'
    receipt = {'rustc': version, 'source': pin(source), 'binary': pin(binary.read_bytes()),
               'dependencies': len(dependencies), 'all_dependency_identities_match_original': True,
               'original_render_function_unchanged': True,
               'extracted_original_definitions': {name: pin(raw.encode()) for name, raw in definitions.items()},
               'complete_original_inputs': {name: pin(raw) for name, raw in originals.items()},
               'package_inputs': {name: pin(raw) for name, raw in package.items()},
               'template': pin(template),
               'scope': 'original pure renderer with typed snapshot and existing lease-shape projections; no filesystem or lease lifecycle emulation'}
    return binary, receipt, originals, package


def invoke(binary, cases, output, label):
    data = ''.join(json.dumps(case, ensure_ascii=False, sort_keys=True, separators=(',', ':')) + '\n' for case in cases)
    (output / (label + '-cases.jsonl.gz')).write_bytes(gzip.compress(data.encode(), mtime=0))
    result = subprocess.run([str(binary)], input=data, capture_output=True, text=True, timeout=120)
    (output / (label + '-original.jsonl.gz')).write_bytes(gzip.compress(result.stdout.encode(), mtime=0))
    (output / (label + '-original.stderr')).write_text(result.stderr)
    require(result.returncode == 0, 'unchanged original renderer execution failed: ' + result.stderr)
    # JSON strings may contain literal U+0085/U+2028/U+2029. Only the Rust
    # writer's LF separates records; Python splitlines() would split strings.
    lines = result.stdout.split('\n')
    require(lines[-1] == '', 'original renderer did not terminate its final JSONL record')
    lines.pop()
    require(len(lines) == len(cases), 'original renderer omitted cases')
    return [json.loads(line) for line in lines]
