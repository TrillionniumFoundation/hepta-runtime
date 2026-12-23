#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare native HIA MCP text-result bytes with the actual pinned Rust SDK.

The Rust oracle uses the existing CallToolResult/ContentBlock construction and
the original serde_json serializer. It is not a Python model of JSON escaping.
"""
from __future__ import annotations
import argparse
import ctypes
import gzip
import hashlib
import importlib.util
import json
import mmap
from pathlib import Path
import random
import shutil
import subprocess
import sys
import time
import tomllib

HERE = Path(__file__).resolve().parent
PINNED_RUNTIME = '2a105572947b31bf86f1d6d6adeaf6fcbadd4b25'
PINNED_CORE = 'e44c2b640af1dd02b7b45462ace6a0e8f85b9551'
PINNED_COMPILER = 'b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96'
WIRE_LIMIT = 65536
TOO_LARGE = 0xfffffffd
SMALL = 0xfffffffe


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def reference(runtime, out):
    originals = {}
    for name, object_id in (
        ('Cargo.toml', '5610647667dc60b1e7eca791260787dcdfb11c81'),
        ('Cargo.lock', '19c470805311f974156071d9b6aa7eb73c38cc63'),
        ('src/mcp/runtime/jobs_inventory_cache.rs', '6fa95c6e46d831f64068b1fe6f3781a7d7f30d8f'),
    ):
        raw = (runtime / name).read_bytes()
        actual = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
        require(actual == object_id, 'original Runtime input differs: ' + name)
        originals[name] = raw
    directory = HERE / 'wire_reference'
    inputs = {name: (directory / name).read_bytes() for name in ('Cargo.toml', 'Cargo.lock', 'src/main.rs')}
    original_manifest = tomllib.loads(originals['Cargo.toml'].decode())
    selected_manifest = tomllib.loads(inputs['Cargo.toml'].decode())
    for name in ('serde', 'serde_json', 'rmcp'):
        expected = original_manifest['dependencies'][name]
        selected = selected_manifest['dependencies'][name]
        require(selected['version'] == '=' + expected['version'], 'reference SDK version differs: ' + name)
        require(selected.get('features', []) == expected.get('features', [])
                and selected.get('default-features', True) == expected.get('default-features', True),
                'reference SDK features differ: ' + name)
    upstream = tomllib.loads(originals['Cargo.lock'].decode())['package']
    locked = tomllib.loads(inputs['Cargo.lock'].decode())['package']
    def package_key(value):
        return tuple(value.get(key) for key in ('name', 'version', 'source', 'checksum'))
    original_packages = {package_key(value) for value in upstream}
    dependencies = [value for value in locked if value['name'] != 'hia-page-wire-reference']
    require(all(package_key(value) in original_packages for value in dependencies),
            'reference has a dependency absent from the exact current Runtime lock')
    require(len(locked) == len(dependencies) + 1, 'reference package identity differs')
    oracle = out / 'rust-reference'
    (oracle / 'src').mkdir(parents=True)
    for name, raw in inputs.items():
        (oracle / name).write_bytes(raw)
    cargo = shutil.which('cargo') or str(Path.home() / '.cargo/bin/cargo')
    version = subprocess.run([cargo, '+1.95.0', '--version'], check=True,
                             capture_output=True, text=True, timeout=30).stdout.strip()
    rustc = shutil.which('rustc') or str(Path.home() / '.cargo/bin/rustc')
    rust_version = subprocess.run([rustc, '+1.95.0', '--version'], check=True,
                                  capture_output=True, text=True, timeout=30).stdout.strip()
    require(rust_version.startswith('rustc 1.95.0 '), 'original Rust 1.95.0 is required')
    build = subprocess.run([cargo, '+1.95.0', 'build', '--locked', '--offline',
                            '--manifest-path', str(oracle / 'Cargo.toml')],
                           capture_output=True, text=True, timeout=120)
    (out / 'rust-build.stdout').write_text(build.stdout)
    (out / 'rust-build.stderr').write_text(build.stderr)
    require(build.returncode == 0, 'genuine original SDK reference failed to build: ' + build.stderr)
    require((oracle / 'Cargo.lock').read_bytes() == inputs['Cargo.lock'], 'reference build changed its lock')
    binary = oracle / 'target/debug/hia-page-wire-reference'
    return binary, {
        'rustc': rust_version, 'cargo': version, 'dependencies': len(dependencies),
        'all_dependency_identities_match_original_lock': True,
        'direct_dependency_features_match_original': True,
        'complete_original_inputs': {name: pin(raw) for name, raw in originals.items()},
        'source_inputs': {name: pin(raw) for name, raw in inputs.items()},
        'binary': pin(binary.read_bytes()),
        'expression': 'serde_json::to_vec(&CallToolResult::success(vec![ContentBlock::text(text)]))',
    }, inputs, originals


def cases():
    result = []
    def add(name, text, desired_wire_bytes=None):
        result.append({'name': name, 'text': text, 'desired_wire_bytes': desired_wire_bytes})
    add('empty', '')
    for value in range(256):
        add('single-scalar-' + str(value), chr(value))
    for value in (0x7ff, 0x800, 0xd7ff, 0xe000, 0xfffe, 0xffff, 0x10000, 0x10ffff,
                  0x2028, 0x2029, 0xfeff, 0x1f600, 0x1f642):
        add('utf8-boundary-' + str(value), chr(value))
    for text in ('ordinary text', 'a/b', '用户任务', 'e\u0301', '\n\r\t\b\f',
                 ''.join(chr(value) for value in range(256)),
                 '{"rows":[],"next_cursor":null,"validation_pending":false}',
                 '{"job_id":"a@b.C_9-z","command":"line\\n\\\"quoted\\\"","host":"rog"}'):
        add('mixed-or-page-text', text)
    for value in range(128):
        for left, right in (('a', 'z'), ('"', '\\'), ('\x00', '\n'), ('中', '🙂')):
            add('adjacent-escape-scalar', left + chr(value) + right)
    rng = random.Random(0x504a5057)
    alphabet = ''.join(chr(value) for value in range(256)) + '用户🙂\u2028\u2029\U0010ffff'
    for length in range(256):
        add('deterministic-mixed-' + str(length), ''.join(rng.choice(alphabet) for _ in range(length)))
    overhead = len(b'{"resultType":"complete","content":[{"type":"text","text":"') + len(b'"}],"isError":false}')
    for unit in ('a', '"', '\\', '\b', '\t', '\n', '\f', '\r', '\x00', '\x01', '\x1f', 'é', '中', '🙂'):
        cost = len(json.dumps(unit, ensure_ascii=False).encode()) - 2
        for target in (WIRE_LIMIT - 1, WIRE_LIMIT, WIRE_LIMIT + 1):
            count, filler = divmod(target - overhead, cost)
            add('exact-wire-budget-' + str(ord(unit)) + '-' + str(target), unit * count + 'a' * filler, target)
    add('input-at-wire-cap', 'a' * WIRE_LIMIT)
    add('input-over-wire-cap', 'a' * (WIRE_LIMIT + 1))
    return result


class Native:
    def __init__(self, image):
        self.mapping = mmap.mmap(-1, len(image), prot=mmap.PROT_READ | mmap.PROT_WRITE)
        self.mapping.write(image)
        self.address = ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        libc.mprotect.restype = ctypes.c_int
        require(libc.mprotect(self.address, len(image), mmap.PROT_READ | mmap.PROT_EXEC) == 0,
                'native executable memory protection failed')
        self.entry = ctypes.CFUNCTYPE(ctypes.c_uint64, *([ctypes.c_void_p, ctypes.c_uint64] * 3))(self.address)

    def call(self, raw, capacity):
        source = ctypes.create_string_buffer(b'\x73' * 16 + raw + b'\x74' * 16)
        output = ctypes.create_string_buffer(b'\x81' * 16 + b'\xa5' * capacity + b'\x82' * 16)
        work = ctypes.create_string_buffer(b'\x91' * 16 + b'\x92' * 16 + b'\x93' * 16)
        before_source, before_output, before_work = source.raw, output.raw, work.raw
        returned = self.entry(ctypes.addressof(source) + 16, len(raw),
                              ctypes.addressof(output) + 16, capacity, ctypes.addressof(work) + 16, 16)
        require(source.raw == before_source and work.raw == before_work, 'native changed an input/workspace or guard')
        require(output.raw[:16] == before_output[:16] and output.raw[16 + capacity:] == before_output[16 + capacity:],
                'native wrote beyond its result extent')
        require(returned <= 0xffffffff, 'native returned an invalid ABI status')
        if returned in (SMALL, TOO_LARGE):
            require(output.raw == before_output, 'native refusal modified output')
            return returned, b''
        require(returned <= capacity and returned <= WIRE_LIMIT, 'native returned an invalid result length')
        body = output.raw[16:16 + capacity]
        require(body[returned:] == b'\xa5' * (capacity - returned), 'native changed the unused output tail')
        return returned, body[:returned]


def run(args):
    driver_bytes = Path(__file__).read_bytes()
    helper_path = HERE / 'custody.py'
    helper_bytes = helper_path.read_bytes()
    spec = importlib.util.spec_from_file_location('process_list_page_wire_custody', helper_path)
    custody_module = importlib.util.module_from_spec(spec)
    exec(compile(helper_bytes, str(helper_path), 'exec', dont_inherit=True), custody_module.__dict__)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    core = args.hepta.resolve(strict=True)
    custody = custody_module.CoreCustody(core, PINNED_CORE, out, Path(__file__), driver_bytes, helper_bytes)
    compiler = args.compiler.resolve(strict=True)
    compiler_bytes = compiler.read_bytes()
    require(pin(compiler_bytes)['sha256'] == PINNED_COMPILER, 'selected native compiler differs')
    source = args.source.read_bytes()
    from tools.qualify_hia_selfhost import compile_stage
    image_path, compilation = compile_stage(out, 'wire', compiler, source)
    image = image_path.read_bytes()
    binary, rust, reference_inputs, originals = reference(args.runtime_source.resolve(strict=True), out)
    selected = cases()
    (out / 'cases.jsonl.gz').write_bytes(gzip.compress(b''.join(canonical(value) + b'\n' for value in selected), mtime=0))
    input_text = ''.join(json.dumps(value['text'], ensure_ascii=False) + '\n' for value in selected)
    process = subprocess.run([str(binary)], input=input_text, capture_output=True, text=True, timeout=60)
    (out / 'original-results.hex.gz').write_bytes(gzip.compress(process.stdout.encode(), mtime=0))
    (out / 'original.stderr').write_text(process.stderr)
    require(process.returncode == 0, 'genuine original SDK execution failed')
    expected_lines = process.stdout.splitlines()
    require(len(expected_lines) == len(selected), 'original SDK omitted cases')
    native = Native(image)
    observed, controls = [], []
    accepted = refused = 0
    for index, (case, encoded) in enumerate(zip(selected, expected_lines, strict=True)):
        raw = case['text'].encode()
        expected = bytes.fromhex(encoded)
        if case['desired_wire_bytes'] is not None:
            require(len(expected) == case['desired_wire_bytes'], 'budget case does not reach its declared boundary')
        code, body = native.call(raw, WIRE_LIMIT + 17)
        expected_code = len(expected) if len(expected) <= WIRE_LIMIT else TOO_LARGE
        if code != expected_code or (expected_code != TOO_LARGE and body != expected):
            (out / 'FIRST_FAILURE.json').write_bytes(canonical({'index': index, 'case': case,
                'expected_code': expected_code, 'actual_code': code,
                'expected': expected.hex(), 'actual': body.hex()}))
            raise ValueError('native/original wire mismatch at ' + str(index))
        observed.append({'index': index, 'code': code, 'wire': body.hex(), 'original_wire_bytes': len(expected)})
        if code == TOO_LARGE:
            refused += 1
            denied, _ = native.call(raw, 0)
            require(denied == TOO_LARGE, 'wire cap did not precede output capacity')
            controls.append({'case': index, 'capacity': 0, 'code': denied, 'kind': 'budget-before-capacity'})
        else:
            accepted += 1
    for index in (0, 1, 9, 10, 11, 13, 14, 35, 93, 257):
        raw = selected[index]['text'].encode()
        expected = bytes.fromhex(expected_lines[index])
        for capacity in range(len(expected) + 2):
            code, body = native.call(raw, capacity)
            expected_code = SMALL if capacity < len(expected) else len(expected)
            require(code == expected_code and (code == SMALL or body == expected), 'output capacity boundary differs')
            controls.append({'case': index, 'capacity': capacity, 'code': code, 'kind': 'output-capacity'})
    (out / 'native-results.jsonl.gz').write_bytes(gzip.compress(b''.join(canonical(value) + b'\n' for value in observed), mtime=0))
    (out / 'abi-controls.json').write_bytes(canonical(controls))
    require(compiler.read_bytes() == compiler_bytes and args.source.read_bytes() == source,
            'source or compiler changed during qualification')
    require(all((HERE / 'wire_reference' / name).read_bytes() == raw for name, raw in reference_inputs.items()),
            'Rust reference source/manifest/lock changed during qualification')
    require(all((args.runtime_source / name).read_bytes() == raw for name, raw in originals.items()),
            'original Runtime source or dependency declarations changed during qualification')
    source_custody = custody.finish()
    report = {
        'schema': 'hepta.runtime.process-list-page-wire-qualification.v1', 'status': 'PASS',
        'runtime_original': PINNED_RUNTIME, 'hepta_source': PINNED_CORE,
        'compiler': pin(compiler_bytes), 'source': pin(source), 'image': pin(image), 'driver': pin(driver_bytes),
        'hepta_source_custody': source_custody, 'native_compilation': compilation, 'rust_reference': rust,
        'semantic_cases': len(selected), 'accepted_wire_cases': accepted, 'over_budget_cases': refused,
        'abi_controls': len(controls), 'native_calls': len(selected) + len(controls),
        'all_original_wire_bytes_compared': True, 'wire_limit': WIRE_LIMIT,
        'all_input_workspace_and_guards_unchanged': True, 'all_preflight_outputs_unchanged': True,
        'all_unused_output_tails_unchanged': True, 'public_route_qualified': False,
        'snapshot_lease_owner_replaced': False, 'page_payload_renderer_replaced': False,
        'whole_runtime_replaced': False, 'elapsed_seconds': time.monotonic() - started,
        'artifacts': {value.name: pin(value.read_bytes()) for value in sorted(out.iterdir()) if value.is_file()},
    }
    (out / 'REPORT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'semantic_cases', 'over_budget_cases', 'abi_controls', 'native_calls', 'elapsed_seconds')}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'runtime-source', 'compiler', 'source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
