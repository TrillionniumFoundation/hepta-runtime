#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile HIA with an explicit native compiler and compare original Rust parsing.

The selected Rust functions are extracted unchanged. The dependency-free harness
implements only their displayed Context/bail errors; it does not model the cache,
filesystem, snapshot authority, asynchronous validation, or final page renderer.
"""
from __future__ import annotations
import argparse
import ctypes
import gzip
import hashlib
import importlib.util
import json
import mmap
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

ERRORS = {1: 'invalid durable job inventory page',
          2: 'invalid inventory cursor', 3: 'invalid inventory step'}
REQUEST = int.from_bytes(b'PJPCQ001', 'little')
RESPONSE = int.from_bytes(b'PJPCR001', 'little')
PINNED_RUNTIME = '2a105572947b31bf86f1d6d6adeaf6fcbadd4b25'
PINNED_CORE = 'e44c2b640af1dd02b7b45462ace6a0e8f85b9551'
PINNED_COMPILER = 'b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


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
    raise ValueError('unterminated original function: ' + marker)


RUST_PRELUDE = r'''
use std::io::{self, BufRead};
type Result<T> = std::result::Result<T, String>;
macro_rules! bail { ($message:expr) => { return Err($message.to_string()) }; }
trait Context<T> { fn context(self, message: &str) -> Result<T>; }
impl<T> Context<T> for Option<T> {
    fn context(self, message: &str) -> Result<T> { self.ok_or_else(|| message.to_string()) }
}
impl<T, E> Context<T> for std::result::Result<T, E> {
    fn context(self, message: &str) -> Result<T> { self.map_err(|_| message.to_string()) }
}
struct ProcessListPageParams { limit: Option<u16>, cursor: Option<String> }
'''

RUST_MAIN = r'''
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 4);
        let limit = if fields[0] == "1" { Some(fields[1].parse::<u16>().unwrap()) } else { None };
        let cursor = if fields[2] == "1" {
            let raw: Vec<u8> = fields[3].as_bytes().chunks_exact(2)
                .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap()).collect();
            Some(String::from_utf8(raw).unwrap())
        } else { None };
        let params = ProcessListPageParams { limit, cursor };
        match checked_cursor(&params) {
            Ok(None) => println!("ok\t0\t\t\t0\t{}", params.limit.unwrap_or(128)),
            Ok(Some(Cursor::Page { token, after, captured })) => println!(
                "ok\t{}\t{}\t{}\t0\t{}", if captured { 2 } else { 1 }, token, after, params.limit.unwrap_or(128)),
            Ok(Some(Cursor::Pending(token, step))) => println!(
                "ok\t3\t{}\t\t{}\t{}", token, step, params.limit.unwrap_or(128)),
            Err(error) => println!("err\t{}", error),
        }
    }
}
'''


def reference(runtime, output):
    cache_raw = (runtime / 'src/mcp/runtime/jobs_inventory_cache.rs').read_bytes()
    config_raw = (runtime / 'src/mcp/runtime/config.rs').read_bytes()
    for raw, expected in ((cache_raw, '6fa95c6e46d831f64068b1fe6f3781a7d7f30d8f'),
                          (config_raw, '12d30defaaa7f1348cbc664d67cbb8a1f0d06f1b')):
        observed = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
        require(observed == expected, 'complete original source Git object differs')
    # Complete originals remain inputs; no edits to original function bodies.
    cache, config = cache_raw.decode(), config_raw.decode()
    sections = [block(cache, "enum Cursor<'a>"), block(cache, 'fn valid_token('),
                block(cache, 'fn checked_cursor('), block(config, 'pub fn valid_name(')]
    rust = (RUST_PRELUDE + '\n\n'.join(sections) + RUST_MAIN).encode()
    source = output / 'original_cursor.rs'
    source.write_bytes(rust)
    rustc = shutil.which('rustc') or str(Path.home() / '.cargo/bin/rustc')
    version = subprocess.run([rustc, '+1.95.0', '--version'], check=True,
                             capture_output=True, text=True, timeout=30).stdout.strip()
    require(version.startswith('rustc 1.95.0 '), 'original pinned Rust 1.95.0 required')
    binary = output / 'original_cursor'
    process = subprocess.run([rustc, '+1.95.0', '--edition=2021', '-O', str(source), '-o', str(binary)],
                             capture_output=True, text=True, timeout=60)
    (output / 'rust-build.stdout').write_text(process.stdout)
    (output / 'rust-build.stderr').write_text(process.stderr)
    require(process.returncode == 0, 'original Rust function build failed: ' + process.stderr)
    return binary, {'compiler': version, 'source': pin(rust), 'binary': pin(binary.read_bytes()),
                    'complete_original_inputs': {'jobs_inventory_cache.rs': pin(cache_raw),
                                                 'config.rs': pin(config_raw)},
                    'unchanged_function_bodies': [pin(value.encode()) for value in sections]}


def cases():
    result = []
    def add(name, limit=None, cursor=None):
        result.append({'name': name, 'limit': limit, 'cursor': cursor})
    # Exhaust the actual typed u16 limit domain with the real no-cursor path.
    add('default-no-cursor')
    for limit in range(65536):
        add('u16-limit-' + str(limit), limit)
    token = '0123456789abcdef' * 4
    for prefix in ('', 'capture-v1:'):
        for limit in (None, 0, 1, 127, 128, 129, 65535):
            for identity in ('a', 'a@b.C_9-z', '', 'a' * 128, 'a' * 129, '.', '..', '/', 'a:b', '用户', '\x00'):
                add('page-domain', limit, prefix + token + ':' + identity)
        for code in range(256):
            add('token-character', None, prefix + token[:31] + chr(code) + token[32:] + ':id')
            add('id-character', None, prefix + token + ':a' + chr(code) + 'z')
        for size in (0, 1, 63, 64, 65, 127, 128, 129, 180, 181, 182, 190, 191, 192, 255, 256, 257):
            add('token-extent', None, prefix + 'a' * size + ':id')
            add('id-extent', None, prefix + token + ':' + 'a' * size)
    for cursor in ('', ':', 'pending:', 'pending:x', 'capture-v1:', 'CAPTURE-v1:' + token + ':id',
                   'pending:' + token, token, token + ':a\n', ' pending:' + token + ':1',
                   'pending:' + token.upper() + ':0', 'capture-v1:capture-v1:' + token + ':id'):
        for limit in (None, 0, 129):
            add('error-precedence', limit, cursor)
    values = ['0', '1', '00', '0001', '18446744073709551615', '18446744073709551616',
              '-1', '-0', '+1', '+0', '1.0', '', ' 1', '1 ', '1:2', '∞', '９', '٠', '²', '9' * 184, '0' * 183,
              '0' * 182 + '1', '0' * 184, '0' * 163 + '18446744073709551615',
              '9' * 100 + 'x', '9' * 100 + '\x00']
    values += ['0' * size for size in range(185)] + ['9' * size for size in range(185)]
    for value in values:
        add('pending-step', None, 'pending:' + token + ':' + value)
    for code in range(256):
        add('pending-character', None, 'pending:' + token + ':1' + chr(code))
    return result


def frame(case):
    raw = case['cursor'].encode() if case['cursor'] is not None else b''
    return struct.pack('<6Q', REQUEST, int(case['limit'] is not None), case['limit'] or 0,
                       int(case['cursor'] is not None), len(raw), 0) + raw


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

    def call(self, raw, capacity=80):
        source = ctypes.create_string_buffer(b'\x73' * 16 + raw + b'\x74' * 16)
        output = ctypes.create_string_buffer(b'\x81' * 16 + b'\xa5' * capacity + b'\x82' * 16)
        work = ctypes.create_string_buffer(b'\x91' * 16 + b'\x92' * 16 + b'\x93' * 16)
        before_source, before_output, before_work = source.raw, output.raw, work.raw
        returned = self.entry(ctypes.addressof(source) + 16, len(raw),
                              ctypes.addressof(output) + 16, capacity, ctypes.addressof(work) + 16, 16)
        require(source.raw == before_source, 'native cursor changed its input or guards')
        require(work.raw == before_work, 'native cursor changed its workspace or guards')
        require(output.raw[:16] == before_output[:16] and output.raw[16 + capacity:] == before_output[16 + capacity:],
                'native cursor wrote beyond its result extent')
        require(returned <= 0xffffffff, 'native cursor returned an invalid ABI status')
        body = output.raw[16:16 + capacity]
        if returned != 80:
            require(output.raw == before_output, 'native preflight refusal modified output')
        elif capacity > 80:
            require(body[80:] == b'\xa5' * (capacity - 80), 'native cursor changed output tail')
        return returned, body


def decoded(raw, body):
    words = struct.unpack('<10Q', body[:80])
    require(words[0] == RESPONSE, 'native response magic differs')
    if words[1] == 1:
        require(words[2:8] == (0, 0, 0, 0, 0, 0) and words[9] in ERRORS,
                'native semantic error has invalid payload')
        return 'err\t' + ERRORS[words[9]]
    require(words[1] == 0 and words[9] == 0 and words[2] in (0, 1, 2, 3), 'native cursor tag differs')
    token = raw[words[3]:words[3] + words[4]].decode()
    after = raw[words[5]:words[5] + words[6]].decode()
    return '\t'.join(('ok', str(words[2]), token, after, str(words[7]), str(words[8])))


def run(args):
    driver_bytes = Path(__file__).read_bytes()
    helper_path = Path(__file__).with_name('custody.py')
    helper_bytes = helper_path.read_bytes()
    spec = importlib.util.spec_from_file_location('process_list_page_custody', helper_path)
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
    sys.path.insert(0, str(core))
    from tools.qualify_hia_selfhost import compile_stage
    image_path, compilation = compile_stage(out, 'cursor', compiler, source)
    image = image_path.read_bytes()
    binary, rust = reference(args.runtime_source.resolve(strict=True), out)
    selected = cases()
    data = b''.join(canonical(case) + b'\n' for case in selected)
    (out / 'cases.jsonl.gz').write_bytes(gzip.compress(data, mtime=0))
    input_text = ''.join(str(int(case['limit'] is not None)) + '\t' + str(case['limit'] or 0) + '\t'
                         + str(int(case['cursor'] is not None)) + '\t'
                         + (case['cursor'].encode().hex() if case['cursor'] is not None else '') + '\n'
                         for case in selected)
    process = subprocess.run([str(binary)], input=input_text, capture_output=True, text=True, timeout=60)
    (out / 'original-results.txt.gz').write_bytes(gzip.compress(process.stdout.encode(), mtime=0))
    (out / 'original.stderr').write_text(process.stderr)
    require(process.returncode == 0, 'original Rust function execution failed')
    originals = process.stdout.splitlines()
    require(len(originals) == len(selected), 'original parser omitted cases')
    native = Native(image)
    observed = []
    for index, (case, expected) in enumerate(zip(selected, originals, strict=True)):
        raw = frame(case)
        code, body = native.call(raw)
        require(code == 80, 'typed input refused at ABI: ' + str(index))
        actual = decoded(raw, body)
        observed.append({'index': index, 'code': code, 'result': body.hex(), 'display': actual})
        if actual != expected:
            (out / 'FIRST_FAILURE.json').write_bytes(canonical({'index': index, 'case': case, 'expected': expected, 'actual': actual}))
            raise ValueError('native/original cursor mismatch at ' + str(index))
    valid = frame({'limit': None, 'cursor': None})
    controls = []
    for size in range(80):
        code, body = native.call(valid, size)
        require(code == 0xfffffffe, 'output extent refused incorrectly')
        controls.append({'domain': 'output_extent', 'size': size, 'code': code})
    for size in range(48):
        code, body = native.call(valid[:size])
        require(code == 0xffffffff, 'short input refused incorrectly')
        controls.append({'domain': 'input_extent', 'size': size, 'code': code})
    for word, value in ((0, 0), (1, 2), (2, 65536), (3, 2), (4, 1), (5, 1), (4, (1 << 64) - 1)):
        raw = bytearray(valid)
        struct.pack_into('<Q', raw, word * 8, value)
        code, body = native.call(bytes(raw))
        require(code == 0xffffffff, 'malformed frame refused incorrectly')
        controls.append({'domain': 'header', 'word': word, 'value': value, 'code': code})
    code, body = native.call(valid, 128)
    require(code == 80, 'larger output extent changed semantics')
    (out / 'native-results.jsonl.gz').write_bytes(gzip.compress(b''.join(canonical(v) + b'\n' for v in observed), mtime=0))
    (out / 'abi-controls.json').write_bytes(canonical(controls))
    require(compiler.read_bytes() == compiler_bytes and args.source.read_bytes() == source,
            'source or compiler changed during qualification')
    source_custody = custody.finish()
    report = {'schema': 'hepta.runtime.process-list-page-cursor-qualification.v1', 'status': 'PASS',
              'runtime_original': PINNED_RUNTIME, 'hepta_source': PINNED_CORE, 'compiler': pin(compiler_bytes),
              'source': pin(source), 'image': pin(image), 'driver': pin(driver_bytes),
              'hepta_source_custody': source_custody,
              'native_compilation': compilation, 'rust_reference': rust,
              'semantic_cases': len(selected), 'all_u16_limits_exhausted': True,
              'abi_refusal_controls': len(controls), 'native_calls': len(selected) + len(controls) + 1,
              'all_original_results_compared': True, 'original_error_precedence_unchanged': True,
              'all_input_workspace_and_guards_unchanged': True, 'all_preflight_outputs_unchanged': True,
              'elapsed_seconds': time.monotonic() - started,
              'public_route_qualified': False, 'snapshot_lease_owner_replaced': False,
              'page_renderer_replaced': False, 'whole_runtime_replaced': False,
              'artifacts': {p.name: pin(p.read_bytes()) for p in sorted(out.iterdir()) if p.is_file()}}
    (out / 'REPORT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'semantic_cases', 'abi_refusal_controls', 'native_calls', 'elapsed_seconds')}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'runtime-source', 'compiler', 'source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
