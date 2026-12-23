#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute native page rendering against the unchanged Rust renderer and SDK."""
from __future__ import annotations
import argparse
import copy
import ctypes
import gzip
import hashlib
import importlib.util
import json
import mmap
from pathlib import Path
import struct
import sys
import time

HERE = Path(__file__).resolve().parent
CORE = 'e44c2b640af1dd02b7b45462ace6a0e8f85b9551'
RUNTIME = '2a105572947b31bf86f1d6d6adeaf6fcbadd4b25'
COMPILER = 'b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96'
CURSOR = 'a61c991d171c0b37ac4f1b1a0f9bb48dc625111f89a073fa6edbe96bfd1ba452'
WIRE = '0aaa8c4d048dc2ee527ea890dda68f17e1f04a22bc306d042efbe6d3e9aa9b3a'
RESPONSE = int.from_bytes(b'PJPRR001', 'little')
CURSOR_REQUEST = int.from_bytes(b'PJPCQ001', 'little')
CURSOR_RESPONSE = int.from_bytes(b'PJPCR001', 'little')
SMALL, INVALID, WORK_SMALL = 0xfffffffe, 0xffffffff, 0xfffffffc
WORK_SIZE = 65608
ERRORS = {1: 'inventory cursor unavailable',
          2: 'one durable job identity exceeds the inventory page budget'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def load_module(name, path, raw):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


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
        self.calls = 0

    def call(self, raw, capacity, work_size=16, preserve_work=True):
        source = ctypes.create_string_buffer(b'\x73' * 16 + raw + b'\x74' * 16)
        output = ctypes.create_string_buffer(b'\x81' * 16 + b'\xa5' * capacity + b'\x82' * 16)
        work = ctypes.create_string_buffer(b'\x91' * 16 + b'\x92' * work_size + b'\x93' * 16)
        before_source, before_output, before_work = source.raw, output.raw, work.raw
        returned = self.entry(ctypes.addressof(source) + 16, len(raw),
                              ctypes.addressof(output) + 16, capacity, ctypes.addressof(work) + 16, work_size)
        self.calls += 1
        require(source.raw == before_source, 'native changed its source or guards')
        require(output.raw[:16] == before_output[:16] and output.raw[16 + capacity:] == before_output[16 + capacity:],
                'native changed an output guard')
        require(work.raw[:16] == before_work[:16] and work.raw[16 + work_size:] == before_work[16 + work_size:],
                'native changed a workspace guard')
        if preserve_work:
            require(work.raw == before_work, 'native changed preserved workspace')
        elif work_size >= WORK_SIZE:
            require(work.raw[32:80] == before_work[32:80], 'native changed reserved workspace header')
            require(work.raw[16 + WORK_SIZE:] == before_work[16 + WORK_SIZE:], 'native changed unused workspace tail')
        require(returned <= 0xffffffff, 'native returned a nonzero ABI status')
        if returned >= WORK_SMALL:
            require(output.raw == before_output, 'native preflight refusal modified output')
            return returned, b''
        require(returned <= capacity, 'native returned an invalid result extent')
        body = output.raw[16:16 + capacity]
        require(body[returned:] == b'\xa5' * (capacity - returned), 'native changed unused output tail')
        return returned, body[:returned]


def compare_render(native, wire, case, expected, frame, capacity=65617, work_size=WORK_SIZE + 13):
    prepared = case
    if case['lease_projected']:
        prepared = {**case, 'lease_projection': bytes.fromhex(expected['lease_projection'])}
    code, body = native.call(frame(prepared), capacity, work_size, False)
    require(code >= 64 and code < WORK_SMALL, 'typed input was refused by the page ABI')
    words = struct.unpack('<8Q', body[:64])
    require(words[0] == RESPONSE, 'page response magic differs')
    if expected['status'] == 'error':
        require(code == 64 and words[1] in ERRORS and ERRORS[words[1]] == expected['error']
                and words[2:] == (0, 0, 0, 0, 0, 0), 'original page error differs')
        return {'code': code, 'header': list(words), 'text': '', 'wire': ''}
    text = expected['text'].encode()
    require(words[1] == 0 and body[64:] == text and code == len(text) + 64,
            'native page payload bytes differ from the unchanged original renderer')
    require(words[3] == expected['count'] and words[4] == int(expected['more'])
            and words[5] == len(text) and words[6] == expected['wire_bytes'],
            'native page result fields differ from the original renderer')
    start = 0 if case['after'] is None else next(index + 1 for index, row in enumerate(case['rows']) if row['id'] == case['after'])
    require(words[2] == start, 'native selected start differs')
    initial_count = min(128 if case['limit'] is None else case['limit'], len(case['rows']) - start)
    require(words[7] == initial_count - expected['count'] + 1, 'native candidate shrink count differs')
    if 'desired_wire_bytes' in case:
        require(words[6] == case['desired_wire_bytes'], 'originally calibrated exact wire boundary differs')
    wire_code, wire_body = wire.call(body[64:], 65536 + 13)
    require(wire_code == expected['wire_bytes'] and wire_body.hex() == expected['wire'],
            'native renderer-to-native-wire composition differs from the original SDK')
    return {'code': code, 'header': list(words), 'text': body[64:].hex(), 'wire': wire_body.hex()}


def controls(native, cases, selected, expected):
    result = []
    empty = cases.frame(cases.base())
    for size in range(64):
        code, _ = native.call(empty, size, WORK_SIZE, True)
        require(code == SMALL, 'short output header differs')
        result.append({'kind': 'output_header', 'size': size, 'code': code})
    for size in range(280):
        code, _ = native.call(empty[:size], 64, WORK_SIZE, True)
        require(code == INVALID, 'short request header differs')
        result.append({'kind': 'input_header', 'size': size, 'code': code})
    for size in (0, 1, 16, 64, 65536, WORK_SIZE - 1):
        code, _ = native.call(empty, 65617, size, True)
        require(code == WORK_SMALL, 'workspace refusal differs')
        result.append({'kind': 'workspace', 'size': size, 'code': code})
    for word, value in ((0, 0), (1, 0), (1, 129), (2, 2), (3, 2), (4, 2), (7, 1),
                        (7, (1 << 64) - 1), (5, (1 << 64) - 1), (9, (1 << 64) - 1),
                        (10, 0), (31, 2), (31, 1), (32, (1 << 64) - 1), (34, 1)):
        raw = bytearray(empty)
        struct.pack_into('<Q', raw, word * 8, value)
        code, _ = native.call(bytes(raw), 65617, WORK_SIZE, True)
        require(code == INVALID, 'malformed frame refused incorrectly')
        result.append({'kind': 'header_word', 'word': word, 'value': value, 'code': code})
    for kind in ('duplicate', 'unsorted', 'row_span', 'execution_mode'):
        case = cases.base(2)
        if kind == 'duplicate':
            case['rows'][1]['id'] = case['rows'][0]['id']
        if kind == 'unsorted':
            case['rows'].reverse()
        raw = bytearray(cases.frame(case))
        if kind == 'row_span':
            struct.pack_into('<Q', raw, 280 + 32, len(raw) + 1)
        if kind == 'execution_mode':
            struct.pack_into('<Q', raw, 280 + 8, 2)
        code, _ = native.call(bytes(raw), 65617, WORK_SIZE, True)
        require(code == INVALID, 'invalid typed row framing was accepted')
        result.append({'kind': kind, 'code': code})
    for index in (0, 100, 450):
        if expected[index]['status'] != 'ok':
            continue
        needed = len(expected[index]['text'].encode()) + 64
        for size in (64, needed - 1, needed, needed + 1):
            raw = cases.frame(selected[index])
            code, body = native.call(raw, size, WORK_SIZE, False)
            if size < needed:
                require(code == SMALL, 'short complete output capacity was accepted')
            else:
                require(code == needed and body[64:] == expected[index]['text'].encode(), 'exact output boundary differs')
            result.append({'kind': 'output_extent', 'case': index, 'size': size, 'code': code})
    return result


def composition(native, cases, reference, binary, output):
    flows = []
    for captured in (False, True):
        for limited in (3, 128):
            current = cases.base(17, captured)
            current.update(name='cursor-render-wire-composition', limit=limited)
            for row in current['rows']:
                row['launch_state'] = '\x00\"中' * 1300
            visited, pages = [], 0
            while True:
                label = 'flow-' + str(len(flows)) + '-' + str(pages)
                result = reference.invoke(binary, [current], output, label)[0]
                require(result['status'] == 'ok', 'original composed flow refused its bounded page')
                actual = compare_render(native['render'], native['wire'], current, result, cases.frame)
                page = json.loads(bytes.fromhex(actual['text']))
                visited += [row['id'] for row in page['jobs']]
                pages += 1
                if not page['has_more']:
                    break
                token = page['next_cursor'].encode()
                raw = struct.pack('<6Q', CURSOR_REQUEST, 1, limited, 1, len(token), 0) + token
                code, body = native['cursor'].call(raw, 80)
                words = struct.unpack('<10Q', body)
                require(code == 80 and words[0] == CURSOR_RESPONSE and words[1] == 0
                        and words[2] == (2 if captured else 1) and words[8] == limited,
                        'native page cursor was refused by the qualified cursor owner')
                require(raw[words[3]:words[3] + words[4]].decode() == current['token'], 'native page cursor token differs')
                current['after'] = raw[words[5]:words[5] + words[6]].decode()
                require(pages <= len(current['rows']) + 1, 'native cursor flow did not make progress')
            require(visited == [row['id'] for row in current['rows']], 'composed page traversal lost or repeated an identity')
            flows.append({'captured': captured, 'requested_limit': limited, 'pages': pages,
                          'identities': len(visited), 'all_original_payload_and_wire_bytes_compared': True})
    return flows


def run(args):
    started = time.monotonic()
    companion = HERE.parent / 'public_process_list_page_v1'
    paths = {'driver': Path(__file__), 'cases': HERE / 'cases.py',
             'reference': HERE / 'reference.py', 'template': HERE / 'reference.rs.in',
             'custody': companion / 'custody.py'}
    inputs = {name: path.read_bytes() for name, path in paths.items()}
    cases = load_module('page_render_cases', paths['cases'], inputs['cases'])
    reference = load_module('page_render_reference', paths['reference'], inputs['reference'])
    custody_module = load_module('page_render_custody', paths['custody'], inputs['custody'])
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    custody = custody_module.CoreCustody(args.hepta.resolve(strict=True), CORE, output,
                                        Path(__file__), inputs['driver'], inputs['custody'])
    compiler = args.compiler.resolve(strict=True)
    compiler_bytes = compiler.read_bytes()
    require(pin(compiler_bytes)['sha256'] == COMPILER, 'selected native compiler differs')
    hia = HERE.parent.parent
    source_paths = {'render': args.source.resolve(strict=True),
                    'cursor': hia / 'native/process_list_page_cursor_v1.hepta',
                    'wire': hia / 'native/process_list_page_wire_v1.hepta'}
    sources = {name: path.read_bytes() for name, path in source_paths.items()}
    require(pin(sources['cursor'])['sha256'] == CURSOR and pin(sources['wire'])['sha256'] == WIRE,
            'qualified cursor or wire HIA source differs')
    from tools.qualify_hia_selfhost import compile_stage
    native, compilation, images = {}, {}, {}
    for name, source in sources.items():
        image_path, receipt = compile_stage(output, name, compiler, source)
        images[name] = image_path.read_bytes()
        native[name] = Native(images[name])
        compilation[name] = receipt
    binary, rust, originals, package = reference.build(args.runtime_source.resolve(strict=True), companion, output, inputs['template'])
    calibration = cases.calibration_cases()
    calibration_result = reference.invoke(binary, calibration, output, 'calibration')
    selected = cases.semantic_cases() + cases.budget_cases(calibration, calibration_result)
    expected = reference.invoke(binary, selected, output, 'semantic')
    observed = []
    accepted = errors = 0
    for index, (case, result) in enumerate(zip(selected, expected, strict=True)):
        try:
            value = compare_render(native['render'], native['wire'], case, result, cases.frame)
        except Exception as error:
            prepared = case if not case['lease_projected'] else {**case, 'lease_projection': bytes.fromhex(result['lease_projection'])}
            debug_code, debug_body = native['render'].call(cases.frame(prepared), 65617, WORK_SIZE + 13, False)
            (output / 'FIRST_FAILURE.json').write_bytes(canonical({'index': index, 'case': case,
                'expected': result, 'error': str(error), 'native_code': debug_code, 'native_body': debug_body.hex()}))
            (output / 'FIRST_FAILURE_SUMMARY.json').write_bytes(canonical({'index': index, 'name': case['name'],
                'error': str(error), 'native_code': debug_code, 'native_prefix': debug_body[:1024].hex(),
                'expected_prefix': result.get('text', '')[:1024]}))
            raise
        observed.append({'index': index, **value,
                         'hosted_lease_projection': pin(bytes.fromhex(result['lease_projection'])) if case['lease_projected'] else None})
        accepted += result['status'] == 'ok'
        errors += result['status'] == 'error'
    (output / 'native-results.jsonl.gz').write_bytes(gzip.compress(b''.join(canonical(value) + b'\n' for value in observed), mtime=0))
    abi_controls = controls(native['render'], cases, selected, expected)
    (output / 'abi-controls.json').write_bytes(canonical(abi_controls))
    flows = composition(native, cases, reference, binary, output)
    (output / 'composition-flows.json').write_bytes(canonical(flows))
    require(compiler.read_bytes() == compiler_bytes, 'native compiler changed during qualification')
    require(all(path.read_bytes() == sources[name] for name, path in source_paths.items()), 'HIA source changed during qualification')
    require(all(path.read_bytes() == inputs[name] for name, path in paths.items()), 'qualification source changed during execution')
    require(all((args.runtime_source / name).read_bytes() == raw for name, raw in originals.items()), 'original source changed during qualification')
    require(all((companion / 'wire_reference' / name).read_bytes() == raw for name, raw in package.items()), 'reference dependency inputs changed')
    source_custody = custody.finish()
    report = {
        'schema': 'hepta.runtime.process-list-page-render-qualification.v1', 'status': 'PASS',
        'runtime_original': RUNTIME, 'hepta_source': CORE, 'compiler': pin(compiler_bytes),
        'sources': {name: pin(raw) for name, raw in sources.items()},
        'images': {name: pin(raw) for name, raw in images.items()},
        'qualification_inputs': {name: pin(raw) for name, raw in inputs.items()},
        'native_compilation': compilation, 'hepta_source_custody': source_custody, 'rust_reference': rust,
        'semantic_cases': len(selected), 'successful_page_cases': accepted, 'original_error_cases': errors,
        'original_budget_calibration_cases': len(calibration), 'abi_controls': len(abi_controls),
        'native_calls': {name: value.calls for name, value in native.items()}, 'composition_flows': flows,
        'all_original_payload_and_wire_bytes_compared': True, 'wire_limit': 65536,
        'normal_typed_lease_is_native': True, 'arbitrary_lease_value_projection_is_native': False,
        'arbitrary_lease_projection': 'exact original serde_json::to_vec(&lease) bytes retained per original observation',
        'arbitrary_lease_projection_cases': sum(case['lease_projected'] for case in selected),
        'all_input_and_guards_unchanged': True, 'all_preflight_outputs_unchanged': True,
        'public_route_qualified': False, 'snapshot_lease_owner_replaced': False,
        'filesystem_source_owner_replaced': False, 'whole_runtime_replaced': False,
        'elapsed_seconds': time.monotonic() - started,
        'artifacts': {path.name: pin(path.read_bytes()) for path in sorted(output.iterdir()) if path.is_file()},
    }
    (output / 'REPORT.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('status', 'semantic_cases', 'original_error_cases', 'abi_controls', 'native_calls', 'composition_flows', 'elapsed_seconds')}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'runtime-source', 'compiler', 'source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
