#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute fresh request-query HIA components and the retained daemon protocol.

This development gate is deliberately separate from complete cold admission.
It exercises typed parameters, exact private packet bytes and the real retained
daemon's protocol functions. It does not establish a kernel lease, read a live
archive, admit a public route or replace the root request lifecycle.
"""
from __future__ import annotations

import argparse
import ast
import copy
import ctypes
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import types

HERE = 'authoring/public_request_audit_v1/'
COMPILER = '6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3'
PRIOR_COMPILER = 'cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03'
OBSERVER = '830b80e8b1acf852cb7cb103abe453cfdd800b34d6f992e5396769cb6c7f8e30'
LOADER = 'authoring/public_process_wait_v1/diagnose_native.py'
LOADER_PIN = {'bytes': 28217, 'sha256': 'c9fdb41614b566f3b99fd832da61ec28c9e87fdb5673223ee9921a7fed14b56f'}
SESSION = 'authoring/public_hia_service_upstream/examples/hia_bootstrap/mcp_request_audit_session.hepta'
PROBE = '''def advance(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(s)>4608 or length(o)<40 or length(w)<270000:
        return 4294967295
    fill_range(w,0,1024,0)
    fill_range(w,16384,4096,0)
    fill_range(w,262144,4608,0)
    put(w,264,42)
    put(w,328,101)
    put(w,256,102)
    put(w,320,14)
    put(w,16384,7310575256332300335)
    put(w,16392,111550525633327)
    put(w,360,length(s))
    copy_range(w,s,262144,0,length(s))
    accepted=protocol(w)
    put(o,0,choose(accepted,1,0))
    put(o,8,get(w,312))
    put(o,16,get(w,288))
    put(o,24,get(w,296))
    put(o,32,get(w,304))
    return 40
'''


def need(value, reason):
    if not value:
        raise ValueError(reason)


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


def word(raw, at):
    return struct.unpack_from('<Q', raw, at)[0]


def changed(raw, at, value):
    return raw[:at] + words(value) + raw[at + 8:]


def module(path, raw):
    value = types.ModuleType('request_query_' + path.stem)
    value.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), value.__dict__)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'compiler', 'compiler-source-report', 'observer', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
         'isolated Python -I -B without optimization required')
    for name in ('runtime', 'hepta', 'compiler', 'compiler_source_report', 'observer'):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    args.output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic_ns()
    captured = {}

    def read(path):
        path = Path(path).absolute()
        need(path.resolve(strict=True) == path and path.is_file() and path.stat().st_nlink == 1,
             'canonical single-link source required')
        raw = path.read_bytes()
        need(path not in captured or captured[path] == raw, 'source changed during diagnostic')
        captured[path] = raw
        return raw

    def git(*command):
        return subprocess.check_output(['git', '-C', str(args.hepta), *command], timeout=20)

    read(Path(__file__))
    need(git('rev-parse', 'HEAD').decode().strip() == 'fc5e8e05c3b3d7f3d54cd5540014a4fd7d276562'
         and git('rev-parse', 'HEAD^{tree}').decode().strip() == '6ab49ee3de69690d7a2dd6e0827c2858e005cfb0'
         and git('status', '--porcelain', '--untracked-files=no') == b'', 'fixed invocation tree differs')
    compiler, observer = read(args.compiler), read(args.observer)
    need(pin(compiler) == {'bytes': 646696, 'sha256': COMPILER}
         and pin(observer)['sha256'] == OBSERVER, 'current development compiler or observer differs')
    provenance = json.loads(read(args.compiler_source_report))
    need(provenance['source_head'] == '8ed33852635c95d57d0f3460f93cf3d9f337c614'
         and provenance['source']['sha256'] == '0970f0d5fecf96f0e8fd206ff269202705760fcd8a484cde2776527b19435df2'
         and provenance['three_generations_byte_identical'] is True
         and provenance['whole_cold_qualified'] is False, 'actual current compiler provenance differs')
    need(pin(git('show', provenance['source_head'] + ':examples/hia_bootstrap/selfhost.hepta'))
         == provenance['source'], 'actual published compiler source differs')
    need([row['label'] for row in provenance['generations']] == ['B1', 'B2', 'B3'],
         'all actual generations required')
    for row in provenance['generations']:
        receipt = row['receipt']
        need(read(receipt['produced_image']) == compiler and receipt['status'] == 'returned'
             and receipt['abi_status'] == 0 and receipt['source_unchanged'] is True
             and receipt['forbidden_compiler_modules_loaded'] == []
             and receipt['input_sha256'] == provenance['source']['sha256']
             and receipt['produced_sha256'] == COMPILER
             and receipt['limits']['output_capacity'] == receipt['limits']['workspace_bytes'] == 1 << 20,
             'original generation guard differs')
    path = args.runtime / (HERE + 'author.py')
    author = module(path, read(path))
    outputs = author.derive(args.runtime, args.hepta)
    for name, raw in outputs.items():
        need(read(args.runtime / HERE / 'generated' / name) == raw, 'complete source author replay differs')
    original_loader = read(args.runtime / LOADER)
    need(pin(original_loader) == LOADER_PIN, 'complete original diagnostic loader differs')
    old = ("COMPILER_SHA = '" + PRIOR_COMPILER + "'").encode()
    new = ("COMPILER_SHA = '" + COMPILER + "'").encode()
    need(original_loader.count(old) == 1, 'one explicit current compiler selection required')
    derived = original_loader.replace(old, new, 1)
    guards = lambda raw: [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(raw))
                          if isinstance(node, (ast.Assert, ast.Raise))]
    need(derived.replace(new, old, 1) == original_loader and guards(derived) == guards(original_loader),
         'complete original loader inverse or guards differ')
    loader_path = args.output / 'current_development_loader.py'
    loader_path.write_bytes(derived)
    loader = module(loader_path, read(loader_path))
    (args.output / 'LOADER_DERIVATION.json').write_bytes(encoded({
        'original': LOADER_PIN, 'current': pin(derived), 'sole_change': [old.decode(), new.decode()],
        'whole_original_source_inverse_exact': True, 'all_original_guards_retained': True,
        'production_loader_modified': False, 'native_qualification_transferred': False}))

    # The entire original author and all its helpers reproduce the whole
    # checked-in session module before the private entry is introduced.
    upstream = args.runtime / 'authoring/public_hia_service_upstream'
    replay_code = '''import ast,hashlib,json,sys
sys.path.insert(0,sys.argv[1])
from tools.generate_hia_mcp_request_audit_session import source
from tools.generate_hia_mcp_service import document
from hepta.hia_agent_assembly import render_assembly
pseudo=source(); raw=render_assembly(document(pseudo,'mcp_request_audit_session')).encode()
print(json.dumps({'source':{'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()},'aliases':{n.name:'f'+str(i) for i,n in enumerate(ast.parse(pseudo).body)}}))
'''
    process = subprocess.run([sys.executable, '-I', '-B', '-c', replay_code, str(upstream)],
                             capture_output=True, timeout=45)
    (args.output / 'original-session-replay.stdout').write_bytes(process.stdout)
    (args.output / 'original-session-replay.stderr').write_bytes(process.stderr)
    need(process.returncode == 0, 'complete original session source replay failed')
    replay = json.loads(process.stdout)
    session = read(args.runtime / SESSION)
    need(replay['source'] == pin(session), 'entire retained daemon session source differs')
    support_path = args.runtime / author.SUPPORT
    support = module(support_path, read(support_path))
    api = support.tools(args.hepta)
    names = replay['aliases']
    need(names['advance'] == 'f0' and names['protocol'] == 'f3', 'original protocol mapping differs')
    probe, aliases, relation = support.compile_delta(api, session, names, PROBE, {},
                                                    'request_query_private_original_protocol')
    before, after = api[3](session).as_dict(), api[3](probe).as_dict()
    need(relation['generated_functions'] == ['f0'] and after['functions'][1:] == before['functions'][1:],
         'original protocol or helper body changed')
    inverse = copy.deepcopy(after)
    inverse['module'], inverse['functions'][0] = before['module'], before['functions'][0]
    need(api[4](inverse).encode() == session, 'complete original daemon inverse differs')
    probe_path = args.output / 'original-protocol-observation.hepta'
    probe_path.write_bytes(probe)
    relation.update(private_entry_only=True, all_original_protocol_functions_unchanged=True,
                    whole_original_source_inverse_exact=True, whole_original_source_reproduced=True,
                    kernel_lease_checked=False, original=pin(session))
    (args.output / 'ORIGINAL_PROTOCOL_RELATION.json').write_bytes(encoded(relation))
    sys.path.insert(0, str(args.hepta))
    from tools.qualify_hia_selfhost import compile_stage
    rows = {}
    for role, path in [('params', args.runtime / HERE / 'generated/public_request_audit_params_v1.hepta'),
                       ('packet', args.runtime / HERE / 'generated/public_request_audit_query_packet_v1.hepta'),
                       ('complete-original-session', args.runtime / SESSION), ('protocol', probe_path)]:
        folder = args.output / role
        folder.mkdir()
        raw = read(path)
        image, receipt = compile_stage(folder, 'native', args.compiler, raw, flat_observer=observer)
        rows[role] = {'source': str(path), 'source_sha256': pin(raw)['sha256'], 'image': str(image),
                      'image_sha256': receipt['produced_sha256'],
                      'compile_receipt': str(folder / 'native.receipt.json')}
    (args.output / 'IMAGES.json').write_bytes(encoded(rows))
    inputs = loader.Inputs()
    images = {name: loader.Image(row, inputs) for name, row in rows.items()}
    calls, controls, cases = 0, [], []

    def call(role, raw, capacity=8192, workspace=1 << 20):
        nonlocal calls
        out, work = loader.Buffer(capacity), loader.Buffer(workspace)
        try:
            ctypes.memset(out.address, 0x5a, capacity)
            ctypes.memset(work.address, 0, workspace)
            code = images[role].call(raw, out, work)
            calls += 1
            return code, out.read()
        finally:
            out.close()
            work.close()

    def params(kind, value, raw=None):
        payload = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode() if raw is None else raw
        request = b'RQAPQ001' + words(len(payload), kind) + payload
        code, output = call('params', request)
        if code != 256:
            return code, output, request
        size = word(output, 72) if word(output, 8) == 1 else word(output, 32)
        return code, output[:256 + size], request

    root = b'/private/state'
    owner = b'HROWR001' + words(0) + b'a' * 64

    def packet_input(kind, typed, context=None, authority=owner):
        if context is None:
            context = b'PRACTX01' + words(1, 101, 102, 31, 123, 7, 42, len(root),
                0 if kind == 3 else 100, 0 if kind == 3 else 500,
                0 if kind == 3 else 103, 0 if kind == 3 else 500, 1, 0, 0) + root
        return b'PRAQRY01' + words(kind, len(typed), len(context), len(authority), 0, 0, 0) + typed + context + authority

    def expected_packet(kind, cursor=b'', limit=32):
        output = bytearray(512 + len(root))
        output[:8] = {3: b'HIAAHQ01', 4: b'HIARQY02', 5: b'HIAUSQ02'}[kind]
        output[8:104] = words(1 if kind == 3 else 2, kind, len(output), 101, 102, 31, 123, 7, 42,
                              len(root), 0 if kind == 5 else limit, len(cursor))
        output[128:192] = b'a' * 64
        output[192:192 + len(cursor)] = cursor
        if kind != 3:
            output[256:288] = words(103, 500, 100, 500)
        output[512:] = root
        return bytes(output)

    try:
        valid = [(3, {}), (4, {}), (5, {}), (3, {'after_id': None, 'limit': None}),
                 (4, {'after_id': None}), (3, {'after_id': '0' * 64}),
                 (4, {'after_id': 'abcdef0123456789' * 4, 'limit': 1})]
        valid += [(kind, {'limit': number}) for kind in (3, 4) for number in range(1, 33)]
        for kind, value in valid:
            code, typed, _ = params(kind, value)
            need(code == 256 and word(typed, 8) == 0 and word(typed, 16) == kind, 'valid typed map refused')
            raw = packet_input(kind, typed)
            code, output = call('packet', raw)
            expected = expected_packet(kind, (value.get('after_id') or '').encode(), value.get('limit') or 32)
            need(code == len(expected) and output[:code] == expected, 'actual native query packet differs')
            result, observation = call('protocol', output[:code], 40, 270000)
            need(result == 40 and observation == words(1, kind, 31, 7, 123),
                 'actual original daemon protocol refused the packet')
            cases.append({'kind': kind, 'arguments': value, 'packet': pin(output[:code]),
                          'original_protocol': list(struct.unpack('<5Q', observation))})

        # Complete original Audit fixture permits its controller process to
        # hold a real slot lock. The packet owner must preserve that contract;
        # only the actual daemon can authenticate F_GETLK ownership.
        for kind in (3, 4, 5):
            code, typed, _ = params(kind, {})
            need(code == 256 and word(typed, 8) == 0, 'controller-owner typed map refused')
            raw = packet_input(kind, typed)
            raw = changed(raw, 64 + len(typed) + 40, 42)
            code, output = call('packet', raw)
            expected = changed(expected_packet(kind), 56, 42)
            need(code == len(expected) and output[:code] == expected,
                 'original controller-owned lease packet refused or changed')
            result, observation = call('protocol', output[:code], 40, 270000)
            need(result == 40 and observation == words(1, kind, 31, 7, 42),
                 'complete original protocol differs for controller-owned lease')
            cases.append({'kind': kind, 'arguments': {}, 'controller_owns_worker_lease': True,
                          'packet': pin(output[:code]),
                          'original_protocol': list(struct.unpack('<5Q', observation))})

        for kind in (3, 4):
            for value in (0, 33, 255, 256, 65535):
                code, typed, _ = params(kind, {'limit': value})
                need(code == 256 and word(typed, 8) == 0, 'u16 typed range changed')
                code, _ = call('packet', packet_input(kind, typed))
                need(code == 0xffffffff, 'semantic page limit was not refused')
                controls.append(['page-limit', kind, value])
            for value in ('', 'a' * 63, 'a' * 65, 'A' * 64, 'g' * 64, 'é' * 32, '\x00' * 64):
                code, typed, _ = params(kind, {'after_id': value})
                need(code == 256 and word(typed, 8) == 0 and typed[256:] == value.encode(),
                     'optional UTF-8 string decoding differs')
                code, _ = call('packet', packet_input(kind, typed))
                need(code == 0xffffffff, 'cursor format was not refused')
                controls.append(['cursor-format', kind, value])
            for key, value in [('limit', 65536), ('limit', -1), ('limit', 1.25), ('limit', True),
                               ('limit', '1'), ('limit', []), ('limit', {}), ('after_id', 1),
                               ('after_id', False), ('after_id', []), ('after_id', {})]:
                code, typed, _ = params(kind, {key: value})
                need(code == 256 and word(typed, 8) == 1 and word(typed, 72) > 0,
                     'wrong optional field type was not refused')
                error = typed[256:].decode()
                need(error.endswith('expected ' + ('u16' if key == 'limit' else 'a string')),
                     'original typed expectation text differs')
                controls.append(['typed-refusal', kind, key, value, error])
        for kind in (3, 4, 5):
            for key in ('owner', 'state_dir', 'request_id', 'audit_fd', 'limit' if kind == 5 else 'limits', 'é'):
                code, typed, _ = params(kind, {key: None})
                need(code == 256 and word(typed, 8) == 1, 'unknown public capability field accepted')
                suffix = '`, there are no fields' if kind == 5 else '`, expected one of `after_id`, `limit`'
                need(typed[256:].decode() == 'unknown field `' + key + suffix,
                     'complete unknown-field diagnostic differs')
                controls.append(['unknown-field', kind, key])
        for raw in (b'{"limit":1,"limit":2}', b'{"after_id":null,}', b'{"limit":}', b'{}x', b'[]'):
            code, _, _ = params(3, None, raw)
            need(code == 0xffffffff, 'malformed or duplicate canonical map accepted')
            controls.append(['invalid-canonical-map', raw.hex()])

        _, typed, request = params(4, {})
        valid_input = packet_input(4, typed)
        cp = 64 + len(typed)
        op = cp + 128 + len(root)
        mutations = {0: 0, 8: 6, 16: 255, 24: 128, 32: 79, 40: 1,
                     64: 0, 72: 1, 80: 3, 88: 33, 104: 2, 112: 1, 120: 1, 128: 1,
                     cp: 0, cp + 8: 2, cp + 16: 2, cp + 24: 101, cp + 32: 32,
                     cp + 40: 1, cp + 48: 0, cp + 56: 1, cp + 64: 0,
                     cp + 72: 104, cp + 80: 1000000000, cp + 88: 104,
                     cp + 96: 1000000000, cp + 104: 2, cp + 112: 1, op: 0, op + 8: 1}
        for at, value in mutations.items():
            code, _ = call('packet', changed(valid_input, at, value))
            need(code == 0xffffffff, 'private context or parameter mutation accepted: ' + str(at))
            controls.append(['private-field-refusal', at, value])
        for size in (0, 7, 8, 23, 63, 64, len(valid_input) - 1):
            code, _ = call('packet', valid_input[:size])
            need(code == 0xffffffff, 'truncated private frame accepted')
            controls.append(['truncated-private-frame', size])
        for size in (0, 31, 511, 512 + len(root) - 1):
            code, _ = call('packet', valid_input, size, 0)
            need(code == 0xfffffffe, 'short query output not refused')
            controls.append(['short-private-output', size])
        for capacity, workspace, expected in [(255, 1 << 20, 0xfffffffe), (8192, 0, 256),
                                               (8192, 66047, 256)]:
            code, output = call('params', request, capacity, workspace)
            need(code == expected and (workspace >= 66048 or word(output, 8) == 2),
                 'parameter buffer refusal differs')
            controls.append(['parameter-bounds', capacity, workspace])
        for packet_kind in (3, 4, 5):
            original = expected_packet(packet_kind)
            for at, value in ((8, 9), (16, 8), (24, len(original) - 1), (32, 103),
                              (40, 103), (48, 32), (56, 1), (64, 0), (72, 43),
                              (80, 13), (104, 1)):
                code, observation = call('protocol', changed(original, at, value), 40, 270000)
                need(code == 40 and word(observation, 0) == 0, 'original daemon refusal changed')
                controls.append(['original-daemon-protocol-refusal', packet_kind, at, value])
        inputs.recheck()
        for path, raw in captured.items():
            need(read(path) == raw, 'diagnostic source changed at terminal readback')
        report = {'schema': 'hepta.runtime.public-request-audit-development-native.v1', 'status': 'PASS',
            'native_calls': calls, 'fresh_images': len(images), 'valid_query_cases': len(cases),
            'boundary_controls': len(controls), 'cases': cases, 'controls': controls,
            'compiler': pin(compiler), 'compiler_provenance': provenance['source_head'],
            'all_original_loader_guards_retained': True, 'whole_original_daemon_inverse_exact': True,
            'complete_original_daemon_compiled': True, 'original_daemon_protocol_executed': True,
            'original_rust_differential_executed': False, 'kernel_lease_established': False,
            'live_archive_query_executed': False, 'root_audit_lifecycle_integrated': False,
            'public_route_registered': False, 'public_route_qualified': False,
            'complete_cold_qualified': False, 'installed_qualified': False,
            'source_inputs': {str(path): pin(raw) for path, raw in captured.items()},
            'elapsed_ns': time.monotonic_ns() - started}
        (args.output / 'REPORT.json').write_bytes(encoded(report))
        print(json.dumps({key: report[key] for key in ('status', 'native_calls', 'fresh_images',
              'valid_query_cases', 'boundary_controls', 'public_route_qualified')}), flush=True)
    finally:
        for image in images.values():
            image.close()


if __name__ == '__main__':
    main()
