#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive native HIA public Worker framing, reply admission and config digest.

Only authoring runs here. The emitted HIA owns the request and result policy;
neither a selector nor source generation is a public execution qualification.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import sys
import types

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
RUNTIME_INPUTS = {
    'native/extract_gateway.hepta': (147439, '0ef9fb3fb78e03f695ddad302adff0cdcf24d2cef3c2ad3df3a5ae294265eb49'),
    'native/extract_gateway_composition.json': (7541, '43f1017cb838a02b94ea1814de0208e336e468d40e71ed2375d292c0b3c3af0d'),
    'native/binary_codec.hepta': (61996, 'f58ab824ecb47545f19cd1d0daded9e41fca5457110693677d84e393e3098f23'),
    'authoring/public_publication_v1/source_support.py': (10613, '2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'),
}
HEPTA_INPUTS = {
    'tools/generate_hia_json_decode.py': (10900, 'f5cd30229bc0cf205f62ed1fd3439b8263ed14817cdc120a365ccbdc48380313'),
    'tools/generate_hia_json_preflight.py': (13717, 'ab47a55d755005f78277fc981062ff3512845a40a83fb5f5f52e8e5c602f20bc'),
    'tools/generate_hia_mcp_request.py': (8590, 'addd7de5d829329222777e5b860ff81996e04ab5be163d786e3d821625c71830'),
}
TOOLS = ('hia_describe', 'hia_artifact', 'hia_read', 'hia_context', 'hia_inspect',
         'hia_candidate', 'hia_verify', 'hia_emit', 'hia_evaluate', 'hia_adopt', 'hia_rollback')
INITIALIZE = (b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":'
              b'{"protocolVersion":"2025-11-25","capabilities":{},'
              b'"clientInfo":{"name":"hepta-runtime-hia-native","version":"1"}}}\n'
              b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
              b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"')
LITERALS = {1: INITIALIZE, 2: b'","arguments":', 3: b',"_meta":',
            4: b',"error":{"code":-32603,"message":"Native HIA Worker service transport refused"}}',
            5: b',"error":{"code":-32800,"message":"Request cancelled"}}',
            6: (b'{"jsonrpc":"2.0","method":"notifications/cancelled",'
                b'"params":{"requestId":2,"reason":"Caller cancelled"}}\n'),
            **{index + 11: name.encode() for index, name in enumerate(TOOLS)}}
STUB = (b'hia-asm.v1 hepta.hia.program.v8 authoring_import_source\n'
        b'fn f0(v0:readbuf,v1:mutbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(b0)\n'
        b'block b0(v0:readbuf,v1:mutbuf,v2:mutbuf)\n'
        b'  v3:u32 = const() {"value":4294967295}\n  ret(v3)\nend\n')


def admit(root, pins):
    buffers = {}
    for name, (size, sha) in pins.items():
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError('authoring input is not an ordinary file: ' + name)
        raw = path.read_bytes()
        if len(raw) != size or hashlib.sha256(raw).hexdigest() != sha:
            raise ValueError('complete authoring input differs: ' + name)
        buffers[name] = raw
    return buffers


def constants_from(raw, wanted):
    found = {}
    for node in ast.parse(raw).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in wanted:
                    if target.id in found:
                        raise ValueError('duplicate authoring constant')
                    found[target.id] = ast.literal_eval(node.value)
    if set(found) != set(wanted):
        raise ValueError('complete authoring constant set differs')
    return found


def function_from(raw, name):
    found = [n for n in ast.parse(raw).body if isinstance(n, ast.FunctionDef) and n.name == name]
    if len(found) != 1:
        raise ValueError('complete authoring function differs: ' + name)
    return ast.get_source_segment(raw.decode(), found[0]) + '\n'


def decoder_source(buffers):
    raw = buffers['tools/generate_hia_json_decode.py']
    scope = constants_from(raw, ('DECODER_SOURCE', '_WIRE_SPAN_EDITS', '_WIRE_NUMBER_SOURCE'))
    scope['PREFLIGHT_SOURCE'] = constants_from(buffers['tools/generate_hia_json_preflight.py'], ('SOURCE',))['SOURCE']
    author = function_from(raw, 'source_program')
    exec(compile(author, '<admitted-json-decoder-author>', 'exec', dont_inherit=True), scope)
    source = scope['source_program'](wire_spans=True)
    request = buffers['tools/generate_hia_mcp_request.py']
    helper = constants_from(request, ('WIRE_HELPERS',))['WIRE_HELPERS']
    table_scope = {}
    exec(compile(function_from(request, 'comparison_table'), '<admitted-wire-key-author>',
                 'exec', dont_inherit=True), table_scope)
    table = table_scope['comparison_table']('key_id', ('jsonrpc', 'id', 'result', 'error', 'code', 'message'))
    return source + '\n' + helper + '\n' + table + '\n'


def literal_functions():
    sizes = ['def literal_size(ident:u64) -> u64:']
    emit = ['def literal(w:mutbuf,at:u64,ident:u64) -> u64:']
    for ident, raw in sorted(LITERALS.items()):
        sizes += [f'    if ident=={ident}:', f'        return {len(raw)}']
        emit += [f'    if ident=={ident}:']
        full = len(raw) // 8 * 8
        emit += [f'        put(w,at+{offset},{int.from_bytes(raw[offset:offset+8], "little")})'
                 for offset in range(0, full, 8)]
        emit += [f'        store(w,at+{offset},{raw[offset]})' for offset in range(full, len(raw))]
        emit += [f'        return at+{len(raw)}']
    sizes += ['    return 0']
    emit += ['    return at']
    classify = ['def request_kind(magic:u64) -> u64:']
    for index in range(1, 12):
        magic = int.from_bytes(('HHIQ' + str(index).zfill(4)).encode(), 'little')
        classify += [f'    if magic=={magic}:', f'        return {index}']
    classify += ['    return 0']
    return '\n'.join(sizes + [''] + emit + [''] + classify) + '\n'


def extend_entry(api, raw):
    before = api[3](raw).as_dict()
    current = copy.deepcopy(before)
    entry = current['functions'][0]
    block = next(b for b in entry['blocks'] if b['id'] == 'b7')
    expected = block['ops'][-1]
    if expected != {'op': 'compare.ne', 'args': ['v55', 'v56'], 'attrs': {},
                    'out': [{'name': 'v57', 'type': 'bool'}]}:
        raise ValueError('complete request magic branch differs')
    if block['term'] != {'op': 'jump', 'target': 'b6', 'args': ['v44', 'v45', 'v46', 'v57']}:
        raise ValueError('complete request magic continuation differs')
    names = [int(value['name'][1:]) for b in entry['blocks'] for op in b['ops'] for value in op.get('out', [])]
    cursor = max(names) + 1
    previous = 'v57'
    for index in range(3, 12):
        const, reject, both = ('v' + str(cursor + n) for n in range(3))
        cursor += 3
        block['ops'] += [
            {'op': 'const', 'args': [], 'out': [{'name': const, 'type': 'u64'}],
             'attrs': {'value': int.from_bytes(('HHIQ' + str(index).zfill(4)).encode(), 'little')}},
            {'op': 'compare.ne', 'args': ['v55', const], 'attrs': {}, 'out': [{'name': reject, 'type': 'bool'}]},
            {'op': 'bool.and', 'args': [previous, reject], 'attrs': {}, 'out': [{'name': both, 'type': 'bool'}]},
        ]
        previous = both
    block['term']['args'][-1] = previous
    inverse = copy.deepcopy(current)
    inverse['functions'][0] = copy.deepcopy(before['functions'][0])
    if inverse != before:
        raise ValueError('magic extension changed another function')
    return api[4](current).encode(), {'function': 'f0', 'block': 'b7', 'additional_magics': list(range(3, 12)),
                                    'original_all_other_blocks_exact': True}


def derive(runtime, hepta):
    rb = admit(runtime, RUNTIME_INPUTS)
    hb = admit(hepta, HEPTA_INPUTS)
    support = types.ModuleType('hia_public_worker_component_support')
    support.__file__ = str(runtime / 'authoring/public_publication_v1/source_support.py')
    exec(compile(rb['authoring/public_publication_v1/source_support.py'], support.__file__,
                 'exec', dont_inherit=True), support.__dict__)
    api = support.tools(hepta)
    original = rb['native/extract_gateway.hepta']
    composition = json.loads(rb['native/extract_gateway_composition.json'])
    support.require(support.identity(original) == composition['source'], 'whole continuation binding differs')
    renamed, changes = support.renamed(api, original,
        {'HEXWGQ02': 'HHIQ0001', 'HEXWGQ03': 'HHIQ0002', 'HEXWGS01': 'HHIWS001', 'HEXWGA01': 'HHIWA001'},
        'runtime_public_hia_worker_gateway_v1')
    extended, entry_proof = extend_entry(api, renamed)
    constants = {'INVALID': 0xffffffff, 'MAXIMUM': (1 << 64) - 1, 'NONE': (1 << 64) - 1,
                 'INITIALIZATION_BYTES': INITIALIZE.index(b'{"jsonrpc":"2.0","id":2'),
                 **{key: support.WORD(value) for key, value in {
                    'PROCESS_REQUEST': 'HHIPQ002', 'CAPTURE_RESULT': 'HHICP001',
                    'RESPONSE': 'HHIRR001', 'CATALOG_RESULT': 'HRCATR02', 'GROW': 'HGRWS002'}.items()}}
    pseudo = (HERE / 'gateway.pseudo').read_text() + '\n' + literal_functions()
    gateway, aliases, proof = support.compile_delta(api, extended, composition['aliases'], pseudo, constants,
                                                   'runtime_public_hia_worker_gateway_v1')
    proof.update(aliases=aliases, baseline=support.identity(original),
                 private_magic_changes=changes, entry_extension=entry_proof,
                 child_slots=[99, 100], phases=['owned-native-service', 'initialize-response', 'tool-response'],
                 original_delivery_footer_and_growth=True, response_bytes_copied_without_json_reencoding=True,
                 cancellation_wire_authored_in_hia=True, queued_cancellation_starts_no_worker=True,
                 public_route_qualified=False, worker_executed=False)
    result_pseudo = (HERE / 'result.pseudo').read_text() + '\n' + decoder_source(hb)
    result, ra, rp = support.compile_new(api, STUB, {}, result_pseudo, constants,
                                       'runtime_public_hia_worker_result_v1')
    rp.update(aliases=ra, parser='complete pinned HIA duplicate-rejecting lossless wire decoder',
              maximum_depth=128, maximum_nodes=262144, maximum_input=8388608,
              response_id_domain=[1, 2], response_wire_copy_exact=True, public_route_qualified=False)
    digest_pseudo = (HERE / 'raw_config_digest.pseudo').read_text()
    digest, da, dp = support.compile_new(api, rb['native/binary_codec.hepta'],
        {'sha_init': 'f17', 'sha_feed': 'f9', 'sha_final': 'f10', 'sha_render': 'f11'},
        digest_pseudo, {}, 'runtime_public_hia_raw_config_digest_v1')
    dp.update(aliases=da, original_codec_entry_unchanged=True, input_bytes=[1, 8388608],
              complete_imported_sha_function_inverse=True, public_route_qualified=False)
    files = {}
    inputs = {name: support.identity(raw) for name, raw in rb.items()}
    hepta_inputs = {name: support.identity(raw) for name, raw in hb.items()}
    for name, raw, pseudo, record in (
        ('public_hia_worker_gateway_v1', gateway, pseudo, proof),
        ('public_hia_worker_result_v1', result, result_pseudo, rp),
        ('public_hia_raw_config_digest_v1', digest, digest_pseudo, dp)):
        record.update(schema='hepta.runtime.public-hia-worker.component-author.v1',
                      inputs=inputs, hepta_authoring_inputs=hepta_inputs,
                      author=support.identity(Path(__file__).read_bytes()),
                      pseudo=support.identity(pseudo.encode()), old_stack_removed=False)
        files[name + '.hepta'] = raw
        files[name + '_composition.json'] = support.ENCODE(record)
        files[name + '.pseudo'] = pseudo.encode()
    support.require(admit(runtime, RUNTIME_INPUTS) == rb and admit(hepta, HEPTA_INPUTS) == hb,
                    'authoring inputs changed during derivation')
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    files = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in files.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({name: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
                      for name, raw in files.items()}, sort_keys=True))


if __name__ == '__main__':
    main()
