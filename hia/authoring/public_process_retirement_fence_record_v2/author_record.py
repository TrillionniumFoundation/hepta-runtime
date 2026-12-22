#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the current retirement-record predicates with retained v1/v2 tuples.

Filesystem identities are supplied data. The HIA component neither acquires a
lock nor reads, writes, reconciles or publishes a real launch fence.
"""
if not __debug__:
    raise SystemExit('optimized Python disables development checks; run without -O/-OO')
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
REFERENCE_BLOB = 'cac6226d7b883c1092eea5f595e304f5880d03a5'
QUERY_PSEUDO_SHA = '7cf413fd251e34b757c5ecd12d300c9d387b37fc48022931da52ba61d04ccc56'
HELPER_SHA = 'b4a01e3fb1f7f24b174948d804dab7857e339900d36f29436e1023750166c2ec'
HEPTA_BLOBS = {
    'tools/generate_hia_worker_compiler_selection.py': '707a6560728cdf1bf91786f1e31d2f678a8d6770',
    'tools/generate_hia_json_decode.py': '44e29e44dfb674548edb4d62ac41293b9b7f71f3',
    'tools/generate_hia_json_preflight.py': '047b4a146e3fdd136b3dbedaa4b5d2bbe108169f',
    'tools/generate_hia_worker_config_json.py': '5dc20f3138956d55a85ef03beb56b4a216af589d',
    'tools/generate_hia_mcp_request.py': 'e41e29ca0833ded1c42fffdcff074e6351f9af98',
}
KEYS = ('job_id', 'request_digest', 'job_dir', 'unit', 'host_alias',
        'original_launch_state', 'old_start_helper_sha256', 'acknowledge_historical_unknown',
        'schema', 'backend', 'historical_execution_outcome',
        'original_request_must_not_be_replayed', 'current_process_quiescence_verified',
        'business_effects_reverted', 'created_unix_ms', 'directory_identity',
        'launch_lock_identity', 'device', 'inode', 'uid', 'retirement_profile',
        'qualified_current_start_helper_sha256', 'qualified_legacy_start_helper_sha256',
        'qualified_current_start_closure_sha256')
VALUES = ('launch_unknown', HELPER_SHA, 'hepta.remote-launch-retirement.v1',
          'retired_unobserved', 'unknown', 'hepta.remote-launch-retirement.v2',
          'hepta.launch-retirement-qualified-helpers.v2',
          '62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2',
          'ce4abbdb2e18c0678968cd6f77599cc4e0b1503787ea82d40a0c98100ef474f5',
          '56faef6410ed49b4a9b96af6ef7617b17627c0f1f7cd1929bce72dfd8706e40e',
          'b4101151e5e7a6ddba79cfd8e87746d79cc47c010a0c3b28e06edb46b4adb63e',
          'e7553bc03e50bef586c6d21e3a67640312b768f1cda9f6224decdf5ee64ca167',
          'b0687ba1388094a5e90977dd5d189d7ce7f4acd765da25aa3effb8358f15b79c',
          '136ec808a18b97a338237b15a7a3c801731f4a7f1214591006332c48f6ffde67')
ERRORS = {'RETIREMENT_QUERY_NOT_OBJECT': 16, 'RETIREMENT_ORIGINAL_BINDING_INVALID': 17,
          'RETIREMENT_FENCE_SCHEMA': 19, 'RETIREMENT_FENCE_IDENTITY': 20,
          'RETIREMENT_FENCE_CLAIM_OR_SCOPE': 21, 'RETIREMENT_FENCE_FILESYSTEM_IDENTITY': 22,
          'RETIREMENT_FENCE_NONCANONICAL': 23, 'RETIREMENT_CURRENT_QUALIFICATION_REQUIRED': 24,
          'RETIREMENT_QUALIFIED_HELPER_REQUIRED': 25, 'FRAME': 0xffffffe0,
          'CAPACITY': 0xffffffe1, 'JSON_SYNTAX': 0xffffffe2, 'JSON_LIMIT': 0xffffffe3,
          'DUPLICATE_JSON_KEY': 0xffffffe4}

def require(value, message):
    if not value:
        raise ValueError(message)

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def git_blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()

def literal_lines(raw, indent='    '):
    rows = []
    for at in range(0, len(raw), 8):
        chunk = raw[at:at + 8]
        rows += [indent + f'if expect_word(s, w, {int.from_bytes(chunk, "little")}, {len(chunk)}) == False:',
                 indent + '    return False']
    return rows

def prefix(name, raw):
    rows = [f'def {name}(o:mutbuf, at:u64) -> bool:']
    for index, byte in enumerate(raw):
        rows += [f'    if byte(o, at + {index}) != {byte}:', '        return False']
    return '\n'.join(rows + ['    return True', ''])

def ascii_decoder(retained):
    """Keep the strict preflight; batch only its admitted plain ASCII stores.

    The current private arena has enough space for every admitted decoded byte.
    Only the write cursor stays in a local during an ASCII run. Before a scalar
    slow path and at return, its original workspace word is synchronized.
    """
    tree = ast.parse(retained)
    positions = [i for i, node in enumerate(tree.body)
                 if isinstance(node, ast.FunctionDef) and node.name == 'json_decode_string']
    require(len(positions) == 1, 'retained string decoder changed')
    index = positions[0]
    original = tree.body[index]
    replacement = ast.parse('''
def json_decode_string(s:readbuf, o:mutbuf, w:mutbuf, slice_bound:u64) -> u64:
    index = get(w, 0) + 1
    start = get(w, 72)
    target = start
    going = True
    while going:
        ch = byte(s, (slice_bound >> 32) + index)
        if ch >= 32 and ch < 128 and ch != 34 and ch != 92:
            store(o, target, ch)
            target = target + 1
            index = index + 1
        else:
            put(w, 72, target)
            unit = json_decoded(s, index, slice_bound)
            cp = unit & 4294967295
            index = unit >> 32
            if cp == 1114112:
                going = False
            else:
                json_write_scalar(o, w, cp, slice_bound)
                target = get(w, 72)
    put(w, 0, index)
    put(w, 80, start)
    put(w, 88, target - start)
    return 0
''').body[0]
    require(ast.dump(original.args) == ast.dump(replacement.args)
            and ast.dump(original.returns) == ast.dump(replacement.returns),
            'retained string-decoder signature differs')
    original_tree = ast.dump(tree, include_attributes=False)
    tree.body[index] = replacement
    result = ast.unparse(ast.fix_missing_locations(tree))
    tree.body[index] = original
    require(ast.dump(tree, include_attributes=False) == original_tree,
            'complete decoder inverse changed')
    return result, {'schema': 'hepta.retirement-record.ascii-decoder.v1',
                    'original': pin(retained.encode()), 'current': pin(result.encode()),
                    'changed_function': original.name, 'complete_ast_inverse_exact': True,
                    'strict_preflight_unchanged': True, 'scalar_slow_path_unchanged': True,
                    'private_fixed_arena_required': True}

def canonical_source():
    identity = ['def canonical_identity(s:readbuf, o:mutbuf, w:mutbuf, node:u64) -> bool:']
    for index, key in enumerate(('device', 'inode', 'uid')):
        identity += literal_lines((('{' if index == 0 else ',') + json.dumps(key) + ':').encode())
        identity += [f'    if canonical_integer(s, o, w, lookup(o, node, {KEYS.index(key) + 1})) == False:',
                     '        return False']
    identity += literal_lines(b'}') + ['    return True', '']
    common = set(KEYS[:17]) - {'acknowledge_historical_unknown'}
    functions = identity
    for version in (1, 2):
        keys = sorted(common if version == 1 else
                      (common - {'old_start_helper_sha256'}) | set(KEYS[20:24]))
        constant = {'schema': VALUES[2 if version == 1 else 5], 'backend': VALUES[3],
                    'original_launch_state': VALUES[0], 'historical_execution_outcome': VALUES[4],
                    'original_request_must_not_be_replayed': True,
                    'current_process_quiescence_verified': False, 'business_effects_reverted': False}
        if version == 1:
            constant['old_start_helper_sha256'] = HELPER_SHA
        record = [f'def canonical_record_v{version}(s:readbuf, o:mutbuf, w:mutbuf, node:u64) -> bool:']
        for index, key in enumerate(keys):
            fragment = (('{' if index == 0 else ',') + json.dumps(key) + ':').encode()
            if key in constant:
                fragment += json.dumps(constant[key], ensure_ascii=True, separators=(',', ':')).encode()
                record += literal_lines(fragment)
            else:
                record += literal_lines(fragment)
                method = ('canonical_identity' if key in ('directory_identity', 'launch_lock_identity')
                          else 'canonical_integer' if key == 'created_unix_ms' else 'canonical_string')
                record += [f'    if {method}(s, o, w, lookup(o, node, {KEYS.index(key) + 1})) == False:',
                           '        return False']
        functions += record + literal_lines(b'}\n') + ['    return True', '']
    functions += ['def canonical_record(s:readbuf, o:mutbuf, w:mutbuf, node:u64) -> bool:',
                  '    if fixed_literal(o, lookup(o, node, 9), 3):',
                  '        return canonical_record_v1(s, o, w, node)',
                  '    return canonical_record_v2(s, o, w, node)', '']
    return '\n'.join(functions)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'reference', 'query-pseudo', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    hepta = args.hepta.resolve(strict=True)
    reference = args.reference.read_bytes()
    prior = args.query_pseudo.read_bytes()
    require(git_blob(reference) == REFERENCE_BLOB, 'current retirement reference differs')
    require(pin(prior)['sha256'] == QUERY_PSEUDO_SHA, 'retained pure query helpers differ')
    inputs = {}
    for name, expected in HEPTA_BLOBS.items():
        raw = (hepta / name).read_bytes()
        require(git_blob(raw) == expected, 'direct author differs: ' + name)
        inputs[name] = pin(raw)
    sys.path.insert(0, str(hepta))
    from tools.generate_hia_worker_compiler_selection import _decoder
    from tools.generate_hia_mcp_request import comparison_table
    from tools.generate_hia_worker_config_json import document
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    names = {'ascii_id', 'digest_valid', 'directory_valid', 'unit_valid', 'fixed_literal', 'same', 'match_word'}
    retained = [node for node in ast.parse(prior).body if isinstance(node, ast.FunctionDef) and node.name in names]
    require(len(retained) == len(names), 'retained pure helper set changed')
    decoder, decoder_adaptation = ascii_decoder(_decoder())
    source = (HERE / 'record.pseudo').read_text() + '\n'
    source += ast.unparse(ast.Module(body=retained, type_ignores=[])) + '\n' + decoder
    source += '\n' + comparison_table('key_id', KEYS) + '\n' + comparison_table('value_id', VALUES)
    source += '\n' + prefix('unit_prefix', b'hepta-runtime-job-') + '\n' + prefix('jobs_prefix', b'/jobs/')
    source += '\n' + canonical_source()
    constants = dict(ARENA=131072, WORKSPACE=131072, JSON_MAXIMUM=65536, FENCE_MAXIMUM=8192, NONE=2**64 - 1,
        REQUEST=int.from_bytes(b'HRLFC002', 'little'), E_QUERY=16, E_BINDING=17, E_SCHEMA=19,
        E_IDENTITY=20, E_SCOPE=21, E_FILESYSTEM=22, E_CANONICAL=23, E_CURRENT_QUALIFICATION=24,
        E_QUALIFIED_HELPER=25, E_FRAME=0xffffffe0, E_CAPACITY=0xffffffe1, E_JSON=0xffffffe2,
        E_LIMIT=0xffffffe3, E_DUPLICATE=0xffffffe4)
    class Constants(ast.NodeTransformer):
        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and node.id in constants:
                return ast.copy_location(ast.Constant(constants[node.id]), node)
            return node
    authored = ast.unparse(ast.fix_missing_locations(Constants().visit(ast.parse(source)))) + '\n'
    program = document(authored, 'runtime_process_retirement_fence_record_v2')
    raw = render_assembly(program).encode()
    require(assemble_program(raw).as_dict() == program, 'HIA roundtrip differs')
    functions = program['functions']
    counts = {'functions': len(functions), 'blocks': sum(len(f['blocks']) for f in functions),
              'operations': sum(len(b['ops']) for f in functions for b in f['blocks'])}
    require(counts['functions'] <= 128 and counts['blocks'] <= 1536 and counts['operations'] <= 8192,
            'original module budget exceeded')
    require(all(len(f['blocks']) <= 256 and all(len(b['params']) <= 16 for b in f['blocks']) for f in functions),
            'original function/block budget exceeded')
    proof = {'schema': 'hepta.runtime.retirement-fence-record.author.v2', 'source': pin(raw),
        'author': pin(Path(__file__).read_bytes()), 'pseudo': pin((HERE / 'record.pseudo').read_bytes()),
        'reference': pin(reference), 'reference_git_blob': REFERENCE_BLOB, 'retained_query_helpers': pin(prior),
        'hepta_inputs': inputs, 'decoder_adaptation': decoder_adaptation, 'constants': constants,
        'errors': ERRORS, **counts, 'record_schemas': ['v1', 'v2'], 'retained_v2_qualification_tuples': 4,
        'qualification_precedes_record_binding': True, 'filesystem_observations_are_supplied_data': True,
        'os_identity_or_durability_proven': False, 'fence_owner_implemented': False,
        'public_route_registered': False, 'native_executed': False, 'production_qualified': False,
        'old_stack_removal_qualified': False}
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'retirement_fence_record_v2.hepta').write_bytes(raw)
    (args.output / 'composition.json').write_text(json.dumps(proof, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'source': pin(raw), **counts}, sort_keys=True), flush=True)

if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
