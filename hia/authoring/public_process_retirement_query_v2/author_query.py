#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the current v2 and legacy HIA retirement-query semantics.

This component only validates the original query. It cannot create or reconcile
a launch fence, claim historical execution, admit a public route, or retire the
deployed filesystem/lock/old-START owner. The original strict native JSON arena
decoder is retained through the existing bounded-slice adaptation.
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
ORIGINAL_BLOB = 'cac6226d7b883c1092eea5f595e304f5880d03a5'
HELPER_SHA256 = 'b4a01e3fb1f7f24b174948d804dab7857e339900d36f29436e1023750166c2ec'
CURRENT_PROFILE = 'hepta.launch-retirement-qualified-helpers.v2'
CURRENT_HELPER_SHA256 = '62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2'
CURRENT_CLOSURE_SHA256 = 'ce4abbdb2e18c0678968cd6f77599cc4e0b1503787ea82d40a0c98100ef474f5'
REQUEST = b'HRLTQ002'
ARENA = WORKSPACE = 131072
JSON_MAXIMUM = 65536
KEYS = ('job_id', 'request_digest', 'job_dir', 'unit', 'host_alias',
        'original_launch_state', 'old_start_helper_sha256', 'acknowledge_historical_unknown',
        'retirement_profile', 'qualified_current_start_helper_sha256',
        'qualified_legacy_start_helper_sha256', 'qualified_current_start_closure_sha256')
ERRORS = {'RETIREMENT_QUERY_NOT_OBJECT': 16, 'RETIREMENT_ORIGINAL_BINDING_INVALID': 17,
          'RETIREMENT_EXPLICIT_SCOPE_REQUIRED': 18,
          'RETIREMENT_CURRENT_QUALIFICATION_REQUIRED': 19,
          'RETIREMENT_QUALIFIED_HELPER_REQUIRED': 20, 'FRAME': 0xffffffe0,
          'CAPACITY': 0xffffffe1, 'JSON_SYNTAX': 0xffffffe2,
          'JSON_LIMIT': 0xffffffe3, 'DUPLICATE_JSON_KEY': 0xffffffe4}
HEPTA_BLOBS = {
    'tools/generate_hia_worker_compiler_selection.py': '707a6560728cdf1bf91786f1e31d2f678a8d6770',
    'tools/generate_hia_json_decode.py': '44e29e44dfb674548edb4d62ac41293b9b7f71f3',
    'tools/generate_hia_json_preflight.py': '047b4a146e3fdd136b3dbedaa4b5d2bbe108169f',
    'tools/generate_hia_worker_config_json.py': '5dc20f3138956d55a85ef03beb56b4a216af589d',
    'tools/generate_hia_mcp_request.py': 'e41e29ca0833ded1c42fffdcff074e6351f9af98',
}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def git_blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()

def prefix(name, raw):
    rows = [f'def {name}(o:mutbuf, at:u64) -> bool:']
    for i, byte in enumerate(raw):
        rows += [f'    if byte(o, at + {i}) != {byte}:', '        return False']
    return '\n'.join(rows + ['    return True', ''])

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'reference', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    hepta = args.hepta.resolve(strict=True)
    original = args.reference.resolve(strict=True).read_bytes()
    require(git_blob(original) == ORIGINAL_BLOB, 'current query reference differs')
    bindings = {}
    for path, expected in HEPTA_BLOBS.items():
        raw = (hepta / path).read_bytes()
        require(git_blob(raw) == expected, 'retained decoder author differs: ' + path)
        bindings[path] = pin(raw)
    sys.path.insert(0, str(hepta))
    from tools import generate_hia_worker_compiler_selection as retained
    from tools.generate_hia_mcp_request import comparison_table
    from tools.generate_hia_worker_config_json import document
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    constants = dict(REQUEST=int.from_bytes(REQUEST, 'little'), ARENA=ARENA,
        WORKSPACE=WORKSPACE, JSON_MAXIMUM=JSON_MAXIMUM, NONE=(1 << 64) - 1,
        E_QUERY=16, E_BINDING=17, E_SCOPE=18,
        E_CURRENT_QUALIFICATION=19, E_QUALIFIED_HELPER=20, E_FRAME=ERRORS['FRAME'],
        E_CAPACITY=ERRORS['CAPACITY'], E_JSON=ERRORS['JSON_SYNTAX'],
        E_LIMIT=ERRORS['JSON_LIMIT'], E_DUPLICATE=ERRORS['DUPLICATE_JSON_KEY'])
    decoder = retained._decoder()
    source = (HERE / 'query.pseudo').read_text() + '\n' + decoder
    source += '\n' + comparison_table('key_id', KEYS)
    source += '\n' + comparison_table('value_id', ('launch_unknown', HELPER_SHA256,
        CURRENT_PROFILE, CURRENT_HELPER_SHA256, CURRENT_CLOSURE_SHA256))
    source += '\n' + prefix('unit_prefix', b'hepta-runtime-job-')
    source += '\n' + prefix('jobs_prefix', b'/jobs/')
    class Constants(ast.NodeTransformer):
        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and node.id in constants:
                return ast.copy_location(ast.Constant(constants[node.id]), node)
            return node
    tree = Constants().visit(ast.parse(source))
    authored = ast.unparse(ast.fix_missing_locations(tree)) + '\n'
    program = document(authored, 'runtime_process_retirement_query_v2')
    image_source = render_assembly(program).encode()
    require(assemble_program(image_source).as_dict() == program, 'HIA roundtrip differs')
    functions = program['functions']
    counts = {'functions': len(functions), 'blocks': sum(len(f['blocks']) for f in functions),
              'operations': sum(len(b['ops']) for f in functions for b in f['blocks'])}
    require(counts['functions'] <= 128 and counts['blocks'] <= 1536 and counts['operations'] <= 8192,
            'original native compiler module budget exceeded')
    require(all(len(f['blocks']) <= 256 and all(len(b['params']) <= 16 for b in f['blocks']) for f in functions),
            'original function/block budget exceeded')
    proof = {'schema': 'hepta.runtime.process-retirement-query.author.v2',
        'source': pin(image_source), 'author': pin(Path(__file__).read_bytes()),
        'pseudo': pin((HERE / 'query.pseudo').read_bytes()), 'deployed_reference': pin(original),
        'deployed_reference_scope': '_retirement_validate_query and _retirement_qualification(retained=False)',
        'reference_git_blob': ORIGINAL_BLOB,
        'qualification_precedes_closed_scope': True,
        'retained_fence_tuples_admit_new_management_queries': False,
        'retained_decoder': pin(decoder.encode()), 'hepta_inputs': bindings,
        'constants': constants, 'errors': ERRORS, **counts,
        'input': 'HRLTQ002 + little-endian u64(version=2, management=0|1, JSON bytes) + strict UTF-8 JSON',
        'output': 'original decoded JSON arena; scalar0 accepts query semantics, no filesystem or execution authority',
        'json_profile': {'maximum_bytes': JSON_MAXIMUM, 'maximum_nodes': 512, 'maximum_depth': 64,
            'unicode_scalar_values': True, 'decoded_duplicate_keys': 'reject_within_each_object',
            'depth_rule': 'retained preflight rejects depth > 64 before entering each value; an empty container adds no child value'},
        'native_executed': False, 'public_route_registered': False, 'fence_owner_implemented': False,
        'historical_execution_inferred': False, 'production_qualified': False, 'old_stack_removal_qualified': False}
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'retirement_query_v2.hepta').write_bytes(image_source)
    (args.output / 'retirement_query_v2_composition.json').write_text(json.dumps(proof, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'source': proof['source'], **counts}, sort_keys=True), flush=True)

if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
