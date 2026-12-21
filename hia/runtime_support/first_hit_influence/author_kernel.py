"""Generate the optional S <= 8 influence solver with retained binary64 ops."""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import sys

from kernel_source import SOURCE

HEPTA_COMMIT = '2d69147fba56a459417a461ac4fb9e2bdcd40bf3'
RUNTIME_COMMIT = '90ec8c767ef1f25f0c33d91a25c52ff79490dd92'
BASELINE_BLOB = 'e34e9967b731151d5a50be6ef31691a52e1f59d1'


def author(hepta, baseline_path, output):
    sys.path.insert(0, str(hepta))
    from hepta.hia_agent_assembly import _parse_assembly_document, render_assembly
    from hepta.hia_program import verify_program
    from tools.generate_hia_selfhost import Builder, compact_authoring_cfg, total_scalar_functions

    baseline = baseline_path.read_bytes()
    oid = hashlib.sha1(b'blob ' + str(len(baseline)).encode() + b'\0' + baseline).hexdigest()
    if oid != BASELINE_BLOB:
        raise ValueError('finite_binary64 source differs from the fixed Runtime blob')
    original = _parse_assembly_document(baseline)
    if len(original['functions']) != 15:
        raise ValueError('unexpected retained finite_binary64 function inventory')
    source = SOURCE.replace('MAGIC', str(int.from_bytes(b'HFHIT081', 'little')))
    nodes = ast.parse(source).body
    names = {'first_hit': 'f0', 'admit': 'f15', 'backward': 'f16', 'forward': 'f17', 'roots': 'f18',
             'read64': 'f1', 'get': 'f2', 'put': 'f3', 'finite': 'f4', 'add': 'f8', 'multiply': 'f13'}
    signatures = {node.name: ([arg.annotation.id for arg in node.args.args], node.returns.id) for node in nodes}
    signatures.update(read64=(['readbuf', 'u64'], 'u64'), get=(['mutbuf', 'u64'], 'u64'),
                      put=(['mutbuf', 'u64', 'u64'], 'u64'), finite=(['u64'], 'bool'),
                      add=(['u64', 'u64'], 'u64'), multiply=(['u64', 'u64'], 'u64'))
    functions = []
    for node in nodes:
        builder = Builder(node, names, signatures, total_scalar_functions(nodes))
        builder.statements(node.body)
        functions.append({'name': names[node.name], 'params': [builder.param(p) for p in builder.params],
                          'returns': [builder.returns], 'effects': ['read', 'write', 'trap'],
                          'entry': 'b0', 'blocks': builder.blocks})
    document = compact_authoring_cfg({'schema': original['schema'], 'module': 'first_hit_influence',
        'functions': functions[:1] + copy.deepcopy(original['functions'][1:]) + functions[1:]})
    if document['functions'][1:15] != original['functions'][1:]:
        raise AssertionError('retained arithmetic AST changed')
    checked = verify_program(document)
    result = render_assembly(checked).encode()
    if _parse_assembly_document(result) != document:
        raise AssertionError('assembly round trip changed the checked document')
    suffix = baseline[baseline.index(b'\nfn f1('):]
    retained = result[result.index(b'\nfn f1('):result.index(b'\nfn f15(')]
    if retained != suffix.rstrip(b'\n'):
        raise AssertionError('retained arithmetic source bytes changed')
    with output.open('xb') as stream:
        stream.write(result)
    proof = {'schema': 'hepta.runtime.first-hit-influence.source.v1', 'status': 'SOURCE_ONLY_PASS',
             'runtime_commit': RUNTIME_COMMIT, 'hepta_commit': HEPTA_COMMIT,
             'baseline_blob': BASELINE_BLOB, 'baseline_sha256': hashlib.sha256(baseline).hexdigest(),
             'source_sha256': hashlib.sha256(result).hexdigest(), 'source_bytes': len(result),
             'functions': len(document['functions']),
             'blocks': sum(len(f['blocks']) for f in document['functions']),
             'instructions': sum(len(b['ops']) for f in document['functions'] for b in f['blocks']),
             'max_block_params': max(len(b['params']) for f in document['functions'] for b in f['blocks']),
             'retained_arithmetic_functions': list(range(1, 15)), 'retained_arithmetic_ast_exact': True,
             'retained_arithmetic_source_exact': True, 'native_executed': False,
             'whole_native_delivery_qualified': False, 'trading_qualified': False,
             'cold_compiler_qualified': False, 'full_dp_fallback_required': True}
    return proof


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--hepta', required=True, type=Path)
    parser.add_argument('--baseline', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(author(args.hepta.resolve(), args.baseline.resolve(), args.output.resolve()), sort_keys=True))
