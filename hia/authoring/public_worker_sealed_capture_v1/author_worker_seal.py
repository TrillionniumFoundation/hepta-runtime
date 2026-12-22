#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author HIA ownership of the two original sealed Worker capture roles."""
if not __debug__:
    raise SystemExit('optimized Python disables author checks; run without -O/-OO')
import argparse
import ast
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PIN = lambda raw: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def require(value, message):
    if not value:
        raise ValueError(message)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'reference', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, 'isolated -I -B required')
    root = args.hepta.resolve(strict=True)
    reference = args.reference.read_bytes()
    functions = [node for node in ast.parse(reference).body
                 if isinstance(node, ast.FunctionDef) and node.name == '_hr_seal']
    require(len(functions) == 1, 'original seal function missing')
    selected = ast.unparse(ast.Module(body=functions, type_ignores=[])) + '\n'
    # The full reference can gain unrelated qualification tuples; this
    # original Worker seal function remains the exact semantic source.
    expected = (HERE / 'reference_functions.py').read_bytes()
    require(selected.encode() == expected, 'original sealed capture semantics changed')
    sys.path.insert(0, str(root))
    from tools.generate_hia_worker_config_json import document
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    constants = {'REQUEST': int.from_bytes(b'HWSEAL01', 'little'),
                 'STATE': int.from_bytes(b'HWSEWK01', 'little')}
    class Constants(ast.NodeTransformer):
        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and node.id in constants:
                return ast.copy_location(ast.Constant(constants[node.id]), node)
            return node
    source = (HERE / 'worker_seal.pseudo').read_bytes()
    parsed = ast.fix_missing_locations(Constants().visit(ast.parse(source)))
    program = document(ast.unparse(parsed), 'runtime_worker_sealed_capture_v1')
    raw = render_assembly(program).encode()
    require(assemble_program(raw).as_dict() == program, 'canonical Core roundtrip differs')
    counts = {'functions': len(program['functions']),
              'blocks': sum(len(f['blocks']) for f in program['functions']),
              'operations': sum(len(b['ops']) for f in program['functions'] for b in f['blocks'])}
    require(counts['functions'] <= 128 and counts['blocks'] <= 1536
            and counts['operations'] <= 8192, 'original module limits exceeded')
    require(all(len(f['blocks']) <= 256 and all(len(b['params']) <= 16 for b in f['blocks'])
                for f in program['functions']), 'original function/block limits exceeded')
    imports = {}
    for name, module in list(sys.modules.items()):
        filename = getattr(module, '__file__', None)
        if filename and (name == 'tools' or name.startswith('tools.')
                         or name == 'hepta' or name.startswith('hepta.')):
            path = Path(filename).resolve(strict=True)
            require(path.is_relative_to(root), 'author module escaped selected root')
            imports[str(path.relative_to(root))] = PIN(path.read_bytes())
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'worker_sealed_capture_v1.hepta').write_bytes(raw)
    report = {'schema': 'hepta.runtime.worker-sealed-capture.author.v1',
              'source': PIN(raw), 'pseudo': PIN(source), 'author': PIN(Path(__file__).read_bytes()),
              'reference': PIN(reference), 'selected_original_functions': PIN(expected),
              'author_imports': imports, 'constants': constants, **counts,
              'target': 'linux-x86_64', 'request_header_bytes': 64, 'output_bytes': 64,
              'entry_max_bytes': 1048576, 'stdin_max_bytes': 524288, 'workspace_bytes': 2098176,
              'source_snapshot_offset': 512, 'readback_offset': 1049088,
              'immutable_capture_control_in_hia': True, 'syscall_boundary_required': True,
              'native_executed': False, 'public_route_registered': False,
              'complete_worker_owner_qualified': False, 'production_qualified': False}
    (args.output / 'composition.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'source': PIN(raw), **counts}, sort_keys=True), flush=True)

if __name__ == '__main__':
    main()
