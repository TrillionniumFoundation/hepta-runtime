#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author HIA control of pinned ancestor walks and final job creation."""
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
    for name in ('hepta', 'reference', 'private-reference', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, 'isolated -I -B required')
    root = args.hepta.resolve(strict=True)
    reference = args.reference.read_bytes()
    sys.path.insert(0, str(HERE))
    from extract_reference import select
    private_reference = args.private_reference.read_bytes()
    selected = select(reference, private_reference)
    expected = (HERE / 'reference_functions.py').read_bytes()
    require(selected == expected, 'original directory functions changed')
    sys.path.insert(0, str(root))
    from tools.generate_hia_worker_config_json import document
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    constants = {'REQUEST': int.from_bytes(b'HJJOPN01', 'little'),
                 'STATE': int.from_bytes(b'HJJOWS01', 'little')}
    class Constants(ast.NodeTransformer):
        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and node.id in constants:
                return ast.copy_location(ast.Constant(constants[node.id]), node)
            return node
    source = (HERE / 'open_job.pseudo').read_bytes()
    parsed = ast.fix_missing_locations(Constants().visit(ast.parse(source)))
    program = document(ast.unparse(parsed), 'runtime_process_retirement_open_job_v1')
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
    (args.output / 'retirement_open_job_v1.hepta').write_bytes(raw)
    report = {'schema': 'hepta.runtime.retirement-open-job.author.v1',
              'source': PIN(raw), 'pseudo': PIN(source), 'author': PIN(Path(__file__).read_bytes()),
              'reference': PIN(reference), 'private_reference': PIN(private_reference), 'selected_original_functions': PIN(expected),
              'author_imports': imports, 'constants': constants, **counts,
              'target': 'linux-x86_64', 'request_header_bytes': 32, 'maximum_path_bytes': 65536,
              'output_bytes_formula': '8 * request_bytes - 120',
              'workspace_bytes_formula': '2 * request_bytes + 1024',
              'directory_walk_and_final_creation_policy_in_hia': True, 'syscall_boundary_required': True,
              'native_executed': False, 'public_route_registered': False,
              'retirement_fence_owner_complete': False, 'production_qualified': False}
    (args.output / 'composition.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'source': PIN(raw), **counts}, sort_keys=True), flush=True)

if __name__ == '__main__':
    main()
