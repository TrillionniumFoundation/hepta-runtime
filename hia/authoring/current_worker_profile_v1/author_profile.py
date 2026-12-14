#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author a private pure current 23-field Worker profile validation successor.

No native image, process owner, service, installation, public route or production
qualification is created by this source author. It preserves the old 12-field
owner and uses the original bounded strict JSON decoder as a source dependency.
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
COMMIT = '1babe7d310838ebcf39cb786300f72d9d169a6b3'
REQUEST = b'HWPFQ001'
ARENA = WORKSPACE = 131072
JSON_MAXIMUM = 65536
FIELDS = (
    'host', 'python_executable', 'working_directory', 'state_root', 'artifact_roots',
    'worker_sha256', 'backend_sha256', 'catalog_sha256', 'native_helpers_manifest',
    'native_helpers_sha256', 'selfhost_compiler_manifest', 'selfhost_compiler_sha256',
    'selfhost_delivery_profile', 'selfhost_execution_profile', 'typed_scalar_workspace_profile',
    'typed_scalar_workspace_graph_manifest', 'typed_scalar_workspace_graph_manifest_sha256',
    'typed_scalar_workspace_object_manifest', 'typed_scalar_workspace_object_manifest_sha256',
    'typed_scalar_workspace_linker_manifest', 'typed_scalar_workspace_linker_manifest_sha256',
    'timeout_seconds', 'memory_max_bytes',
)
KEYS = FIELDS + ('profile', 'host_policy', 'name', 'platform', 'allow_execute', 'allow_write',
    'allowed_read_path_prefixes', 'protected_path_prefixes',
    'allowed_write_path_prefixes', 'allowed_cwd_prefixes')
CATALOG = 'ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29'
VALUES = ('selfhost-scalar-shared-v1', 'selfhost-scalar-leaf-v1',
    'selfhost-scalar-shared-execution-v1', 'selfhost-scalar-leaf-execution-v1',
    'hepta.hia.agent.typed-scalar-workspace-elf.v1', 'linux', 'macos', CATALOG)
ERRORS = {name: 16 + i for i, name in enumerate(('SCHEMA', 'HOST_NAME', 'HOST_LOOKUP',
    'HOST_CAPS', 'DIGEST', 'CATALOG', 'NATIVE_PAIR', 'NATIVE_POLICY', 'COMPILER_PAIR',
    'COMPILER_POLICY', 'DELIVERY', 'EXECUTION', 'TYPED_FIELDS', 'TYPED_EXCLUSIVE',
    'TYPED_DISTINCT', 'TYPED_POLICY', 'RESOURCES', 'PATH', 'STATE', 'CWD'))}
ERRORS.update(FRAME=0xffffffe0, CAPACITY=0xffffffe1, JSON=0xffffffe2,
              LIMIT=0xffffffe3, DUPLICATE=0xffffffe4)
HEPTA_BLOBS = {
    'tools/generate_hia_worker_compiler_selection.py': '707a6560728cdf1bf91786f1e31d2f678a8d6770',
    'tools/generate_hia_json_decode.py': '44e29e44dfb674548edb4d62ac41293b9b7f71f3',
    'tools/generate_hia_json_preflight.py': '047b4a146e3fdd136b3dbedaa4b5d2bbe108169f',
    'tools/generate_hia_worker_config_json.py': '5dc20f3138956d55a85ef03beb56b4a216af589d',
    'tools/generate_hia_mcp_request.py': 'e41e29ca0833ded1c42fffdcff074e6351f9af98',
}
RUNTIME_BLOBS = {
    'src/mcp/hia_provider.rs': 'c95dc84fa595b084bed9431a0425e75a6740c759',
    'src/mcp/runtime/config.rs': '5a56b470e567436de5dc0df00606465e28ca4646',
    'src/mcp/rea_provider.rs': '8e3f9b19321a2d26c7a6469debb2f28becdaf70d',
    'src/mcp/hia_tool_catalog.json': '3a3d4f3100a3a4d1091f7af806da1049e5ccb18a',
}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def git_blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'runtime', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    hepta = args.hepta.resolve(strict=True)
    runtime = args.runtime.resolve(strict=True)
    inputs = {}
    for base, domain, table in ((hepta, 'hepta', HEPTA_BLOBS), (runtime, 'runtime', RUNTIME_BLOBS)):
        inputs[domain] = {}
        for path, expected in table.items():
            raw = (base / path).read_bytes()
            require(git_blob(raw) == expected, domain + ' source differs: ' + path)
            inputs[domain][path] = {**pin(raw), 'git_blob': expected}
    require(inputs['runtime']['src/mcp/hia_tool_catalog.json']['sha256'] == CATALOG,
            'current catalog differs')
    sys.path.insert(0, str(hepta))
    from tools.generate_hia_worker_compiler_selection import _decoder
    from tools.generate_hia_mcp_request import comparison_table
    from tools.generate_hia_worker_config_json import document
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    constants = dict(REQUEST=int.from_bytes(REQUEST, 'little'), ARENA=ARENA,
        WORKSPACE=WORKSPACE, JSON_MAXIMUM=JSON_MAXIMUM, NONE=(1 << 64) - 1,
        FIELDS=32768, TIMEOUT=33000, MEMORY=33008,
        **{'E_' + key: value for key, value in ERRORS.items()})
    decoder = _decoder()
    pseudo = (HERE / 'profile.pseudo').read_bytes()
    source = pseudo.decode() + '\n' + decoder
    for name, values in (('key_a', KEYS[:12]), ('key_b', KEYS[12:23]), ('key_c', KEYS[23:]), ('value_id', VALUES)):
        source += '\n' + comparison_table(name, values)
    class Constants(ast.NodeTransformer):
        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and node.id in constants:
                return ast.copy_location(ast.Constant(constants[node.id]), node)
            return node
    tree = Constants().visit(ast.parse(source))
    authored = ast.unparse(ast.fix_missing_locations(tree)) + '\n'
    program = document(authored, 'runtime_current_worker_profile_v1')
    rendered = render_assembly(program).encode()
    require(assemble_program(rendered).as_dict() == program, 'HIA source roundtrip differs')
    functions = program['functions']
    counts = dict(functions=len(functions), blocks=sum(len(f['blocks']) for f in functions),
        operations=sum(len(b['ops']) for f in functions for b in f['blocks']))
    require(counts['functions'] <= 128 and counts['blocks'] <= 1536 and counts['operations'] <= 8192,
            'retained module budget exceeded')
    require(all(len(f['blocks']) <= 256 and all(len(b['params']) <= 16 for b in f['blocks']) for f in functions),
            'retained function/block budget exceeded')
    proof = dict(schema='hepta.runtime.current-worker-profile.author.v1', source=pin(rendered),
        author=pin(Path(__file__).read_bytes()), pseudo=pin(pseudo), retained_decoder=pin(decoder.encode()),
        runtime_commit=COMMIT, inputs=inputs, constants=constants, fields=list(FIELDS), errors=ERRORS,
        **counts, input='HWPFQ001 + little-endian u64(version=1, JSON bytes) + strict UTF-8 JSON',
        output='retained decoded JSON arena; scalar 0 admits only the pure profile predicate',
        profile_scope='current HiaWorkerProfile deserialization and validate_profile under explicit selected-host projection',
        guard_scope='private exact two-key outer object and exact eight-key host-policy object; scalar UTF-8 JSON',
        json_profile=dict(maximum_bytes=JSON_MAXIMUM, maximum_nodes=512, maximum_depth=64,
            unicode_scalar_values=True, decoded_duplicate_keys='reject_within_each_object',
            depth_rule='retained decoder checks value depth; an empty container adds no child'),
        source_author_only=True, native_executed=False, public_route_registered=False,
        runtime_loader_implemented=False, process_owner_implemented=False, installer_enabled=False,
        production_qualified=False, old_stack_removal_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'worker_profile_v1.hepta').write_bytes(rendered)
    (args.output / 'worker_profile_v1_composition.json').write_text(json.dumps(proof, sort_keys=True, indent=2) + '\n')
    print(json.dumps({'source': proof['source'], **counts}, sort_keys=True), flush=True)

if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
