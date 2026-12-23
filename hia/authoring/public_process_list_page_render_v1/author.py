#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author snapshot page payload, cursor selection and exact wire-budget shrinking."""
from __future__ import annotations
import argparse
import ast
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LITERALS = {
    'object_additions': '{"additions_after_capture_excluded":',
    'content': ',"content_observation":',
    'protocol': ',"cursor_protocol":',
    'protocol_captured': '"captured-membership-v1"',
    'protocol_strict': '"strict-namespace-v1"',
    'more': ',"has_more":',
    'complete': ',"inventory_complete":',
    'jobs': ',"jobs":[',
    'lease': ',"lease":',
    'capture': ',"membership_capture":',
    'mode': ',"membership_mode":',
    'mode_captured': '"captured_membership"',
    'mode_strict': '"strict_namespace"',
    'next': ',"next_cursor":',
    'observation': ',"observation_atomic":false,"snapshot_observation":',
    'fingerprint': ',"snapshot_semantics":"registry_metadata_at_observation","snapshot_sha256":',
    'source_records': ',"source_records":',
    'validation': ',"source_validation":',
    'total': ',"status_authoritative":false,"total":',
    'end': ',"validation_pending":false}',
    'row_created': '{"created_unix_ms":',
    'row_mode': ',"execution_mode":',
    'isolated': '"isolated"',
    'operator': '"operator"',
    'row_host': ',"host":',
    'row_id': ',"id":',
    'row_launch': ',"launch_state":',
    'interval_completed': '{"completed_unix_ms":',
    'elapsed': ',"elapsed_ms":',
    'started': ',"started_unix_ms":',
    'gate_held': ',"publication_gate_held_ms":',
    'gate_wait': ',"publication_gate_wait_ms":',
    'anchor': '{"anchor_unix_ms":',
    'policy': ',"policy":',
    'policy_captured': '"idle_after_consumed_original_validation"',
    'policy_strict': '"absolute_from_observation"',
    'remaining': ',"remaining_ms":',
    'renewals': ',"renewals":',
    'ttl': ',"ttl_seconds":',
    'capture_prefix': 'capture-v1:',
    'true': 'true', 'false': 'false', 'null': 'null',
}


def derive(runtime, hepta):
    path = runtime / 'authoring/public_publication_v1/source_support.py'
    raw = path.read_bytes()
    spec = importlib.util.spec_from_file_location('page_render_source_support', path)
    support = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), support.__dict__)
    wire_path = runtime / 'native/process_list_page_wire_v1.hepta'
    wire = wire_path.read_bytes()
    support.require(support.SHA(wire) == '0aaa8c4d048dc2ee527ea890dda68f17e1f04a22bc306d042efbe6d3e9aa9b3a',
                    'qualified MCP wire source differs')
    wire_proof_path = runtime / 'native/process_list_page_wire_v1_composition.json'
    wire_proof_raw = wire_proof_path.read_bytes()
    wire_proof = json.loads(wire_proof_raw)
    support.require(wire_proof['source'] == support.identity(wire), 'wire composition identity differs')
    wire_author_path = runtime / 'authoring/public_process_list_page_v1/author_wire.py'
    wire_author = wire_author_path.read_bytes()
    constants = {}
    for node in ast.parse(wire_author).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id in ('PREFIX', 'SUFFIX'):
                constants[node.targets[0].id] = ast.literal_eval(node.value)
    overhead = len(constants['PREFIX']) + len(constants['SUFFIX'])
    support.require(overhead == 79, 'qualified MCP envelope size differs')
    pseudo = (HERE / 'render.pseudo').read_bytes()
    code = pseudo.decode()
    for name, value in LITERALS.items():
        code += '\ndef lit_' + name + '(w:mutbuf) -> u64:\n'
        code += ''.join('    append(w,' + str(byte) + ')\n' for byte in value.encode())
        code += '    return 0\n'
    source, aliases, proof = support.compile_new(support.tools(hepta), wire,
        {'escaped': wire_proof['aliases']['escaped']}, code,
        {'INVALID': 0xffffffff, 'SMALL': 0xfffffffe, 'WORK_SMALL': 0xfffffffc,
         'MISSING': (1 << 64) - 1, 'REQUEST': support.WORD('PJPRQ001'),
         'RESPONSE': support.WORD('PJPRR001'), 'HEADER': 280, 'TEMP': 65600, 'WORK_SIZE': 65608,
         'WIRE_OVERHEAD': overhead}, 'runtime_process_list_page_render_v1')
    proof.update(schema='hepta.runtime.process-list-page-render.v1', aliases=aliases,
        source_inputs={
            'authoring/public_process_list_page_render_v1/render.pseudo': support.identity(pseudo),
            'authoring/public_process_list_page_render_v1/author.py': support.identity(Path(__file__).read_bytes()),
            'authoring/public_publication_v1/source_support.py': support.identity(raw),
            'native/process_list_page_wire_v1.hepta': support.identity(wire),
            'native/process_list_page_wire_v1_composition.json': support.identity(wire_proof_raw),
            'authoring/public_process_list_page_v1/author_wire.py': support.identity(wire_author)},
        semantics='sorted snapshot cursor lookup, complete page payload, next cursor, exact wire-budget shrink',
        original_function='jobs_inventory_cache::render_with_lease',
        original_runtime='2a105572947b31bf86f1d6d6adeaf6fcbadd4b25',
        request_header_bytes=280, workspace_bytes=65608, wire_limit=65536, wire_envelope_bytes=overhead,
        lease_modes=['native existing typed lease shape', 'exact canonical JSON fragment of existing arbitrary lease Value'],
        arbitrary_lease_value_projection_is_native=False,
        error_messages={'1': 'inventory cursor unavailable',
                        '2': 'one durable job identity exceeds the inventory page budget'},
        native_executed=False, public_route_qualified=False, snapshot_lease_owner_replaced=False,
        filesystem_source_owner_replaced=False, whole_runtime_replaced=False, production_activated=False)
    return {'process_list_page_render_v1.hepta': source,
            'process_list_page_render_v1_composition.json': support.ENCODE(proof)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    generated = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in generated.items():
        (args.output / name).write_bytes(raw)
    import hashlib
    print(json.dumps({name: {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
                      for name, raw in generated.items()}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
