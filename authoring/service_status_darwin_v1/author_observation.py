#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author HIA launchd observations; no subprocess or platform execution here."""
from pathlib import Path
import argparse
import ast
import importlib.util
import json
import sys

HERE = Path(__file__).resolve().parent
LITERALS = {
    'ERROR_FIELD': '"error":', 'EXIT_FIELD': '"exit_code":',
    'NAME_FIELD': ',"name":', 'OBSERVATION_COMPLETE_FIELD': ',"observation_complete":',
    'RESOLUTION_FIELD': ',"resolution":', 'SCOPE_FIELD': ',"scope":',
    'SCOPES_CHECKED_FIELD': ',"scopes_checked":', 'STDERR_FIELD': ',"stderr":',
    'STDOUT_FIELD': ',"stdout":', 'NULL': 'null', 'TRUE': 'true', 'FALSE': 'false',
    'SYSTEM': '"system"', 'SYSTEM_ARRAY': '["system"]',
    'SYSTEM_DOMAIN_ONLY': '"system_domain_only"', 'BUDGET_EXHAUSTED': '"budget_exhausted"',
    'QUERY_TIMEOUT': '"manager_query_timeout"', 'MANAGER_UNAVAILABLE': '"manager_unavailable"',
}
RETAINED = ('space_size', 'hex_digit', 'number', 'emit', 'get')


def generated():
    source = '\ndef literal(o:mutbuf,w:mutbuf,index:u64) -> u64:\n'
    for index, literal in enumerate(LITERALS.values()):
        source += f'    if index=={index}:\n'
        raw = literal.encode()
        for at in range(0, len(raw), 8):
            piece = raw[at:at + 8]
            source += f'        packed(o,w,{int.from_bytes(piece, "little")},{len(piece)})\n'
        source += '        return 0\n'
    source += '    return 0\n\ndef packed(o:mutbuf,w:mutbuf,value:u64,count:u64) -> u64:\n'
    source += '    i=0\n    while i<count:\n        emit(o,w,value&255)\n        value=value>>8\n        i=i+1\n    return 0\n'
    return source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location('darwin_service_support',
        runtime / 'authoring/public_publication_v1/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    previous = runtime / 'authoring/service_status/observation.pseudo'
    old = previous.read_text()
    assert support.identity(old.encode()) == {'bytes': 9835,
        'sha256': 'f6b1f9ff2e2f066ede60de2b3c179b2c68e6b5a3d1f69338f4317c20ecb33a3c'}
    nodes = {node.name: node for node in ast.parse(old).body}
    imported = {name: ast.get_source_segment(old, nodes[name]) + '\n' for name in RETAINED}
    pseudo = (HERE / 'observation.pseudo').read_text() + generated()
    pseudo += '\n' + '\n'.join(imported.values())
    constants = {name: i for i, name in enumerate(LITERALS)}
    constants.update(REQUEST=support.WORD('SVDOBS01'), INVALID=0xffffffff, SHORT=0xfffffffe)
    raw, names, proof = support.compile_new(support.tools(args.hepta),
        (runtime / 'native/jobs_audit_event.hepta').read_bytes(),
        {'utf8': 'f3', 'read64': 'f11', 'put': 'f12'}, pseudo, constants,
        'runtime_service_status_darwin_observation')
    proof.update(schema='hepta.runtime.service-status-darwin-observation.author.v1',
        names=names, constants=constants, author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo.encode()), retained_support_source=support.identity(old.encode()),
        retained_support_functions={name: support.identity(fragment.encode()) for name, fragment in imported.items()},
        original=support.identity((runtime / 'src/mcp/runtime/service_inspect.py').read_bytes()),
        raw_capture_utf8_validation='strict complete stdout and stderr before either character slice',
        newline_semantics='CRLF and CR to LF before character counting, as subprocess text mode',
        limits={'service_name_bytes': 128, 'stdout_tail_characters': 65536,
                'stderr_prefix_characters': 2048, 'workspace_bytes': 1024,
                'raw_capture_bytes': 'borrowed address domain; no new application cap'},
        public_route_qualified=False, transport_qualified=False, darwin_executed=False,
        native_compilation_qualified=False, whole_runtime_replaced=False)
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'service_status_darwin_observation.hepta').write_bytes(raw)
    (args.output / 'service_status_darwin_observation_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ('source', 'functions', 'blocks', 'operations')}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
