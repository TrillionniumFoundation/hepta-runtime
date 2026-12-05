#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author launchctl argv and one-system-domain sequencing in HIA."""
from pathlib import Path
import argparse
import ast
import importlib.util
import json
import sys

HERE = Path(__file__).resolve().parent
LITERALS = {'EXECUTABLE': b'launchctl', 'PRINT': b'print', 'SYSTEM_PREFIX': b'system/'}


def generated():
    out = '\ndef copy_literal(o:mutbuf,at:u64,which:u64) -> u64:\n'
    for i, raw in enumerate(LITERALS.values()):
        out += f'    if which=={i}:\n'
        for at, byte in enumerate(raw):
            out += f'        store(o,at+{at},{byte})\n'
        out += '        return 0\n'
    out += '    return 0\n\ndef literal_size(which:u64) -> u64:\n'
    for i, raw in enumerate(LITERALS.values()):
        out += f'    if which=={i}:\n        return {len(raw)}\n'
    return out + '    return 0\n'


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
    api = support.tools(args.hepta)
    old_path = runtime / 'authoring/service_status/command.pseudo'
    old = old_path.read_text()
    assert support.identity(old.encode()) == {'bytes': 4403,
        'sha256': '951d2473983519c12868daa3802385dfacfce09646757ee233aa323f3928f2aa'}
    nodes = {node.name: node for node in ast.parse(old).body}
    retained = {name: ast.get_source_segment(old, nodes[name]) + '\n'
                for name in ('valid_name', 'valid_environment')}
    pseudo = (HERE / 'command.pseudo').read_text() + generated() + '\n' + '\n'.join(retained.values())
    constants = {name: i for i, name in enumerate(LITERALS)}
    constants.update(REQUEST=support.WORD('SVDMD001'), RESPONSE=support.WORD('HRWRR001'),
        COMMAND=support.WORD('HSDCMD01'), INVALID=0xffffffff, SHORT=0xfffffffe)
    command, names, proof = support.compile_new(api,
        (runtime / 'native/ssh_capture_io.hepta').read_bytes(), {'read64': 'f9', 'put': 'f11'},
        pseudo, constants, 'runtime_service_status_darwin_command')
    proof.update(schema='hepta.runtime.service-status-darwin-command.author.v1', names=names,
        constants=constants, pseudo=support.identity(pseudo.encode()),
        author=support.identity(Path(__file__).read_bytes()), retained_support_source=support.identity(old.encode()),
        retained_support_functions={name: support.identity(raw.encode()) for name, raw in retained.items()},
        original=support.identity((runtime / 'src/mcp/runtime/service_inspect.py').read_bytes()),
        argv=['launchctl', 'print', 'system/' + '<validated service>'],
        environment='original inherited vector, byte and order preserved',
        public_route_qualified=False, darwin_executed=False, whole_runtime_replaced=False)
    original_source = (runtime / 'native/service_status_controller.hepta').read_bytes()
    original_proof = json.loads((runtime / 'native/service_status_controller_composition.json').read_bytes())
    assert support.identity(original_source) == original_proof['source']
    sequence = (HERE / 'sequence.pseudo').read_text()
    controller, aliases, relation = support.compile_delta(api, original_source,
        original_proof['names'], sequence, original_proof['constants'],
        'runtime_service_status_darwin_controller')
    assert relation['generated_functions'] == ['f3']
    assert len(relation['retained_exact_functions']) == 10
    relation.update(schema='hepta.runtime.service-status-darwin-controller.author.v1',
        names=aliases, constants=original_proof['constants'], source_original=support.identity(original_source),
        author=support.identity(Path(__file__).read_bytes()), sequence=support.identity(sequence.encode()),
        one_original_launchd_system_domain=True, service_count_limit=64, total_seconds=15, probe_seconds=3,
        original_request_budget_capture_newlines_aggregate_exact=True,
        public_route_qualified=False, darwin_executed=False, whole_runtime_replaced=False)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw, record in (('command', command, proof), ('controller', controller, relation)):
        (args.output / ('service_status_darwin_' + name + '.hepta')).write_bytes(raw)
        (args.output / ('service_status_darwin_' + name + '_composition.json')).write_bytes(support.ENCODE(record))
    print(json.dumps({'command': proof['source'], 'controller': relation['source'],
        'retained_controller_functions': len(relation['retained_exact_functions'])}, sort_keys=True))


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
