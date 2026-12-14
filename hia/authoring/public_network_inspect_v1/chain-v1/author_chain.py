#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author host ownership and fixed network SSH wire without route registration."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys


def main():
    if not __debug__:
        raise SystemExit('optimized Python disables required development checks')
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode
    root = args.runtime.resolve(strict=True)
    here = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location('network_source_support', root / 'authoring/public_publication_v1/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)

    def emit(name, raw, aliases, proof, original, pseudo, constants):
        proof.update(schema='hepta.runtime.network-inspect.' + name + '.development.v1',
                     aliases=aliases, baseline=support.identity(original),
                     author=support.identity(Path(__file__).read_bytes()),
                     pseudo=support.identity(pseudo.encode()), constants=constants,
                     native_executed=False, public_route_registered=False,
                     python_host_collection_still_open=True, compiler_development_only=True,
                     public_route_qualified=False, whole_runtime_replaced=False,
                     installed_qualified=False, production_activated=False, old_stack_removal_qualified=False)
        stem = 'network_' + name + '_v1'
        (args.output / (stem + '.hepta')).write_bytes(raw)
        (args.output / (stem + '_composition.json')).write_bytes(support.ENCODE(proof))
        print(json.dumps({'name': name, 'source': proof['source'], 'functions': proof['functions'],
                          'blocks': proof['blocks'], 'operations': proof['operations']}, sort_keys=True), flush=True)

    original = (root / 'native/extract_gateway.hepta').read_bytes()
    composition = json.loads((root / 'native/extract_gateway_composition.json').read_bytes())
    assert support.identity(original) == composition['source']
    renamed, changes = support.renamed(api, original, dict(zip(
        ('HEXWGQ02', 'HEXWGQ03', 'HEXWGS01', 'HEXWGA01'),
        ('NIGGQ002', 'NIGGQ003', 'NIGGWS01', 'NIGGWA01'))), 'runtime_network_gateway_v1')
    constants = {'INVALID': 0xffffffff, 'MAXIMUM': (1 << 64) - 1, 'HOST_LOOKUP_PHASE': 376,
                 **{name: support.WORD(value) for name, value in {
                     'PARAMS_REQUEST': 'HHPRQ001', 'PARAMS_RESULT': 'HHPRR001',
                     'MESSAGE': 'HRCFGM01', 'CONFIG_REQUEST': 'HRCFGQ01',
                     'CONFIG_RESULT': 'HHCFI001', 'HOST_RESULT': 'HRCFHOST',
                     'SSH_REQUEST': 'HRSSQ001', 'CAPTURE_RESULT': 'HRSCAP01',
                     'TRANSPORT_REQUEST': 'HRTRQ001', 'TRANSPORT_RESULT': 'HRTRR001',
                     'VALUE_RESULT': 'HJSVR002', 'DIAGNOSTIC_REQUEST': 'HSJERQ01',
                     'DIAGNOSTIC_RESULT': 'HSJERR01', 'PRETTY_REQUEST': 'NINJQ001'}.items()}}
    pseudo = (here / 'gateway.pseudo').read_text()
    raw, aliases, proof = support.compile_delta(api, renamed, composition['aliases'], pseudo,
                                                constants, 'runtime_network_gateway_v1')
    proof.update(private_magic_changes=changes, child_roles={
        '0': 'existing host-only typed params', '1': 'installed config4 then config13',
        '2': 'owned SSH capture; helper integration still open', '3': 'original transport result',
        '4': 'original native JSON Value', '5': 'original JSON diagnostic',
        '6': 'verified complete bounded network result'},
        exact_configured_name_before_target=True, configured_host_error_bytes_retained=True,
        original_continuation_and_growth_retained=True, bounded_result_status_one_retained=True,
        no_execute_or_path_permission_requested=True)
    emit('gateway', raw, aliases, proof, original, pseudo, constants)

    original = (root / 'native/public_inode_wire.hepta').read_bytes()
    composition = json.loads((root / 'native/public_inode_wire_composition.json').read_bytes())
    assert support.identity(original) == composition['source']
    imports = {name: composition['aliases'][name] for name in (
        'valid_bootstrap', 'valid_environment', 'contains_nul', 'command_frame_size',
        'emit_command', 'clear', 'load', 'get', 'put', 'grow')}
    constants = {'INVALID': 0xffffffff, 'SHORT': 0xfffffffe,
                 **{name: support.WORD(value) for name, value in {
                     'WIRE_REQUEST': 'HRWRQ001', 'WIRE_RESULT': 'HRWRR001',
                     'SSH_REQUEST': 'HRSSQ001', 'PARAMS_RESULT': 'HHPRR001',
                     'NETWORK_PACKET': 'NINRQ001'}.items()}}
    pseudo = (here / 'wire.pseudo').read_text()
    raw, aliases, proof = support.compile_new(api, original, imports, pseudo, constants, 'runtime_network_wire_v1')
    proof.update(packet_bytes=16, packet_fields=['fixed magic', 'configured platform kind'],
                 no_caller_controlled_command=True, retained_fixed_ssh_argv=True,
                 remote_collector_implemented=False)
    emit('wire', raw, aliases, proof, original, pseudo, constants)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
