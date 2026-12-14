#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Own the original continuation for the installed REA profile projection."""
from pathlib import Path
import argparse, importlib.util, json, sys
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['runtime', 'hepta', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location('rea_gateway_support', root / 'authoring/public_publication_v1/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta.resolve(strict=True))
    original = (root / 'native/extract_gateway.hepta').read_bytes()
    composition = json.loads((root / 'native/extract_gateway_composition.json').read_bytes())
    support.require(support.identity(original) == composition['source'], 'complete original continuation source differs')
    retained_params = (root / 'native/weight_profiles_params.hepta').read_bytes()
    support.require(support.SHA(retained_params) == 'ada13eba7dbe90b7f7498f5bdaef29b0fac6d59dac763ac19d0477a3637707cb', 'qualified shared HostListParams owner')
    original_params = (HERE / 'original/inspect.rs').read_bytes()
    support.require(b'#[serde(deny_unknown_fields)]\npub struct HostListParams {}' in original_params, 'original REA route parameter type')
    renamed, changes = support.renamed(api, original, {'HEXWGQ02': 'HRPGQ002', 'HEXWGQ03': 'HRPGQ003', 'HEXWGS01': 'HRPGS001', 'HEXWGA01': 'HRPGA001'}, 'runtime_public_rea_profiles_gateway')
    constants = {'INVALID': 0xffffffff, 'MAXIMUM': (1 << 64) - 1, **{key: support.WORD(value) for key, value in {'PARAMS_REQUEST': 'HWPPQ001', 'PARAMS_RESULT': 'HWPPR001', 'MESSAGE': 'HRCFGM01', 'CONFIG_REQUEST': 'HRCFGQ01', 'PROFILES': 'HRCFGI01'}.items()}}
    pseudo = (HERE / 'gateway.pseudo').read_text()
    raw, names, proof = support.compile_delta(api, renamed, composition['aliases'], pseudo, constants, 'runtime_public_rea_profiles_gateway')
    proof.update(schema='hepta.runtime.public-rea-profiles.gateway-author.v1', aliases=names, baseline=support.identity(original), private_magic_changes=changes,
                 child_slots=[91, 11, 93], global_slot=92, public_selector=20, ordered_operations=['original-HostListParams', 'installed-config16', 'complete-original-profiles-JSON'],
                 request_magic='HRPGQ002', alternate_request_magic='HRPGQ003', workspace_magic='HRPGS001', action_magic='HRPGA001',
                 retained_parameter_source=support.identity(retained_params), original_parameter_source=support.identity(original_params),
                 no_remote_process_or_effect=True, original_continuation_and_growth_retained=True, public_route_qualified=False, old_stack_removed=False)
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    (out / 'public_rea_profiles_gateway.hepta').write_bytes(raw)
    (out / 'public_rea_profiles_gateway_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ['source', 'functions', 'blocks', 'operations']}), flush=True)

if __name__ == '__main__':
    main()
