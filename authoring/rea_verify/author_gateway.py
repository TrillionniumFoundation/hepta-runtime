#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Continue native REA verification from typed public input to owned evidence."""
from pathlib import Path
import argparse
import importlib.util
import json
import sys

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'hepta', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    spec = importlib.util.spec_from_file_location(
        'rea_verify_gateway_support', root / 'authoring/public_publication_v1/source_support.py')
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta)
    source = (root / 'native/extract_gateway.hepta').read_bytes()
    metadata_raw = (root / 'native/extract_gateway_composition.json').read_bytes()
    metadata = json.loads(metadata_raw)
    support.require(metadata['source'] == support.identity(source), 'complete continuation source differs')
    renamed, changes = support.renamed(api, source,
        {'HEXWGQ02': 'HRVGQ002', 'HEXWGQ03': 'HRVGQ003',
         'HEXWGS01': 'HRVGS001', 'HEXWGA01': 'HRVGA001'},
        'runtime_public_rea_verify_gateway')
    constants = dict(INVALID=0xffffffff, CANCELLED=0xfffffff7, MAXIMUM=(1 << 64)-1)
    constants.update({name: support.WORD(word) for name, word in dict(
        PARAMS_REQUEST='HREVPP01', PARAMS_RESULT='HREVPR01', CONFIG_REQUEST='HRCFGQ01',
        MESSAGE='HRCFGM01', IDENTITY='HRCFGI01', ACTOR='HREAFPL1', ROOTS_REQUEST='HREVRI01').items()})
    pseudo = (HERE / 'gateway.pseudo').read_text()
    raw, aliases, proof = support.compile_delta(
        api, renamed, metadata['aliases'], pseudo, constants, 'runtime_public_rea_verify_gateway')
    proof.update(schema='hepta.runtime.public-rea-verify.gateway-author.v1', aliases=aliases,
                 baseline=support.identity(source), baseline_composition=support.identity(metadata_raw),
                 private_magic_changes=changes, global_slot=106, child_slots=[105, 11, 107, 108],
                 public_selector=23, frontend_local_child=24, config_query=16,
                 request_magic='HRVGQ002', alternate_request_magic='HRVGQ003',
                 workspace_magic='HRVGS001', action_magic='HRVGA001',
                 ordered_operations=['original-VerifyEvidenceParams', 'installed-current-config16',
                                     'complete-typed-config-roots', 'owned-UniqueJson-general-evidence-verification'],
                 parameter_source=support.identity((root / 'native/public_rea_verify_params.hepta').read_bytes()),
                 roots_source=support.identity((root / 'native/public_rea_verify_roots.hepta').read_bytes()),
                 original_continuation_and_growth_retained=True, original_source=support.identity((root / 'src/mcp/rea_evidence.rs').read_bytes()),
                 original_server=support.identity((root / 'src/mcp/server.rs').read_bytes()),
                 author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo.encode()),
                 request_public_config_cannot_supply_roots=True, read_only_file_actor=True,
                 retained_future_drop_child=3, retained_future_drop_phase=4,
                 retained_future_drop_requires_zero_extent=True,
                 native_executed=False, original_compared=False, public_route_qualified=False,
                 old_stack_removed=False, whole_runtime_replaced=False)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    (output / 'public_rea_verify_gateway.hepta').write_bytes(raw)
    (output / 'public_rea_verify_gateway_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ('source', 'functions', 'blocks', 'operations')}), flush=True)


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    main()
