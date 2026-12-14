#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose health policy over the original owned continuation implementation."""
from pathlib import Path
import argparse
import importlib.util
import json
import sys

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();root=args.runtime.resolve(strict=True)
    spec=importlib.util.spec_from_file_location('health_gateway_support',root/'authoring/public_publication_v1/source_support.py')
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(args.hepta.resolve(strict=True))
    original=(root/'native/extract_gateway.hepta').read_bytes()
    composition=json.loads((root/'native/extract_gateway_composition.json').read_bytes())
    support.require(support.identity(original)==composition['source'],'complete continuation source differs')
    renamed,changes=support.renamed(api,original,
        {'HEXWGQ02':'HHGWQ002','HEXWGQ03':'HHGWQ003','HEXWGS01':'HHGWS001','HEXWGA01':'HHGWA001'},
        'runtime_public_host_health_gateway')
    constants={'INVALID':0xffffffff,'MAXIMUM':(1<<64)-1,
        **{name:support.WORD(value) for name,value in {
        'PARAMS_REQUEST':'HHPRQ001','PARAMS_RESULT':'HHPRR001','MESSAGE':'HRCFGM01',
        'CONFIG_REQUEST':'HRCFGQ01','CONFIG_RESULT':'HHCFI001','SSH_REQUEST':'HHPBQ001',
        'CAPTURE_RESULT':'HHPCP001','PROBE_REQUEST':'HHPSQ001','PROBE_RESULT':'HHPSR001',
        'VALUE_REQUEST':'HHVQ0001'}.items()}}
    raw,names,proof=support.compile_delta(api,renamed,composition['aliases'],
        (HERE/'public_gateway.pseudo').read_text(),constants,'runtime_public_host_health_gateway')
    proof.update(schema='hepta.runtime.public-health.gateway-author.v1',aliases=names,
        baseline=support.identity(original),private_magic_changes=changes,
        child_slots=[85,11,84,87,88],ordered_operations=['typed','installed-config13','fixed-health-probe','result','elapsed-value'],
        no_execute_or_path_permission_required=True,configured_name_only=True,
        elapsed_seconds_and_nanos_in_hia=True,original_continuation_and_growth_retained=True,
        public_route_qualified=False,old_stack_removed=False)
    output=args.output.absolute();output.mkdir(parents=True,exist_ok=False)
    (output/'public_health_gateway.hepta').write_bytes(raw)
    (output/'public_health_gateway_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({k:proof[k] for k in ('source','functions','blocks','operations')},sort_keys=True))


if __name__=='__main__':main()
