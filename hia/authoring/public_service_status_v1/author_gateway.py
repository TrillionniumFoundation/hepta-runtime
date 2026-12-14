#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Keep the original owned continuation while composing service-status order."""
from pathlib import Path
import argparse
import importlib.util
import json
import sys


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):
        p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args()
    root=args.runtime.resolve(strict=True)
    here=Path(__file__).resolve().parent
    spec=importlib.util.spec_from_file_location('service_gateway_support',root/'authoring/public_publication_v1/source_support.py')
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(args.hepta.resolve(strict=True))
    original=(root/'native/extract_gateway.hepta').read_bytes()
    composition=json.loads((root/'native/extract_gateway_composition.json').read_bytes())
    assert support.identity(original)==composition['source']
    renamed,changes=support.renamed(api,original,dict(zip(
        ('HEXWGQ02','HEXWGQ03','HEXWGS01','HEXWGA01'),
        ('SVCGQ002','SVCGQ003','SVCGWS01','SVCGWA01'))),'runtime_public_service_gateway')
    constants={'INVALID':0xffffffff,'MAXIMUM':(1<<64)-1,'HOST_LOOKUP_PHASE':376,**{name:support.WORD(value) for name,value in {
        'PARAMS_REQUEST':'SVCPQ001','PARAMS_RESULT':'SVCPR001','MESSAGE':'HRCFGM01',
        'CONFIG_REQUEST':'HRCFGQ01','CONFIG_RESULT':'HHCFI001','HOST_RESULT':'HRCFHOST','SSH_REQUEST':'HRSSQ001',
        'CAPTURE_RESULT':'HRSCAP01','TRANSPORT_REQUEST':'HRTRQ001','TRANSPORT_RESULT':'HRTRR001',
        'VALUE_RESULT':'HJSVR002','DIAGNOSTIC_REQUEST':'HSJERQ01','DIAGNOSTIC_RESULT':'HSJERR01',
        'PRETTY_REQUEST':'SVCPJ001'}.items()}}
    pseudo=(here/'gateway.pseudo').read_text()
    pseudo+='\ndef literal(w:mutbuf,at:u64,kind:u64) -> u64:\n'
    for kind,value in enumerate((b'services must contain 1..64 exact names',b'invalid service name `')):
        pseudo+=f'    if kind=={kind}:\n'
        pseudo+=''.join(f'        store(w,at+{i},{byte})\n' for i,byte in enumerate(value))
        pseudo+=f'        return at+{len(value)}\n'
    pseudo+='    return at\n'
    raw,names,proof=support.compile_delta(api,renamed,composition['aliases'],pseudo,constants,'runtime_public_service_gateway')
    proof.update(schema='hepta.runtime.public-service-status.gateway.v1',aliases=names,
        baseline=support.identity(original),private_magic_changes=changes,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo.encode()),
        child_slots=[122,11,121,77,10,81,125],
        ordered_operations=['typed-params','installed-config4','installed-config13','unit-admission','owned-ssh',
            'transport-result','original-json-value','transport-result-resume','pretty-value'],
        exact_configured_name_before_service_validation=True,
        host_lookup_work_field={'offset':376,'pending':0,'complete':1,'reset_after_typed_params':True},
        configured_host_error_bytes_retained=True,
        configured_name_only=True,no_execute_or_path_permission_required=True,
        original_continuation_and_growth_retained=True,public_route_qualified=False)
    args.output.mkdir(parents=True,exist_ok=False)
    (args.output/'public_service_gateway.hepta').write_bytes(raw)
    (args.output/'public_service_gateway_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({'source':proof['source'],'functions':proof['functions']},sort_keys=True))


if __name__=='__main__':
    sys.dont_write_bytecode=True
    main()
