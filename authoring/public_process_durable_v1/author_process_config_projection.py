#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Project an installed config snapshot through the unchanged full typed validator.

The caller obtains operation16 from the actual immutable config owner. This
module admits its complete typed arena, selects the exact configured host key,
and preserves that entire arena beside explicit byte ranges for the five native
job roles. Neither public arguments nor this projection establish controller
artifact custody. Those remain separate admission steps in the caller.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def main(args):
    root=args.runtime.resolve(strict=True);here=Path(__file__).resolve().parent
    paths=[root/'native/host_processes_config_native_jobs.hepta',
        root/'native/host_processes_config_native_jobs_composition.json',
        root/'native/config_identity_native_jobs_composition.json',
        root/'src/mcp/runtime/config.rs',root/'scripts/config_schema.py',
        root/'authoring/config_native_jobs/author.py',
        root/'authoring/public_publication_v1/source_support.py',
        here/'process_config_projection.pseudo',Path(__file__).resolve()]
    captured={path:path.read_bytes() for path in paths}
    source=captured[paths[0]];previous=json.loads(captured[paths[1]])
    expected={'bytes':182601,'sha256':'e6f2f6bbb8cc9a53b0033798430c95543fdbc97fd4fc04265db722dfb387c14f'}
    if pin(source)!=expected or previous['source']!=expected:
        raise ValueError('complete native_jobs snapshot validator changed')
    if pin(captured[paths[1]])!={'bytes':19206,'sha256':'28341febce0a59614064674385ff8a1fd7016dce0e98f2a438258677839ec2c1'}:
        raise ValueError('complete original snapshot composition changed')
    if not previous['whole_original_arena_validator_inverse_exact']:
        raise ValueError('original full typed validator inverse absent')
    if previous['native_jobs_physical_host_field']!=20 or not previous['existing_host_field_indices_unchanged']:
        raise ValueError('original physical field domain changed')
    identity=json.loads(captured[paths[2]])
    if identity['native_jobs_physical_field']!=20 or not identity['whole_original_program_inverse_exact']:
        raise ValueError('typed native_jobs schema identity differs')
    if pin(captured[paths[6]])!={'bytes':10613,'sha256':'2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}:
        raise ValueError('original source authoring support changed')
    spec=importlib.util.spec_from_file_location('_process_config_projection_support',paths[6])
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(args.hepta.resolve(strict=True));assemble,render=api[3:]
    before=assemble(source).as_dict()
    aliases=previous['names']
    if aliases['project']!='f0' or aliases['schema_init']!='f30' or aliases['admit_snapshot']!='f12':
        raise ValueError('complete validator aliases differ')
    constants={'INVALID':0xffffffff,'CAPACITY':0xfffffffe,'MAX_OUTPUT':4294901760,
        **{name:int.from_bytes(value,'little') for name,value in {
            'REQUEST':b'HPJCFQ01','RESPONSE':b'HRCFGM01',
            'IDENTITY':b'HRCFGI01','CONFIG':b'HPJCFI01'}.items()}}
    raw,names,proof=support.compile_delta(api,source,aliases,captured[paths[7]].decode(),
        constants,'runtime_process_config_projection_v1')
    after=assemble(raw).as_dict()
    if len(before['functions'])!=43 or len(after['functions'])!=44:
        raise ValueError('projection function domain differs')
    inverse=copy.deepcopy(after)
    inverse['functions']=inverse['functions'][:len(before['functions'])]
    inverse['functions'][0]=copy.deepcopy(before['functions'][0])
    inverse['module']=before['module']
    if inverse!=before or render(inverse).encode()!=source:
        raise ValueError('full original program inverse differs')
    if any(after['functions'][i]!=before['functions'][i] for i in range(1,43)):
        raise ValueError('unrelated original validator/helper changed')
    if proof['generated_functions']!=['f0','f43']:
        raise ValueError('unexpected generated function')
    proof.update(schema='hepta.runtime.process-config-projection.v1',aliases=names,
        input_files={str(path.relative_to(root)):pin(value) for path,value in captured.items()},
        preceding_source=pin(source),preceding_composition=pin(captured[paths[1]]),
        whole_original_arena_validator_preserved_exact=True,
        whole_previous_program_inverse_exact=True,
        existing_host_field_indices_unchanged=True,native_jobs_physical_field=20,
        native_role_order=['entry','submit','observation','cancel','launcher'],
        output_header_bytes=352,output_arena_copied_entire=True,
        exact_configured_host_key_only=True,execution_modes_preserved=['isolated','operator'],
        allow_execute_not_required_for_existing_job_observation=True,
        immutable_installed_snapshot_required=True,
        config_semantic_startup_admission_required=True,
        complete_five_role_controller_artifact_admission_required=True,
        native_compiled=False,native_executed=False,public_route_qualified=False)
    if any(path.read_bytes()!=value for path,value in captured.items()):
        raise ValueError('projection source changed during generation')
    out=args.output.absolute();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    (out/'process_config_projection.hepta').write_bytes(raw)
    (out/'process_config_projection_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({key:proof[key] for key in ('source','functions','blocks','operations',
        'whole_original_arena_validator_preserved_exact','public_route_qualified')},sort_keys=True))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):parser.add_argument('--'+name,type=Path,required=True)
    sys.dont_write_bytecode=True
    main(parser.parse_args())
