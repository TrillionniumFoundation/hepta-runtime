#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Expose the validated installed state root before any job-host selection.

The original check_ref reads the durable record, then resolves record.host,
then compares the caller's host. A global snapshot view preserves that order;
it never looks up the requested host to discover the controller jobs directory.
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
    paths=[root/'native/process_config_projection.hepta',
           root/'native/process_config_projection_composition.json',
           root/'authoring/public_publication_v1/source_support.py',
           root/'src/mcp/runtime/jobs.rs',root/'src/mcp/runtime/config.rs',
           here/'process_config_global.pseudo',Path(__file__).resolve()]
    captured={p:p.read_bytes() for p in paths}
    assert pin(captured[paths[0]])=={'bytes':186781,'sha256':'17f784ae4449d21b45fe35e133cdebd31f5480e7c09ca61554761c82d906c171'}
    assert pin(captured[paths[1]])=={'bytes':6733,'sha256':'17d544b71066810224cec50f9524c0354eb4fa5a82570f5a8cd00faa51cb6ce3'}
    previous=json.loads(captured[paths[1]])
    assert previous['whole_original_arena_validator_preserved_exact']
    assert previous['whole_previous_program_inverse_exact']
    assert pin(captured[paths[2]])=={'bytes':10613,'sha256':'2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}
    jobs=captured[paths[3]]
    start=b'fn check_ref(params: &ProcessRefParams) -> Result<JobRecord> {'
    end=b'\nstruct PreparedAudit {'
    assert jobs.count(start)==jobs.count(end)==1
    check_ref=jobs[jobs.index(start):jobs.index(end)]
    required=[b'let record = load_record(&params.job_id)?;',b'check_binding(&record)?;',b'if record.host != params.host {']
    offsets=[check_ref.index(fragment) for fragment in required];assert offsets==sorted(offsets)
    spec=importlib.util.spec_from_file_location('process_config_global_source_support',paths[2])
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(args.hepta.resolve(strict=True));assemble,render=api[3:]
    before=assemble(captured[paths[0]]).as_dict()
    raw,names,proof=support.compile_delta(api,captured[paths[0]],previous['aliases'],
        captured[paths[5]].decode(),{'INVALID':0xffffffff,'CAPACITY':0xfffffffe,'MAX_OUTPUT':4294901760,
            **{name:int.from_bytes(value,'little') for name,value in {
                'REQUEST':b'HPJCGQ01','RESPONSE':b'HRCFGM01','IDENTITY':b'HRCFGI01','CONFIG':b'HPJCGI01'}.items()}},
        'runtime_process_config_global_v1')
    after=assemble(raw).as_dict();assert len(before['functions'])==len(after['functions'])==44
    assert proof['generated_functions']==['f0']
    assert before['functions'][1:]==after['functions'][1:]
    inverse=copy.deepcopy(after);inverse['functions'][0]=copy.deepcopy(before['functions'][0]);inverse['module']=before['module']
    assert inverse==before and render(inverse).encode()==captured[paths[0]]
    proof.update(schema='hepta.runtime.process-config-global.v1',aliases=names,
        input_files={str(p.relative_to(root)):pin(b) for p,b in captured.items()},
        preceding_source=previous['source'],whole_previous_program_inverse_exact=True,
        whole_original_arena_validator_preserved_exact=True,original_check_ref=pin(check_ref),
        original_check_ref_order=['load_record','record_host_binding','requested_host_comparison'],
        output_header_bytes=128,output_arena_copied_entire=True,
        selected_host_required=False,configured_state_root_is_not_a_public_path=True,
        immutable_installed_snapshot_required=True,installed_directory_custody_required=True,
        public_route_qualified=False,native_compiled=False,native_executed=False)
    for p,b in captured.items():assert p.read_bytes()==b
    out=args.output.absolute();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    (out/'process_config_global.hepta').write_bytes(raw)
    (out/'process_config_global_composition.json').write_bytes(support.ENCODE(proof))
    print(json.dumps({k:proof[k] for k in ('source','functions','blocks','operations','original_check_ref_order')},sort_keys=True))

if __name__=='__main__':
    sys.dont_write_bytecode=True
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):parser.add_argument('--'+name,type=Path,required=True)
    main(parser.parse_args())
