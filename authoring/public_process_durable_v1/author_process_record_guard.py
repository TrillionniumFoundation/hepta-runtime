#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the original JobRecord observation and host-binding decisions.

The record arena must come from the admitted complete native decoder. Directory
authority, current configuration admission, registry exclusion and transport
effects remain the caller's obligations. Existing HIA job identity/reuse/poll
owners are retained; this component does not replace their implementations.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def pin(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def original_fragments(jobs):
    boundaries={
        'launch':(b'fn admit_observation_only_reuse(',b'const MISSING_REQUEST_BINDING:'),
        'host':(b'fn verify_host_binding(',b'async fn poll_job_status'),
        'reference':(b'fn check_ref(',b'struct PreparedAudit {')}
    fragments={}
    for name,(left,right) in boundaries.items():
        if jobs.count(left)!=1 or jobs.count(right)!=1:
            raise ValueError('original '+name+' function boundary changed')
        fragments[name]=jobs[jobs.index(left):jobs.index(right)]
    expected={
        'launch':{'bytes':343,'sha256':'e5f1e1f244cf068fbcc59fb7ccd6c85bb308a912f4cfb9eebbf440af4cffc481'},
        'host':{'bytes':786,'sha256':'d72244d96dc8af7400adbf5c1cbd29af8fb029182c25d74ac9defeec4be2b4c8'},
        'reference':{'bytes':293,'sha256':'ea02032708ae27a176e6a4c92f7dcd3f92fddcc076a6364511f5668be48ed5d7'}}
    for name,wanted in expected.items():
        if pin(fragments[name])!=wanted:
            raise ValueError('complete original '+name+' changed')
    return fragments


def main(args):
    root=args.runtime.resolve(strict=True);here=Path(__file__).resolve().parent
    paths=[root/'src/mcp/runtime/jobs.rs',root/'src/mcp/runtime/config.rs',
        root/'authoring/public_publication_v1/source_support.py',
        root/'native/process_params.hepta',root/'native/process_params_composition.json',
        root/'native/process_record.hepta',root/'native/process_record_composition.json',
        here/'process_record_guard.pseudo',Path(__file__).resolve()]
    captured={p:p.read_bytes() for p in paths}
    fragments=original_fragments(captured[paths[0]])
    if pin(captured[paths[2]])!={'bytes':10613,'sha256':'2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8'}:
        raise ValueError('source authoring support changed')
    if pin(captured[paths[5]])!={'bytes':269394,'sha256':'b5e3b417efafb5fd1f8fc539e22559f589f5ba7ece8af759fb92a4f3ae9cc55b'}:
        raise ValueError('complete original HIA JobRecord decoder changed')
    spec=importlib.util.spec_from_file_location('_process_record_guard_source_support',paths[2])
    support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)
    api=support.tools(args.hepta.resolve(strict=True))
    source=captured[paths[3]];comp=json.loads(captured[paths[4]])
    if pin(source)!=comp['source']:
        raise ValueError('complete scalar source changed')
    roots={name:comp['aliases'][name] for name in ('load','put')}
    constants={'INVALID':0xffffffff,'CAPACITY':0xfffffffe,
        **{name:int.from_bytes(raw,'little') for name,raw in {
            'REQUEST':b'HPRUGQ01','RESPONSE':b'HPRUGR01','ARENA':b'HPRJRA01',
            'LAUNCHED':b'launched','PENDING':b'pending','LAUNCH_F':b'launch_f',
            'AILED':b'ailed','JOBS':b'/jobs/'}.items()}}
    raw,aliases,proof=support.compile_new(api,source,roots,captured[paths[7]].decode(),
        constants,'runtime_process_record_guard_v1')
    proof.update(schema='hepta.runtime.process-record-guard.v1',aliases=aliases,
        original_fragments={name:pin(raw) for name,raw in fragments.items()},
        input_files={str(p.relative_to(root)):pin(raw) for p,raw in captured.items()},
        private_operations=['admit-observation-only-reuse','verify-host-binding','check-reference-binding'],
        admitted_original_record_arena_required=True,configuration_admission_required=True,
        job_identity_reuse_and_poll_owners_unchanged=True,no_effects=True,
        public_route_qualified=False,registry_admission_qualified=False,
        native_compiled=False,native_executed=False)
    if any(path.read_bytes()!=raw for path,raw in captured.items()):
        raise ValueError('authoring input changed')
    out=args.output.absolute();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    (out/'process_record_guard.hepta').write_bytes(raw)
    (out/'process_record_guard_composition.json').write_bytes(support.ENCODE(proof))
    for name,value in fragments.items():(out/(name+'.original.rs')).write_bytes(value)
    print(json.dumps({key:proof[key] for key in ('source','functions','blocks','operations','no_effects','public_route_qualified')},sort_keys=True))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','output'):parser.add_argument('--'+name,type=Path,required=True)
    sys.dont_write_bytecode=True
    main(parser.parse_args())
