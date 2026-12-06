#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the complete fixed empty-argv postspawn continuation."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
PREFIX='public_process_pool_postspawn_v1'
PINS={
 'authoring/public_publication_v1/source_support.py':'2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8',
 'native/host_processes_config_native_jobs.hepta':'e6f2f6bbb8cc9a53b0033798430c95543fdbc97fd4fc04265db722dfb387c14f',
 'native/host_processes_config_native_jobs_composition.json':'28341febce0a59614064674385ff8a1fd7016dce0e98f2a438258677839ec2c1',
 'src/mcp/runtime/ssh_observation_pool.rs':'6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a',
 'src/mcp/runtime/ssh_observation_postspawn.rs':'242fb404e67759ebc8287dcc0f0dd2017a5066d408a6219e345ba4448567dfa5',
}
TEXTS={
 1:'observation empty argv readiness cancelled or expired',
 2:'observation empty argv readiness cancelled',
 3:'observation empty argv readiness stopped',
 4:'observation empty argv child ownership deadline: deadline has elapsed',
 5:'observation empty argv child identity changed',
 6:'observation empty argv readiness precondition refused',
}


def literals():
    functions=[]
    dispatch=['def literal(o:mutbuf,at:u64,code:u64) -> u64:']
    for index,text in TEXTS.items():
        raw=text.encode();lines=[f'def literal_{index}(o:mutbuf,at:u64) -> u64:'];at=0
        while at+8<=len(raw):
            lines.append(f'    put(o,at+{at},{int.from_bytes(raw[at:at+8],"little")})');at+=8
        lines.extend(f'    store(o,at+{i},{raw[i]})' for i in range(at,len(raw)))
        lines.append(f'    return {len(raw)}');functions.append('\n'.join(lines))
        dispatch.extend((f'    if code=={index}:',f'        return literal_{index}(o,at)'))
    dispatch.append('    return 0')
    return '\n\n'.join((*functions,'\n'.join(dispatch)))


def derive(runtime,hepta,rust_library,cargo_registry):
    inputs={name:(runtime/name).read_bytes() for name in PINS}
    assert all(hashlib.sha256(raw).hexdigest()==PINS[name] for name,raw in inputs.items())
    refs_raw=(HERE/'pool_postspawn_reference_pins.json').read_bytes()
    refs={}
    for item in json.loads(refs_raw):
        kind,relative=item['name'].split('/',1)
        root={'runtime':runtime/'src/mcp/runtime','library':rust_library,'cargo':cargo_registry}[kind]
        path=root/relative;raw=path.read_bytes()
        assert len(raw)==item['bytes'] and hashlib.sha256(raw).hexdigest()==item['sha256'],path
        refs[path]=raw
    original=inputs['src/mcp/runtime/ssh_observation_postspawn.rs']
    for text in TEXTS.values():
        assert text.split(': deadline has elapsed')[0].encode() in original
    assert original.count(b'biased;')==2
    assert b'pause = (pause * 2).min(Duration::from_millis(20));' in original
    assert b'let mut pause = Duration::from_millis(1);' in original
    assert b'"deadline has elapsed".fmt(fmt)' in refs[cargo_registry/'tokio-1.53.3/src/time/error.rs']
    name='authoring/public_publication_v1/source_support.py'
    support=ModuleType('pool_postspawn_author_support');support.__file__=str(runtime/name)
    exec(compile(inputs[name],support.__file__,'exec',dont_inherit=True),support.__dict__)
    baseline=inputs['native/host_processes_config_native_jobs.hepta']
    composition=json.loads(inputs['native/host_processes_config_native_jobs_composition.json'])
    assert composition['source']==support.identity(baseline)
    roots={'put':composition['names']['put'],'load':composition['names']['read64']}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,CALL=0xfffffff0,GROW=0xffffffd0,RESOURCE=0xfffffffc,WAIT=0xffffffdf,
        MAXIMUM=(1<<64)-1,LIMIT=(1<<63)-1,ACTION=256,SHADOW=384,CHILD=640,CLOCK=672,ERRIN=768,
        DIAGNOSTIC=1024,ERRCHILD=4096,SAVED=8192)
    for key,word in dict(REQUEST='HPOPSQ01',RESPONSE='HPOPSR01',STATE='HPOPSS01',EFFECT='HPOPSX01',ACK='HPOPSA01',
        IDENTITY_RESPONSE='HPOIR001',ERRNO_REQUEST='HMDERQ01',ERRNO_RESPONSE='HMDERR01',GROW_MAGIC='HGRWS002').items():
        constants[key]=support.WORD(word)
    phases=('P_ACTIVE_CANCEL','P_ACTIVE_STOP','P_ACTIVE_NOW','P_UID','P_SLEEP_NOW','P_SELECTION_NEW',
        'P_BUDGET','P_CANCEL','P_STOP','P_SLEEP_TIMER','P_LOCK_BUDGET','P_LOCK','P_LOCK_BUDGET_AFTER','P_LOCK_TIMER',
        'P_SELECTION_END','P_TRY_FIRST','P_TRY_SECOND','P_IDENTITY','P_ERRNO','P_UNLOCK','P_PENDING','P_TERMINAL')
    constants.update({name:i for i,name in enumerate(phases,1)})
    pseudo_path=HERE/'pool_postspawn.pseudo';pseudo=pseudo_path.read_bytes()
    result,aliases,proof=support.compile_new(support.tools(hepta),baseline,roots,pseudo.decode()+'\n\n'+literals(),constants,
        'runtime_public_process_pool_postspawn_v1')
    assert all((runtime/name).read_bytes()==raw for name,raw in inputs.items())
    assert all(path.read_bytes()==raw for path,raw in refs.items())
    assert pseudo_path.read_bytes()==pseudo and (HERE/'pool_postspawn_reference_pins.json').read_bytes()==refs_raw
    proof.update(schema='hepta.runtime.pool-postspawn-author.v1',aliases=aliases,author=support.identity(Path(__file__).read_bytes()),
        pseudo=support.identity(pseudo),original_references=PINS,fixed_runtime_and_std_sources=json.loads(refs_raw),
        complete_original_postspawn=support.identity(original),private_request_header_bytes=96,response_header_bytes=128,
        original_biased_select_order=True,select_budget_before_each_poll=True,original_active_short_circuit=True,
        original_backoff_nanoseconds=[1000000,2000000,4000000,8000000,16000000,20000000],
        same_absolute_deadline_without_refresh=True,lock_held_over_both_waits_and_identity=True,
        original_identity_error_immediate_propagation=True,original_terminal_and_identity_result_order=True,
        original_no_child_signal_or_close=True,actual_owned_child_loan_required=True,
        private_scheduler_capability_required=True,production_scheduler_qualified=False,
        native_postspawn_behavior_qualified=False,Core_spawn_qualified=False,public_pool_qualified=False,whole_runtime_qualified=False)
    return result,support.ENCODE(proof),pseudo


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','rust-library','cargo-registry','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    data=derive(args.runtime.resolve(strict=True),args.hepta.resolve(strict=True),args.rust_library.resolve(strict=True),args.cargo_registry.resolve(strict=True))
    args.output.mkdir(mode=0o700,parents=True,exist_ok=False)
    for suffix,raw in zip(('.hepta','_composition.json','.pseudo'),data,strict=True):
        (args.output/(PREFIX+suffix)).write_bytes(raw)
    print(json.dumps(dict(status='PASS',source=dict(bytes=len(data[0]),sha256=hashlib.sha256(data[0]).hexdigest()))))


if __name__=='__main__':main()
