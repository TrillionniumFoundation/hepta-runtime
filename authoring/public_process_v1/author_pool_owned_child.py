#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the complete fixed OwnedChild continuation, without a process stub."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE=Path(__file__).resolve().parent
PREFIX='public_process_pool_owned_child_v1'
PINS={
 'authoring/public_publication_v1/source_support.py':'2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8',
 'native/host_processes_config_native_jobs.hepta':'e6f2f6bbb8cc9a53b0033798430c95543fdbc97fd4fc04265db722dfb387c14f',
 'native/host_processes_config_native_jobs_composition.json':'28341febce0a59614064674385ff8a1fd7016dce0e98f2a438258677839ec2c1',
 'src/mcp/runtime/ssh_observation_pool.rs':'6449eacab5a3a1c74fa9ba52b665e9b5a91ac32b2692cd1f215e928321bde14a',
}
TEXTS={
 1:'observation child pidfd unavailable',
 2:'observation child identity unavailable; refusing guessed signal',
 3:'observation SSH child exited',
 4:'observation SSH child identity changed',
 5:'unapproved observation child reap unavailable; reconciliation required: deadline has elapsed',
 6:'observation child reap unavailable; reconciliation required: deadline has elapsed',
}

def literals():
    functions=[];dispatch=['def literal(o:mutbuf,at:u64,code:u64) -> u64:']
    for index,text in TEXTS.items():
        raw=text.encode();lines=[f'def literal_{index}(o:mutbuf,at:u64) -> u64:'];at=0
        while at+8<=len(raw):
            lines.append(f'    put(o,at+{at},{int.from_bytes(raw[at:at+8],"little")})');at+=8
        lines.extend(f'    store(o,at+{i},{raw[i]})' for i in range(at,len(raw)))
        lines.append(f'    return {len(raw)}');functions.append('\n'.join(lines))
        dispatch.extend((f'    if code=={index}:',f'        return literal_{index}(o,at)'))
    dispatch.append('    return 0');return '\n\n'.join((*functions,'\n'.join(dispatch)))

def derive(runtime,hepta,rust_library,cargo_registry):
    inputs={n:(runtime/n).read_bytes() for n in PINS}
    assert all(hashlib.sha256(raw).hexdigest()==PINS[n] for n,raw in inputs.items())
    pins_raw=(HERE/'pool_owned_child_reference_pins.json').read_bytes()
    references={}
    for item in json.loads(pins_raw):
        kind,relative=item['name'].split('/',1)
        root={'runtime':runtime/'src/mcp/runtime','library':rust_library,'cargo':cargo_registry}[kind]
        path=root/relative;raw=path.read_bytes()
        assert len(raw)==item['bytes'] and hashlib.sha256(raw).hexdigest()==item['sha256'],path
        references[path]=raw
    pool=inputs['src/mcp/runtime/ssh_observation_pool.rs']
    first=b'\nstruct OwnedChild {';last=b'\ntype Ready ='
    assert pool.count(first)==pool.count(last)==1
    begin=pool.index(first);end=pool.index(last);original=pool[begin:end]
    assert b'const REAP: Duration = Duration::from_secs(3);' in pool
    for code,text in TEXTS.items():
        assert (text.split(': deadline has elapsed')[0]).encode() in original
    assert b'"deadline has elapsed".fmt(fmt)' in references[cargo_registry/'tokio-1.53.3/src/time/error.rs']
    sp='authoring/public_publication_v1/source_support.py'
    support=ModuleType('pool_owned_child_author_support');support.__file__=str(runtime/sp)
    exec(compile(inputs[sp],support.__file__,'exec',dont_inherit=True),support.__dict__)
    baseline=inputs['native/host_processes_config_native_jobs.hepta']
    composition=json.loads(inputs['native/host_processes_config_native_jobs_composition.json'])
    assert composition['source']==support.identity(baseline)
    roots={'put':composition['names']['put'],'load':composition['names']['read64']}
    constants=dict(INVALID=0xffffffff,SHORT=0xfffffffe,CALL=0xfffffff0,GROW=0xffffffd0,RESOURCE=0xfffffffc,WAIT=0xffffffdf,
        MAXIMUM=(1<<64)-1,LIMIT=(1<<63)-1,NEGATIVE_ERRNO=(1<<64)-4095,NEG_ESRCH=(1<<64)-3,
        ACTION=256,SHADOW=384,SAVED=512,CHILD=640,ERRIN=768,ERRCHILD=4096,DIAGNOSTIC=1024,EXPECTED=8192)
    for name,word in dict(REQUEST='HPOCQ001',RESPONSE='HPOCR001',STATE='HPOCS001',EFFECT='HPOCX001',ACK='HPOCA001',
        IDENTITY_RESPONSE='HPOIR001',ERRNO_REQUEST='HMDERQ01',ERRNO_RESPONSE='HMDERR01',GROW_MAGIC='HGRWS002').items():
        constants[name]=support.WORD(word)
    phases=('P_LOCK','P_LOCK_PENDING','P_WAIT_PENDING','P_INITIAL_TRY','P_FINAL_TRY','P_SIGNAL_RECHECK','P_APPROVED',
        'P_START_KILL','P_SIGNAL_PIDFD','P_EXPECTED','P_IDENTITY','P_SIGNAL_SEND','P_TIMER_NEW','P_BUDGET_BEFORE',
        'P_WAIT','P_BUDGET_AFTER','P_TIMER_POLL','P_TIMER_DONE','P_TIMER_ELAPSED','P_ERRNO','P_UNLOCK','P_TERMINAL')
    constants.update({name:i for i,name in enumerate(phases,1)})
    path=HERE/'pool_owned_child.pseudo';pseudo=path.read_bytes()
    raw,aliases,proof=support.compile_new(support.tools(hepta),baseline,roots,pseudo.decode()+'\n\n'+literals(),constants,
        'runtime_public_process_pool_owned_child_v1')
    assert all((runtime/n).read_bytes()==v for n,v in inputs.items())
    assert all(p.read_bytes()==v for p,v in references.items())
    assert path.read_bytes()==pseudo and (HERE/'pool_owned_child_reference_pins.json').read_bytes()==pins_raw
    proof.update(schema='hepta.runtime.pool-owned-child-author.v1',aliases=aliases,
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity(pseudo),original_references=PINS,
        fixed_process_time_mutex_sources=json.loads(pins_raw),complete_original_owned_child=support.identity(original),
        original_interval=dict(first_byte=begin,last_byte=end),request_header_bytes=64,response_header_bytes=96,
        original_five_methods=True,original_signal_esrch_success=True,original_signal_error_recheck_priority=True,
        original_unapproved_start_kill=True,original_no_signal_or_try_wait_eintr_retry=True,
        original_timeout_inner_first=True,original_timeout_budget_before_after=True,original_three_second_reap=True,
        original_wait_mutex_held_through_method=True,original_cancel_does_not_retire_child=True,
        child_capability_and_scheduler_are_borrowed_private_authority=True,public_pid_fd_identity_forbidden=True,
        same_process_metadata_anchor_required=True,owned_child_behavior_qualified=False,
        native_child_spawn_qualified=False,native_child_reaper_qualified=False,public_pool_qualified=False,whole_runtime_qualified=False)
    return raw,support.ENCODE(proof),pseudo

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','hepta','rust-library','cargo-registry','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();data=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),a.rust_library.resolve(strict=True),a.cargo_registry.resolve(strict=True))
    a.output.mkdir(mode=0o700,parents=True,exist_ok=False)
    for suffix,raw in zip(('.hepta','_composition.json','.pseudo'),data,strict=True):(a.output/(PREFIX+suffix)).write_bytes(raw)
    print(json.dumps(dict(status='PASS',source=dict(bytes=len(data[0]),sha256=hashlib.sha256(data[0]).hexdigest()))))

if __name__=='__main__':main()
