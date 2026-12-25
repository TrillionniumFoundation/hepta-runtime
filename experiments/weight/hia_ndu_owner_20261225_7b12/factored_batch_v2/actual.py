# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One frozen original case per process; no retry of a pending owner request."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import resource
import struct
import sys
import time
import traceback
from contract import *
from admit import arguments,save

def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def prepare(here,frozen,case):
    source=here.parent/'inputs_factored_v3';raws={}
    for n,expected in frozen['actual_inputs'].items():
        raws[n]=(source/n).read_bytes();assert pin(raws[n])==expected,n
    program=json.loads(raws['PROGRAM.private.json']);reference=json.loads(raws['REFERENCE_VALUES.private.json']);record=reference['cases'][case]
    raw=raws['PARAMETERS.q48le'];assert struct.unpack_from('<8sIHH',raw)==(b'HPTFCQ48',15841,48,0)
    chunks=physical_parameters(raw[16:])
    physical=pin(b''.join(chunks));assert physical==frozen['physical_parameters']
    identities={'program':pin(raws['PROGRAM.private.json'])['sha256'],'physical_parameters':physical['sha256'],
        'exact_parameter_stream':program['exact_parameter_stream_sha256'],'scientific_protocol':program['protocol']['sha256'],
        'model':program['model']['sha256'],'world':program['world']['sha256'],'source_control':program['source_control']['sha256'],
        'reference':pin(raws['REFERENCE_VALUES.private.json'])['sha256'],'owner':frozen['owner_sha256'],'manifest':frozen['manifest_sha256']}
    p=pack_plan(program,chunks,identities);params=validate_bank(p,chunks)
    assert pin(p)==frozen['packed_plan']
    s=initial(p,case,record['root'],record['belief_Q48'])
    assert pin(s)==frozen['cases'][case]['initial_state']
    return p,chunks,params,s,record

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--case',type=int,required=True);ap.add_argument('--out',required=True);a=ap.parse_args()
    here=Path(__file__).resolve().parent;frozen=json.loads((here/'ACTUAL_FREEZE.json').read_bytes());assert 0<=a.case<12
    for n,expected in frozen['files'].items():assert pin((here/n).read_bytes())==expected,n
    for n,expected in frozen['reused_files'].items():assert pin((here.parent/n).read_bytes())==expected,n
    run_root=Path(frozen['run_root']).resolve();out=Path(a.out).resolve()
    assert out==run_root/('case%02d'%a.case),'fixed one-shot case owner path'
    if a.case:
        first=json.loads((run_root/'case00/RESULT.json').read_bytes());start0=json.loads((run_root/'case00/START.json').read_bytes())
        assert first['completed'] and first['lease_released'] and start0['freeze']==pin((here/'ACTUAL_FREEZE.json').read_bytes()),'first-case qualification gate'
    run_root.mkdir(parents=True,exist_ok=True);slot=None
    for slot_index in range(frozen['maximum_parallel_cases']):
        handle=(run_root/('execution-slot-%d.lock'%slot_index)).open('a+b')
        try:fcntl.flock(handle.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB);slot=handle;break
        except BlockingIOError:handle.close()
    if slot is None:raise RuntimeError('two execution slots occupied; no case dispatch')
    out.mkdir(parents=True,exist_ok=False)
    planned=frozen['cases'][a.case];save(out/'START.json',{'freeze':pin((here/'ACTUAL_FREEZE.json').read_bytes()),'case':a.case,'planned':planned,'native_calls':[0,planned['native_batches']],'historical_v1_status':'UNKNOWN_NO_REPLAY'})
    cpu,wall=time.process_time_ns(),time.monotonic_ns();child=resource.getrusage(resource.RUSAGE_CHILDREN)
    service=None;lease=None;confirmed=0;attempts=0;steps=0;enters=0;leaves=0;ledger=[]
    result={'completed':False,'case':a.case,'phase':'input_binding','original_E6_Actor_calls':0,'original_Bayes_DP_calls':0,'new_worlds':0,'new_gradients':0,'original_E6_weight_updates':0,'new_factored_native_queries':1,'new_interval_reference_queries':1,'pure_native_cpu_ns':None,'native_cpu_scope':'official API does not expose pure kernel CPU; children CPU includes child lifecycle'}
    try:
        p,chunks,params,state,reference=prepare(here,frozen,a.case)
        save(out/'PLAN.private.bin',p);save(out/'INITIAL.private.bin',state)
        root=here.parent/'compiler_62649';sys.path.insert(0,str(root))
        from hepta.hia_agent_contract import installation_manifest
        from hepta.hia_agent_service import HIAAgentService
        assert installation_manifest()==frozen['installation']
        admission=json.loads(Path(frozen['admission_result_path']).read_bytes());assert pin(Path(frozen['admission_result_path']).read_bytes())==frozen['admission_result']
        assert admission['completed'] and admission['lease_released']
        service=HIAAgentService(admission['state_root'],artifact_roots=(admission['artifact_root'],))
        lease=service.acquire_slot(admission['target_slot']);assert lease['artifact']==admission['native_artifact'];save(out/'LEASE.json',lease)
        result['phase']='native_batches';trace_path=out/'TRACE.private.bin'
        with trace_path.open('xb') as stream:
            while u(state,24)!=2:
                if attempts>=planned['native_batches']:raise RuntimeError('frozen per-case native-call budget')
                expected=[];cursor=state
                for _ in range(BATCH):
                    if u(cursor,16)==2:
                        fa=frame_at(u(cursor,40)-1)
                        if u(cursor,fa)==0:
                            enters+=1
                            if u(p,node_at(u(cursor,fa+8)))==6:leaves+=1
                    cursor=step(p,params,cursor);expected.append(cursor);steps+=1
                    if u(cursor,24)==2:break
                intent={'case':a.case,'batch':attempts,'lease':lease,'plan':pin(p),'physical_parameters':frozen['physical_parameters'],'input_state':pin(state),'expected_steps':len(expected),'reference_steps_completed':steps,'native_calls':[confirmed,attempts+1]}
                save(out/('BATCH_%04d_INTENT.json'%attempts),intent);attempts+=1
                invoked=service.invoke_lease(lease,TARGET,arguments(p,chunks,state))
                if not(invoked['status']=='returned' and invoked.get('termination_confirmed') is True):raise RuntimeError('official native invocation not confirmed returned')
                confirmed+=1
                assert invoked['artifact']==lease['artifact'] and invoked['generation']==lease['generation']
                assert invoked['values']==[len(expected)<<16],('native status',invoked['values'])
                buffers={r['argument']:service.store.get(r['artifact'])[0] for r in invoked['buffers']};actual,trace=buffers[6],buffers[7]
                assert len(actual)==STATE_BYTES and actual==expected[-1]
                assert len(trace)==TRACE_BYTES and u(trace,0)==MAGIC_TRACE and u(trace,8)==2 and u(trace,16)==len(expected) and u(trace,24)==BATCH
                assert [u(trace,32+8*j) for j in range(8)]==[a.case,u(state,48),u(actual,48),int(u(actual,24)==2),u(state,16),STATE_BYTES,TRACE_HEADER,0]
                assert trace[96:128]==bytes.fromhex(PROFILE_SHA) and trace[128:256]==actual[128:256]
                for j,exp in enumerate(expected):
                    native=trace[TRACE_HEADER+j*STATE_BYTES:TRACE_HEADER+(j+1)*STATE_BYTES]
                    assert native==exp,('full-state mismatch',a.case,attempts,j)
                    validate_state(p,native,allow_done=True)
                assert trace[TRACE_HEADER+len(expected)*STATE_BYTES:]==bytes((BATCH-len(expected))*STATE_BYTES)
                stream.write(trace[TRACE_HEADER:TRACE_HEADER+len(expected)*STATE_BYTES]);stream.flush();os.fsync(stream.fileno())
                row={'case':a.case,'batch':attempts-1,'native_calls':confirmed,'logical_steps':steps,'output':pin(actual),'trace':pin(trace),'invocation':invoked}
                save(out/('BATCH_%04d_RESULT.json'%(attempts-1)),row);ledger.append(row);state=actual
                if attempts%16==0:print(json.dumps({'case':a.case,'native_batches':confirmed,'logical_steps':steps,'phase':'validated'}),flush=True)
        assert attempts==confirmed==planned['native_batches'] and steps==planned['logical_steps']
        assert enters==planned['enter_nodes'] and leaves==planned['terminal_nodes']
        values={};certified=bool(u(state,88));selected=u(state,80)
        for action,item in reference['values'].items():
            a0=int(action);lo,hi=pair(state,frame_at(0)+1120+16*a0);expected=item['Q48'];assert lo<=expected[0]<=expected[1]<=hi,(a.case,a0,'reference enclosure')
            values[action]={'native_Q48':[lo,hi],'reference_Q48':expected,'enclosed':True,'width_units':hi-lo}
        if certified:assert selected==reference['selected_action']
        else:assert selected==255
        save(out/'FINAL.private.bin',state)
        release=service.release_slot(lease);assert release['released'];save(out/'RELEASE.json',release);lease=None
        assert installation_manifest()==frozen['installation']
        result.update(completed=True,phase='validated',root=reference['root'],belief=reference['belief'],selected_action=selected,certified=certified,reference_selected_action=reference['selected_action'],values=values,full_state_equalities=steps,full_reference_action_enclosures=len(values),terminal_input_constraints_checked=leaves,lease_released=True,trace=pin(trace_path.read_bytes()),final_state=pin(state),plan=pin(p),parameter_stream=frozen['physical_parameters'])
    except Exception as e:
        result['error']={'type':type(e).__name__,'code':getattr(e,'code',None),'detail':'Retained private traceback; no raw input body in public summary.'};(out/'TRACEBACK.private.txt').write_text(traceback.format_exc())
    finally:
        if lease is not None and service is not None:
            try:
                release=service.release_slot(lease);save(out/'FAILURE_RELEASE.json',release);result['lease_released']=release['released']
            except Exception as e:result['lease_release_unknown']={'type':type(e).__name__}
        if service is not None:service.close()
        slot.close()
        after=resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(native_calls_range=[confirmed,attempts],interval_reference_steps=steps,enter_nodes=enters,terminal_nodes=leaves,self_cpu_ns=time.process_time_ns()-cpu,wall_ns=time.monotonic_ns()-wall,children_cpu_seconds=(after.ru_utime+after.ru_stime)-(child.ru_utime+child.ru_stime))
        save(out/'RESULT.json',result)
        print(json.dumps({k:result[k] for k in ['completed','case','phase','native_calls_range','interval_reference_steps','wall_ns','self_cpu_ns','children_cpu_seconds']},sort_keys=True),flush=True)
    if not result['completed']:raise SystemExit(1)

if __name__=='__main__':main()
