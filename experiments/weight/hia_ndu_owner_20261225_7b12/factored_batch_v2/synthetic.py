# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Finite exact-reference qualification, malformed inputs and late failure."""
import argparse
from fractions import Fraction as F
import hashlib
import json
import os
from pathlib import Path
import struct
import time
from contract import *
from native import Kernel

def interval(f):return (f.numerator*Q//f.denominator,-((-f.numerator*Q)//f.denominator))

def fixture(mode):
    groups=[];words=[]
    def add(kind,vals,shape):
        idx=len(groups);groups.append({'kind':kind,'offset':len(words)//2,'scalars':len(vals),'shape':shape})
        for v in vals:words.extend(interval(F(v)))
        return idx
    dense=mode in ('dense','reset')
    for _ in range(6):add('transition',[F(1,33) if dense else F(int(i==j)) for i in range(33) for j in range(33)],[33,33])
    cost=F(1,100) if dense else F(0);add('cost',[cost],[1])
    terminal=add('terminal',[F(0)]*33+[F(-1)]*33+[F(1)]*33,[3,33])
    ones=add('emission',[F(1)]*33,[33]);third=add('emission',[F(1,3)]*33,[33]) if mode in ('branches','reset') else None
    nodes=[{'tick':r,'legal_mask':51,'terminal':terminal,'branches':{}} for r in range(3)]
    for root in range(3):
        previous=root
        for tick in range(root+1,7):
            child=len(nodes);nodes.append({'tick':tick,'legal_mask':49 if tick==6 else 51,'terminal':terminal,'branches':{}})
            nodes[previous]['branches']={'1':[{'child':child,'emission':ones}]}
            if previous==root and third is not None:
                if mode=='branches':nodes[previous]['legal_mask']=55;nodes[previous]['branches']={'1':[{'child':child,'emission':third} for _ in range(3)],'2':[{'child':child,'emission':ones}]}
                else:nodes[previous]['legal_mask']=59;nodes[previous]['branches']={'1':[{'child':child,'emission':ones}],'3':[{'child':child,'emission':third} for _ in range(3)]}
            previous=child
    program={'groups':groups,'nodes':nodes,'transitions':list(range(6)),'cost':6,'root_nodes':[0,1,2]}
    raw=struct.pack('<%dq'%len(words),*words);chunks=physical_parameters(raw)
    ids={k:hashlib.sha256(('synthetic-'+mode+'-'+k).encode()).hexdigest() for k in ['program','exact_parameter_stream','scientific_protocol','model','world','source_control','reference','owner','manifest']}
    ids['program']=pin(json.dumps(program,sort_keys=True).encode())['sha256'];ids['physical_parameters']=pin(b''.join(chunks))['sha256']
    return pack_plan(program,chunks,ids),chunks

def write(path,value):
    raw=(json.dumps(value,sort_keys=True,indent=2)+'\n').encode()
    with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',required=True);a=ap.parse_args();here=Path(__file__).resolve().parent
    frozen=json.loads((here/'QUALIFICATION_FREEZE.json').read_bytes())
    for name,pinned in frozen['files'].items():assert pin((here/name).read_bytes())==pinned,name
    out=Path(a.out);out.mkdir(parents=True,exist_ok=False);counter=0;steps=0;cases=[];rejections=[];kernel=None
    write(out/'START.json',{'qualification_freeze':pin((here/'QUALIFICATION_FREEZE.json').read_bytes()),'native_calls':[0,frozen['native_call_upper']],'original_model_or_DP_calls':0})
    cpu,wall=time.process_time_ns(),time.monotonic_ns();result={'completed':False,'original_model_or_DP_calls':0,'new_worlds':0}
    def call(p,chunks,s,label):
        nonlocal counter
        if kernel.attempts>=frozen['native_call_upper']:raise RuntimeError('frozen native-call budget')
        write(out/('CALL_%04d_INTENT.json'%counter),{'label':label,'native_calls_total':[counter,counter+1],'plan':pin(p),'chunks':[pin(x) for x in chunks],'input_state':pin(s)})
        rc,output,trace=kernel.invoke(p,chunks,s)
        write(out/('CALL_%04d_RESULT.json'%counter),{'status':rc,'output':pin(output),'trace':pin(trace),'native_calls_total':counter+1})
        counter+=1;return rc,output,trace
    try:
        kernel=Kernel(frozen['elf_path'],frozen['elf'])
        for case,(mode,root,uniform) in enumerate([('identity',0,False),('identity',1,False),('dense',2,True),('branches',0,True),('reset',1,True)]):
            p,chunks=fixture(mode);params=validate_bank(p,chunks)
            belief=[interval(F(1,33))]*33 if uniform else [(Q, Q)]+[(0,0)]*32
            s=initial(p,case,root,belief);calls_before=counter;states=0
            while u(s,24)!=2:
                expected=[];cursor=s
                for _ in range(BATCH):
                    cursor=step(p,params,cursor);expected.append(cursor);steps+=1
                    if u(cursor,24)==2:break
                rc,actual,trace=call(p,chunks,s,mode+'-root'+str(root))
                assert rc==len(expected)<<16,(case,rc)
                assert actual==expected[-1],(case,'last state')
                assert u(trace,0)==MAGIC_TRACE and u(trace,8)==2 and u(trace,16)==len(expected) and u(trace,24)==BATCH
                assert [u(trace,32+j*8) for j in range(8)]==[case,u(s,48),u(actual,48),int(u(actual,24)==2),u(s,16),STATE_BYTES,TRACE_HEADER,0]
                assert trace[96:128]==bytes.fromhex(PROFILE_SHA) and trace[128:256]==actual[128:256]
                for j,e in enumerate(expected):assert trace[TRACE_HEADER+j*STATE_BYTES:TRACE_HEADER+(j+1)*STATE_BYTES]==e,(case,j)
                assert trace[TRACE_HEADER+len(expected)*STATE_BYTES:]==bytes((BATCH-len(expected))*STATE_BYTES)
                states+=len(expected);s=actual
            if mode=='identity':
                assert pair(s,frame_at(0)+1120)==(0,0)
                assert pair(s,frame_at(0)+1136)==(Q,Q)
                assert pair(s,frame_at(0)+1120+4*16)==(-Q,-Q)
                assert pair(s,frame_at(0)+1120+5*16)==(Q,Q)
                assert u(s,80)==1 and u(s,88)==1
            cases.append({'mode':mode,'root':root,'native_calls':counter-calls_before,'full_state_equalities':states,'selected':u(s,80),'certified':bool(u(s,88))})
        p,chunks=fixture('identity');s=initial(p,0,0,[(Q,Q)]+[(0,0)]*32)
        mutations=[]
        def planword(label,at,value):
            x=bytearray(p);put(x,at,value);mutations.append((label,bytes(x),chunks,s,0))
        planword('wrong_magic',0,0);planword('count_outside_bound',16,401);planword('generation_zero',480,0)
        planword('wrong_group_shape',group_at(0)+16,1088);planword('wrong_mask',node_at(0)+8,49)
        planword('cyclic_edge',node_at(0)+64,0);planword('unused_node_nonzero',node_at(18),1)
        for label,at,value in [('state_identity',128,0),('initial_nonzero_scratch',frame_at(0)+48,1),('invalid_mass',frame_at(0)+64,Q+1)]:
            x=bytearray(s);put(x,at,value);mutations.append((label,p,chunks,bytes(x),0))
        for label,word,value in [('negative_zero',0,1<<63),('nan',0,0x7ff8000000000000),('negative_transition',0,encode(-1)),('unnormalized_transition',0,encode(0))]:
            cs=list(chunks);x=bytearray(cs[0]);put(x,8*word,value);cs[0]=bytes(x);mutations.append((label,p,tuple(cs),s,0))
        cs=list(chunks);cs[1]=cs[1][:-8];mutations.append(('missing_chunk_word',p,tuple(cs),s,0))
        # The first two internal transitions complete, then fuel cursor rejects.
        late=bytearray(step(p,validate_bank(p,chunks),s));put(late,48,8189)
        mutations.append(('late_step_counter',p,chunks,bytes(late),2))
        for label,pp,cc,ss,prefix in mutations:
            rc,output,trace=call(pp,cc,ss,label)
            assert rc&65535 and rc>>16==prefix,(label,rc,prefix)
            assert output==b'\xa5'*STATE_BYTES and trace==b'\xa5'*TRACE_BYTES,label
            rejections.append({'case':label,'code':rc&65535,'internal_success_prefix':rc>>16,'external_output_unchanged':True})
        result.update(completed=True,cases=cases,rejections=rejections)
    except Exception as e:
        result['error']={'type':type(e).__name__,'message':str(e)}
        import traceback
        (out/'TRACEBACK.txt').write_text(traceback.format_exc())
    finally:
        result.update(native_calls=counter,synthetic_reference_steps=steps,self_cpu_ns=time.process_time_ns()-cpu,wall_ns=time.monotonic_ns()-wall)
        if kernel is not None:
            result.update(native_calls=[kernel.calls,kernel.attempts],durably_receipted_native_calls=counter,native_cpu_ns=kernel.cpu_ns,native_wall_ns=kernel.wall_ns)
            kernel.close()
        write(out/'RESULT.json',result);print(json.dumps(result,sort_keys=True))
    if not result['completed']:raise SystemExit(1)

if __name__=='__main__':main()
