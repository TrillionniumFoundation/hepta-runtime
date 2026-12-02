#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Public first, then one fixed comparison of sealed logits; no network forward."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import struct
import subprocess
import sys
import time
import traceback

START=time.monotonic();SELF0=resource.getrusage(resource.RUSAGE_SELF);CHILD0=resource.getrusage(resource.RUSAGE_CHILDREN)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def json_bytes(x):return (json.dumps(x,indent=2,sort_keys=True,allow_nan=False)+'\n').encode()
def write(path,raw):
    with path.open('xb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return dict(path=path.name,bytes=len(raw),sha256=sha(raw))
def save(path,x):return write(path,json_bytes(x))
def fixed(path,want,cap=16<<20):
    path=Path(path)
    if path.is_symlink() or not path.is_file():raise ValueError('regular frozen input: '+str(path))
    with path.open('rb') as stream:raw=stream.read(cap+1)
    if len(raw)>cap or sha(raw)!=want:raise ValueError('frozen bytes: '+str(path))
    return raw
def alarm(_signal,_frame):raise TimeoutError('60-second unary qualification budget')
def child_limits():
    resource.setrlimit(resource.RLIMIT_CPU,(15,20))
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--protocol',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);args=parser.parse_args()
    protocol_raw=args.protocol.read_bytes();p=json.loads(protocol_raw)
    if p['status']!='FROZEN_BEFORE_PUBLIC_AND_ACTUAL_LOGIT_QUALIFICATION':raise ValueError('frozen protocol')
    if sha(Path(__file__).read_bytes())!=p['driver_sha256']:raise ValueError('frozen driver')
    args.output.mkdir(exist_ok=False);out=args.output;write(out/'PROTOCOL.json',protocol_raw)
    result=dict(schema='hepta.renewal.clipped-exp-logit-qualification.v1',complete=False,protocol_sha256=sha(protocol_raw),
        public=None,actual=None,native_calls_attempted=0,native_calls_completed=0,native_child_reaped=True,
        numpy_exp_calls=0,numpy_exp_words=0,native_exp_words=0,model_hidden_forwards=0,model_head_forwards=0,
        new_graphs=0,DP=0,gradients=0,optimizer_steps=0,weight_writes=0,actions=0,quality_measurements=0,
        prior_unknown_attempt=p['prior_unknown_attempt'],prior_known_observable_cost=p['prior_known_observable_cost'],
        exact_total_session_cost_known=False,old_gate_changed=False,production_changes=0)
    save(out/'CLAIM_BEFORE_WORK.json',result)
    child=None;stage='NUMERIC_AND_SOURCE_ADMISSION'
    signal.signal(signal.SIGALRM,alarm);signal.signal(signal.SIGXCPU,alarm);signal.alarm(60)
    resource.setrlimit(resource.RLIMIT_CPU,(50,55))
    try:
        if not sys.dont_write_bytecode or sys.gettrace() is not None or sys.getprofile() is not None:raise ValueError('unmodified Python execution')
        if 7 not in os.sched_getaffinity(0):raise ValueError('CPU7 unavailable')
        os.sched_setaffinity(0,{7})
        for key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS'):
            if os.environ.get(key)!='1':raise ValueError('one numerical thread')
        for key in ('LD_PRELOAD','LD_AUDIT','PYTHONOPTIMIZE','NPY_DISABLE_CPU_FEATURES','NPY_ENABLE_CPU_FEATURES','NPY_CPU_DISPATCH'):
            if os.environ.get(key):raise ValueError('numeric override: '+key)
        import numpy as np
        if np.__version__!='2.3.5':raise ValueError('original NumPy version')
        fixed(Path(sys.executable).resolve(),p['numeric']['python_sha256'],64<<20)
        fixed(np._core._multiarray_umath.__file__,p['numeric']['numpy_sha256'],64<<20)
        dispatch=np.lib.introspect.opt_func_info(func_name='^exp$',signature='float64')
        if dispatch.get('exp',{}).get('dd',{}).get('current')!='AVX512_SKX':raise ValueError('original exp dispatcher')
        mx=p['numeric']['mxcsr'];fixed(mx['path'],mx['sha256']);control=ctypes.CDLL(mx['path'])
        control.hepta_read_mxcsr.restype=ctypes.c_uint;control.hepta_read_mxcsr.argtypes=[]
        def budget():
            if time.monotonic()-START>55:raise TimeoutError('unary qualification reserve')
            if int(control.hepta_read_mxcsr())&0xe040:raise ValueError('RN/gradual control changed')
        budget();result['numeric']=dict(exp_dispatch=dispatch,affinity=sorted(os.sched_getaffinity(0)),mxcsr_before=int(control.hepta_read_mxcsr()),numpy=np.__version__)
        native=Path(p['native_elf']['path']);fixed(native,p['native_elf']['sha256'],8<<20)
        build=json.loads(fixed(p['build_receipt']['path'],p['build_receipt']['sha256']))
        if not build['complete'] or build['delivery_commit']!=p['native_delivery_commit'] or build['elf']['sha256']!=p['native_elf']['sha256']:raise ValueError('qualified native executable')
        inputs=Path(p['inputs_root']);specs=p['input_files']
        def get(key):return fixed(inputs/specs[key]['path'],specs[key]['sha256'])
        def raw(a):return np.ascontiguousarray(a,dtype='<f8').tobytes()
        def compare(name,reference,observed,folder):
            a=np.ascontiguousarray(reference,dtype='<f8');b=np.ascontiguousarray(observed,dtype='<f8')
            if a.shape!=b.shape or not np.isfinite(a).all() or not np.isfinite(b).all():raise ValueError('finite exact extent: '+name)
            aw=a.view('<u8').ravel();bw=b.view('<u8').ravel();idx=np.flatnonzero(aw!=bw)
            r=dict(shape=list(a.shape),compared_words=int(a.size),mismatched_words=len(idx),bit_equal=len(idx)==0,
                reference_sha256=sha(a.tobytes()),observed_sha256=sha(b.tobytes()),max_ulp=0,max_absolute_difference=0.,examples=[])
            if len(idx):
                old=aw[idx];new=bw[idx];sign=np.uint64(1<<63);oa=np.where(old&sign,~old,old^sign);ob=np.where(new&sign,~new,new^sign)
                ulp=np.maximum(oa,ob)-np.minimum(oa,ob);r['max_ulp']=int(ulp.max());r['max_absolute_difference']=float(np.abs(a.ravel()[idx]-b.ravel()[idx]).max())
                d=folder/('DIFF_'+name+'.npz')
                with d.open('xb') as stream:np.savez_compressed(stream,flat_index=idx.astype('<u4'),reference_words=old,observed_words=new)
                data=d.read_bytes();r['complete_sparse_difference']=dict(path=d.name,bytes=len(data),sha256=sha(data))
                for j in range(min(12,len(idx))):r['examples'].append(dict(flat_index=int(idx[j]),reference_f64_le_hex=int(old[j]).to_bytes(8,'little').hex(),observed_f64_le_hex=int(new[j]).to_bytes(8,'little').hex(),ulp=int(ulp[j])))
            return r
        def reference(logits,spans):
            argument=np.empty_like(logits);exp=np.empty_like(logits);belief=np.empty_like(logits);scores=np.empty((len(logits),2))
            for lo,hi in spans:
                argument[lo:hi]=-np.clip(logits[lo:hi],-700,700)
                exp[lo:hi]=np.exp(argument[lo:hi]);result['numpy_exp_calls']+=1;result['numpy_exp_words']+=hi-lo
                belief[lo:hi]=1/(1+exp[lo:hi]);scores[lo:hi,0]=1-2*belief[lo:hi];scores[lo:hi,1]=2*belief[lo:hi]-1
            return dict(argument=argument,exp=exp,belief=belief,scores2=scores)
        def evaluate(label,logits_raw,frame,oracle_raw,spans,sealed=None,old=None):
            nonlocal child
            folder=out/label;folder.mkdir(exist_ok=False);budget()
            logits=np.frombuffer(logits_raw,dtype='<f8');q=np.frombuffer(oracle_raw,dtype='<i8')
            n=len(logits)
            if n!=len(q) or frame!=b'HXPCMP1\0'+struct.pack('<I',n)+logits_raw:raise ValueError('exact frozen frame and oracle')
            ref=reference(logits,spans)
            path=folder/'REFERENCE.npz'
            with path.open('xb') as stream:np.savez_compressed(stream,logits=logits,q=q,**ref)
            refraw=path.read_bytes();save(folder/'REFERENCE_SEALED_BEFORE_NATIVE.json',dict(count=n,frame_sha256=sha(frame),reference_npz_sha256=sha(refraw),spans=spans,native_calls_before=result['native_calls_completed']))
            result['native_calls_attempted']+=1;start=time.monotonic()
            child=subprocess.Popen([str(native)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,preexec_fn=child_limits)
            result['native_child_reaped']=False
            try:stdout,stderr=child.communicate(frame,timeout=20)
            except subprocess.TimeoutExpired:
                try:os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                stdout,stderr=child.communicate(timeout=5);result['native_child_reaped']=True
                write(folder/'TIMEOUT_STDOUT.bin',stdout);write(folder/'TIMEOUT_STDERR.bin',stderr)
                raise TimeoutError('native primitive timeout; no retry')
            result['native_child_reaped']=True
            response=write(folder/'NATIVE_RESPONSE.bin',stdout);err=write(folder/'NATIVE_STDERR.bin',stderr)
            if child.returncode or stderr or len(stdout)!=20+56*n:raise ValueError('native complete primitive response')
            if stdout[:12]!=b'HXPCMR1\0'+struct.pack('<I',n):raise ValueError('native response magic/count')
            before,after=struct.unpack('<II',stdout[12:20])
            if (before|after)&0xe040:raise ValueError('native numerical mode')
            words=np.frombuffer(stdout[20:],dtype='<u8').reshape(n,7)
            if not np.array_equal(words[:,0],logits.view('<u8')):raise ValueError('exact original logit echo')
            observed=dict(argument=words[:,1].view('<f8'),exp=words[:,2].view('<f8'),belief=words[:,3].view('<f8'),scores2=words[:,4:6].view('<f8'))
            comparisons={key:compare(key,ref[key],observed[key],folder) for key in ref}
            q_observed=words[:,6].view('<i8');q_bad=np.flatnonzero(q_observed!=q)
            q_report=dict(count=n,mismatched=int(len(q_bad)),oracle_sha256=sha(q.tobytes()),observed_sha256=sha(np.ascontiguousarray(q_observed).tobytes()))
            if len(q_bad):
                with (folder/'DIFF_Q.npz').open('xb') as stream:np.savez_compressed(stream,index=q_bad,reference=q[q_bad],observed=q_observed[q_bad])
            gate=all(r['bit_equal'] for r in comparisons.values()) and not len(q_bad)
            if sealed is not None:
                target=np.frombuffer(sealed,dtype='<f8').reshape(n,2)
                comparisons['fresh_numpy_vs_sealed_original']=compare('fresh_numpy_vs_sealed_original',target,ref['scores2'],folder)
                comparisons['native_vs_sealed_original']=compare('native_vs_sealed_original',target,observed['scores2'],folder)
                comparisons['failed_native_vs_sealed_original']=compare('failed_native_vs_sealed_original',target,np.frombuffer(old,dtype='<f8').reshape(n,2),folder)
                gate=gate and comparisons['fresh_numpy_vs_sealed_original']['bit_equal'] and comparisons['native_vs_sealed_original']['bit_equal']
                if comparisons['failed_native_vs_sealed_original']['mismatched_words']!=2710:raise ValueError('retained original failure extent')
            result['native_calls_completed']+=1;result['native_exp_words']+=n
            r=dict(complete=True,count=n,passed=bool(gate),q=q_report,comparisons=comparisons,
                numpy_vector_spans=spans,native_response=response,native_stderr=err,
                mxcsr_before=before,mxcsr_after=after,native_wall_seconds=time.monotonic()-start,
                reference_npz=dict(path=path.name,bytes=len(refraw),sha256=sha(refraw)))
            save(folder/'RESULT.json',r);print(json.dumps(dict(stage=label,count=n,passed=bool(gate),q_mismatches=len(q_bad),word_mismatches={k:v['mismatched_words'] for k,v in comparisons.items()}),sort_keys=True),flush=True)
            budget();return r
        stage='PUBLIC_FIXED_CONTROL'
        public_input=get('public_input');n=len(public_input)//8
        if n!=99126:raise ValueError('complete fixed public control set')
        result['public']=evaluate('public',public_input,get('public_frame'),get('public_q'),[(0,n)])
        if not result['public']['passed']:raise ValueError('public word/index gate failed; actual evaluation prohibited')
        stage='ACTUAL_SEALED_LOGITS_ONLY'
        offsets=json.loads(get('actual_graph_offsets'));spans=[(row['start'],row['end']) for row in offsets]
        if len(spans)!=160 or spans[0][0]!=0 or spans[-1][1]!=72374 or any(a[1]!=b[0] for a,b in zip(spans,spans[1:])):raise ValueError('complete original graph vector spans')
        result['actual']=evaluate('actual',get('actual_input'),get('actual_frame'),get('actual_q'),spans,
            get('actual_reference_scores2'),get('actual_failed_native_scores2'))
        fixed(native,p['native_elf']['sha256'],8<<20)
        if args.protocol.read_bytes()!=protocol_raw:raise ValueError('frozen protocol changed')
        result['complete']=True;result['actual_score_word_gate_passed']=result['actual']['passed']
        result['scope']='Fixed public controls and all already sealed original GEN logits only. No new encoder/head/graph/DP, no weight change or model-quality claim. Prior whole native gate remains failed; integrated pipeline requires its own receipt.'
        result['numeric']['mxcsr_after']=int(control.hepta_read_mxcsr());stage='COMPLETE_FIXED_UNARY_COMPARISON'
    except BaseException:result['error']=traceback.format_exc()
    finally:
        signal.alarm(0)
        if child is not None and not result['native_child_reaped']:
            try:
                try:os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                stdout,stderr=child.communicate(timeout=5);result['native_child_reaped']=True
                write(out/'CLEANUP_STDOUT.bin',stdout);write(out/'CLEANUP_STDERR.bin',stderr)
            except BaseException as error:result['cleanup_error']=repr(error)
        a=resource.getrusage(resource.RUSAGE_SELF);b=resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(stage=stage,observable_wall_seconds_prefinal=time.monotonic()-START,
            own_user_seconds=a.ru_utime-SELF0.ru_utime,own_system_seconds=a.ru_stime-SELF0.ru_stime,
            child_user_seconds=b.ru_utime-CHILD0.ru_utime,child_system_seconds=b.ru_stime-CHILD0.ru_stime,
            peak_rss_kib=a.ru_maxrss,final_serialization_tail_unobserved=True)
        save(out/'RESULT.json',result);print(json.dumps({k:result.get(k) for k in ('complete','stage','actual_score_word_gate_passed','error')},sort_keys=True),flush=True)
    return 0 if result['complete'] else 1

if __name__=='__main__':raise SystemExit(main())
