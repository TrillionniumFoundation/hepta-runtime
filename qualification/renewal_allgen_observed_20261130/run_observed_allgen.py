#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""New observable execution after environment loss; old attempt remains UNKNOWN."""
import argparse
import ctypes
import gzip
import hashlib
import inspect
import io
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

START = time.monotonic()
SELF0 = resource.getrusage(resource.RUSAGE_SELF)
CHILD0 = resource.getrusage(resource.RUSAGE_CHILDREN)
FIELDS = ('cache_hidden49', 'x85', 'z48', 'hidden49', 'logits4', 'scores6',
          'same_z_fused48', 'same_z_unfused48')
GATES = FIELDS[:-1]
WIDTH = dict(x85=85, z48=48, hidden49=49, logits4=4, scores6=6,
             reference_z_fused48=48, reference_z_unfused48=48)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False)+'\n').encode()

def write(path, raw):
    with path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return dict(path=path.name, bytes=len(raw), sha256=sha(raw))

def save(path, value):
    return write(path, json_bytes(value))

def fixed(path, expected, cap=64 << 20):
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        raise ValueError('owned regular source required: '+str(path))
    with path.open('rb') as stream:
        raw = stream.read(cap+1)
    if len(raw)>cap or sha(raw)!=expected:
        raise ValueError('exact source bytes: '+str(path))
    return raw

def state_bytes(state):
    """Exact PR215 State word order, independently serialized without JSON floats."""
    words = []
    def integer(value):
        words.append(struct.pack('<Q', int(value) & ((1<<64)-1)))
    def real(value):
        words.append(struct.pack('<d', value))
    integer(state['tick']); integer(state['budget']); integer(state['broken'])
    integer(state['last_symbol']); real(state['last_reliability'])
    real(state['elapsed']); real(state['charges']); integer(state['terminal'])
    integer(256 if state['submitted'] is None else state['submitted'])
    integer(state['pending'] is not None)
    if state['pending'] is not None:
        integer(state['pending']['source_tick']); integer(state['pending']['due_tick'])
    integer(len(state['history']))
    for event in state['history']:
        integer(event['source_tick']); integer(event['observation_tick'])
        integer(event['observation']); real(event['reliability'])
    return b''.join(words)

def hidden_and_z(np, module, base, X):
    if sys.gettrace() is not None or sys.getprofile() is not None:
        raise ValueError('unused tracing hooks required')
    lines, first = inspect.getsourcelines(module.strict_hidden)
    positions = [first+i for i,line in enumerate(lines)
                 if line.strip()=='hidden[lo:hi, :48] = np.tanh(z)']
    if len(positions)!=1:
        raise ValueError('unique original tanh statement')
    chunks, spans = [], []
    def observe(frame, event, _argument):
        if frame.f_code is not module.strict_hidden.__code__:
            return None
        if event=='line' and frame.f_lineno==positions[0]:
            chunks.append(np.array(frame.f_locals['z'], copy=True))
            spans.append((frame.f_locals['lo'], frame.f_locals['hi']))
        return observe
    sys.settrace(observe)
    try:
        H = module.strict_hidden(base, X)
    finally:
        sys.settrace(None)
    expected = [(i,min(i+128,len(X))) for i in range(0,len(X),128)]
    if spans!=expected or any(z.shape!=(hi-lo,48) for z,(lo,hi) in zip(chunks,spans)):
        raise ValueError('complete original affine chunks')
    return H, np.concatenate(chunks, axis=0)

def child_limits():
    resource.setrlimit(resource.RLIMIT_CPU,(30,31))
    resource.setrlimit(resource.RLIMIT_AS,(1<<30,1<<30))

def timeout(_signal, _frame):
    raise TimeoutError('frozen observable-execution budget exhausted')

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--protocol',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args()
    protocol_raw=args.protocol.read_bytes(); protocol=json.loads(protocol_raw)
    if protocol['status']!='FROZEN_BEFORE_NEW_OBSERVABLE_EXECUTION':
        raise ValueError('new frozen recovery protocol required')
    if sha(Path(__file__).read_bytes())!=protocol['driver_sha256']:
        raise ValueError('new driver identity')
    args.output.mkdir(parents=True,exist_ok=False); out=args.output
    write(out/'PROTOCOL.json',protocol_raw)
    save(out/'CLAIM_BEFORE_WORK.json',dict(protocol_sha256=sha(protocol_raw),
        old_attempt='UNKNOWN_AFTER_ENVIRONMENT_LOSS', old_protocol_sha256=protocol['old_unknown_protocol_sha256'],
        old_work_cost_unknown=True, new_attempt_automatic_retry=False,
        exhaustive_original_GEN=True, no_adaptive_repair=True))
    result=dict(schema='hepta.renewal.observable-allgen-f64.v1',complete=False,
        protocol_sha256=sha(protocol_raw),old_attempt='UNKNOWN_AFTER_ENVIRONMENT_LOSS',
        old_work_cost_unknown=True,total_session_compute_exactly_known=False,
        graphs=[],total_rows=0,native_attempts=0,native_successes=0,native_child_reaped=True,
        graph_generations=0,bellman_evaluations=0,action_selections=0,quality_evaluations=0,
        gradients=0,optimizer_steps=0,weight_edits=0,production_mutations=0,
        old_pr220_replayed=False,old_numeric_gate_changed=False,gen_admission={})
    counts={f:dict(compared_words=0,mismatched_words=0,affected_graphs=0,max_ulp=0,
                   max_absolute_difference=0.) for f in FIELDS}
    hashes={f:{s:hashlib.sha256() for s in ('reference','observed')} for f in FIELDS}
    child=None; vg=None; arithmetic=None; trace_bytes=0; stage='ADMISSION'
    signal.signal(signal.SIGALRM,timeout); signal.signal(signal.SIGXCPU,timeout)
    signal.alarm(900); resource.setrlimit(resource.RLIMIT_CPU,(850,860))
    try:
        if not sys.dont_write_bytecode or 7 not in os.sched_getaffinity(0):
            raise ValueError('original interpreter and CPU7 required')
        os.sched_setaffinity(0,{7})
        for key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS'):
            if os.environ.get(key)!='1':raise ValueError('single-thread environment: '+key)
        for key in ('LD_PRELOAD','LD_AUDIT','PYTHONOPTIMIZE','NPY_DISABLE_CPU_FEATURES','NPY_ENABLE_CPU_FEATURES','NPY_CPU_DISPATCH'):
            if os.environ.get(key):raise ValueError('numeric override: '+key)
        source=Path(protocol['python_source_root']); inputs=Path(protocol['inputs_root'])
        fixed(source/'PROTOCOL_FROZEN.json',protocol['original_protocol_sha256'])
        sys.path[:0]=[str(source),str(source/'vendor')]
        import numpy as np
        import study_io
        import value_graph
        vg=value_graph
        if Path(vg.__file__).resolve()!=(source/'vendor/value_graph.py').resolve():
            raise ValueError('original reference origin')
        admitted=study_io.admit(source/'PROTOCOL_FROZEN.json',inputs)
        if admitted['fit_ids']!=[11,23,37,53,71]:raise ValueError('original parent order')
        result['original_admission']=dict(passed=True,source_pins=len(admitted['source_pins']),
                                          input_pins=len(admitted['input_pins']))
        control_spec=admitted['numeric']['mxcsr']; control_path=inputs/control_spec['path']
        fixed(control_path,control_spec['sha256']); control=ctypes.CDLL(str(control_path))
        control.hepta_read_mxcsr.restype=ctypes.c_uint; control.hepta_read_mxcsr.argtypes=[]
        def budget():
            a=resource.getrusage(resource.RUSAGE_SELF); b=resource.getrusage(resource.RUSAGE_CHILDREN)
            cpu=a.ru_utime+a.ru_stime-SELF0.ru_utime-SELF0.ru_stime+b.ru_utime+b.ru_stime-CHILD0.ru_utime-CHILD0.ru_stime
            if time.monotonic()-START>880 or cpu>840:raise TimeoutError('observable CPU/wall reserve')
            if control.hepta_read_mxcsr()&0xe040:raise ValueError('RN gradual mode changed')
            if trace_bytes>160<<20:raise ValueError('trace byte cap exhausted')
        dispatch=np.lib.introspect.opt_func_info(func_name='^tanh$',signature='float64')
        if dispatch.get('tanh',{}).get('dd',{}).get('current')!='AVX512_SKX':
            raise ValueError('original tanh dispatch')
        result['numeric']=dict(numpy=np.__version__,affinity=sorted(os.sched_getaffinity(0)),
            tanh_dispatch=dispatch,mxcsr_before=int(control.hepta_read_mxcsr()),
            numpy_binary_sha256=sha(Path(np._core._multiarray_umath.__file__).read_bytes()),
            python_binary_sha256=sha(Path(sys.executable).resolve().read_bytes()))
        ctx=study_io.context(admitted); arithmetic=ctx.arithmetic_audit
        native=Path(protocol['native_elf']['path']); fixed(native,protocol['native_elf']['sha256'],8<<20)
        build=json.loads(fixed(protocol['build_receipt']['path'],protocol['build_receipt']['sha256']))
        if not build['complete'] or build['delivery_commit']!=protocol['native_delivery_commit'] or build['elf']['sha256']!=protocol['native_elf']['sha256']:
            raise ValueError('qualified exact native build')
        def raw(array):return np.ascontiguousarray(array,dtype='<f8').tobytes()
        def compare(field,reference,observed,folder):
            nonlocal trace_bytes
            a=np.ascontiguousarray(reference,dtype='<f8'); b=np.ascontiguousarray(observed,dtype='<f8')
            if a.shape!=b.shape or not np.isfinite(a).all() or not np.isfinite(b).all():
                raise ValueError('complete finite comparison: '+field)
            ar=a.tobytes(); br=b.tobytes(); hashes[field]['reference'].update(ar); hashes[field]['observed'].update(br)
            aw=a.view('<u8').ravel(); bw=b.view('<u8').ravel(); indices=np.flatnonzero(aw!=bw)
            report=dict(shape=list(a.shape),compared_words=int(a.size),mismatched_words=len(indices),
                reference_sha256=sha(ar),observed_sha256=sha(br),bit_equal=len(indices)==0,
                max_ulp=0,max_absolute_difference=0.,examples=[])
            if len(indices):
                left=aw[indices]; right=bw[indices]; sign=np.uint64(1<<63)
                ol=np.where(left&sign,~left,left^sign); ort=np.where(right&sign,~right,right^sign)
                ulp=np.maximum(ol,ort)-np.minimum(ol,ort)
                report['max_ulp']=int(ulp.max());report['max_absolute_difference']=float(np.abs(a.ravel()[indices]-b.ravel()[indices]).max())
                p=folder/('DIFF_'+field+'.npz')
                with p.open('xb') as stream:np.savez_compressed(stream,flat_index=indices.astype('<u4'),reference_words=left,observed_words=right)
                delta=p.read_bytes();trace_bytes+=len(delta)
                report['complete_sparse_difference']=dict(path=p.name,bytes=len(delta),sha256=sha(delta))
                for j in range(min(8,len(indices))):
                    i=int(indices[j]);report['examples'].append(dict(row=i//a.shape[1],column=i%a.shape[1],
                        reference_f64_le_hex=int(left[j]).to_bytes(8,'little').hex(),
                        observed_f64_le_hex=int(right[j]).to_bytes(8,'little').hex(),ulp=int(ulp[j])))
            for key in ('compared_words','mismatched_words'):counts[field][key]+=report[key]
            counts[field]['affected_graphs']+=int(bool(len(indices)))
            for key in ('max_ulp','max_absolute_difference'):counts[field][key]=max(counts[field][key],report[key])
            return report
        for fit in admitted['fit_ids']:
            pinned=admitted['fits'][str(fit)]
            base=json.loads(gzip.decompress(fixed(inputs/pinned['model']['path'],pinned['model']['sha256'])))
            head=study_io.head(base);head_sha=sha(raw(head))
            if head.shape!=(4,49) or head_sha!=protocol['head_f64_le_sha256'][str(fit)]:raise ValueError('complete unchanged head')
            with np.load(io.BytesIO(fixed(inputs/pinned['hidden']['path'],pinned['hidden']['sha256'])),allow_pickle=False) as archive:cached=archive['H']
            if cached.dtype!=np.dtype('<f8') or cached.ndim!=2 or cached.shape[1]!=49:raise ValueError('original F64 hidden archive')
            graphs=pinned['graphs'];intervals=sorted((g['row_start'],g['row_end']) for g in graphs)
            if len(graphs)!=32 or len({g['world_index'] for g in graphs})!=32 or len({(g['graph']['path'],g['graph']['sha256']) for g in graphs})!=32:raise ValueError('32 unique original GEN identities')
            if any(not 0<=lo<hi<=len(cached) for lo,hi in intervals) or any(a[1]>b[0] for a,b in zip(intervals,intervals[1:])):raise ValueError('disjoint bounded GEN slices')
            result['gen_admission'][str(fit)]=dict(unique_worlds=32,unique_graphs=32,disjoint_hidden_slices=True,
                archive_total_rows=len(cached),selected_gen_rows=sum(hi-lo for lo,hi in intervals),whole_hidden_archive_evaluated=False,
                full_original_gen_list_sha256=sha(study_io.canonical(graphs).encode()))
            policy=ctx.NumpyPolicy(base);model_json=study_io.canonical(base);fit_rows=0
            for position,original in enumerate(graphs):
                budget();world=original['world_index'];stage='fit_'+str(fit)+'_world_'+str(world)
                folder=out/('fit_'+str(fit))/('gen_'+str(position).zfill(2)+'_world_'+str(world));folder.mkdir(parents=True,exist_ok=False)
                graph=json.loads(gzip.decompress(fixed(inputs/original['graph']['path'],original['graph']['sha256'])))
                states=graph['states'];n=len(states)
                if not 0<n<=1024 or n!=original['row_end']-original['row_start']:raise ValueError('complete original graph rows')
                if sha(study_io.canonical(graph['keys']).encode())!=original['state_order_sha256']:raise ValueError('original key ordering')
                state_hashes=[sha(state_bytes(s)) for s in states]
                if len(set(state_hashes))!=n:raise ValueError('unique exact state identities')
                X,features=vg.semantic_inputs(ctx,graph['public'],policy,states,budget)
                H,Z=hidden_and_z(np,vg,base,X);scores,_belief,logits=vg.strict_scores(head,H)
                reference=dict(x85=X,z48=Z,hidden49=H,logits4=logits,scores6=scores)
                for name,matrix in reference.items():
                    if matrix.shape!=(n,WIDTH[name]) or not np.isfinite(matrix).all():raise ValueError('reference extent: '+name)
                p=folder/'REFERENCE.npz'
                with p.open('xb') as stream:np.savez_compressed(stream,**reference)
                trace=p.read_bytes();trace_bytes+=len(trace)
                public_json=study_io.canonical(graph['public']);states_json=study_io.canonical(states)
                request=dict(profile='hepta.renewal.allgen-supplied-state-f64.v1',checkpoint_json=model_json,
                    expected_checkpoint_sha256=sha(model_json.encode()),expected_head_f64_le_sha256=head_sha,
                    public_json=public_json,expected_public_sha256=sha(public_json.encode()),states_json=states_json,
                    expected_states_json_sha256=sha(states_json.encode()),
                    reference_z_bits=np.ascontiguousarray(Z,dtype='<f8').view('<u8').tolist(),
                    expected_reference_z_f64_le_sha256=sha(raw(Z)))
                payload=study_io.canonical(request).encode()
                if len(payload)>6<<20:raise ValueError('native request byte cap')
                record=dict(fit=fit,world_index=world,original_gen_position=position,rows=n,original_graph=original,
                    features=features,complete_head_sha256=head_sha,state_hashes=state_hashes,
                    reference_trace=dict(path=p.name,bytes=len(trace),sha256=sha(trace)),
                    request_bytes=len(payload),request_sha256=sha(payload))
                save(folder/'REFERENCE_SEALED_BEFORE_NATIVE.json',record)
                result['native_attempts']+=1;begin=time.monotonic();budget()
                child=subprocess.Popen([str(native)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    start_new_session=True,preexec_fn=child_limits)
                result['native_child_reaped']=False
                try:stdout,stderr=child.communicate(payload,timeout=35)
                except subprocess.TimeoutExpired:
                    try:os.killpg(child.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    stdout,stderr=child.communicate(timeout=5);result['native_child_reaped']=True
                    write(folder/'TIMEOUT_STDOUT.bin',stdout);write(folder/'TIMEOUT_STDERR.bin',stderr)
                    raise TimeoutError('native per-graph budget; no retry')
                result['native_child_reaped']=True
                record.update(native_wall_seconds=time.monotonic()-begin,native_returncode=child.returncode,
                    native_stdout=dict(bytes=len(stdout),sha256=sha(stdout)),native_stderr=write(folder/'NATIVE_STDERR.bin',stderr))
                if child.returncode or stderr or len(stdout)>16<<20:
                    write(folder/'FAILED_NATIVE_STDOUT.bin',stdout);save(folder/'FAILED_RECORD.json',record)
                    raise ValueError('native bounded response failure')
                actual=json.loads(stdout)
                if actual['schema']!=request['profile'] or actual['fit']!=fit or len(actual['rows'])!=n:raise ValueError('native full extent/profile')
                for a,b in [('checkpoint_sha256','expected_checkpoint_sha256'),('public_sha256','expected_public_sha256'),('states_json_sha256','expected_states_json_sha256'),('reference_z_f64_le_sha256','expected_reference_z_f64_le_sha256'),('head_f64_le_sha256','expected_head_f64_le_sha256')]:
                    if actual[a]!=request[b]:raise ValueError('native identity: '+a)
                if [r['state_bits_sha256'] for r in actual['rows']]!=state_hashes:raise ValueError('full native state bit order')
                if (actual['mxcsr_before']|actual['mxcsr_after'])&0xe040:raise ValueError('native numeric mode')
                if actual['hidden_forwards']!=n or actual['head_forwards']!=n or actual['tanh_fused_words']!=96*n or actual['tanh_unfused_words']!=96*n:raise ValueError('native work counts')
                for key in ('graph_generations','teacher_representatives','bellman_cache_states','action_selections','gradients','optimizer_steps','weight_writes'):
                    if actual[key]:raise ValueError('unexpected native work: '+key)
                record['native_work']={k:v for k,v in actual.items() if k!='rows'}
                observed={k:np.asarray([r[k] for r in actual['rows']],dtype='<u8').view('<f8') for k in WIDTH}
                for key,matrix in observed.items():
                    if matrix.shape!=(n,WIDTH[key]):raise ValueError('native width: '+key)
                cmp={'cache_hidden49':compare('cache_hidden49',H,cached[original['row_start']:original['row_end']],folder)}
                for key in reference:cmp[key]=compare(key,reference[key],observed[key],folder)
                for key,source_key in [('same_z_fused48','reference_z_fused48'),('same_z_unfused48','reference_z_unfused48')]:cmp[key]=compare(key,H[:,:48],observed[source_key],folder)
                record['comparisons']=cmp;record['full_numeric_gate_passed']=all(cmp[k]['bit_equal'] for k in GATES)
                save(folder/'RESULT.json',record)
                summary=dict(fit=fit,world_index=world,rows=n,path=str(folder.relative_to(out)),
                    full_numeric_gate_passed=record['full_numeric_gate_passed'],mismatch_words={k:cmp[k]['mismatched_words'] for k in FIELDS})
                result['graphs'].append(summary);result['native_successes']+=1;result['total_rows']+=n;fit_rows+=n
                print(json.dumps(summary,sort_keys=True),flush=True)
            if fit_rows!=protocol['rows_per_fit'][str(fit)]:raise ValueError('all original GEN rows per parent')
        if result['total_rows']!=72374 or len(result['graphs'])!=160:raise ValueError('complete original GEN')
        budget();fixed(native,protocol['native_elf']['sha256'],8<<20)
        if args.protocol.read_bytes()!=protocol_raw:raise ValueError('protocol changed')
        if any(vg.WORK[k] for k in ('own_graphs','complete_policy_DPs','own_optimal_DPs')):raise ValueError('unexpected Python graph/DP')
        result['complete']=True;result['full_numeric_gate_passed']=all(counts[k]['mismatched_words']==0 for k in GATES)
        result['same_z_fma_gate_passed']=counts['same_z_fused48']['mismatched_words']==0
        result['scope']='Only original five parents and 160 historical GEN supplied state lists; no graph/action/value/quality or fresh-domain qualification, no all-finite proof, no deployment.'
        stage='COMPLETE_NEW_OBSERVABLE_EXECUTION'
    except BaseException:result['error']=traceback.format_exc()
    finally:
        signal.alarm(0);sys.settrace(None)
        if child is not None and not result['native_child_reaped']:
            try:
                try:os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                stdout,stderr=child.communicate(timeout=5);result['native_child_reaped']=True
                write(out/'CLEANUP_STDOUT.bin',stdout);write(out/'CLEANUP_STDERR.bin',stderr)
            except BaseException as error:result['cleanup_error']=repr(error)
        for key in FIELDS:
            for side in ('reference','observed'):counts[key]['ordered_'+side+'_sha256']=hashes[key][side].hexdigest()
        a=resource.getrusage(resource.RUSAGE_SELF);b=resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(stage=stage,comparisons=counts,trace_bytes_written=trace_bytes,
            observable_wall_seconds_prefinal=time.monotonic()-START,
            observable_own_user_seconds=a.ru_utime-SELF0.ru_utime,observable_own_system_seconds=a.ru_stime-SELF0.ru_stime,
            observable_child_user_seconds=b.ru_utime-CHILD0.ru_utime,observable_child_system_seconds=b.ru_stime-CHILD0.ru_stime,
            peak_rss_kib=a.ru_maxrss,final_serialization_tail_unobserved=True,
            original_graph_work=None if vg is None else dict(vg.WORK),checked_mm_audit=None if arithmetic is None else dict(arithmetic))
        save(out/'RESULT.json',result)
        print(json.dumps({k:result.get(k) for k in ('complete','stage','total_rows','full_numeric_gate_passed','same_z_fma_gate_passed','error')},sort_keys=True),flush=True)
    return 0 if result['complete'] else 1

if __name__=='__main__':raise SystemExit(main())
