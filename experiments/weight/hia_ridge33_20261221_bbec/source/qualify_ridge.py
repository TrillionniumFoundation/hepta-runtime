"""Synthetic qualification of fixed native LDL-transpose; no test-set access."""
import os
for _key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS'):
    os.environ[_key]='1'
import argparse
import ctypes
import json
from pathlib import Path
import resource
import struct
import time
import traceback
import numpy as np

from layout import *
from generate_ridge import source_text
from native_harness import configure_sources,build,execute,need,sha,save
from reference_ridge import reference


def pack(m,g):
    need(m.shape==(N,N) and g.shape==(N,RHS),'Fixed matrix shapes')
    return struct.pack('<8Q',RIDGE_MAGIC,1,N,RHS,8,0,0,0)+np.asarray(m,dtype='<f8').tobytes()+np.asarray(g,dtype='<f8').tobytes()


def cases():
    result=[];rng=np.random.default_rng(20261221)
    def add(name,m,g,status=0):
        result.append({'name':name,'wire':pack(m,g),'work_bytes':WORK_BYTES,'out_bytes':OUTPUT_BYTES,'status':status})
    eye=np.eye(N,dtype=np.float64);g=rng.normal(size=(N,RHS))
    add('identity',eye,g)
    add('dyadic_diagonal',np.diag(np.exp2(np.arange(N)%19-9)),g)
    h=rng.normal(size=(64,N));m=h.T@h/64+0.01*eye
    add('dense_full_rank_ridge',m,g)
    h=rng.integers(-2,3,size=(64,4)).astype(np.float64)@rng.integers(-2,3,size=(4,N)).astype(np.float64)
    add('rank4_features_plus_ridge',h.T@h/64+0.01*eye,g)
    add('zero_features_plus_ridge',0.01*eye,g)
    add('wide_dyadic_spd',np.diag(np.exp2(np.arange(N)*2-32)),g)
    signed=eye.copy();signed[0,1]=-0.0
    add('symmetric_opposite_signed_zeros',signed,g)
    m=eye.copy();m[-1,-1]=0;add('last_zero_pivot',m,g,5)
    m=eye.copy();m[0,0]=-1;add('negative_first_pivot',m,g,5)
    m=eye.copy();m[0,1]=m[1,0]=2;add('indefinite_second_pivot',m,g,5)
    add('rank1_without_ridge',np.ones((N,N)),g,5)
    m=eye.copy();m[0,1]=0.01;add('asymmetric_input',m,g,4)
    m=eye.copy();m[0,0]=np.inf;add('infinite_matrix',m,g,3)
    badg=g.copy();badg[-1,-1]=np.nan;add('last_rhs_nan',eye,badg,3)
    badg=g.copy();badg[-1,-1]=np.inf;add('last_rhs_infinite',eye,badg,3)
    m=eye.copy();m[0,0]=np.nextafter(0.0,1.0);m[0,1]=m[1,0]=np.finfo(float).max
    add('factor_division_overflow',m,g,6)
    m=eye.copy();m[0,1]=m[1,0]=-1;m[1,1]=2
    huge=np.zeros((N,RHS));huge[0,0]=huge[1,0]=np.finfo(float).max
    add('forward_overflow',m,huge,6)
    m=eye.copy();m[0,0]=2;m[0,1]=m[1,0]=-4;m[1,1]=9
    huge=np.zeros((N,RHS));huge[1,0]=np.finfo(float).max
    add('backward_overflow',m,huge,6)
    base=result[0]
    for name,at,new in [('bad_magic',0,0),('bad_version',8,2),('bad_dimension',16,N+1),
                        ('bad_rhs_count',24,RHS+1),('bad_word_width',32,4),('reserved',56,1)]:
        raw=bytearray(base['wire']);struct.pack_into('<Q',raw,at,new)
        result.append(dict(base,name=name,wire=bytes(raw),status=1))
    result.extend([dict(base,name='short_input',wire=base['wire'][:-1],status=2),
                   dict(base,name='extra_input',wire=base['wire']+b'\0',status=2),
                   dict(base,name='short_workspace',work_bytes=WORK_BYTES-1,status=2),
                   dict(base,name='extra_workspace',work_bytes=WORK_BYTES+1,status=2),
                   dict(base,name='short_output',out_bytes=OUTPUT_BYTES-1,status=2),
                   dict(base,name='extra_output',out_bytes=OUTPUT_BYTES+1,status=2)])
    return result


def numerical(raw,output):
    m=np.frombuffer(raw,dtype='<f8',count=M_WORDS,offset=RIDGE_HEADER).reshape(N,N)
    g=np.frombuffer(raw,dtype='<f8',count=G_WORDS,offset=RIDGE_HEADER+8*M_WORDS).reshape(N,RHS)
    native=np.frombuffer(output,dtype='<f8',count=G_WORDS,offset=RIDGE_HEADER).reshape(N,RHS)
    reference=np.linalg.solve(m,g)
    residual=float(np.linalg.norm(m@native-g,ord=np.inf))
    scale=float(np.linalg.norm(m,ord=np.inf)*np.linalg.norm(native,ord=np.inf)+np.linalg.norm(g,ord=np.inf))
    difference=float(np.linalg.norm(native-reference,ord=np.inf))
    relative=difference/max(float(np.linalg.norm(reference,ord=np.inf)),1e-300)
    backward=residual/max(scale,1e-300)
    need(backward<=5e-13 and relative<=2e-9,'Synthetic numerical accuracy thresholds')
    return {'numpy_version':np.__version__,'matrix_condition_2':float(np.linalg.cond(m)),
            'residual_inf':residual,'scaled_backward_error_inf':backward,
            'numpy_solution_max_abs_difference':float(np.max(np.abs(native-reference))),
            'numpy_solution_relative_inf_difference':relative,
            'backward_error_limit':5e-13,'relative_solution_limit':2e-9,
            'native_solution_sha256':sha(native.tobytes()),'numpy_solution_sha256':sha(reference.tobytes())}


def main(out):
    wall,cpu=time.perf_counter_ns(),time.process_time_ns();child=resource.getrusage(resource.RUSAGE_CHILDREN)
    out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    src=out/'source_at_execution';src.mkdir()
    for p in sorted(Path(__file__).resolve().parent.glob('*.py')):(src/p.name).write_bytes(p.read_bytes())
    result={'passed':False,'native_calls':0,'cases':[],'N':N,'rhs':RHS,
            'real_training_statistics_used':False,'model_test_forward_calls':0,
            'compiler_modified':False,'production_profile_modified':False,
            'scope':'Fixed F64 sequential LDL-transpose synthetic qualification; not a quality experiment'}
    try:
        pinned=configure_sources();save(out/'INPUTS.json',pinned)
        fixtures=cases();save(out/'FROZEN_CASES.json',[{'name':x['name'],'wire_sha256':sha(x['wire']),
              'work_bytes':x['work_bytes'],'out_bytes':x['out_bytes'],'expected_status':x['status']} for x in fixtures])
        start=time.perf_counter_ns()
        handle,identity=build(source_text().encode(),RIDGE_TARGET,max(INPUT_BYTES,WORK_BYTES,OUTPUT_BYTES)+4096,out,pinned)
        result.update(identity);result['build_wall_ns']=time.perf_counter_ns()-start
        fn=getattr(handle,RIDGE_TARGET);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;fn.restype=ctypes.c_uint64
        for ordinal,fixture in enumerate(fixtures):
            scratch=b'\xa5'*fixture['work_bytes'];initial=b'\xa5'*fixture['out_bytes']
            start=time.process_time_ns();status,ew,eo=reference(fixture['wire'],scratch,initial)
            ref_cpu=time.process_time_ns()-start
            need(status==fixture['status'],'Frozen expected status: '+fixture['name'])
            record,outputs=execute(fn,[fixture['wire'],scratch,initial],[True,False,False],
                  status,[fixture['wire'],ew,eo],out,ordinal,fixture['name'])
            record['reference_cpu_ns']=ref_cpu
            if status==0:record['numerical']=numerical(fixture['wire'],outputs[2])
            result['cases'].append(record);result['native_calls']+=1
        result['passed']=True
    except BaseException as error:
        result['error']={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()}
        raise
    finally:
        now=resource.getrusage(resource.RUSAGE_CHILDREN)
        result['total_wall_ns']=time.perf_counter_ns()-wall;result['total_cpu_ns']=time.process_time_ns()-cpu
        result['child_cpu_seconds']=now.ru_utime+now.ru_stime-child.ru_utime-child.ru_stime
        save(out/'RESULT.json',result)
        print(json.dumps({k:v for k,v in result.items() if k!='cases'}),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True)
    main(parser.parse_args().output)
