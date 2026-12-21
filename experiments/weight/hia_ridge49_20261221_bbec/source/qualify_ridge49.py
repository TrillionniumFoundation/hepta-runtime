"""Compile fixed HIA49 and qualify buffers, masks-derived systems and Q147 F32."""
import os
for _key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS'):
    os.environ[_key]='1'
import argparse,ctypes,json,resource,time,traceback
from pathlib import Path
import numpy as np
from safetensors.numpy import load_file,save_file
from layout import *
from generate_ridge import source_text
from native_harness import configure_sources,build,execute,need,sha,save
from reference_ridge import reference
from problem_io import numbers,parse_case,encoded,endpoint,bit_compare
from synthetic_cases import cases


def main(out):
    wall,cpu=time.perf_counter_ns(),time.process_time_ns();child=resource.getrusage(resource.RUSAGE_CHILDREN)
    out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    root=Path(__file__).resolve().parent;src=out/'source_at_execution';src.mkdir()
    for p in sorted(root.glob('*.py')):(src/p.name).write_bytes(p.read_bytes())
    result={'passed':False,'native_call_attempts':0,'native_calls_verified':0,'cases':[],
        'N':N,'rhs':RHS,'real_statistics_used':False,'model_forward_calls':0,
        'compiler_modified':False,'production_profile_modified':False,
        'scope':'Fixed49 numerical and buffer qualification; synthetic masks remain host-derived',
        'full_divider_suite_repeated':False,'original33_changed':False}
    try:
        prior=root.parent/'native-ridge33'
        need((root/'generate_division.py').read_bytes()==(prior/'generate_division.py').read_bytes(),'Reuse byte-identical qualified divider generator')
        prior_div=json.loads((prior/'division_attempt4/RESULT.json').read_text())
        need(prior_div['passed'],'Prior divider qualification')
        result['prior_division_result_sha256']=sha((prior/'division_attempt4/RESULT.json').read_bytes())
        pinned=configure_sources();save(out/'COMPILER_INPUTS.json',pinned)
        fixtures,provenance,parent=cases();save(out/'SYNTHETIC_MASK_PROVENANCE.json',provenance)
        save(out/'FROZEN_CASES.json',[{'name':x['name'],'wire_sha256':sha(x['wire']),
            'work_bytes':x['work_bytes'],'out_bytes':x['out_bytes'],'expected_status':x['status']} for x in fixtures])
        handle,identity=build(source_text().encode(),RIDGE_TARGET,max(INPUT_BYTES,WORK_BYTES,OUTPUT_BYTES)+4096,out,pinned)
        result.update(identity)
        fn=getattr(handle,RIDGE_TARGET);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;fn.restype=ctypes.c_uint64
        native_q={t:parent.copy() for t in ('raw','aligned')};numpy_q={t:parent.copy() for t in ('raw','aligned')}
        for ordinal,f in enumerate(fixtures):
            scratch=b'\xa5'*f['work_bytes'];initial=b'\xa5'*f['out_bytes']
            start=time.process_time_ns();status,ew,eo=reference(f['wire'],scratch,initial)
            ref_cpu=time.process_time_ns()-start
            need(status==f['status'],'Frozen expected status: '+f['name'])
            result['native_call_attempts']+=1
            record,payloads=execute(fn,[f['wire'],scratch,initial],[True,False,False],
                status,[f['wire'],ew,eo],out,ordinal,f['name'])
            result['native_calls_verified']+=1;record['reference_cpu_ns']=ref_cpu
            if status==0:
                m=np.frombuffer(f['wire'],dtype='<f8',count=M_WORDS,offset=RIDGE_HEADER).reshape(N,N)
                g=np.frombuffer(f['wire'],dtype='<f8',count=G_WORDS,offset=RIDGE_HEADER+8*M_WORDS).reshape(N,RHS)
                direction=np.frombuffer(payloads[2],dtype='<f8',count=G_WORDS,offset=RIDGE_HEADER).reshape(N,RHS).copy()
                saved=f['data']['numpy_delta_f64'] if 'data' in f else np.linalg.solve(m,g)
                record['numerical']=numbers(m,g,direction,saved)
                if 'data' in f:
                    folder=out/('case_%03d'%ordinal);blob=encoded(f['data']);(folder/'SYNTHETIC_CASE.npz').write_bytes(blob)
                    a=parse_case(blob);native=endpoint(a['parent_f32'],direction,a['eta_f64'])
                    save_file({'action_parameters':native},str(folder/'native_endpoint.safetensors'))
                    loaded=load_file(str(folder/'native_endpoint.safetensors'))['action_parameters']
                    need(bit_compare(native,loaded)['bitwise_equal'],'Official action F32 roundtrip')
                    record['f32_vs_saved_numpy']=bit_compare(loaded,a['numpy_endpoint_f32'])
                    native_q[f['target']][f['action']-1]=loaded
                    numpy_q[f['target']][f['action']-1]=a['numpy_endpoint_f32']
            result['cases'].append(record)
        result['complete_q147']={}
        for target in ('raw','aligned'):
            path=out/(target+'_native_q147.safetensors')
            save_file({'q147':native_q[target]},str(path))
            loaded=load_file(str(path))['q147']
            need(bit_compare(native_q[target],loaded)['bitwise_equal'],'Official whole Q147 roundtrip')
            result['complete_q147'][target]=bit_compare(loaded,numpy_q[target])
            result['complete_q147'][target]['native_safetensors_sha256']=sha(path.read_bytes())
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
