"""Six fixed native solves from a new frozen replay; never evaluate a model."""
import os
for _key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS'):
    os.environ[_key]='1'
import argparse,ctypes,io,json,resource,time,traceback
from pathlib import Path
import numpy as np
from safetensors.numpy import load_file,save_file
from native_harness import need,sha,save,configure_sources,execute
from replay_inputs import load_replay,parse_statistics,head,PARAMETERS
from qualify_ridge import pack
from reference_ridge import reference
from layout import RIDGE_TARGET,RIDGE_HEADER,N,RHS,WORK_BYTES,OUTPUT_BYTES

EXPECTED_FROZEN='d825d09015ff9afaa68b3889157d14c834f7928e4a3e0571ba6d3908baf93770'
STATISTICS={
    '20261221':'701f653defb524d202830385d23a5e26aad440080adaacc90cbc72705b136e56',
    '20261222':'46e90edcf35faa12de4ef76255d64548f968fc974d1c5e5195a478275cdddd2f',
    '20261223':'d15eace65d2def4dd6c3cb5bfea589a45f6aa224a9bd54d0ff1355c51c8df504'}

def own_sources(root):
    return {p.name:sha(p.read_bytes()) for p in sorted(root.glob('*.py'))}

def prepare(args):
    root=Path(__file__).resolve().parent
    protocol_path=root/'ACTUAL_SIX_PROTOCOL.json'
    need(not protocol_path.exists(),'Actual protocol already fixed')
    original=args.original_protocol.read_bytes();p=json.loads(original)
    need(sha(original)=='912083b1007ac024026519b67a0b7c32297debf1e63d1ddda6a6d16baeb58553','Restored protocol identity')
    # Parser qualification uses only an in-memory synthetic archive.
    def encoded(arrays):
        stream=io.BytesIO();np.savez_compressed(stream,**arrays);return stream.getvalue()
    good={'m':np.eye(33,dtype=np.float64),'ce_g':np.zeros((33,7)),'brier_g':np.zeros((33,7))}
    parsed=parse_statistics(encoded(good));need(all(np.array_equal(parsed[k],good[k]) for k in good),'Synthetic parser roundtrip')
    bad=[]
    for key,value in [('m',np.eye(32)),('ce_g',np.zeros((33,6))),('brier_g',np.zeros((33,7),np.float32)),
                      ('ce_g',np.full((33,7),np.nan))]:bad.append(dict(good,**{key:value}))
    asymmetric=np.eye(33);asymmetric[0,1]=1;bad.append(dict(good,m=asymmetric))
    bad.append(dict(good,extra=np.zeros(1)))
    for arrays in bad:
        try:parse_statistics(encoded(arrays))
        except ValueError:pass
        else:raise ValueError('Synthetic parser accepted malformed input')
    numerical=json.loads((root/'ridge_attempt1/RESULT.json').read_text());need(numerical['passed'],'Qualified native core')
    protocol={'schema':'hepta.native-ridge33.actual-six-comparison.v1','frozen_sha256':EXPECTED_FROZEN,
        'statistics_sha256':STATISTICS,'replay_source_sha256':sha(args.replay_source.read_bytes()),
        'original_protocol_sha256':sha(original),'data_sha256':p['data_sha256'],
        'source_kind':'new independent replay, not recovered original run_v1 statistics',
        'seeds':[20261221,20261222,20261223],'targets':['ce','brier'],'N':33,'rhs':7,
        'lambda':0.01,'etas':{'ce':1.0,'brier':0.4},'no_hyperparameter_search':True,
        'model_forward_calls':0,'test_files_to_read':[],
        'matrix_entry_bound':1.01+1e-12,'diagonal_lower_bound':0.01-1e-12,
        'g_abs_bounds':{'ce':1.0+1e-12,'brier':4.0+1e-12},
        'backward_error_limit':5e-13,'relative_solution_limit':2e-9,
        'fixed_j_abs_tolerance':1e-11,'fixed_j_rel_tolerance':1e-11,
        'f32_rule':'Report every bit difference; do not substitute frozen test scores if different.',
        'numpy_f32_must_match_frozen_candidate':True,
        'native_f32_equality_is_measured_not_assumed':True,
        'native_artifact_sha256':numerical['artifact_sha256'],'native_hia_sha256':numerical['source_sha256'],
        'source_sha256':own_sources(root),'parser_synthetic_checks_passed':1+len(bad),
        'actual_statistics_opened_during_prepare':False}
    save(protocol_path,protocol)
    print(json.dumps({'protocol_sha256':sha(protocol_path.read_bytes()),'parser_checks':1+len(bad),
                      'actual_statistics_opened':False}),flush=True)

def candidate_arrays(parent,direction,eta):
    updated=head(parent)+eta*direction
    arrays={k:v.copy() for k,v in parent.items()}
    arrays['fc2.weight']=updated[:32].T.astype(np.float32)
    arrays['fc2.bias']=updated[32].astype(np.float32)
    need(all(np.isfinite(v).all() for v in arrays.values()),'Finite F32 candidate')
    return arrays

def array_comparison(a,b):
    tensors={}
    for key in PARAMETERS:
        need(a[key].shape==b[key].shape and a[key].dtype==b[key].dtype==np.float32,'Candidate F32 shape')
        diff=a[key].view(np.uint32)!=b[key].view(np.uint32)
        tensors[key]={'changed_words':int(np.count_nonzero(diff)),
            'max_abs_difference':float(np.max(np.abs(a[key].astype(np.float64)-b[key].astype(np.float64)))),
            'left_payload_sha256':sha(a[key].tobytes()),'right_payload_sha256':sha(b[key].tobytes())}
    count=sum(v['changed_words'] for v in tensors.values())
    return {'bitwise_equal':count==0,'changed_words':count,'tensors':tensors}

def objective(m,g,d,jzero):
    return float(jzero-np.sum(d*g)+0.5*np.sum(d*(m@d)))

def compare_numbers(problem,native,protocol):
    m,g=problem['m'],problem['g'];numpy_solution=np.linalg.solve(m,g)
    residual=float(np.linalg.norm(m@native-g,ord=np.inf))
    scale=float(np.linalg.norm(m,ord=np.inf)*np.linalg.norm(native,ord=np.inf)+np.linalg.norm(g,ord=np.inf))
    backward=residual/max(scale,1e-300)
    relative=float(np.linalg.norm(native-numpy_solution,ord=np.inf))/max(float(np.linalg.norm(numpy_solution,ord=np.inf)),1e-300)
    need(backward<=protocol['backward_error_limit'] and relative<=protocol['relative_solution_limit'],'Fixed actual numerical tolerances')
    native_model=candidate_arrays(problem['baseline'],native,problem['eta'])
    numpy_model=candidate_arrays(problem['baseline'],numpy_solution,problem['eta'])
    np_compare=array_comparison(numpy_model,problem['frozen_candidate'])
    need(np_compare['bitwise_equal'],'Independent NumPy F32 does not match the frozen replay candidate')
    f32_compare=array_comparison(native_model,problem['frozen_candidate'])
    jzero=problem['objective']['j_zero']
    jnative=objective(m,g,native,jzero);jnp=objective(m,g,numpy_solution,jzero)
    jdirect=problem['objective']['j_intended_direction_direct']
    limit=protocol['fixed_j_abs_tolerance']+protocol['fixed_j_rel_tolerance']*abs(jdirect)
    need(abs(jnative-jnp)<=limit and abs(jnp-jdirect)<=limit,'Fixed-J consistency')
    d_stored=(head(native_model)-head(problem['baseline']))/problem['eta']
    jstored=objective(m,g,d_stored,jzero)
    info={'seed':problem['seed'],'target':problem['target'],'eta':problem['eta'],
        'condition_number_2':float(np.linalg.cond(m)),'scaled_backward_error_inf':backward,
        'residual_inf':residual,'relative_numpy_solution_error_inf':relative,
        'max_abs_numpy_solution_difference':float(np.max(np.abs(native-numpy_solution))),
        'native_direction_sha256':sha(native.tobytes()),'numpy_direction_sha256':sha(numpy_solution.tobytes()),
        'fixed_j':{'zero':jzero,'native_direction':jnative,'numpy_direction':jnp,
            'frozen_direct_numpy_direction':jdirect,'native_minus_numpy':jnative-jnp,
            'native_f32_stored_direction':jstored,'frozen_direct_f32_stored_direction':problem['objective']['j_actual_stored_direction_direct'],
            'absolute_comparison_limit':limit},
        'numpy_f32_vs_frozen':np_compare,'native_f32_vs_frozen':f32_compare,
        'frozen_test_scores_reused':False,'input_receipts':problem['input_receipts']}
    return info,native_model,numpy_model,numpy_solution


def run_actual(args):
    root=Path(__file__).resolve().parent;protocol_path=root/'ACTUAL_SIX_PROTOCOL.json'
    protocol=json.loads(protocol_path.read_text())
    need(own_sources(root)==protocol['source_sha256'],'Source changed after six-case protocol freeze')
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    wall,cpu=time.perf_counter_ns(),time.process_time_ns()
    result={'passed':False,'native_call_attempts':0,'native_calls_returned_and_verified':0,'problems':[],
        'scope':'Six fixed solves from a new independent replay; not an additional model-quality experiment',
        'test_files_opened':False,'dataset_opened':False,'model_forward_calls':0,'training_runs':0,
        'historical_lost_statistics_recovered':False,'protocol_sha256':sha(protocol_path.read_bytes())}
    try:
        pinned=configure_sources();save(out/'COMPILER_INPUTS.json',pinned)
        problems,provenance=load_replay(args.run,protocol);save(out/'REAL_INPUT_PROVENANCE.json',provenance)
        closure=out/'input_closure';closure.mkdir()
        for item in provenance['dependency_receipts']:
            blob=(args.run/item['path']).read_bytes();need(sha(blob)==item['sha256'],'Dependency changed before snapshot')
            path=closure/item['path'];path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(blob)
        frozen=(args.run/'FROZEN.json').read_bytes();need(sha(frozen)==protocol['frozen_sha256'],'Frozen marker unchanged')
        (closure/'FROZEN.json').write_bytes(frozen);(out/'ACTUAL_SIX_PROTOCOL.json').write_bytes(protocol_path.read_bytes())
        src=out/'source_at_execution';src.mkdir()
        for name in protocol['source_sha256']:(src/name).write_bytes((root/name).read_bytes())
        library=root/'ridge_attempt1/native.so'
        need(sha(library.read_bytes())==protocol['native_artifact_sha256'],'Qualified ELF identity')
        need(sha((root/'ridge_attempt1/program.hepta').read_bytes())==protocol['native_hia_sha256'],'Qualified HIA identity')
        (out/'native.so').write_bytes(library.read_bytes())
        handle=ctypes.CDLL(str(library),mode=os.RTLD_NOW|os.RTLD_LOCAL)
        fn=getattr(handle,RIDGE_TARGET);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;fn.restype=ctypes.c_uint64
        for ordinal,p in enumerate(problems):
            m,g=p['m'],p['g']
            need(np.max(np.abs(m))<=protocol['matrix_entry_bound'] and
                 np.min(np.diag(m))>=protocol['diagonal_lower_bound'] and
                 np.max(np.abs(g))<=protocol['g_abs_bounds'][p['target']],'Predeclared matrix/target bounds')
            wire=pack(m,g);scratch=b'\xa5'*WORK_BYTES;initial=b'\xa5'*OUTPUT_BYTES
            start=time.process_time_ns();status,ew,eo=reference(wire,scratch,initial)
            reference_cpu=time.process_time_ns()-start
            need(status==0,'Actual fixed problem rejected by scalar reference')
            result['native_call_attempts']+=1
            record,payloads=execute(fn,[wire,scratch,initial],[True,False,False],0,[wire,ew,eo],
                                   out,ordinal,str(p['seed'])+'_'+p['target'])
            result['native_calls_returned_and_verified']+=1
            native=np.frombuffer(payloads[2],dtype='<f8',offset=RIDGE_HEADER,count=N*RHS).reshape(N,RHS).copy()
            comparison,model,numpy_model,numpy_solution=compare_numbers(p,native,protocol)
            folder=out/('case_%03d'%ordinal)
            save_file(model,str(folder/'native_model.safetensors'),metadata={'method':'native_fixed_ldlt','seed':str(p['seed']),'target':p['target']})
            loaded=load_file(str(folder/'native_model.safetensors'))
            roundtrip=array_comparison(model,loaded);need(roundtrip['bitwise_equal'],'Official F32 write/reload differs')
            final_comparison=array_comparison(loaded,p['frozen_candidate'])
            need(final_comparison==comparison['native_f32_vs_frozen'],'Reload changed frozen comparison')
            np.savez_compressed(folder/'DIRECTIONS.npz',native_f64=native,numpy_f64=numpy_solution)
            comparison.update(native_call=record,reference_cpu_ns=reference_cpu,
                official_f32_roundtrip=roundtrip,native_model_sha256=sha((folder/'native_model.safetensors').read_bytes()),
                actual_input_wire_sha256=sha(wire))
            save(folder/'COMPARISON.json',comparison);result['problems'].append(comparison)
        result['passed']=True
        result['all_six_native_f32_match_frozen']=all(p['native_f32_vs_frozen']['bitwise_equal'] for p in result['problems'])
    except BaseException as error:
        result['error']={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()}
        raise
    finally:
        result['total_wall_ns']=time.perf_counter_ns()-wall;result['total_cpu_ns']=time.process_time_ns()-cpu
        save(out/'RESULT.json',result)
        print(json.dumps({k:v for k,v in result.items() if k!='problems'}),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('command',choices=('prepare','execute'))
    parser.add_argument('--run',type=Path,default=Path('/tmp/bbec3217471b-root/tiny7_residual_wsp/replay_output'))
    parser.add_argument('--replay-source',type=Path,default=Path('/tmp/bbec3217471b-root/tiny7_residual_wsp/study_replay.py'))
    parser.add_argument('--original-protocol',type=Path,default=Path('/tmp/bbec3217471b-root/tiny7_residual_wsp/PROTOCOL.json'))
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    if args.command=='prepare':prepare(args)
    else:
        need(args.output is not None,'New output directory required')
        run_actual(args)
