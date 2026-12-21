"""Frozen six-system implementation comparison; no audit or value evaluation."""
import os
for _key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS'):
    os.environ[_key]='1'
import argparse,ctypes,json,re,time,traceback
from pathlib import Path
import numpy as np
from safetensors.numpy import load_file,save_file
from layout import N,RHS,RIDGE_HEADER,RIDGE_TARGET,WORK_BYTES,OUTPUT_BYTES
from native_harness import need,sha,save,configure_sources,execute
from problem_io import parse_case,parse_q147,encoded,endpoint,bit_compare,numbers,pack,BACKWARD_LIMIT,RELATIVE_LIMIT
from reference_ridge import reference
from synthetic_cases import masked_cases

TARGETS=('raw','aligned')
SCHEMA='hepta.q147.restricted2x2.candidates.v1'


def own_sources(root):
    return {p.name:sha(p.read_bytes()) for p in sorted(root.glob('*.py'))}


def qualify_parser():
    fixture,_,parent=masked_cases();good=fixture[0]['data']
    need(parse_case(encoded(good))['m'].tobytes()==good['m'].tobytes(),'Case parser preserves payload')
    invalid=[]
    for key,value in [('m',np.eye(48)),('g',np.zeros((49,7))),('parent_f32',np.zeros(49)),
            ('numpy_delta_f64',np.zeros((49,1),np.float32)),('eta_f64',np.array(0.5)),
            ('numpy_endpoint_f32',np.zeros((3,49),np.float32)),('g',np.full((49,1),np.nan))]:
        invalid.append(dict(good,**{key:value}))
    asym=good['m'].copy();asym[-1,0]=np.nextafter(asym[-1,0],np.inf);invalid.append(dict(good,m=asym))
    wrong=good['numpy_endpoint_f32'].copy();wrong.view(np.uint32)[-1]^=1
    invalid.append(dict(good,numpy_endpoint_f32=wrong))
    invalid.append(dict(good,extra=np.zeros(1)))
    for arrays in invalid:
        try:parse_case(encoded(arrays))
        except ValueError:pass
        else:raise ValueError('Malformed synthetic case accepted')
    q={k:parent.copy() for k in ('parent_q147_f32','raw_endpoint_q147_f32','aligned_endpoint_q147_f32')}
    need(bit_compare(parse_q147(encoded(q))['parent_q147_f32'],parent)['bitwise_equal'],'Whole Q parser')
    badq=dict(q,raw_endpoint_q147_f32=np.zeros((147,),np.float32))
    try:parse_q147(encoded(badq))
    except ValueError:pass
    else:raise ValueError('Malformed complete Q accepted')
    return {'passed':True,'checks':len(invalid)+3,'real_inputs_opened':False}


def prepare():
    cpu,wall=time.process_time_ns(),time.perf_counter_ns()
    root=Path(__file__).resolve().parent;path=root/'ACTUAL_SIX_PROTOCOL.json'
    need(not path.exists(),'Protocol already exists; never overwrite a freeze')
    qualified=json.loads((root/'qualification_attempt1/RESULT.json').read_text())
    need(qualified['passed'] and qualified['N']==49 and qualified['rhs']==1,'Qualified fixed49 ELF')
    contract=root/'input_contract_attempt1/RESULT.json'
    need(json.loads(contract.read_bytes())['passed'],'Synthetic six-file manifest contract qualified')
    parser=qualify_parser()
    protocol={'schema':'hepta.native-ridge49.actual-six-comparison.v1',
        'upstream_manifest_schema':SCHEMA,'upstream_manifest_name':'CANDIDATES_FROZEN.json',
        'actual_manifest_sha256_binding':'Must be supplied after independent root review; fixed method cannot change',
        'targets':list(TARGETS),'actions':[1,2,3],'case_count':6,'N':49,'rhs':1,
        'lambda':0.001,'eta':1.0,'coordinate_order':'hidden0..47,bias',
        'case_arrays':{'m':['F64',[49,49]],'g':['F64',[49,1]],'parent_f32':['F32',[49]],
            'numpy_delta_f64':['F64',[49,1]],'numpy_endpoint_f32':['F32',[49]],'eta_f64':['F64',[]]},
        'full_q_arrays':{k:['F32',[3,49]] for k in ('parent_q147_f32','raw_endpoint_q147_f32','aligned_endpoint_q147_f32')},
        'matrix_symmetry':'Exact numeric equality before scratch initialization; signed zero equivalent',
        'matrix_input_transformations':[],'allowed_file_reads':['CANDIDATES_FROZEN.json',
            'native_qualification_cases/{raw,aligned}_action{1,2,3}.npz',
            'native_qualification_cases/FULL_Q147.npz',
            'candidates/restricted_{raw,aligned}_ridge/Q147.f32le'],
        'native_scope':'Only six frozen M/G systems and their complete stored Q147 parameter identities',
        'full_model_guard':'Owned by upstream experiment; not recomputed or weakened here',
        'backward_error_limit':BACKWARD_LIMIT,'relative_solution_limit':RELATIVE_LIMIT,
        'reference_solution':'Saved NumPy Cholesky endpoint plus independent np.linalg.solve',
        'endpoint_rule':'float32(float64(parent)+1.0*D)',
        'f32_mismatch_policy':'Preserve every differing word; no quality-score inheritance for unequal parameters',
        'quality_experiment':False,'model_forward_calls':0,'audit_or_test_files_to_read':[],
        'test_based_selection':False,'hyperparameter_search':False,'native_division_suite_repeated':False,
        'native_artifact_sha256':qualified['artifact_sha256'],'native_hia_sha256':qualified['source_sha256'],
        'qualification_result_sha256':sha((root/'qualification_attempt1/RESULT.json').read_bytes()),
        'input_contract_result_sha256':sha(contract.read_bytes()),
        'source_sha256':own_sources(root),'parser_qualification':parser,
        'actual_statistics_opened_during_prepare':False}
    save(path,protocol)
    receipt={'protocol_sha256':sha(path.read_bytes()),'parser_qualification':parser,
        'total_cpu_ns':time.process_time_ns()-cpu,'total_wall_ns':time.perf_counter_ns()-wall,
        'actual_statistics_opened':False}
    save(root/'PREPARE_RECEIPT.json',receipt);print(json.dumps(receipt),flush=True)


def load_inputs(run,expected_sha,protocol):
    run=run.resolve();blob=(run/'CANDIDATES_FROZEN.json').read_bytes()
    need(sha(blob)==expected_sha,'Independently reviewed upstream freeze identity')
    manifest=json.loads(blob);need(manifest['schema']==SCHEMA,'Upstream schema')
    need(manifest['all_10_new_candidates_frozen'] is True,'Whole candidate freeze required')
    files={}
    for item in manifest['files']:
        path=item['relative_path'];need(path not in files,'Unique upstream file paths');files[path]=item
    closure={'CANDIDATES_FROZEN.json':blob};receipts=[]
    def read(path,receipt):
        need(path in files,'Explicit upstream file binding: '+path)
        need({k:receipt[k] for k in ('bytes','sha256')}=={k:files[path][k] for k in ('bytes','sha256')},'Manifest receipt agreement')
        resolved=(run/path).resolve();need(resolved.is_relative_to(run),'No path outside frozen run')
        need(isinstance(receipt['bytes'],int) and 0<=receipt['bytes']<=131072,'Input file size bound')
        raw=resolved.read_bytes();need(len(raw)==receipt['bytes'] and sha(raw)==receipt['sha256'],'Immutable file '+path)
        closure[path]=raw;receipts.append({'relative_path':path,'bytes':len(raw),'sha256':sha(raw)})
        return raw
    full=manifest['native_q147_identity'];need(full['path']=='native_qualification_cases/FULL_Q147.npz','Fixed full Q path')
    q=parse_q147(read(full['path'],full))
    cases=manifest['native_qualification_cases'];need(len(cases)==6,'Exactly six systems')
    bykey={}
    for entry in cases:
        key=(entry['target'],entry['action'])
        need(key[0] in TARGETS and type(key[1]) is int and key[1] in (1,2,3) and key not in bykey,'Unique target/action')
        target,action=key;path='native_qualification_cases/'+target+'_action'+str(action)+'.npz'
        need(entry['relative_path']==path,'Fixed six-case path')
        need(entry['lambda']==protocol['lambda'] and entry['eta']==protocol['eta'] and
             entry['coordinate_order']==protocol['coordinate_order'],'Frozen objective/coordinate metadata')
        arrays=parse_case(read(path,entry))
        need(bit_compare(arrays['parent_f32'],q['parent_q147_f32'][action-1])['bitwise_equal'],'Full parent row identity')
        need(bit_compare(arrays['numpy_endpoint_f32'],q[target+'_endpoint_q147_f32'][action-1])['bitwise_equal'],'Full endpoint row identity')
        bykey[key]={'target':target,'action':action,'arrays':arrays,'receipt':entry}
    for action in (1,2,3):
        need(bykey[('raw',action)]['arrays']['m'].tobytes()==bykey[('aligned',action)]['arrays']['m'].tobytes(),'Same fixed Gram by action across targets')
    for target in TARGETS:
        path='candidates/restricted_'+target+'_ridge/Q147.f32le'
        raw=read(path,files[path]);need(len(raw)==147*4,'Complete actual Q147 payload length')
        stored=np.frombuffer(raw,dtype='<f4').reshape(3,49)
        need(bit_compare(stored,q[target+'_endpoint_q147_f32'])['bitwise_equal'],'Actual upstream stored Q147 identity')
    provenance={'manifest_sha256':expected_sha,'upstream_source_freeze_sha256':manifest['source_freeze_sha256'],
        'upstream_protocol_sha256':manifest['protocol_sha256'],'input_receipts':receipts,
        'audit_and_test_files_read':False,'whole_model_forward_calls':0,
        'upstream_baseline_identities':manifest['baseline_identities']}
    return [bykey[(target,action)] for target in TARGETS for action in (1,2,3)],q,closure,provenance


def execute_actual(args):
    root=Path(__file__).resolve().parent;protocol_path=root/'ACTUAL_SIX_PROTOCOL.json'
    protocol=json.loads(protocol_path.read_bytes())
    need(own_sources(root)==protocol['source_sha256'],'No source changed after protocol freeze')
    need(re.fullmatch('[0-9a-f]{64}',args.manifest_sha256) is not None,'Reviewed manifest SHA required')
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    wall,cpu=time.perf_counter_ns(),time.process_time_ns()
    result={'passed':False,'native_call_attempts':0,'native_calls_verified':0,'cases':[],
        'scope':'Six fixed frozen Q147 linear systems; no new model quality experiment',
        'audit_or_test_files_read':False,'model_forward_calls':0,'training_runs':0,
        'input_matrix_transformations':[],'upstream_manifest_sha256':args.manifest_sha256,
        'protocol_sha256':sha(protocol_path.read_bytes())}
    try:
        save(out/'INPUT_BINDING.json',{'upstream_manifest_sha256':args.manifest_sha256,
            'protocol_sha256':result['protocol_sha256'],'method_changed':False})
        pinned=configure_sources();save(out/'COMPILER_INPUTS.json',pinned)
        problems,q,closure,provenance=load_inputs(args.run,args.manifest_sha256,protocol)
        save(out/'INPUT_PROVENANCE.json',provenance)
        for name,blob in closure.items():
            path=out/'input_closure'/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(blob)
        (out/'ACTUAL_SIX_PROTOCOL.json').write_bytes(protocol_path.read_bytes())
        src=out/'source_at_execution';src.mkdir()
        for name in protocol['source_sha256']:(src/name).write_bytes((root/name).read_bytes())
        library=root/'qualification_attempt1/native.so'
        need(sha(library.read_bytes())==protocol['native_artifact_sha256'],'Qualified ELF identity')
        need(sha((root/'qualification_attempt1/program.hepta').read_bytes())==protocol['native_hia_sha256'],'Qualified HIA identity')
        (out/'native.so').write_bytes(library.read_bytes())
        handle=ctypes.CDLL(str(library),mode=os.RTLD_NOW|os.RTLD_LOCAL)
        fn=getattr(handle,RIDGE_TARGET);fn.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;fn.restype=ctypes.c_uint64
        composed={t:q['parent_q147_f32'].copy() for t in TARGETS}
        for ordinal,case in enumerate(problems):
            a=case['arrays'];wire=pack(a['m'],a['g']);scratch=b'\xa5'*WORK_BYTES;initial=b'\xa5'*OUTPUT_BYTES
            start=time.process_time_ns();status,ew,eo=reference(wire,scratch,initial)
            reference_cpu=time.process_time_ns()-start
            need(status==0,'Actual frozen system accepted by independent scalar reference')
            result['native_call_attempts']+=1
            record,payloads=execute(fn,[wire,scratch,initial],[True,False,False],0,[wire,ew,eo],out,
                ordinal,case['target']+'_action'+str(case['action']))
            result['native_calls_verified']+=1
            direction=np.frombuffer(payloads[2],dtype='<f8',count=N*RHS,offset=RIDGE_HEADER).reshape(N,RHS).copy()
            numerical=numbers(a['m'],a['g'],direction,a['numpy_delta_f64'])
            stored=endpoint(a['parent_f32'],direction,a['eta_f64'])
            folder=out/('case_%03d'%ordinal)
            save_file({'action_parameters':stored},str(folder/'native_endpoint.safetensors'))
            loaded=load_file(str(folder/'native_endpoint.safetensors'))['action_parameters']
            need(bit_compare(stored,loaded)['bitwise_equal'],'Official stored action roundtrip')
            actual_delta=(loaded.astype(np.float64)-a['parent_f32'].astype(np.float64))[:,None]
            fixed_j_stored=float(-np.sum(actual_delta*a['g'])+0.5*np.sum(actual_delta*(a['m']@actual_delta)))
            comparison={'target':case['target'],'action':case['action'],'native_call':record,
                'reference_cpu_ns':reference_cpu,'numerical':numerical,
                'native_f32_vs_frozen':bit_compare(loaded,a['numpy_endpoint_f32']),
                'native_stored_fixed_quadratic_without_constant':fixed_j_stored,
                'native_endpoint_safetensors_sha256':sha((folder/'native_endpoint.safetensors').read_bytes()),
                'actual_input_wire_sha256':sha(wire),'quality_scores_read_or_reused':False}
            np.savez_compressed(folder/'DIRECTIONS.npz',native_f64=direction,saved_numpy_f64=a['numpy_delta_f64'])
            save(folder/'COMPARISON.json',comparison);result['cases'].append(comparison)
            composed[case['target']][case['action']-1]=loaded
        result['complete_q147']={}
        for target in TARGETS:
            path=out/(target+'_native_q147.safetensors');save_file({'q147':composed[target]},str(path))
            loaded=load_file(str(path))['q147'];need(bit_compare(loaded,composed[target])['bitwise_equal'],'Official complete Q147 roundtrip')
            comparison=bit_compare(loaded,q[target+'_endpoint_q147_f32'])
            comparison['native_safetensors_sha256']=sha(path.read_bytes())
            result['complete_q147'][target]=comparison
        result['all_six_native_f32_match_frozen']=all(x['native_f32_vs_frozen']['bitwise_equal'] for x in result['cases'])
        result['passed']=True
    except BaseException as error:
        result['error']={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()}
        raise
    finally:
        result['total_wall_ns']=time.perf_counter_ns()-wall;result['total_cpu_ns']=time.process_time_ns()-cpu
        save(out/'RESULT.json',result)
        print(json.dumps({k:v for k,v in result.items() if k!='cases'}),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('command',choices=('prepare','execute'))
    parser.add_argument('--run',type=Path);parser.add_argument('--output',type=Path);parser.add_argument('--manifest-sha256')
    args=parser.parse_args()
    if args.command=='prepare':prepare()
    else:
        need(args.run is not None and args.output is not None and args.manifest_sha256 is not None,'Explicit run/output/reviewed SHA required')
        execute_actual(args)
