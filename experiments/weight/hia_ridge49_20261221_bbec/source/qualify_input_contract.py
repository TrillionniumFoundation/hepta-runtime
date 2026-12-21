"""Synthetic parser/manifest fixture only; no real fit, native call or test access."""
import os
for _key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS'):
    os.environ[_key]='1'
import argparse,copy,json,time,traceback
from pathlib import Path
import numpy as np
from actual_six49 import load_inputs,qualify_parser,SCHEMA
from synthetic_cases import masked_cases
from problem_io import encoded
from native_harness import need,sha,save


def main(out):
    out=Path(out).resolve();out.mkdir(parents=True,exist_ok=False)
    cpu,wall=time.process_time_ns(),time.perf_counter_ns()
    result={'passed':False,'synthetic_only':True,'native_calls':0,'real_statistics_opened':False,'checks':[]}
    try:
        result['case_parser']=qualify_parser()
        run=out/'synthetic_run';run.mkdir();fixtures,_,parent=masked_cases();receipts=[];entries=[]
        full={k:parent.copy() for k in ('parent_q147_f32','raw_endpoint_q147_f32','aligned_endpoint_q147_f32')}
        def write(path,blob):
            p=run/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(blob)
            receipt={'relative_path':path,'bytes':len(blob),'sha256':sha(blob)};receipts.append(receipt);return receipt
        for fixture in fixtures:
            target,action=fixture['target'],fixture['action']
            path='native_qualification_cases/'+target+'_action'+str(action)+'.npz'
            entry=write(path,encoded(fixture['data']))
            entries.append(dict(entry,target=target,action=action,**{'lambda':0.001,'eta':1.0,'coordinate_order':'hidden0..47,bias'}))
            full[target+'_endpoint_q147_f32'][action-1]=fixture['data']['numpy_endpoint_f32']
        q=write('native_qualification_cases/FULL_Q147.npz',encoded(full))
        for target in ('raw','aligned'):
            write('candidates/restricted_'+target+'_ridge/Q147.f32le',full[target+'_endpoint_q147_f32'].tobytes())
        manifest={'schema':SCHEMA,'all_10_new_candidates_frozen':True,
            'synthetic_contract_fixture_only':True,'native_qualification_cases':entries,
            'native_q147_identity':{'path':q['relative_path'],'bytes':q['bytes'],'sha256':q['sha256']},
            'files':receipts,'source_freeze_sha256':'0'*64,'protocol_sha256':'0'*64,'baseline_identities':{}}
        protocol={'lambda':0.001,'eta':1.0,'coordinate_order':'hidden0..47,bias'}
        def freeze(m):
            save(run/'CANDIDATES_FROZEN.json',m);return sha((run/'CANDIDATES_FROZEN.json').read_bytes())
        frozen=freeze(manifest)
        problems,_,closure,_=load_inputs(run,frozen,protocol)
        need(len(problems)==6 and len(closure)==10,'Synthetic full input closure')
        result['checks'].append({'name':'complete_synthetic_manifest','passed':True})
        mutations=[]
        m=copy.deepcopy(manifest);m['native_qualification_cases'][-1]=m['native_qualification_cases'][0];mutations.append(('duplicate_target_action',m))
        m=copy.deepcopy(manifest);m['native_qualification_cases'][0]['relative_path']='../outside.npz';mutations.append(('path_escape_rejected_before_read',m))
        m=copy.deepcopy(manifest);m['native_qualification_cases'][0]['sha256']='0'*64;mutations.append(('receipt_disagreement',m))
        m=copy.deepcopy(manifest);m['native_q147_identity']['path']='other.npz';mutations.append(('unlisted_full_q_path',m))
        for name,m in mutations:
            try:load_inputs(run,freeze(m),protocol)
            except ValueError:result['checks'].append({'name':name,'passed':True})
            else:raise ValueError('Accepted malformed manifest: '+name)
        freeze(manifest)
        result['passed']=True
    except BaseException as error:
        result['error']={'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc()}
        raise
    finally:
        result['total_cpu_ns']=time.process_time_ns()-cpu;result['total_wall_ns']=time.perf_counter_ns()-wall
        save(out/'RESULT.json',result);print(json.dumps(result),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True)
    main(parser.parse_args().output)
