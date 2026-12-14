"""Eight predeclared toy control checks; no QVI, original data, or solver."""
from pathlib import Path
import argparse
import copy
import datetime
import hashlib
import json
import platform
import time
import numpy as np
from full_forward import ForwardBudget,scores,select_rows,exact_head_predictions,machine_gate

HERE=Path(__file__).resolve().parent
CASES=['original_row_id_selection','exact_argmax_first_tie','accepted_target_and_retention',
       'one_ulp_protected_ce_rejected','one_bit_physical_feature_rejected',
       'protected_label_change_rejected','candidate_row_order_rejected','forward_budget_refusals']


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fixture():
    def split(ids,labels,winners):
        z=np.zeros((len(ids),10),dtype=np.float64)
        z[np.arange(len(ids)),winners]=2.
        labels=np.asarray(labels,dtype=np.int64)
        return dict(features=np.zeros((len(ids),8),dtype=np.float64),logits=z,labels=labels,
                    row_ids=np.asarray(ids,dtype=np.int64),**scores(z,labels))
    return dict(fit=split([90,100,2],[0,0,0],[0,1,1]),
                development=split([50,60],[1,1],[1,1]))


def fixed_candidate(old):
    new=copy.deepcopy(old);new['fit']['logits'][2,1]=0.;new['fit']['logits'][2,0]=2.
    new['fit'].update(scores(new['fit']['logits'],new['fit']['labels']))
    return new


def rejected(function):
    try:function()
    except ValueError:return True
    return False


def checks():
    old=fixture();selection=select_rows(old);new=fixed_candidate(old)
    yield CASES[0],bool(selection['target']==2 and selection['target_original_row_id']==2 and
                        selection['protected'].tolist()==[0,3,4])
    head=np.zeros((9,10));head[-1,[0,1]]=1.
    exact=exact_head_predictions(np.zeros((2,8)),head.ravel())
    yield CASES[1],bool(exact.tolist()==[0,0])
    accepted=machine_gate(old,new,selection)
    yield CASES[2],bool(accepted['passed'] and accepted['target_correct'] and
                        accepted['splits']['fit']['metrics']['correct']==2)
    altered=copy.deepcopy(new)
    altered['fit']['ce'][0]=np.nextafter(old['fit']['ce'][0],np.inf)
    result=machine_gate(old,altered,selection)
    yield CASES[3],bool(not result['passed'] and result['protected_ce_increases']==1)
    altered=copy.deepcopy(new)
    altered['development']['features'][0,0]=np.nextafter(0.,1.)
    result=machine_gate(old,altered,selection)
    yield CASES[4],bool(not result['passed'] and not result['physical_features_unchanged'])
    altered=copy.deepcopy(new)
    altered['fit']['logits'][0,0]=0.;altered['fit']['logits'][0,1]=2.
    altered['fit'].update(scores(altered['fit']['logits'],altered['fit']['labels']))
    result=machine_gate(old,altered,selection)
    yield CASES[5],bool(not result['passed'] and result['protected_label_changes']==1)
    altered=copy.deepcopy(new);altered['fit']['row_ids']=altered['fit']['row_ids'][::-1].copy()
    yield CASES[6],rejected(lambda:machine_gate(old,altered,selection))
    budget=ForwardBudget(maximum=1);budget.begin('toy','baseline')
    duplicate=rejected(lambda:budget.begin('toy','baseline'))
    budget.before_batch(1);budget.after_batch(1)
    excess=rejected(lambda:budget.before_batch(1))
    yield CASES[7],bool(duplicate and excess and budget.attempted==1 and budget.completed==1)


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--out',required=True)
    parser.add_argument('--seal-sha256',required=True);args=parser.parse_args()
    out=Path(args.out)
    if out.exists():raise FileExistsError(out)
    raw=(HERE/'CONTROL_QUALIFICATION_SEAL.json').read_bytes()
    if sha(raw)!=args.seal_sha256:raise ValueError('Control seal differs')
    seal=json.loads(raw)
    if seal['cases']!=CASES or seal['maximum_cases']!=8:raise ValueError('Control budget differs')
    for name,digest in seal['source_sha256'].items():
        source=(HERE/name).read_bytes()
        if sha(source)!=digest:raise ValueError('Source differs: '+name)
        if name.endswith('.py'):compile(source,name,'exec')
    start=time.perf_counter()
    outcomes=[dict(name=name,passed=bool(passed)) for name,passed in checks()]
    result=dict(schema='wsp31-control-qualification-v1',status='PASS' if all(x['passed'] for x in outcomes) else 'FAIL',
        checks=outcomes,actual_cases=len(outcomes),maximum_cases=8,python=platform.python_version(),numpy=np.__version__,
        qualification_scope='Pure control semantics only; not actual QVI/solver numeric qualification',
        elapsed_seconds=time.perf_counter()-start,source_seal_sha256=sha(raw),
        actual_qvi_model_loads=0,actual_original_data_loads=0,actual_qvi_forward_calls=0,
        actual_solver_calls=0,toy_forward_functions_called=0,
        budget_counter_simulation_calls=1,utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open('x') as f:json.dump(result,f,indent=2,sort_keys=True,allow_nan=False);f.write('\n')
    print(json.dumps(result,sort_keys=True),flush=True)
    return 0 if result['status']=='PASS' else 1


if __name__=='__main__':
    raise SystemExit(main())
