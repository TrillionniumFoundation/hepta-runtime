"""Five predeclared paper-example PMFs only; no model or actual PMF file access."""
from pathlib import Path
from fractions import Fraction as F
import hashlib,json,resource,signal,time,traceback
ROOT=Path(__file__).resolve().parent
START=time.monotonic()
resource.setrlimit(resource.RLIMIT_CPU,(2,3))
signal.alarm(5)
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def write(path,obj):
    with path.open('x') as f:json.dump(obj,f,ensure_ascii=False,indent=2);f.write('\n')
def mean(pmf):return sum((p*x for x,p in pmf),F(0))
def stoploss(pmf,z):return sum((p*max(x-z,F(0)) for x,p in pmf),F(0))
def tail_CVaR(pmf,alpha):
    remaining=1-alpha;total=F(0)
    for loss,p in sorted(pmf,reverse=True):
        used=min(p,remaining);total+=used*loss;remaining-=used
    assert remaining==0
    return total/(1-alpha)
protocol=json.loads((ROOT/'PROTOCOL_FROZEN.json').read_bytes())
for item in protocol['files']:
    assert pin((ROOT/item['relative_path']).read_bytes())=={k:item[k] for k in ('bytes','sha256')}
out=ROOT/'toy_run_v1';out.mkdir(exist_ok=False)
try:
    cases=json.loads((ROOT/'CASES.json').read_bytes())
    alpha=F(cases['alpha']);assert 0<alpha<1
    Z=list(map(F,cases['thresholds']));results={}
    for name,words in cases['PMFs'].items():
        pmf=[(F(x),F(p)) for x,p in words]
        assert all(p>=0 for x,p in pmf) and sum((p for x,p in pmf),F(0))==1
        assert all(x in Z for x,p in pmf)
        values={str(z):z+stoploss(pmf,z)/(1-alpha) for z in Z}
        cv=min(values.values());independent=tail_CVaR(pmf,alpha)
        assert cv==independent==F(cases['expected_CVaR'][name])
        assert mean(pmf)==F(cases['expected_means'][name])
        results[name]={'mean':str(mean(pmf)),'CVaR_from_formula':str(cv),
                      'CVaR_from_top_tail_atom_splitting':str(independent),
                      'minimizing_points_of_frozen_grid':[z for z,v in values.items() if v==cv],
                      'positive_part_at_zero':str(stoploss(pmf,F(0))),
                      'complete_frozen_grid_formula_values':{z:str(v) for z,v in values.items()}}
    difference=F(results['A_reference']['positive_part_at_zero'])-F(results['A_candidate']['positive_part_at_zero'])
    assert difference==F(cases['expected_A_local_reference_stoploss_minus_candidate'])
    assert F(results['root_reference']['CVaR_from_formula'])==50 and F(results['root_candidate']['CVaR_from_formula'])==70
    result={'status':'PASS','toy_PMFS':5,'actual_PMF_reads':0,'model_reads':0,'Actor':0,'fit':0,'new_weights':0,
            'exact_A_one_step_tail_remainder_at_z0':str(difference),'results':results,
            'CPU_seconds_process_total':time.process_time(),'wall_since_module_entry_seconds':time.monotonic()-START,
            'protocol':pin((ROOT/'PROTOCOL_FROZEN.json').read_bytes()),
            'grid_minimizers_do_not_claim_entire_continuous_argmin_interval':True}
    write(out/'RESULT.json',result)
    print(json.dumps({'status':'PASS','toy_PMFS':5,'CPU':result['CPU_seconds_process_total'],'wall':result['wall_since_module_entry_seconds']}))
except BaseException as error:
    write(out/'FAILED.json',{'type':type(error).__name__,'message':str(error),'traceback':traceback.format_exc(),
                           'CPU':time.process_time(),'wall':time.monotonic()-START,'no_automatic_retry':True})
    raise
finally:
    signal.alarm(0)
