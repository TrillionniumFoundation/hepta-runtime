"""Project saved W3 bounds; no model, hidden-state or optimizer dependency."""
from pathlib import Path
from fractions import Fraction as F
import argparse,hashlib,json,math,resource,signal,sys,time,traceback
ROOT=Path(__file__).resolve().parent
def sha(raw):return hashlib.sha256(raw).hexdigest()
def jb(x):return (json.dumps(x,sort_keys=True,ensure_ascii=False,allow_nan=False,indent=2)+'\n').encode()
def write(path,x):
    with path.open('xb') as f:f.write(jb(x))
def fraction(x):
    n,d=int(x['numerator_hex'],16),int(x['denominator_hex'],16)
    assert d>0
    return F(n,d)
def fj(x):return {'numerator_hex':hex(x.numerator),'denominator_hex':hex(x.denominator),'display_float':float(x),'display_only':True}
def excluded(m,q,k,y,j):
    assert q>=0 and k>=0 and y!=j
    u=m+k*q
    return u<0 or (u==0 and j<y)
def excluded_squared(m,q,g,y,j):
    assert q>=0 and g>=0 and y!=j
    if m>0:return False
    if m==0:return (q==0 or g==0) and j<y
    a,b=m*m,g*q*q
    return a>b or (a==b and j<y)
def qualify():
    cases=[(F(-1),F(2),F(1,2),0,1,False),(F(-1),F(2),F(1,2),1,0,True),
      (F(-1),F(2),F(1,4),0,1,True),(F(-1),F(2),F(1),1,0,False),
      (F(-1),F(0),F(128),0,1,True),(F(0),F(0),F(128),1,0,True),
      (F(0),F(0),F(0),0,1,False),(F(0),F(1),F(0),1,0,True),
      (F(0),F(1),F(1),1,0,False),(F(1),F(0),F(0),1,0,False)]
    for m,q,k,y,j,answer in cases:
        assert excluded(m,q,k,y,j) is answer
        assert excluded_squared(m,q,k*k,y,j) is answer
    assert excluded_squared(F(-2),F(1),F(3),0,1)
    assert not excluded_squared(F(-2),F(1),F(5),0,1)
    return {'status':'PASS','fixed_scalar_cases':12,'assertions':22,'actual_input_reads':0,'models_or_H_reads':0,'forwards_or_fits':0}
def actual(p):
    data,total={},0
    for pin in p['inputs']:
        raw=(ROOT/'inputs'/pin['path']).read_bytes()
        assert len(raw)==pin['bytes'] and sha(raw)==pin['sha256']
        total+=len(raw)
        if pin['path'].endswith('.json'):data[pin['path']]=json.loads(raw)
    old=data['TRAIN32_IDEAL_OUTER_BOUNDS.original.json'];budget=data['EXACT_IDEAL_BUDGET.original.json'];prior=data['output/RESULT.json']
    assert prior['status']=='EXISTING_EXACT_UPPER_BOUNDS_INDEPENDENTLY_VERIFIED'
    assert prior['counts']['exact_saved_pair_checks']==192 and prior['all_original_wrong_rows_covered']
    assert prior['parent_ideal_correct_rows']==prior['original_correct_rows']==[7]
    assert len(old)==len(prior['rows'])==32
    r2=fraction(budget['nominal_radius_squared']);G2=fraction(budget['global_remaining_radius_squared'])
    assert 0<r2<=G2 and r2==fraction(prior['nominal_radius_squared'])
    assert r2==min(fraction(budget['per_layer_radius_squared']),G2)
    g=G2/r2;ks=list(map(F,p['fixed_multipliers']))
    rows=[];rejected={str(k):[] for k in ks};global_rejected=[]
    counts={'pair_records':0,'negative_margin_divisions':0,'fixed_multiplier_pair_tests':0,'global_exact_pair_tests':0,'baseline_pair_tests':0}
    for i,row in enumerate(old):
        y=row['target'];orig=prior['rows'][i]
        assert row['row']==orig['row']==i and y==orig['target'] and 0<=y<7
        assert [r['competitor'] for r in row['pairs']]==[j for j in range(7) if j!=y]
        widths=[];ts=[];infinite=False
        for r in row['pairs']:
            m,u=fraction(r['parent_margin']),fraction(r['upper']);q=u-m;j=r['competitor']
            assert q>=0
            assert bool(r['strictly_unreachable_pair'])==(u<0)
            assert bool(r['target_tie_loses_to_lower_index'])==(u==0 and j<y)
            widths.append((m,q,j));counts['pair_records']+=1
            if q==0 and (m<0 or (m==0 and j<y)):infinite=True
            if m<0 and q>0:ts.append((-m/q,j));counts['negative_margin_divisions']+=1
        nominal=[];current=[]
        for m,q,j in widths:
            nominal.append(excluded(m,q,F(1),y,j));current.append(excluded(m,q,F(0),y,j));counts['baseline_pair_tests']+=2
        assert any(nominal)==row['ideal_classification_impossible']==orig['old_upper_bound_excludes_ideal_correction']
        assert (not any(current))==orig['parent_ideal_correct']
        for k in ks:
            marks=[]
            for m,q,j in widths:marks.append(excluded(m,q,k,y,j));counts['fixed_multiplier_pair_tests']+=1
            if any(marks):rejected[str(k)].append(i)
        witnesses=[]
        for m,q,j in widths:
            counts['global_exact_pair_tests']+=1
            if excluded_squared(m,q,g,y,j):
                witnesses.append({'competitor':j,'parent_margin':fj(m),'nominal_upward_width':fj(q),
                                  'squared_margin':fj(m*m),'global_g_times_width_squared':fj(g*q*q)})
        if witnesses:global_rejected.append(i)
        bound,j=max(ts,default=(F(0),None))
        rows.append({'row':i,'row_id':orig['row_id'],'target':y,'parent_ideal_correct':not any(current),
            'all_finite_multipliers_excluded':infinite,'necessary_multiplier_lower_bound':None if infinite else fj(bound),
            'limiting_competitor_for_lower_bound':j,'global_budget_alone_excluded':bool(witnesses),'global_budget_witnesses':witnesses})
    assert counts['pair_records']==counts['global_exact_pair_tests']==192
    assert counts['fixed_multiplier_pair_tests']==192*len(ks)
    assert rejected['1']==prior['ruled_out_rows']
    assert all(len(rejected[str(a)])>=len(rejected[str(b)]) for a,b in zip(ks,ks[1:]))
    assert all(name not in sys.modules for name in ['numpy','torch','scipy'])
    return {'schema':'hepta.saved-w3-budget-necessary-frontier.v1','status':'COMPLETE_POSTHOC_SAVED_BOUND_PROJECTION',
        'scope':p['scope'],'counts':counts,'new_weight_candidates':0,'new_optimizations':0,'model_or_H_reads':0,
        'encoder_Actor_or_head_forwards':0,'new_SVD':0,'new_training_or_task_DP':0,'original_192_pair_verification_rerun':False,
        'checked_input_files':len(p['inputs']),'checked_input_bytes':total,'nominal_radius_squared':fj(r2),
        'global_remaining_radius_squared':fj(G2),'global_squared_radius_multiplier':fj(g),'global_radius_multiplier_display_only':math.sqrt(float(g)),
        'fixed_multiplier_frontier':[{'multiplier':str(k),'excluded_rows':rejected[str(k)],'ideal_correct_count_upper_bound':32-len(rejected[str(k)]),'achievability_claimed':False} for k in ks],
        'global_budget_alone_excluded_rows':global_rejected,'global_budget_alone_ideal_correct_count_upper_bound':32-len(global_rejected),
        'global_budget_alone_covers_all_original_wrong_rows':set(prior['original_wrong_rows']).issubset(global_rejected),
        'rows':rows,'original_protocol_or_budget_changed':False,'fresh_generalization_or_real_trade_quality_claimed':False}
def main():
    ap=argparse.ArgumentParser();ap.add_argument('mode',choices=['qualify','run']);ap.add_argument('--review');a=ap.parse_args()
    cpu,wall=time.process_time(),time.monotonic()
    if a.mode=='qualify':
        r=qualify();r.update(CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-wall)
        write(ROOT/'QUALIFICATION.json',r);print(json.dumps(r));return
    pr=(ROOT/'PROTOCOL_FROZEN.json').read_bytes();p=json.loads(pr);v=json.loads(Path(a.review).read_bytes())
    assert v['approved_once'] is True and v['protocol_sha256']==sha(pr)
    assert sha(Path(__file__).read_bytes())==p['source_sha256']==v['source_sha256']
    assert p['CPU_hard_seconds']==3 and p['wall_alarm_seconds']==10
    resource.setrlimit(resource.RLIMIT_CPU,(2,3));signal.alarm(10)
    out=ROOT/'run_v1';out.mkdir(exist_ok=False)
    r={'status':'FAILED_BEFORE_RESULT'}
    try:r=actual(p)
    except BaseException as e:
        r={'status':'FAILED','error_type':type(e).__name__,'message':str(e),'traceback':traceback.format_exc(),'automatic_retry':False}
        raise
    finally:
        signal.alarm(0);r.update(CPU_seconds_process_total=time.process_time(),CPU_seconds_after_entry=time.process_time()-cpu,
            wall_seconds_after_entry=time.monotonic()-wall,peak_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            protocol_sha256=sha(pr),source_sha256=p['source_sha256'])
        write(out/'RESULT.json',r)
    print(json.dumps({k:v for k,v in r.items() if k not in ['rows','fixed_multiplier_frontier']}))
if __name__=='__main__':main()
