"""Exact finite-law upper bound for all Q-only edits; reused development only."""
from pathlib import Path
from fractions import Fraction as F
import datetime,gzip,hashlib,json,os,sys,time,traceback
for v in ('OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS'):os.environ[v]='1'
import numpy as np
HERE=Path(__file__).resolve().parent;ROOT=HERE.parent
sys.path.insert(0,str(ROOT/'guard_weight_compile'))
import run_compile as cm
audit=cm.audit;TERMINAL=(0,4,5)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)
def save(n,x):
    b=(json.dumps(x,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()
    with (HERE/n).open('xb') as f:f.write(b)
    return sha(b)
def dp(order,masks,raw,choice=None):
    values=[F(0)]*len(order);qs=[None]*len(order);actions=[0]*len(order);perturb=0.
    for i in reversed(order):
        row=[None]*6
        for a in map(int,np.flatnonzero(masks[i])):
            if a in TERMINAL:row[a]=F(float(raw['terminal_rewards'][i,a]))
            else:
                edges=raw['edges'][i][a-1];total=sum((F(float(p)) for p,_,_ in edges),F(0))
                if total<=0:raise ArithmeticError('empty probability row')
                row[a]=F(0)
                for p,j,c in edges:
                    prob=F(float(p))/total;perturb=max(perturb,abs(float(prob)-p))
                    row[a]+=prob*(values[j]-F(float(c)))
        allowed=[a for a in range(6) if row[a] is not None and (choice is None or a not in TERMINAL or a==choice[i])]
        a=max(allowed,key=lambda a:row[a]);values[i]=row[a];qs[i]=row;actions[i]=a
    return values,qs,actions,perturb
def main():
    cpu,wall=time.process_time(),time.perf_counter()
    pb=(HERE/'PROTOCOL_FROZEN.json').read_bytes();p=json.loads(pb)
    save('RUN_STARTED.json',dict(protocol_sha256=sha(pb),source_sha256=sha(Path(__file__).read_bytes()),utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),numpy=np.__version__))
    for rel,digest in p['source_sha256'].items():
        if sha((ROOT/rel).read_bytes())!=digest:raise ValueError('source drift '+rel)
    data=gzip.decompress((audit.SOURCE/'inputs/fit_53_A.json.gz').read_bytes())
    if sha(data)!=p['baseline_raw_sha256']:raise ValueError('baseline drift')
    model=json.loads(data);ctx=audit.p.load_context(audit.SOURCE/'vendor/frozen_joint')
    actual=cm.actual_policy_class(ctx)(model);stored=ctx.NumpyPolicy(model)
    data=(ROOT/'fresh_law_audit/FRESH_SCHEDULES.json').read_bytes()
    if sha(data)!=p['schedule_sha256']:raise ValueError('schedule drift')
    schedules=json.loads(data)
    if len(schedules)!=16:raise ValueError('scope mismatch')
    groups={law:{kind:{} for kind in ('raw85','hidden48')} for law in ('learned','independent')}
    reports=[];witnesses=[];epsilon=F(p['diagnostic_gap'])
    for item in schedules:
        if time.perf_counter()-wall>p['wall_budget_seconds']:raise TimeoutError('budget')
        pub=item['public'];mapping=audit.p.enumerate_states(ctx,pub,True,25000)
        keys,states=list(mapping),list(mapping.values());indices={k:i for i,k in enumerate(keys)}
        initial=indices[canonical(ctx.initial(pub))];order=sorted(range(len(states)),key=lambda i:states[i]['tick'])
        masks=np.asarray([ctx.legal(pub,s) for s in states]);xs=[];hs=[];scores=[]
        for state in states:
            mass,bank,public=actual.represent(pub,state);x=np.r_[public,mass,bank]
            xs.append(x);hs.append(np.tanh(actual.network['w1']@x+actual.network['b1']))
            scores.append(actual.predict(pub,state)['q'])
        xs,hs,scores=map(np.asarray,(xs,hs,scores))
        if not np.isfinite(scores).all():raise ArithmeticError('nonfinite actor')
        choice=[max([a for a in TERMINAL if masks[i,a]],key=lambda a:scores[i,a]) for i in range(len(states))]
        w=dict(world_id=pub['id'],split=item['split'],states=len(states),state_order_sha256=sha(canonical(keys).encode()),raw85_sha256=sha(xs.tobytes()),hidden48_sha256=sha(hs.tobytes()),laws={})
        old=json.loads((ROOT/'fresh_law_audit/worlds'/(item['split']+'_'+pub['id'].rsplit('/',1)[1]+'.json')).read_text())
        if old['state_order_sha256']!=w['state_order_sha256']:raise ValueError('state order drift')
        for name,law in [('learned',audit.p.OwnTableLaw(stored,ctx)),('independent',ctx.law)]:
            raw=audit.law_graph(ctx,pub,states,indices,ctx.Oracle(pub,law,stored.confusion))
            full,q,opt,perturb=dp(order,masks,raw);limited,_,_,_=dp(order,masks,raw,choice)
            gaps=[a-b for a,b in zip(full,limited)]
            if min(gaps)<0:raise ArithmeticError('invalid upper bound')
            floating,_=audit.optimal_values(order,masks,raw)
            err=max(abs(float(x)-floating[i]) for i,x in enumerate(full))
            if err>p['float_value_agreement_tolerance']:raise ArithmeticError('normalization drift')
            blocked=[];count=0
            for i,(a,row) in enumerate(zip(opt,q)):
                near={j for j in range(6) if row[j] is not None and full[i]-row[j]<=epsilon}
                if a in TERMINAL and a!=choice[i] and len(near)==1:
                    blocked.append(i)
                    if count<2:
                        count+=1;witnesses.append(dict(world_id=pub['id'],law=name,state_index=i,state=states[i],optimal_action=a,frozen_terminal_winner=choice[i],neural_terminal_scores={str(t):float(scores[i,t]) for t in TERMINAL},ceiling_gap_exact=str(gaps[i]),full_value=float(full[i]),limited_value=float(limited[i])))
                for kind,feature in [('raw85',xs[i]),('hidden48',hs[i])]:
                    key=sha(feature.tobytes()+masks[i].tobytes());g=groups[name][kind].get(key)
                    if g is None:groups[name][kind][key]=dict(count=1,common=near,first=[pub['id'],i],conflict=None)
                    else:
                        g['count']+=1;old_set=g['common'];g['common']=old_set&near
                        if old_set and not g['common'] and g['conflict'] is None:g['conflict']=[pub['id'],i]
            w['laws'][name]=dict(full_DP_root=float(full[initial]),arbitrary_Q_frozen_B_root_upper_bound=float(limited[initial]),root_unavoidable_gap=float(gaps[initial]),root_unavoidable_gap_exact=str(gaps[initial]),states_with_ceiling_gap_above_tolerance=sum(x>epsilon for x in gaps),maximum_ceiling_gap=float(max(gaps)),strict_terminal_obstructions=len(blocked),full_values_exact_sha256=sha(canonical([str(x) for x in full]).encode()),restricted_values_exact_sha256=sha(canonical([str(x) for x in limited]).encode()),floating_full_value_agreement_max=err,probability_row_error_max=raw['probability_sum_error_max'],normalization_probability_change_max=perturb)
        reports.append(w);print(json.dumps(dict(world=pub['id'],states=len(states),elapsed=time.perf_counter()-wall)),flush=True)
    if sum(w['states'] for w in reports)!=7773:raise ArithmeticError('incomplete scope')
    aliases={}
    for law,kinds in groups.items():
        aliases[law]={}
        for kind,records in kinds.items():
            dupe=[g for g in records.values() if g['count']>1];bad=[g for g in dupe if not g['common']]
            aliases[law][kind]=dict(unique_groups=len(records),duplicate_groups=len(dupe),duplicate_states=sum(g['count'] for g in dupe),incompatible_groups=len(bad),first_conflicts=[dict(first=g['first'],conflict=g['conflict'],count=g['count']) for g in bad[:8]])
    aggregate={}
    for split in ('iid','ood'):
        worlds=[w for w in reports if w['split']==split];aggregate[split]={}
        for law in ('learned','independent'):
            r=[w['laws'][law] for w in worlds]
            aggregate[split][law]=dict(worlds=len(r),states=sum(w['states'] for w in worlds),mean_root_unavoidable_gap=float(np.mean([x['root_unavoidable_gap'] for x in r])),worlds_with_root_gap_above_tolerance=sum(x['root_unavoidable_gap']>float(epsilon) for x in r),states_with_ceiling_gap_above_tolerance=sum(x['states_with_ceiling_gap_above_tolerance'] for x in r),strict_terminal_obstructions=sum(x['strict_terminal_obstructions'] for x in r),maximum_ceiling_gap=max(x['maximum_ceiling_gap'] for x in r))
    save('RESULTS.json',dict(status='complete_frozen_diagnostic',protocol_sha256=sha(pb),all_states=7773,worlds=reports,aggregate=aggregate,exact_feature_aliases=aliases,total_cpu_seconds=time.process_time()-cpu,total_wall_seconds=time.perf_counter()-wall,scope=p['scope'],weights_modified=False,new_holdout_used=False))
    save('WITNESSES.json',witnesses)
if __name__=='__main__':
    try:main()
    except BaseException:
        with (HERE/'FAILURE.txt').open('x') as f:f.write(traceback.format_exc())
        raise
