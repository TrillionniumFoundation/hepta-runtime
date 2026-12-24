"""Actual existing source NDU full-cost controller with held-out measured HIA contexts."""
from pathlib import Path
from fractions import Fraction as F
import csv,hashlib,json,math,statistics,sys,time
CORE,DATA,COST,OUT=map(Path,sys.argv[1:5]);sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_ndu_cost import SCHEMA,digest,exact_control,invocation_gate,skip_schedule
from tests.test_hia_ndu_cost import independent_exhaustive
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
labels={'wide':'bench','entry':'entry-bench'}
rows={}
for label,prefix in labels.items():
 for file in sorted(DATA.glob(prefix+'-*.csv')):
  for r in csv.DictReader(file.open()):
   k=(label,int(r['round']),r['case'],int(r['pair']));rows.setdefault(k,{})[int(r['arm'])]=F(int(r['ns']),int(r['reps']))
assert len(rows)==2*3*6*9 and all(set(x)=={0,1} for x in rows.values())
compile=json.loads((COST/'compile.json').read_text());proof=json.loads((COST/'verify_cost.json').read_text())
assert all(len(v['rows'])==5 for v in compile.values()) and all(len(v)==3 for v in proof.values())
prep={k:max(x['cpu_ns'] for x in compile[k]['rows']) for k in labels}
proofcost={k:max(x['actual_verification_cpu_ns'] for x in proof[k]) for k in labels}
resident={k:max(x['linked_bytes'] for x in compile[k]['rows']) for k in labels}
source={k:compile[k]['source_sha256'] for k in labels}
verification={k:sha(DATA/('actual.json' if k=='wide' else 'entry-actual.json')) for k in labels}
support=sha(CORE/'docs/HIA_SELFHOST_CORE_SUPPORT.json')
baseline_source=sha(CORE.parent/'hia-json-arena-size-source-prep/json_arena_size.hepta')
baseline_ver=sha(CORE.parent/'hia-json-arena-size-source-prep/actual/report.json')
obs=digest({'timing':sha(DATA/'BENCHMARK.json'),'compile':sha(COST/'compile.json'),'verification':sha(COST/'verify_cost.json')})
cases=['short','ascii','escaped','unicode','mixed','numeric']
def med(a):return statistics.median(a)
def stat(hold,case):
 train=[r for (k,round,c,j),r in rows.items() if round!=hold and c==case]
 test=[r for (k,round,c,j),r in rows.items() if round==hold and c==case]
 base=med([r[0] for r in train]);base_test=med([r[0] for r in test])
 # Conservative paired training ratio: median baseline normalized to the
 # slowest measured paired candidate/baseline ratio across both training rounds.
 train_cost={'baseline':base};held_cost={'baseline':base_test}
 for label in labels:
  r0=[r for (k,round,c,j),r in rows.items() if k==label and round!=hold and c==case];r1=[r for (k,round,c,j),r in rows.items() if k==label and round==hold and c==case]
  train_cost[label]=base*max(r[1]/r[0] for r in r0)
  held_cost[label]=base_test*med([r[1]/r[0] for r in r1])
 return train_cost,held_cost
def model(hold,sequence,n,warm,budget,extra,overhead):
 train={c:stat(hold,c)[0] for c in cases}
 latency=lambda label:[math.ceil(train[c][label]*n) for c in sequence]
 return {'schema':SCHEMA,'objective_digest':digest({'sequence':sequence,'calls':n,'objective':'minimize supplied full CPU cost','training_rounds':[r for r in range(3) if r!=hold]}),'generation':hold+1,
 'baseline':{'source_sha256':baseline_source,'verification_sha256':baseline_ver,'latency_ns':latency('baseline')},
 'variants':[{'id':k,'source_sha256':source[k],'verification_sha256':verification[k],'support_sha256':support,'status':'verified','valid':[True]*len(sequence),'prepare_ns':prep[k],'proof_ns':proofcost[k],'retire_ns':0,'holding_ns':extra,'resident_bytes':resident[k],'latency_ns':latency(k)} for k in labels],
 'ready':['entry'] if warm else [],'memory_budget_bytes':budget,'budget_ns':10**12,'sunk_cost_ns':0,'completion_value_ns':10**12,
 'decision':{'gate_ns':overhead[0],'search_ns':overhead[1],'native_ns':0,'transport_ns':0,'validation_ns':0,'startup_ns':0,'close_ns':0},
 'session_ready':False,'observation_sha256':obs}
# Actual local pure-source controller/gate CPU calibration. No transport/native
# service is invoked here, so those terms are explicitly zero only in this model.
cal=model(0,['ascii','escaped','unicode','mixed'],1000,False,2*max(resident.values()),0,(0,0))
times=[]
for i in range(20):
 t=time.process_time_ns();invocation_gate(cal);g=time.process_time_ns()-t
 t=time.process_time_ns();exact_control(cal);e=time.process_time_ns()-t
 times.append({'gate_ns':g,'search_ns':e})
overhead=(math.ceil(med([r['gate_ns'] for r in times])),math.ceil(med([r['search_ns'] for r in times])))
sequences=[['ascii']*4,['escaped']*4,['unicode','numeric','short','unicode'],['ascii','unicode','ascii','escaped'],['mixed','escaped','unicode','ascii'],['short']*4]
report_rows=[]
for hold in range(3):
 for seq in sequences:
  for n in (10,1000,10000):
   for warm in (False,True):
    for budget in (max(resident.values()),sum(resident.values())):
     m=model(hold,seq,n,warm,budget,1000,overhead)
     r=exact_control(m);best=r['best'];assert best is not None and best['total_ns']==independent_exhaustive(m)
     baseline=skip_schedule(m);assert best['total_ns']<=baseline['total_ns']
     # Freeze planned dispatch before touching held-out timing; no held-out
     # cost can influence artifact choice. Substitute only execution costs.
     def held(plan):
      total=plan['close_ns']
      for a,c in zip(plan['actions'],seq):
       costs=dict(a['costs']);costs['execution_ns']=math.ceil(stat(hold,c)[1][a['dispatch']]*n);total+=sum(costs.values())
      return total
     actual=held(best);base_actual=held(baseline)
     report_rows.append({'holdout_round':hold,'contexts':seq,'batch_calls':n,'warm_entry':warm,'artifact_file_byte_budget':budget,'model_sha256':digest(m),'independent_exact_total_ns':best['total_ns'],'model_skip_total_ns':baseline['total_ns'],'dispatch':[a['dispatch'] for a in best['actions']],'mode':[a['mode'] for a in best['actions']],'heldout_replay_total_ns':actual,'heldout_skip_total_ns':base_actual,'heldout_delta_ns':base_actual-actual,'native_service_invoked':False})
summary={'scenarios':len(report_rows),'actual_source_controller_exact_enumeration_matches':len(report_rows),'heldout_positive':sum(r['heldout_delta_ns']>0 for r in report_rows),'heldout_equal':sum(r['heldout_delta_ns']==0 for r in report_rows),'heldout_negative':sum(r['heldout_delta_ns']<0 for r in report_rows),'different_dispatch':sum(any(x!='baseline' for x in r['dispatch']) for r in report_rows)}
report={'schema':'hepta.runtime.audit.ndu-context-cost-replay.v1','source_commit':'0af7a975d998181bc655f9894766007a959dafed','observation_sha256':obs,'measured_compile_cpu_worst_ns':prep,'measured_full_verification_cpu_worst_ns':proofcost,'actual_controller_cpu_calibration':times,'gate_and_search_model_ns':overhead,'artifact_file_byte_cost':resident,'summary':summary,'rows':report_rows,'scope':'actual existing hosted full-cost v2 controller with independent exact enumeration; supplied conservative training timing, held-out empirical replay. Holding 1000ns, no retirement cost assumed, artifact file bytes rather than RSS; no transport/native-service execution for this diagnostic. Not measured end-to-end policy, production activation or universal NDU optimum.'}
OUT.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(summary,sort_keys=True))
