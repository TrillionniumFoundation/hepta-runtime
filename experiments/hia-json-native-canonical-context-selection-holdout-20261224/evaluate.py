from pathlib import Path
import csv,hashlib,json,statistics,sys
from plan import make_plan,suggest
p=Path(sys.argv[1]);plan=json.loads((p/'PLAN.json').read_bytes())
assert plan==make_plan(sys.argv[2],sys.argv[3])
files=sorted(p.glob('holdout-*.csv'));rows=[r for f in files for r in csv.DictReader(f.open())];assert len(files)==3 and len(rows)==18*21*4
chosen={'staged':0,'quarter':1,'ascii':2};out={};counts={};agg={arm:0 for arm in range(4)};total=0;best=0;wins=ties=losses=0
for case in dict.fromkeys(r['case'] for r in rows):
 arm=chosen[plan['selection'][case[:-1]]];pairs={}
 for r in rows:
  if r['case']==case:pairs.setdefault((r['round'],r['triplet']),{})[int(r['arm'])]=(int(r['ns']),int(r['reps']),int(r['result']))
 assert len(pairs)==21 and all(set(v)==set(range(4)) and len(set(x[1:] for x in v.values()))==1 for v in pairs.values())
 a=list(pairs.values());speed=[x[0][0]/x[arm][0] for x in a]
 out[case]={'selected':plan['selection'][case[:-1]],'paired_speedup_vs_staged':statistics.median(speed),'selected_over_rust':statistics.median(x[arm][0]/x[3][0] for x in a),'selected_wins_staged':sum(v>1 for v in speed),'selected_losses_staged':sum(v<1 for v in speed),'selected_equals_staged':sum(v==1 for v in speed)}
 for x in a:
  for k in range(4):agg[k]+=x[k][0]
  total+=x[arm][0];best+=min(x[k][0] for k in range(3));wins+=x[arm][0]<x[0][0];losses+=x[arm][0]>x[0][0];ties+=x[arm][0]==x[0][0]
 counts[case]=21
neg=[]
for label,c,n,s,t in [('unknown','auto',10,264,plan['target']),('unobserved_arch','ascii',10,264,'aarch64-unknown-linux-gnu'),('raw_outside','ascii',43690,1<<20,plan['target']),('stage_short','ascii',10,263,plan['target']),('stage_above','ascii',10,(1<<20)+1,plan['target']),('bool_raw','ascii',True,264,plan['target'])]:
 assert suggest(plan,c,n,s,t) is None;neg.append(label)
for c,v in plan['selection'].items():assert suggest(plan,c,10,264,plan['target'])==v
result={'schema':'hepta.runtime.audit.canonical-context-holdout.v1','actual_holdout_timed_calls':sum(int(r['reps']) for r in rows),'heldout_contexts':len(out),'actual_paired_blocks':sum(counts.values()),'source_selection_positive_controls':len(plan['selection']),'selection_refusals':neg,'cases':out,'measured_arm_sum_cpu_ns':{str(k):v for k,v in agg.items()},'selected_already_measured_arm_sum_cpu_ns':total,'sum_oracle_cpu_ns':best,'selected_vs_all_staged':agg[0]/total,'selected_vs_all_quarter':agg[1]/total,'selected_vs_all_ascii':agg[2]/total,'selected_over_rust':total/agg[3],'selected_pair_wins':wins,'selected_pair_losses':losses,'selected_pair_ties':ties,'raw_csv_sha256':{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in files},'scope':'offline plan calculated on previous calibration only, separate heldout actual all-arm observations; selected-arm totals derived from measured rows, not deployed selector or NDU/system-wide claim'}
(p/'HOLDOUT.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in result.items() if k!='cases'},sort_keys=True));print(json.dumps(out,sort_keys=True))
