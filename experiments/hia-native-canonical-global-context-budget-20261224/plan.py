"""Exact finite contextual allocation under a two-source-profile budget."""
from pathlib import Path
import csv,hashlib,itertools,json,statistics,sys
NAMES=['staged','quarter','ascii','word','sort']
def read(directory,prefix):
 files=sorted(Path(directory).glob(prefix+'-*.csv'));assert len(files)==3
 rows=[r for f in files for r in csv.DictReader(f.open())];assert len(rows)==13*15*6
 cases={}
 for r in rows:
  c=r['case'];key=(r['round'],r['pair']);cases.setdefault(c,{}).setdefault(key,{})[int(r['arm'])]=(int(r['ns']),int(r['reps']),int(r['result']))
 assert len(cases)==13
 for pair in cases.values():
  assert len(pair)==15 and all(set(v)==set(range(6)) and len(set(x[1:] for x in v.values()))==1 for v in pair.values())
 return cases,{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in files},sum(int(x['reps']) for x in rows)
def plan(cases):
 costs={c:{a:statistics.median(x[a][0] for x in pairs.values()) for a in range(5)} for c,pairs in cases.items()}
 choices=[]
 for k in (1,2):
  for subset in itertools.combinations(range(5),k):
   mapping={c:min(subset,key=lambda a:(v[a],a)) for c,v in costs.items()}
   choices.append((sum(costs[c][a] for c,a in mapping.items()),len(subset),subset,mapping))
 best=min(choices,key=lambda x:x[:3]);single=min((x for x in choices if x[1]==1),key=lambda x:x[:3])
 return {'profile_budget':2,'source_names':NAMES,'calibration_median_batch_cost_ns':costs,'exact_candidates_evaluated':len(choices),'selected_profiles':[NAMES[a] for a in best[2]],'selection':{c:NAMES[a] for c,a in best[3].items()},'objective_calibration_ns':best[0],'best_fixed_profile':NAMES[single[2][0]],'best_fixed_calibration_ns':single[0],'scope':'explicit offline finite CPU objective with profile-count budget, not production NDU or measured switching overhead'}
if __name__=='__main__':
 d=Path(sys.argv[1]);cases,pins,count=read(d,'calibration');m=plan(cases);m.update(schema='hepta.runtime.audit.global-native-context-budget.v1',calibration_csv_sha256=pins,calibration_actual_timed_calls=count)
 (d/'PLAN.json').write_text(json.dumps(m,sort_keys=True,indent=2)+'\n');print(json.dumps(m,sort_keys=True))
