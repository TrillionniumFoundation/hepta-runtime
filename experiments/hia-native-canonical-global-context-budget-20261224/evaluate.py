from pathlib import Path
import hashlib,json,statistics,sys
from plan import read,plan,NAMES
d=Path(sys.argv[1]);m=json.loads((d/'PLAN.json').read_bytes());cal,pins,count=read(d,'calibration');computed=plan(cal)
assert all(m[k]==json.loads(json.dumps(v)) for k,v in computed.items()) and pins==m['calibration_csv_sha256']
cases,heldpins,heldcount=read(d,'heldout');assert set(cases)==set(cal)
a={name:0 for name in NAMES+['rust']};chosen_sum=0;oracle=0;wins=ties=losses=0;by={}
baseline=NAMES.index(m['best_fixed_profile'])
for c,pairs in cases.items():
 chosen=NAMES.index(m['selection'][c]);p=list(pairs.values())
 by[c]={'selection':NAMES[chosen],'paired_speedup_vs_calibration_fixed':statistics.median(x[baseline][0]/x[chosen][0] for x in p),'selected_over_rust':statistics.median(x[chosen][0]/x[5][0] for x in p)}
 for x in p:
  for i,name in enumerate(NAMES+['rust']):a[name]+=x[i][0]
  chosen_sum+=x[chosen][0];oracle+=min(x[i][0] for i in range(5));wins+=x[chosen][0]<x[baseline][0];ties+=x[chosen][0]==x[baseline][0];losses+=x[chosen][0]>x[baseline][0]
report={'schema':'hepta.runtime.audit.global-native-context-heldout.v1','calibration_actual_calls':count,'holdout_actual_calls':heldcount,'heldout_pairs':len(cases)*15,'plan_sha256':hashlib.sha256((d/'PLAN.json').read_bytes()).hexdigest(),'heldout_csv_sha256':heldpins,'chosen_measured_arm_sum_cpu_ns':chosen_sum,'oracle_measured_sum_cpu_ns':oracle,'fixed_measured_sum_cpu_ns':a,'chosen_speedup_vs_fixed':{k:v/chosen_sum for k,v in a.items() if k!='rust'},'chosen_over_rust':chosen_sum/a['rust'],'paired_vs_calibration_fixed':{'wins':wins,'ties':ties,'losses':losses},'cases':by,'scope':'offline exact finite two-profile allocation on independent actual heldout calls; sums of measured arms, no deployment or switching overhead measurement'}
(d/'HELDOUT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items() if k!='cases'},sort_keys=True))
