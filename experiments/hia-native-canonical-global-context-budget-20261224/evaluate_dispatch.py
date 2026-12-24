from pathlib import Path
import csv,hashlib,json,statistics,sys
p=Path(sys.argv[1]);files=sorted(p.glob('dispatch-*.csv'));rows=[r for f in files for r in csv.DictReader(f.open())];assert len(files)==3 and len(rows)==105
pairs={}
for r in rows:pairs.setdefault((r['round'],r['pair']),{})[int(r['arm'])]=(int(r['ns']),int(r['calls']),int(r['bytes']))
assert len(pairs)==21 and all(set(v)==set(range(5)) and len(set(x[1:] for x in v.values()))==1 for v in pairs.values())
names=['selected','staged','word','sort','rust'];summary={}
for i,name in enumerate(names):
 summary[name]={'median_cpu_ns':statistics.median(x[i][0] for x in pairs.values()),'paired_speedup_selected_vs_arm':statistics.median(x[i][0]/x[0][0] for x in pairs.values()),'selected_wins':sum(x[0][0]<x[i][0] for x in pairs.values()),'selected_losses':sum(x[0][0]>x[i][0] for x in pairs.values())}
report={'schema':'hepta.runtime.audit.native-context-real-dispatch.v1','actual_dispatch_workload_calls':sum(int(r['calls']) for r in rows),'actual_balanced_runs':len(rows),'paired_groups':len(pairs),'plan_sha256':hashlib.sha256((p/'PLAN.json').read_bytes()).hexdigest(),'raw_csv_sha256':{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in files},'summary':summary,'scope':'actual offline mixed workload dispatch using frozen two-profile mapping; every call exact byte comparison; fixed reference arms and third independent fixture. No installed NDU or end-to-end system claim.'}
(p/'DISPATCH_ACTUAL.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
