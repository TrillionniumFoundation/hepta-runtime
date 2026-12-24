from pathlib import Path
import csv,hashlib,json,statistics,sys
p=Path(sys.argv[1]);files=sorted(p.glob('bench-*.csv'));rows=[r for f in files for r in csv.DictReader(f.open())];assert len(files)==3 and len(rows)==819
summary={}
for case in dict.fromkeys(r['case'] for r in rows):
 pairs={}
 for r in rows:
  if r['case']==case:pairs.setdefault((r['round'],r['triplet']),{})[int(r['arm'])]=int(r['ns'])/int(r['reps'])
 assert len(pairs)==21 and all(set(a)=={0,1,2} for a in pairs.values())
 a=list(pairs.values());summary[case]={'paired_speedup':statistics.median(x[0]/x[1] for x in a),'candidate_over_rust':statistics.median(x[1]/x[2] for x in a),'candidate_wins_old':sum(x[1]<x[0] for x in a),'candidate_wins_rust':sum(x[1]<x[2] for x in a),'baseline_ns':statistics.median(x[0] for x in a),'candidate_ns':statistics.median(x[1] for x in a),'rust_ns':statistics.median(x[2] for x in a),'pairs':21}
print(json.dumps({'actual_timed_calls':sum(int(r['reps']) for r in rows),'summary':summary,'csv_sha256':{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in files}},sort_keys=True,indent=2))
