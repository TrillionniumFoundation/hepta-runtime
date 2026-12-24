from pathlib import Path
import csv,hashlib,json,statistics,sys
p=Path(sys.argv[1]);files=sorted(p.glob('bench-*.csv'));assert len(files)==3
rows=[r for f in files for r in csv.DictReader(f.open())];assert len(rows)==567
summary={}
for c in dict.fromkeys(r['case'] for r in rows):
 pairs={}
 for r in rows:
  if r['case']==c:pairs.setdefault((r['round'],r['triplet']),{})[int(r['arm'])]=int(r['ns'])/int(r['reps'])
 assert len(pairs)==27 and all(set(x)=={0,1,2} for x in pairs.values())
 a=list(pairs.values());improve=[x[0]/x[1] for x in a];rust=[x[1]/x[2] for x in a]
 summary[c]={'native_stream_speedup_paired_median':statistics.median(improve),'native_stream_wins':sum(x>1 for x in improve),'stream_over_rust_slowdown_median':statistics.median(rust),'stream_vs_rust_wins':sum(x<1 for x in rust),'original_median_ns':statistics.median(x[0] for x in a),'stream_median_ns':statistics.median(x[1] for x in a),'rust_median_ns':statistics.median(x[2] for x in a),'pairs':27}
print(json.dumps({'actual_timed_native_and_rust_calls':sum(int(r['reps']) for r in rows),'summary':summary,'csv_sha256':{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in files}},indent=2,sort_keys=True))
