import csv,statistics,pathlib,sys,json,hashlib
p=pathlib.Path(sys.argv[1]);out={}
for prefix in ['bench','entry-bench','integer-bench']:
 files=sorted(p.glob(prefix+'-*.csv'));assert len(files)==3
 rows=[r for f in files for r in csv.DictReader(f.open())];assert len(rows)==324
 cases={}
 for case in dict.fromkeys(r['case'] for r in rows):
  pairs={}
  for r in rows:
   if r['case']==case:
    pair=pairs.setdefault((r['round'],r['pair']),{});assert r['arm'] not in pair;pair[r['arm']]=int(r['ns'])/int(r['reps'])
  assert len(pairs)==27 and all(set(a)=={'0','1'} for a in pairs.values())
  ratio=[a['0']/a['1'] for a in pairs.values()]
  cases[case]={'median_paired_speedup':statistics.median(ratio),'min':min(ratio),'max':max(ratio),'wins':sum(x>1 for x in ratio),'pairs':27,'baseline_median_ns':statistics.median(a['0'] for a in pairs.values()),'candidate_median_ns':statistics.median(a['1'] for a in pairs.values())}
 out[prefix]={'actual_timed_native_calls':sum(int(r['reps']) for r in rows),'cases':cases,'raw_csv_sha256':{f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in files}}
print(json.dumps(out,indent=2,sort_keys=True))
