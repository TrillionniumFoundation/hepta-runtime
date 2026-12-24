from pathlib import Path
from collections import defaultdict
import hashlib,csv,json,statistics,sys
ROOT=Path(sys.argv[1]);OUT=Path(sys.argv[2]);sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
arms=['prior_count_plan','weighted_inline','weighted_loop_pinned','weighted_use_plan','C++_scalar','Rust_scalar']
paths=['plans/use_weighted.so','weighted-inline-actual/inline.so','weighted-plans/loop_pinned.so','weighted-plans/use_weighted.so','cpp.so','rust.so']
pins=['ef512f43cac530bc47c125bcb7502572eaa0a28f6be4ae2f2b6a80b48938c761','5b065adae31f4a1fcadf67ceef35ca6e062823c2ef4a0b13133f9a50ce24722c','0039686fe0665194ab288c99a025c6b246af649ab73b82529a910d5305c964dd','4e2bfc5d6f1da2fe36d663114edaf76e6630dab9522e8e5232762e7b7e6f3403']
assert all(sha(ROOT/p)==v for p,v in zip(paths,pins))
groups=defaultdict(dict);totalcalls=0
for w,n,r,a,reps,cpu,wall,check in csv.reader((ROOT/'bench-weighted.csv').open()):
 n,r,a,reps,cpu,wall,check=map(int,(n,r,a,reps,cpu,wall,check))
 assert 0<=r<6 and 0<=a<6 and reps==(4<<20)//n and cpu>0 and wall>0
 assert (a,r) not in groups[w,n];groups[w,n][a,r]=(cpu/reps,wall/reps,check);totalcalls+=reps
assert len(groups)==12 and all(len(g)==36 and len({x[2] for x in g.values()})==1 for g in groups.values())
rows=[]
for (w,n),g in sorted(groups.items()):
 med={a:{'median_cpu_ns':statistics.median(g[k,r][0] for r in range(6)),
         'median_wall_ns':statistics.median(g[k,r][1] for r in range(6)),
         'paired_cpu_wins_vs_prior':sum(g[k,r][0]<g[0,r][0] for r in range(6)),
         'paired_cpu_wins_vs_cpp':sum(g[k,r][0]<g[4,r][0] for r in range(6)),
         'paired_cpu_wins_vs_rust':sum(g[k,r][0]<g[5,r][0] for r in range(6))} for k,a in enumerate(arms)}
 x=med['weighted_use_plan'];x['speedup_vs_prior_median_cpu']=med['prior_count_plan']['median_cpu_ns']/x['median_cpu_ns']
 x['slowdown_vs_cpp_median_cpu']=x['median_cpu_ns']/med['C++_scalar']['median_cpu_ns']
 x['slowdown_vs_rust_median_cpu']=x['median_cpu_ns']/med['Rust_scalar']['median_cpu_ns']
 rows.append({'workload':w,'input_bytes':n,'arms':med})
report={'schema':'hepta.runtime.audit.json-weighted-mask-native-performance.v1','actual_raw_sha256':sha(ROOT/'bench-weighted.csv'),'actual_rows':432,'actual_timed_calls':totalcalls,'actual_binaries_sha256':{k:sha(ROOT/p) for k,p in zip(arms,paths)},
'rows':rows,'scope':'same-host native C caller, actual Direct candidates, valid UTF8 byte counters and optimized C++/Rust scalar references; no general performance superiority or production.',
'production_activated':False}
OUT.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
xs=[x['arms']['weighted_use_plan'] for x in rows]
print('new candidate speedup vs same-run prior',min(x['speedup_vs_prior_median_cpu'] for x in xs),max(x['speedup_vs_prior_median_cpu'] for x in xs),'median improved cases',sum(x['speedup_vs_prior_median_cpu']>1 for x in xs),'paired wins vs prior',sum(x['paired_cpu_wins_vs_prior'] for x in xs),'of 72')
print('slowdown cpp/rust',min(x['slowdown_vs_cpp_median_cpu'] for x in xs),max(x['slowdown_vs_cpp_median_cpu'] for x in xs),min(x['slowdown_vs_rust_median_cpu'] for x in xs),max(x['slowdown_vs_rust_median_cpu'] for x in xs),'timed calls',totalcalls)
