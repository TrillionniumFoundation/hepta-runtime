"""Independent exact recorded paired JSON scanner timing calculation."""
from pathlib import Path
from collections import defaultdict
import csv,hashlib,json,statistics,subprocess,sys
ROOT=Path(sys.argv[1]);OUT=Path(sys.argv[2])
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
arms=['HIA_byte','HIA_fast_word','HIA_masked_count','HIA_inlined_count','HIA_loop_pinned_plan','HIA_use_weighted_plan','C++_scalar','Rust_scalar']
paths=['actual/size.so','word-actual/word.so','count-actual/word.so','inline-actual/inline.so','plans/loop_pinned.so','plans/use_weighted.so','cpp.so','rust.so']
exact=['d130bfba5f137c1a6ea50326c78df2882306d63096678393b272c7857ff00647','166bd0b743a76dad75c69333f2d0d408053d95ff0aa4bd107b746f56955ab631','099861f5f09447a524ce6c16d1672ec04a8b2ccf6d4d5fd7ed1be102fc9119b6','33e0f228c7fe23330c523c585220fc45c884c3ec09a1df61a04d4a45c55c2525','9ca0a2c185a2d85c67d0edd10c32103bbd779b527db52af702b455e530067ac5','ef512f43cac530bc47c125bcb7502572eaa0a28f6be4ae2f2b6a80b48938c761']
for a,pin in zip(paths,exact):assert sha(ROOT/a)==pin
cohorts=[('bench.csv',[0,1,6,7],9,8<<20,'bench_word'),('bench-all.csv',[0,1,2,3,6,7],6,4<<20,'bench_all'),('bench-plans.csv',list(range(8)),8,4<<20,'bench_plans')]
results={}
for file,order,rounds,bytes_per_round,driver in cohorts:
 raw=ROOT/file;groups=defaultdict(dict);count=0;totalcalls=0
 for w,n,k,a,reps,cpu,wall,check in csv.reader(raw.open()):
  n,k,a,reps,cpu,wall,check=map(int,(n,k,a,reps,cpu,wall,check))
  assert w in ['safe_ascii','mixed','all_control','safe_utf8'] and n in [64,4096,1048576] and 0<=k<rounds and 0<=a<len(order)
  assert reps==bytes_per_round//n and cpu>0 and wall>0
  assert (a,k) not in groups[w,n]
  groups[w,n][a,k]=(cpu/reps,wall/reps,check)
  count+=1;totalcalls+=reps
 assert len(groups)==12 and count==12*len(order)*rounds
 rows=[]
 for (w,n),data in groups.items():
  assert len(data)==len(order)*rounds and len({v[2] for v in data.values()})==1
  med={arms[global_a]:{'median_cpu_ns':statistics.median(data[a,k][0] for k in range(rounds)),
                       'median_wall_ns':statistics.median(data[a,k][1] for k in range(rounds))}
       for a,global_a in enumerate(order)}
  c=order.index(6);rust=order.index(7);bb=order.index(0)
  for a,ga in enumerate(order):
   x=med[arms[ga]];x['paired_cpu_wins_vs_cpp']=sum(data[a,k][0]<data[c,k][0] for k in range(rounds))
   x['paired_cpu_wins_vs_rust']=sum(data[a,k][0]<data[rust,k][0] for k in range(rounds))
   x['speedup_vs_HIA_byte_median_cpu']=med['HIA_byte']['median_cpu_ns']/x['median_cpu_ns']
   x['slowdown_vs_cpp_median_cpu']=x['median_cpu_ns']/med['C++_scalar']['median_cpu_ns']
   x['slowdown_vs_rust_median_cpu']=x['median_cpu_ns']/med['Rust_scalar']['median_cpu_ns']
  rows.append({'workload':w,'input_bytes':n,'checksum':data[0,0][2],'arms':med})
 results[file]={'raw_sha256':sha(raw),'driver_sha256':sha(ROOT/driver),'rows':count,'timed_calls':totalcalls,'rotating_rounds':rounds,'results':rows}
r={'schema':'hepta.runtime.audit.json-string-contextual-optimization-benchmark.v1','actual_benchmark_cohorts':results,
'actual_linked_binaries':{k:sha(ROOT/p) for k,p in zip(arms,paths)},'actual_source_hashes':{p:sha(ROOT/p) for p in ('scan.cpp','scan.rs','bench_word.c','bench_all.c','bench_plans.c')},
'scope':'same Dot Linux x86-64 native dynamic C caller, valid UTF-8 input, selected HIA Direct not B3; C++/Rust optimized byte-scan implementations, not serde debug reference; paired CPU/wall end-to-end API timings; no hardware pinning or generalization',
'production_activated':False}
OUT.write_text(json.dumps(r,indent=2,sort_keys=True)+'\n')
print({file:{'rows':v['rows'],'timed_calls':v['timed_calls']} for file,v in results.items()})
