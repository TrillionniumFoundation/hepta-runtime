# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Paired native timings for two fixed HIA rewrites; include every original fixture."""
from pathlib import Path
import ctypes as C,hashlib,time,json,sys,statistics,random,os,gc,math,platform
PINS=['6241bf3249c2e75138ae0664f45d695fde840371d35d3bcc423c8918ddf58fe6',
 'e17c9731060b068785aac71a70895bb8268f95c607cde7c7f6e806e4ece4b119',
 '9588fe8913176b90647878f3cc93f101f677a1fa3dadb431298820939a36097b',
 'b35f210840c1dc4d9fdce6e1d6c2012b2464faf9a22023f0cf94893e932d3be7']
def need(v,m):
 if not v:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def bench(root,out):
 need(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use -I -B')
 cpu=sorted(os.sched_getaffinity(0))[0]
 os.sched_setaffinity(0,{cpu})
 seed=119330;rand=random.Random(seed)
 result=dict(seed=seed,affinity=cpu,platform=platform.platform(),cpu=next((x.split(':')[-1].strip()for x in Path('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name')),'unknown'),
  timer='perf_counter_ns; one call through ctypes, no reset or comparison in interval',pins=PINS,phases={},warmups=2,paired_rounds=24,foreign_language_baseline=False)
 libs=[]
 for stage in (1,2):
  package = Path(__file__).resolve().parents[1]
  parts=[package/('stage1' if stage==1 else 'stage2_indexed')/'native', root/('native%d'%stage)]
  funcs=[]
  for j,k in enumerate(parts):
   file,=(root/k).glob('*.so')
   need(sha(file.read_bytes())==PINS[2*stage-2+j],'controlled input')
   lib=C.CDLL(str(file),mode=os.RTLD_LOCAL|os.RTLD_NOW);libs.append(lib)
   f=lib.f0;f.argtypes=[C.c_void_p,C.c_uint64]*3;f.restype=C.c_uint64;funcs.append(f)
  folder=root/('qualification%d'%stage)
  report=json.loads((folder/'RESULT.json').read_bytes())
  rows=report['cases' if stage==1 else 'rows']
  need(len(rows)==(92 if stage==1 else 150),'cases')
  observations=[]
  for index,row in enumerate(rows):
   loc=folder/('%04d'%index)
   data,expect,work=[(loc/(n+'.bin')).read_bytes() for n in ('input','output','workspace')]
   keys=['input','output','workspace']
   need([sha(x)for x in [data,expect,work]]==[(row[k] if stage==1 else row[k]['sha256'])for k in keys],'expected bytes')
   size=len(data);so=len(expect);sw=len(work)
   buffers=[C.create_string_buffer(max(n,1))for n in (size,so,sw)]
   src,dst,aux=map(C.addressof,buffers)
   C.memmove(src,data,size)
   args=src,size,dst,so,aux,sw
   def sample(t):
    C.memset(dst,0xa5,so);C.memset(aux,0x5a,sw)
    f=funcs[t];start=time.perf_counter_ns();code=f(*args);duration=time.perf_counter_ns()-start
    need(code==row['code'] and C.string_at(src,size)==data and C.string_at(dst,so)==expect and C.string_at(aux,sw)==work,('buffers',index,t))
    return duration
   gc.disable()
   for t in (0,1,1,0):sample(t)
   order=[0,1]*12;rand.shuffle(order)
   pairs=[]
   for reverse in order:
    a=sample(reverse);b=sample(1-reverse)
    pairs.append([b,a] if reverse else [a,b])
   gc.enable()
   observations.append(dict(index=index,name=row.get('name',row.get('label')),bytes=[size,so,sw],order=order,ns=pairs))
   if index%20==0:print(stage,index,flush=True)
  strict=[22,30][stage-1]
  def stats(objs):
   x=[sum(item['ns'][i][0]for item in objs) for i in range(24)]
   y=[sum(item['ns'][i][1]for item in objs) for i in range(24)]
   ratios=[p/q for p,q in zip(x,y)]
   boot=random.Random(seed+stage)
   ci=sorted(statistics.median(boot.choices(ratios,k=24))for _ in range(6000))
   return dict(median_base_ns=statistics.median(x),median_candidate_ns=statistics.median(y),
    median_paired_speedup=statistics.median(ratios),ci95=[ci[149],ci[5849]],wins=sum(p>q for p,q in zip(x,y)))
  summary=dict(all_once=stats(observations),previously_excluded=stats([observations[strict]]),
    faster_median_cases=sum(statistics.median([p/q for p,q in r['ns']])>1 for r in observations))
  result['phases'][stage]=dict(summary=summary,rows=observations)
  print(stage,summary,flush=True)
 result.update(passed=True,full_compared_calls=242*52)
 out.write_text(json.dumps(result,sort_keys=True,separators=(',',':'))+'\n')
if __name__=='__main__':bench(*[Path(x).resolve()for x in sys.argv[1:]])
