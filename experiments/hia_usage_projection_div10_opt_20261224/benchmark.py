"""Paired same-source algorithm comparison; not Rust/C++ or end-to-end runtime benchmark."""
from pathlib import Path
import ctypes as C,hashlib,json,subprocess,struct,time,statistics,gc,sys,platform
from generate import D
from hepta.hia_json_preflight_native import NativeHiaJsonImage
R=D.parent;B=R/'runtime-usage-native-591-lab'
sha=lambda x:hashlib.sha256(x).hexdigest()
old=json.loads((B/'summary.json').read_text());new=json.loads((D/'summary.json').read_text())
assert old['source_sha256']=='74fcd3f9eeb80194e6717de1c44187346e3165a6bf157e55a93147b2f5ac2911'
assert new['source_sha256']=='c7c575bcbc6c190f58f18452908045ebd99b2237797d8db68c494fe411d95d27'
refs=[]
def direct(path):
 obj=C.CDLL(str(path));refs.append(obj);f=obj.f0;f.restype=C.c_uint64;f.argtypes=[C.c_void_p,C.c_uint64]*3;return f
def b2(path):
 r=path.read_bytes();obj=NativeHiaJsonImage(r,sha(r));refs.append(obj);return obj._entry
funcs={'direct':(direct(B/'direct.so'),direct(D/'direct.so')),'historical_b2':(b2(B/'b2-usage.image.bin'),b2(D/'b2-usage.image.bin'))}
for path,key in [(B/'direct.so','direct_image'),(B/'b2-usage.image.bin','historical_b2_image')]:assert sha(path.read_bytes())==old[key]
for path,key in [(D/'direct.so','direct_image'),(D/'b2-usage.image.bin','historical_b2_image')]:assert sha(path.read_bytes())==new[key]
MAX=(1<<64)-1
def pack(row):
 a,b,c,act,first,last,n,k=row
 t=struct.pack('<QQQQ',a,b,c,act)+bytes((1,1))+first.to_bytes(16,'little')+last.to_bytes(16,'little')+struct.pack('<H',n)
 rows=[]
 for i in range(n):
  key=('_' if i%7==0 else 'a')+''.join(chr(97+x) for x in (i//676%26,i//26%26,i%26));key+='z'*max(0,k-len(key))
  rows.append((key.encode(),(i*0xabcdef0123456789)&MAX))
 for key,value in sorted(rows):t+=bytes((len(key),))+key.ljust(64,b'\0')+struct.pack('<Q',value)
 return t
cases=[
 ('empty_tool_map_wide_values',3000,(MAX-2,1,1,1,MAX,MAX,0,4)),
 ('small_15',300,(MAX-2,1,1,1,MAX,MAX,15,16)),
 ('medium_128',40,(MAX-2,1,1,1,MAX,MAX,128,32)),
 ('sdk_exact_65536',7,(1,1,1,1,123456,MAX,788,57))
]
input_lines='\n'.join(' '.join(map(str,r)) for _,_,r in cases)+'\n'
expect=subprocess.check_output([str(B/'oracle')],input=input_lines.encode()).splitlines()
reports=[]
for name,(f0,f1) in funcs.items():
 for (label,n,row),expected in zip(cases,expect):
  expected,wire=expected.rsplit(b'\t',1);assert int(wire)<=65536
  src=pack(row);ib=C.create_string_buffer(src,len(src));out=C.create_string_buffer(b'X'*(len(expected)+32),len(expected)+32);scratch=C.create_string_buffer(b'S'*64,64)
  args=(C.addressof(ib),len(src),C.addressof(out)+16,len(expected),C.addressof(scratch)+16,32)
  def verify(f):
   result=f(*args)
   assert result==len(expected) and out.raw==b'X'*16+expected+b'X'*16 and ib.raw==src and scratch.raw==b'S'*64
  for f in (f0,f1):
   for _ in range(3):verify(f)
  def sample(f):
   p0=time.process_time_ns();w0=time.perf_counter_ns();r=0
   for _ in range(n):r=f(*args)
   w=time.perf_counter_ns()-w0;p=time.process_time_ns()-p0
   assert r==len(expected);assert out.raw==b'X'*16+expected+b'X'*16
   return [p,w]
  pairs=[]
  gc.disable()
  try:
   for i in range(7):
    if i%2==0:a=sample(f0);b=sample(f1)
    else:b=sample(f1);a=sample(f0)
    pairs.append({'baseline_cpu_ns':a[0],'optimized_cpu_ns':b[0],'baseline_wall_ns':a[1],'optimized_wall_ns':b[1]})
  finally:gc.enable()
  ratios=[v['baseline_cpu_ns']/v['optimized_cpu_ns'] for v in pairs]
  wall=[v['baseline_wall_ns']/v['optimized_wall_ns'] for v in pairs]
  report={'backend':name,'case':label,'iterations_per_arm_per_pair':n,'pairs':pairs,'baseline_median_cpu_ns_per_call':statistics.median(v['baseline_cpu_ns'] for v in pairs)/n,'optimized_median_cpu_ns_per_call':statistics.median(v['optimized_cpu_ns'] for v in pairs)/n,'median_paired_cpu_ratio':statistics.median(ratios),'median_paired_wall_ratio':statistics.median(wall),'wire_bytes':int(wire),'output_sha256':sha(expected)}
  reports.append(report);print(name,label,'cpu ratio',round(report['median_paired_cpu_ratio'],3),'wall ratio',round(report['median_paired_wall_ratio'],3),flush=True)
report={'scope':'same process paired preallocated native HIA usage JSON only; baseline long division vs optimized shift/add exact source, no end-to-end Rust/C++ comparison','host_machine':platform.machine(),'host_os':platform.system(),'baseline_source_sha256':old['source_sha256'],'optimized_source_sha256':new['source_sha256'],'reused_exact_original_oracle':old['oracle_source_sha256'],'concurrent_other_jobs':True,'cases':reports}
(D/'benchmark-summary.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
