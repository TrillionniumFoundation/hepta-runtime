import ctypes as C,subprocess,hashlib,json,struct,random
from pathlib import Path
from generate import D,PARTS
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import build_program_machine
from hepta.hia_json_preflight_native import NativeHiaJsonImage
from tools.qualify_hia_selfhost import compile_stage
sha=lambda b:hashlib.sha256(b).hexdigest()
R=D.parent;raw=(D/'usage_projection.hepta').read_bytes()
seed=R/'hepta-native-17a779-cold-local.cold/qualification.evidence/B2.image.bin'
build_program_machine(assemble_program(raw),D/'direct.so',kind='shared',linker='ld',foreign_buffer_exports=(('f0',131072),))
lib=C.CDLL(str(D/'direct.so'));f=lib.f0;f.argtypes=[C.c_void_p,C.c_uint64]*3;f.restype=C.c_uint64
p,receipt=compile_stage(D,'b2-usage',seed,raw);image=NativeHiaJsonImage(p.read_bytes(),sha(p.read_bytes()))
funcs={'direct':f,'historical_b2':image._entry}
MAX=(1<<64)-1
def tools(n,k):
 rows=[]
 for i in range(n):
  key=('_' if i%7==0 else 'a')+''.join(chr(97+x) for x in (i//676%26,i//26%26,i%26))
  key+=('z'*max(0,k-len(key)))
  rows.append((key.encode(),(i*0xabcdef0123456789)&MAX))
 return sorted(rows)
def pack(row):
 a,b,c,act,first,last,n,k=row
 flags=bytes((first is not None,last is not None))
 t=struct.pack('<QQQQ',a,b,c,act)+flags+(first or 0).to_bytes(16,'little')+(last or 0).to_bytes(16,'little')+struct.pack('<H',n)
 for key,value in tools(n,k):
  t+=bytes((len(key),))+key.ljust(64,b'\x00')+struct.pack('<Q',value)
 return t
rows=[];rng=random.Random(599)
for i in range(150):
 a=rng.randrange(0,1<<60);b=rng.randrange(0,1<<60);c=rng.randrange(0,1<<60);act=rng.randrange(a+1)
 first=None if i%3==0 else rng.randrange(0,MAX+1);last=None if i%4==0 else rng.randrange(0,MAX+1)
 n=rng.randrange(0,15);k=rng.randrange(4,65)
 rows.append((a,b,c,act,first,last,n,k))
for vs in [(MAX,0,0),(0,MAX,0),(0,0,MAX),(MAX-2,1,1),(0,0,0)]:
 for a,b in ((None,None),(0,MAX),(MAX,0)):
  rows.append((*vs,0,a,b,4,64))
for n in (0,1,32,128,511,512,750,800,900,1000,1024):
 for k in (4,32,64):
  rows.append((16,5,4,11,MAX,MAX,n,k))
# Real SDK wire boundary (varied lengths/counts).
for n in (730,740,745,750,755,760,765,770,775,780,785,790):
 rows.append((1,1,1,1,0,MAX,n,64))
rows.extend([(1,1,1,1,12345,MAX,788,57),(1,1,1,1,123456,MAX,788,57),(1,1,1,1,1234567,MAX,788,57)])
rows.extend([(0,0,0,1,None,None,0,4),(MAX,1,0,0,None,None,0,4),(0,MAX,1,0,None,None,0,4),(1,0,0,0,MAX+1,None,0,4),(1,0,0,0,None,(1<<128)-1,0,4)])
lines=[' '.join('NONE' if x is None else str(x) for x in row) for row in rows]
output=subprocess.check_output([str(R/'runtime-usage-native-591-lab/oracle')],input=('\n'.join(lines)+'\n').encode()).splitlines()
assert len(output)==len(rows)
def call(f,src,cap,expect):
 ib=C.create_string_buffer(src,max(1,len(src)));ob=C.create_string_buffer(b'X'*(cap+32),cap+32);wb=C.create_string_buffer(b'W'*64,64)
 ret=f(C.addressof(ib),len(src),C.addressof(ob)+16,cap,C.addressof(wb)+16,32)
 assert ret>>32==0,hex(ret);status=ret&0xffffffff
 assert ib.raw[:len(src)]==src and wb.raw==b'W'*64
 if isinstance(expect,int):
  assert status==expect,(hex(status),hex(expect),len(src),cap)
  assert ob.raw==b'X'*(cap+32)
 else:
  assert status==len(expect),(status,len(expect))
  assert ob.raw==b'X'*16+expect+b'X'*(cap-len(expect)+16)
counts={}
for name,f in funcs.items():
 good=short=fail=malformed=0;wire_sizes=[]
 for row,line in zip(rows,output):
  src=pack(row)
  if line.startswith(b'ERR:'):
   code=0xffffffff if b'active count' in line else 0xfffffffc if b'total count' in line else 0xfffffffb if b'time out' in line else 0xfffffffa
   call(f,src,65536,code);fail+=1
  else:
   expected,w=line.rsplit(b'\t',1);wire=int(w);wire_sizes.append(wire)
   assert wire==len(expected)+expected.count(b'"')+79<=65536
   call(f,src,len(expected),expected);call(f,src,len(expected)+16,expected);good+=2
   call(f,src,len(expected)-1,0xfffffffe);short+=1
 # independent malformed transport controls: flags, padding, name order/duplicate, frame size
 src=pack((2,3,4,1,0,0,3,4))
 for i in (32,33):
  for val in (2,255):
   call(f,src[:i]+bytes([val])+src[i+1:],65536,0xfffffffd);malformed+=1
 for i in (68,68+73,68+146):
  for val in (0,65,255):
   call(f,src[:i]+bytes([val])+src[i+1:],65536,0xfffffffd);malformed+=1
  for val in (0,34,65,92,255):
   j=i+1;call(f,src[:j]+bytes([val])+src[j+1:],65536,0xfffffffd);malformed+=1
  j=i+64;call(f,src[:j]+b'X'+src[j+1:],65536,0xfffffffd);malformed+=1
 for changed in (src[:68]+src[68+73:68+146]+src[68:68+73]+src[68+146:],src[:68+73]+src[68:68+73]+src[68+146:]):
  call(f,changed,65536,0xfffffffd);malformed+=1
 for size in list(range(68))+[len(src)-1,len(src)+1]:
  call(f,(src+b'\0')[:size],65536,0xfffffffd);malformed+=1
 counts[name]={'valid_calls':good,'short_atomic':short,'original_refusals':fail,'malformed_atomic':malformed,'original_wire_range':[min(wire_sizes),max(wire_sizes)]}
 print(name,counts[name],flush=True)
report={'scope':'bounded pure #599 usage projection after original validated facts, no ledger/auth/actual owner','runtime_guard_commit':'69c9f155f5ef09e4a5d72f605a9bd244bff394ab','core_commit':'94929879cc198ea2be2e011944dfa471cdd30a37','oracle_rows':len(rows),'source_sha256':sha(raw),'oracle_source_sha256':sha((R/'runtime-usage-native-591-lab/oracle.rs').read_bytes()),'historical_b2_input':sha(seed.read_bytes()),'direct_image':sha((D/'direct.so').read_bytes()),'historical_b2_image':sha(p.read_bytes()),'counts':counts,'production':False}
(D/'summary.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(report,indent=2),flush=True)
