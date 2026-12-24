from pathlib import Path
import ctypes as C,subprocess,hashlib,json,struct,random
from generate import D
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import build_program_machine
from hepta.hia_json_preflight_native import NativeHiaJsonImage
from tools.qualify_hia_selfhost import compile_stage
sha=lambda b:hashlib.sha256(b).hexdigest()
R=D.parent;raw=(D/'history_projection.hepta').read_bytes()
seed=R/'hepta-native-17a779-cold-local.cold/qualification.evidence/B2.image.bin'
build_program_machine(assemble_program(raw),D/'direct.so',kind='shared',linker='ld',foreign_buffer_exports=(('f0',65536),))
lib=C.CDLL(str(D/'direct.so'));f=lib.f0;f.argtypes=[C.c_void_p,C.c_uint64]*3;f.restype=C.c_uint64
p,receipt=compile_stage(D,'b2-history',seed,raw);image=NativeHiaJsonImage(p.read_bytes(),sha(p.read_bytes()))
funcs={'direct':f,'historical_b2':image._entry};M=(1<<64)-1
def pack(row):
 mode,n,more,total,seed_no,bad=row
 header=bytes((mode,n,more))+struct.pack('<Q',total)
 for i in range(n):
  id_=format(seed_no*100+i,'064x').encode();k=b'host_list' if (i+seed_no)%2==0 else b'a'*64
  time=M if i%3==0 else seed_no*1000+i
  if bad==i:time=M+1
  elapsed=None if i%2==0 else M-i
  header+=id_+bytes([len(k)])+k.ljust(64,b'\0')+bytes([(i+seed_no)%4])+time.to_bytes(16,'little')+bytes([elapsed is not None])+(elapsed or 0).to_bytes(8,'little')
 return header
rows=[]
for mode in (0,1):
 for n in range(33):
  for more in ((0,1) if n else (0,)):
   for seed_no in range(4):
    total=[0,1,100,M][seed_no] if mode else 0
    rows.append((mode,n,more,total,seed_no,99))
 for n,bad in [(1,0),(2,0),(2,1),(32,0),(32,31)]:
  rows.append((mode,n,0,n if mode else 0,7,bad))
lines=[' '.join(map(str,r)) for r in rows]
output=subprocess.check_output([str(D/'oracle')],input=('\n'.join(lines)+'\n').encode()).splitlines();assert len(output)==len(rows)
def call(f,s,cap,expected):
 ib=C.create_string_buffer(s,max(1,len(s)));ob=C.create_string_buffer(b'X'*(cap+32),cap+32);wb=C.create_string_buffer(b'W'*64,64)
 r=f(C.addressof(ib),len(s),C.addressof(ob)+16,cap,C.addressof(wb)+16,32)
 assert r>>32==0,hex(r)
 status=r&0xffffffff;assert ib.raw[:len(s)]==s and wb.raw==b'W'*64
 if isinstance(expected,int):
  assert status==expected,(hex(status),hex(expected),len(s))
  assert ob.raw==b'X'*(cap+32)
 else:
  assert status==len(expected),(status,len(expected))
  assert ob.raw==b'X'*16+expected+b'X'*(cap-len(expected)+16),(ob.raw[:150],expected[:150])
counts={}
for name,f in funcs.items():
 good=short=bad=malformed=0;wire_sizes=[]
 for row,line in zip(rows,output):
  src=pack(row)
  if line.startswith(b'ERR:'):
   assert b'timestamp' in line or b'time out' in line
   call(f,src,65536,0xfffffffb);bad+=1
  else:
   expected,wire=line.rsplit(b'\t',1);wire=int(wire);assert wire<=65536
   wire_sizes.append(wire)
   call(f,src,len(expected),expected);call(f,src,len(expected)+16,expected);good+=2
   call(f,src,len(expected)-1,0xfffffffe);short+=1
 src=pack((1,2,1,2,0,99))
 for i,vals in ((0,[2,255]),(1,[33,255]),(2,[2,255]),(11+64,[0,65,255]),(11+129,[4,255]),(11+146,[2,255]),(11+65,[0,34,65,92,255]),(11+128,[1,255]),(11,[0,65,255])):
  for x in vals:
   call(f,src[:i]+bytes([x])+src[i+1:],65536,0xfffffffd);malformed+=1
 for n in list(range(11))+[len(src)-1,len(src)+1]:
  # zero-length source ABI accepts null+0; use a real one-byte backing in call
  changed=(src+b'\0')[:n]
  call(f,changed,65536,0xfffffffd);malformed+=1
 counts[name]={'positive_calls':good,'short_atomic':short,'original_timestamp_refusals':bad,'malformed_atomic':malformed,'original_wire_range':[min(wire_sizes),max(wire_sizes)]}
 print(name,counts[name],flush=True)
report={'scope':'private final #600 row/page JSON, synthetic already selected facts, no audit registry/deadline/namespace/cursor ownership','runtime_guard_commit':'0d6a7e73c1538cac47610c609b22a5210dc1cd0f','core_commit':'94929879cc198ea2be2e011944dfa471cdd30a37','source_sha256':sha(raw),'oracle_source_sha256':sha((D/'oracle.rs').read_bytes()),'oracle_rows':len(rows),'historical_b2_input':sha(seed.read_bytes()),'direct_image':sha((D/'direct.so').read_bytes()),'historical_b2_image':sha(p.read_bytes()),'counts':counts,'production':False}
(D/'summary.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps(report,indent=2),flush=True)
