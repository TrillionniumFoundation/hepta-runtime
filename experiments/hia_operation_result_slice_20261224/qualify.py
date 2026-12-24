from pathlib import Path
import sys,ctypes as C,subprocess,itertools,hashlib,json,struct,random,base64
from generate import D
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import build_program_machine
from hepta.hia_json_preflight_native import NativeHiaJsonImage
from tools.qualify_hia_selfhost import compile_stage
sha=lambda x:hashlib.sha256(x).hexdigest()
raw=(D/'operation_result_slice.hepta').read_bytes()
p=assemble_program(raw)
r=build_program_machine(p,D/'direct.so',kind='shared',linker='ld',foreign_buffer_exports=(('f0',1048576),))
lib=C.CDLL(str(D/'direct.so'));direct=lib.f0
direct.argtypes=[C.c_void_p,C.c_uint64]*3;direct.restype=C.c_uint64
seed=D.parent/'hepta-native-17a779-cold-local.cold/qualification.evidence/B2.image.bin'
path,receipt=compile_stage(D,'b2-slice',seed,raw)
image=NativeHiaJsonImage(path.read_bytes(),sha(path.read_bytes()))
funcs={'direct':direct,'historical_b2':image._entry}
# exact exhaustive arithmetic extent identity in finite public bound
for n in range(16385):
 assert (((n+2)*43691)>>17)==(n+2)//3
cases=[]
for n in range(34):
 for off in range(n+2):
  for lim in (0,1,2,3,4,31,32,33,16384,16385,65535):
   cases.append((n,(n+off+lim)%256,off,lim))
rng=random.Random(591)
for i in range(300):
 n=rng.randrange(0,40000);off=rng.randrange(0,n+1);lim=rng.randrange(1,16385);cases.append((n,i%256,off,lim))
for n in (0,1,16383,16384,16385,1048575,1048576):
 for off in (0,max(0,n-16385),max(0,n-1),n,n+1,0xffffffff):
  for lim in (1,2,3,16383,16384,16385):
   cases.append((n,137,off,lim))
# Distinct default values evaluated by actual Rust, normalized private input same
for n in (0,1,16383,16384,16385):
 for off,lim in ((None,None),(None,1),(n,None)):
  cases.append((n,21,off,lim))
strings=[' '.join('NONE' if x is None else str(x) for x in row) for row in cases]
out=subprocess.check_output([str(D/'oracle')],input=('\n'.join(strings)+'\n').encode()).splitlines()
assert len(out)==len(cases)
def call(f,src,meta,cap,expect,abi=0):
 ib=C.create_string_buffer(src,max(1,len(src)))
 ob=C.create_string_buffer(b'X'*(cap+32),cap+32)
 wb=C.create_string_buffer(b'W'*16+meta+b'W'*16,len(meta)+32)
 ret=f(C.addressof(ib),len(src),C.addressof(ob)+16,cap,C.addressof(wb)+16,len(meta))
 assert ret>>32==abi,(hex(ret),len(src),cap)
 status=ret&0xffffffff
 assert ib.raw[:len(src)]==src and wb.raw==b'W'*16+meta+b'W'*16
 if isinstance(expect,bytes):
  assert status==len(expect),(status,len(expect))
  assert ob.raw==b'X'*16+expect+b'X'*(cap-len(expect)+16)
 else:
  assert status==expect,(status,expect,len(src),cap)
  assert ob.raw==b'X'*(cap+32)
counts={}
for name,f in funcs.items():
 good=bad=short=0
 for (n,seed_no,off,lim),line in zip(cases,out):
  off=0 if off is None else off;lim=16384 if lim is None else lim
  unit=bytes(((i*73+seed_no*17)&255) for i in range(256))
  data=(unit*(n//256+1))[:n]
  src=data;meta=struct.pack('<IH',off,lim)
  if line.startswith(b'ERR:'):
   code=0xffffffff if b'limit' in line else 0xfffffffc
   call(f,src,meta,25000,code);bad+=1
  else:
   expected=bytes.fromhex(line.decode())
   end=min(n,off+lim)
   assert expected==struct.pack('<IIII',off,end,n,int(end==n))+base64.b64encode(data[off:end])
   call(f,src,meta,len(expected),expected);call(f,src,meta,len(expected)+16,expected);good+=2
   call(f,src,meta,len(expected)-1,0xfffffffe);short+=1
 for n in [0,1,2,3,4,5,7,8]:
  call(f,b'',b'\x00'*n,25000,0xfffffffd);bad+=1
 for n in (1048577,1048582):
  if name=='direct':
   call(f,b'\x00'*n,struct.pack('<IH',0,1),25000,0,abi=1)
  else:
   call(f,b'\x00'*n,struct.pack('<IH',0,1),25000,0xfffffffd)
  bad+=1
 counts[name]={'valid_calls':good,'short_atomic_calls':short,'invalid_atomic_calls':bad}
 print(name,counts[name],flush=True)
report={'scope':'private result-page range/base64 after original authentication; synthetic byte fixtures only','runtime_commit':'2d84281bc9b7a2502088af9a1cb6c424b96a69c3','core_commit':'94929879cc198ea2be2e011944dfa471cdd30a37','original_source_sha256':'17bb0b78ec781c349640bb596b3cbf2ee9dbc6103da82f4969591769ba7f0ab6','oracle_rows':len(cases),'source_sha256':sha(raw),'oracle_source_sha256':sha((D/'oracle.rs').read_bytes()),'direct_so_sha256':sha((D/'direct.so').read_bytes()),'historical_b2_image_sha256':sha(seed.read_bytes()),'historical_b2_produced_sha256':sha(path.read_bytes()),'ceil_finite_extent_checks':16385,'cases':counts,'production':False}
(D/'summary.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(report,indent=2),flush=True)
