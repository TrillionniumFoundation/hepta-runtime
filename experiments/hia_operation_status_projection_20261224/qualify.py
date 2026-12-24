from pathlib import Path
import sys, ctypes as C, subprocess, itertools, hashlib,json
from generate import STATES,TOOLS
D=Path(__file__).resolve().parent; R=D.parent
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import build_program_machine
from hepta.hia_json_preflight_native import NativeHiaJsonImage
from tools.qualify_hia_selfhost import compile_stage
sha=lambda x:hashlib.sha256(x).hexdigest()
raw=(D/'operation_status_projection.hepta').read_bytes()
print('assemble',len(raw),flush=True)
p=assemble_program(raw)
print('direct',flush=True)
r=build_program_machine(p,D/'direct.so',kind='shared',linker='ld',foreign_buffer_exports=(('f0',4096),))
print('direct symbols',subprocess.check_output(['nm','-D',str(D/'direct.so')],text=True),flush=True)
lib=C.CDLL(str(D/'direct.so')); fn=lib.f0
fn.argtypes=[C.c_void_p,C.c_uint64]*3; fn.restype=C.c_uint64
print('selfhost',flush=True)
seed=R/'hepta-native-17a779-cold-local.cold/qualification.evidence/B2.image.bin'
print('seed',sha(seed.read_bytes()),flush=True)
path,receipt=compile_stage(D,'b2-status',seed,raw)
image=NativeHiaJsonImage(path.read_bytes(),sha(path.read_bytes()))
funcs={'direct':fn,'historical_b2':image._entry}
lives=STATES[:4]; durables=('NONE',)+STATES[4:]
cases=[]
for i,(l,d,a,v,t) in enumerate(itertools.product(range(4),range(5),range(2),range(2),range(10))):
 ident=sha(str(i).encode())
 cases.append((bytes((l,d,a,v,t))+ident.encode(),f'{lives[l]} {durables[d]} {a} {v} {ident} {TOOLS[t]}'))
# distinct observed unknown and absent map to same output
for l in range(4):
 for a,v,t in itertools.product(range(2),range(2),range(10)):
  ident=sha(f'unknown-{l}-{a}-{v}-{t}'.encode())
  cases.append((bytes((l,0,a,v,t))+ident.encode(),f'{lives[l]} unknown {a} {v} {ident} {TOOLS[t]}'))
lines=subprocess.check_output([str(D/'oracle')],input=('\n'.join(c for _,c in cases)+'\n').encode()).splitlines()
assert len(lines)==len(cases)
expected=[(line.rsplit(b'\t',1)[0],int(line.rsplit(b'\t',1)[1])) for line in lines]
def call(f,src,cap,expect):
 ib=C.create_string_buffer(src, max(1,len(src)))
 # preserve canaries around entire destination and scratch
 ob=C.create_string_buffer(b'X'*(cap+32),cap+32)
 wb=C.create_string_buffer(b'W'*64,64)
 out=f(C.addressof(ib),len(src),C.addressof(ob)+16,cap,C.addressof(wb)+16,32)
 assert out>>32==0,(hex(out),src,cap)
 status=out&0xffffffff
 assert ib.raw[:len(src)]==src and wb.raw==b'W'*64
 if isinstance(expect,bytes):
  assert status==len(expect),(status,len(expect))
  assert ob.raw==b'X'*16+expect+b'X'*(cap-len(expect)+16),(ob.raw,expect)
 else:
  assert status==expect,(status,expect)
  assert ob.raw==b'X'*(cap+32)
counts={}
for name,f in funcs.items():
 n=0
 for (src,_),(result,wire) in zip(cases,expected):
  assert wire<65536
  for cap,e in ((len(result),result),(len(result)+32,result),(len(result)-1,0xfffffffe)):
   call(f,src,cap,e);n+=1
 # every invalid enum value one-by-one, and every invalid ASCII byte in every ID position
 src=cases[0][0];bad=0
 for i,upper in enumerate((3,4,1,1,9)):
  for v in range(upper+1,256):
   call(f,src[:i]+bytes([v])+src[i+1:],1024,0xffffffff);bad+=1
 for i in range(5,69):
  for v in range(256):
   if v in b'0123456789abcdef':continue
   call(f,src[:i]+bytes([v])+src[i+1:],1024,0xffffffff);bad+=1
 for size in list(range(69))+[70,71,1024]:
  call(f,(src+b'\x00'*1024)[:size],1024,0xfffffffd);bad+=1
 counts[name]={'valid_and_short_calls':n,'invalid_atomic_calls':bad}
 print(name,counts[name],flush=True)
report={'scope':'private projection only, synthetic facts, no original owner/crypto/transport qualification','runtime_commit':'2d84281bc9b7a2502088af9a1cb6c424b96a69c3','core_commit':'94929879cc198ea2be2e011944dfa471cdd30a37','original_source_sha256':'17bb0b78ec781c349640bb596b3cbf2ee9dbc6103da82f4969591769ba7f0ab6','oracle_rows':len(cases),'source_sha256':sha(raw),'oracle_source_sha256':sha((D/'oracle.rs').read_bytes()),'direct_so_sha256':sha((D/'direct.so').read_bytes()), 'historical_b2_image_sha256':sha(seed.read_bytes()),'historical_b2_produced_sha256':sha(path.read_bytes()),'exact_original_sdk_wire_size_range':[min(w for _,w in expected),max(w for _,w in expected)],'cases':counts,'production':False}
(D/'summary.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(report,indent=2),flush=True)
