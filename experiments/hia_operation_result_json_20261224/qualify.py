from pathlib import Path
import ctypes as C,subprocess,hashlib,json,struct,random,base64
from generate import D
from hepta.hia_agent_assembly import assemble_program
from hepta.hia_program_native import build_program_machine
from hepta.hia_json_preflight_native import NativeHiaJsonImage
from tools.qualify_hia_selfhost import compile_stage
sha=lambda x:hashlib.sha256(x).hexdigest()
R=D.parent
seed=R/'hepta-native-17a779-cold-local.cold/qualification.evidence/B2.image.bin'
refs=[]
def direct(path):
 lib=C.CDLL(str(path));f=lib.f0;f.argtypes=[C.c_void_p,C.c_uint64]*3;f.restype=C.c_uint64;refs.append(lib);return f
def selfhost(path):
 image=NativeHiaJsonImage(path.read_bytes(),sha(path.read_bytes()));refs.append(image);return image._entry
def build(label,raw,cap):
 path=D/(label+'.so');build_program_machine(assemble_program(raw),path,kind='shared',linker='ld',foreign_buffer_exports=(('f0',cap),))
 p,receipt=compile_stage(D,label,seed,raw)
 return {'direct':direct(path),'historical_b2':selfhost(p)},{'source':sha(raw),'direct':sha(path.read_bytes()),'historical_b2':sha(p.read_bytes())}
raw=(D/'operation_result_json.hepta').read_bytes()
render,render_pins=build('render',raw,32768)
sha_raw=(R/'hia-train2-1399-review/examples/hia_bootstrap/sha256.hepta').read_bytes()
hashes,hash_pins=build('sha',sha_raw,1048576)
slice_dir=R/'runtime-operation-result-slice-591-lab'
slice_info=json.loads((slice_dir/'summary.json').read_text())
assert sha((slice_dir/'operation_result_slice.hepta').read_bytes())==slice_info['source_sha256']
assert sha((slice_dir/'direct.so').read_bytes())==slice_info['direct_so_sha256']
assert sha((slice_dir/'b2-slice.image.bin').read_bytes())==slice_info['historical_b2_produced_sha256']
slicers={'direct':direct(slice_dir/'direct.so'),'historical_b2':selfhost(slice_dir/'b2-slice.image.bin')}
def call(f,src,meta,cap,expect=None,mutable=False):
 ib=C.create_string_buffer(src,max(1,len(src)));ob=C.create_string_buffer(b'X'*(cap+32),cap+32)
 wb=C.create_string_buffer(b'W'*16+meta+b'W'*16,len(meta)+32)
 ret=f(C.addressof(ib),len(src),C.addressof(ob)+16,cap,C.addressof(wb)+16,len(meta))
 assert ret>>32==0,hex(ret)
 status=ret&0xffffffff
 assert ib.raw[:len(src)]==src and wb.raw[:16]==b'W'*16 and wb.raw[-16:]==b'W'*16
 if not mutable:assert wb.raw==b'W'*16+meta+b'W'*16
 if isinstance(expect,int):
  assert status==expect,(hex(status),hex(expect),len(src),cap)
  assert ob.raw==b'X'*(cap+32)
  return None
 assert status<=cap,(hex(status),cap)
 result=ob.raw[16:16+status]
 assert ob.raw==b'X'*16+result+b'X'*(cap-status+16)
 if expect is not None:assert result==expect,(result[:200],expect[:200],len(result),len(expect))
 return result
rows=[]
def add(n,seed_no,off,lim,kind):
 rows.append((n,seed_no,off,lim,sha(f'id-{len(rows)}'.encode()),kind))
for n in range(21):
 for off in set((0,max(0,n-3),n)):
  for lim in (1,2,3,4,16384):
   for kind in (0,1):add(n,n,off,lim,kind)
for n in (9,10,99,100,999,1000,16383,16384,16385,99999,100000,999999,1000000,1048576):
 for off in set((0,max(0,n-16384),max(0,n-1),n)):
  for kind in (0,1):add(n,17,off,16384,kind)
for n in (0,1,16384,16385):add(n,18,None,None,0)
rng=random.Random(595)
for i in range(50):
 n=rng.randrange(0,40000);add(n,i,rng.randrange(0,n+1),rng.randrange(1,16385),i%2)
for n in (0,1,16384,1048576):
 add(n,2,n+1,1,0);add(n,2,0,0,1);add(n,2,0,16385,1)
lines= [' '.join('NONE' if x is None else str(x) for x in r) for r in rows]
out=subprocess.check_output([str(D/'oracle')],input=('\n'.join(lines)+'\n').encode()).splitlines()
assert len(out)==len(rows)
# Decimal reciprocal arithmetic exact over entire allowed original retained extent.
for x in range(1048577):assert (x*3435973837)>>35==x//10
counts={}
for name in render:
 count_hash=count_slice=count_render=invalid=short=0
 cache={}
 wire_sizes=[]
 for (n,seed_no,off,lim,id_,kind),line in zip(rows,out):
  off=0 if off is None else off;lim=16384 if lim is None else lim
  unit=bytes((i*73+seed_no*17)&255 for i in range(256));data=(unit*(n//256+1))[:n]
  meta=struct.pack('<IH',off,lim)
  if line.startswith(b'ERR'):
   call(slicers[name],data,meta,21864,0xffffffff if b'limit' in line else 0xfffffffc);count_slice+=1
   continue
  expected,wire=line.rsplit(b'\t',1);wire_sizes.append(int(wire));assert int(wire)<65536
  key=(n,seed_no)
  if key not in cache:
   cache[key]=call(hashes[name],data,b'\x00'*1088,32,hashlib.sha256(data).digest(),mutable=True);count_hash+=1
  digest=cache[key]
  assert json.loads(expected)['result_sha256']==digest.hex()
  frame=call(slicers[name],data,meta,21864);count_slice+=1
  end=min(n,off+lim);assert frame==struct.pack('<IIII',off,end,n,int(end==n))+base64.b64encode(data[off:end])
  render_meta=id_.encode()+bytes([kind])+digest
  call(render[name],frame,render_meta,len(expected),expected);count_render+=1
  call(render[name],frame,render_meta,len(expected)+32,expected);count_render+=1
  call(render[name],frame,render_meta,len(expected)-1,0xfffffffe);short+=1
  if n==1 and off==0 and lim==1:
   # Targeted frame mutation exercises canonical padding and high bytes.
   for place in range(16,len(frame)):
    for v in range(256):
     modified=frame[:place]+bytes([v])+frame[place+1:]
     if modified==frame:continue
     try:
      decoded=base64.b64decode(modified[16:],validate=True)
      valid=len(decoded)==len(data[off:end]) and base64.b64encode(decoded)==modified[16:]
     except Exception:valid=False
     if not valid:call(render[name],modified,render_meta,32768,0xffffffff);invalid+=1
   for pos in range(64):
    for bad in (ord('G'),ord('A'),ord('/'),0,255):
     mutated=render_meta[:pos]+bytes([bad])+render_meta[pos+1:]
     call(render[name],frame,mutated,32768,0xffffffff);invalid+=1
   for bad in (2,255):
    call(render[name],frame,render_meta[:64]+bytes([bad])+render_meta[65:],32768,0xffffffff);invalid+=1
   for size in (0,1,15,len(frame)-1,len(frame)+1):
    changed=(frame+b'\0')[:size];call(render[name],changed,render_meta,32768,0xfffffffd);invalid+=1
   for h in ((1,0,1,0),(0,2,1,1),(0,1,1048577,0),(0,1,1,0),(0,1,1,2),(0,0,1,0)):
    modified=struct.pack('<IIII',*h)+frame[16:];call(render[name],modified,render_meta,32768,0xffffffff);invalid+=1
 counts[name]={'sha':count_hash,'slice':count_slice,'render_positive':count_render,'render_short_atomic':short,'render_invalid_atomic':invalid,'original_sdk_wire_sizes':[min(wire_sizes),max(wire_sizes)]}
 print(name,counts[name],flush=True)
report={'scope':'three actual native components orchestrated in private test, original pure result JSON after authentication, synthetic bytes only, no route/auth/owner/deserialization','runtime_commit':'2d84281bc9b7a2502088af9a1cb6c424b96a69c3','core_commit':'94929879cc198ea2be2e011944dfa471cdd30a37','original_source_sha256':'17bb0b78ec781c349640bb596b3cbf2ee9dbc6103da82f4969591769ba7f0ab6','oracle_rows':len(rows),'oracle_source_sha256':sha((D/'oracle.rs').read_bytes()),'render_pins':render_pins,'sha_pins':hash_pins,'slice_pins':slice_info,'decimal_extent_checks':1048577,'counts':counts,'production':False}
(D/'summary.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(report,indent=2),flush=True)
