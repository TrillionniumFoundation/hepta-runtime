# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare original private HIA calls, traps and full writes with HIA lowering."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,mmap,os,random,resource,signal,struct,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'scripts'))
from hia_native_loader import NativeModule
SHA=lambda b:hashlib.sha256(b).hexdigest()
BASE='02c9e6c6ffd1809528b29210a0fa1cda63d350dd5f64478ac07cf76db0b35c64'
FINAL='4d12eb9d2bcb8a56a6c7fea3cdc5a774bfa6ee82c60053c767563480127853f0'
STAGE='5a98d0b3d83f39458fb0877a2d6bfbe27dcb60e1d8c9073fa0cfb792311bd2f8'
def closed(path):
 raw=path.read_bytes();return NativeModule(path,manifest_sha256=SHA(raw))
def private_calls(base,candidate,binding,out):
 seed_result,seed_output,canonical=base.invoke_raw(b'HRCODEC1'+struct.pack('<QQ',3,0),output_capacity=128,workspace_capacity=1200,output_fill=0xa5,workspace_fill=0x5a)
 assert seed_result==128
 (out/'public-initial-state.bin').write_bytes(seed_output);(out/'canonical-workspace.bin').write_bytes(canonical)
 cases=[];rng=random.Random(0x484941534841)
 random_state=rng.randbytes(1200)
 for kind in ['get','put']:
  for length in [0,1,7,8,9,15,16,31,32]:
   for index in sorted({0,1,7,8,max(0,length-1),length,(1<<64)-1}):
    cases.append((f'{kind}-length-{length}-index-{index}',kind,length,index,0x123456789abcdef0,random_state, length>=8 and index<=length-8))
 for length in [0,1,511,512,1023,1024,1087,1088,1111,1112,1175,1176,1183,1184,1200]:
  cases.append((f'compress-arbitrary-view-{length}','compress',length,0,0,random_state,None))
 for block_index,block in enumerate([bytes(64),b'\xff'*64,bytes(range(64)),rng.randbytes(64)]):
  for state_index,state in enumerate([None,[0xffffffff]*8,[rng.randrange(1<<32)for _ in range(8)]]):
   raw=bytearray(canonical);raw[1112:1176]=block
   if state is not None:
    for j,value in enumerate(state):struct.pack_into('<Q',raw,1024+j*8,value)
   cases.append((f'compress-canonical-{block_index}-{state_index}','compress',1184,0,0,bytes(raw),True))
 for index in range(64):
  for half in [0,4]:
   raw=bytearray(canonical);raw[8*index+half]^=1
   cases.append((f'compress-round-word-{index}-half-{half}','compress',1184,0,0,bytes(raw),True))
 for index in range(8):
  raw=bytearray(canonical);raw[1024+8*index+4]^=1
  cases.append((f'compress-chaining-high-word-{index}','compress',1184,0,0,bytes(raw),True))
 offsets={'compress':binding['function_offset'],**{r['kind']:r['function_offset']for r in binding['word_functions']}}
 rows=[];libc=ctypes.CDLL(None,use_errno=True)
 for number,(label,kind,length,index,value,state,expected_return)in enumerate(cases):
  folder=out/f'private-{number:03}';folder.mkdir(mode=0o700)
  shared=mmap.mmap(-1,8192,flags=mmap.MAP_SHARED|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE)
  cell=(ctypes.c_ubyte*8192).from_buffer(shared);address=ctypes.addressof(cell)
  initial=bytearray(b'\x5a'*8192);initial[64:1264]=state
  struct.pack_into('<6Q',initial,2048,address+64,length,index,0x1717171717171717,value,0x2323232323232323)
  initial[4096:4112]=b'\xa5'*16;initial=bytes(initial);(folder/'shared.before.bin.gz').write_bytes(gzip.compress(initial,mtime=0))
  snapshots=[];statuses=[]
  for which,module in [('original',base),('lowered',candidate)]:
   shared[:]=initial
   function=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_void_p)(module._address+offsets[kind])
   parent=os.getpid();pid=os.fork()
   if pid==0:
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_CPU,(5,5))
    if libc.prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(119)
    if libc.prctl(4,0,0,0,0)!=0:os._exit(120)
    code=function(address+2048,address+4096)
    struct.pack_into('<Q',shared,4112,code)
    os._exit(0)
   _,status=os.waitpid(pid,0);status=os.waitstatus_to_exitcode(status)
   captured=shared[:];(folder/(which+'.shared.after.bin.gz')).write_bytes(gzip.compress(captured,mtime=0))
   statuses.append(status);snapshots.append(captured)
  row={'label':label,'kind':kind,'declared_view_bytes':length,'index':index,'value':value,'expected_return':expected_return,'original_exit':statuses[0],'lowered_exit':statuses[1],'original_raw_return':struct.unpack_from('<Q',snapshots[0],4112)[0]if statuses[0]==0 else None,'lowered_raw_return':struct.unpack_from('<Q',snapshots[1],4112)[0]if statuses[1]==0 else None,'original_full_sha256':SHA(snapshots[0]),'lowered_full_sha256':SHA(snapshots[1]),'full_shared_bytes':8192,'equal':statuses[0]==statuses[1]and snapshots[0]==snapshots[1]}
  (folder/'receipt.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');rows.append(row)
  del cell;shared.close()
  assert row['equal'],row
  assert statuses[0]in [0,-signal.SIGILL],row
  if expected_return is not None:assert (statuses[0]==0)==expected_return,row
 return rows
def constructor(stage,base_bytes,final_bytes,out):
 frame=b'HSHX6403'+struct.pack('<Q',len(base_bytes))+base_bytes
 cases=[('valid',frame,len(final_bytes),65536,len(final_bytes)),('short-input',frame[:-1],len(final_bytes),65536,0xffffffff),('extra-input',frame+b'\0',len(final_bytes),65536,0xffffffff),('short-output',frame,len(final_bytes)-1,65536,0xfffffffe),('short-workspace',frame,len(final_bytes),65535,0xfffffffe)]
 for at in [0,7,8,15,16,16+67468,16+76384,16+77307,len(frame)-1]:
  raw=bytearray(frame);raw[at]^=1;cases.append((f'input-mutation-{at}',bytes(raw),len(final_bytes),65536,0xffffffff))
 rows=[]
 for index,(label,raw,oc,wc,wanted)in enumerate(cases):
  folder=out/f'constructor-{index:02}';folder.mkdir(mode=0o700);(folder/'input.bin').write_bytes(raw)
  result,output,workspace=stage.invoke_raw(raw,output_capacity=oc,workspace_capacity=wc,output_fill=0xa5,workspace_fill=0x5a)
  (folder/'output.full.gz').write_bytes(gzip.compress(output,mtime=0));(folder/'workspace.full.gz').write_bytes(gzip.compress(workspace,mtime=0))
  row={'label':label,'return':result,'wanted':wanted,'output_sha256':SHA(output),'workspace_sha256':SHA(workspace)}
  (folder/'receipt.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');rows.append(row)
  assert result==wanted,row
  if label=='valid':assert output==final_bytes
  else:assert output==b'\xa5'*oc
 return rows
def append_calls(original,base,candidate,binding,out):
 assert binding['all_function_offsets'][9]==42918
 seed_result,seed_output,canonical=base.invoke_raw(b'HRCODEC1'+struct.pack('<QQ',3,0),output_capacity=128,workspace_capacity=1200,output_fill=0xa5,workspace_fill=0x5a)
 assert seed_result==128
 rng=random.Random(0x42554c4b534841);input_bytes=rng.randbytes(512);cases=[]
 def add(label,il,wl,start,count,used,total=0,arbitrary=False):
  state=bytearray(rng.randbytes(1200)if arbitrary else canonical)
  struct.pack_into('<Q',state,1096,used);struct.pack_into('<Q',state,1088,total)
  cases.append((label,il,wl,start,count,bytes(state)))
 for used in [0,1,55,56,63]:
  for count in [0,1,2,7,8,63,64,65,127,128,129,257]:
   add(f'valid-used-{used}-count-{count}',512,1184,3,count,used,used)
 for wl in [0,1,1024,1088,1095,1096,1103,1104,1111,1112,1175,1176,1183]:
  for count in [0,1,64]:
   add(f'short-workspace-{wl}-count-{count}',512,wl,0,count,0)
 for il in [0,1,63,257]:
  for start in sorted({0,1,il,(1<<64)-1}):
   for count in [0,1,64]:
    add(f'input-length-{il}-start-{start}-count-{count}',il,1184,start,count,0)
 for used in [64,65,71,128,(1<<64)-1112,(1<<64)-1]:
  for count in [0,1,2,64]:
   add(f'noncanonical-used-{used}-count-{count}',512,1184,0,count,used)
 for total in [0,(1<<61)-1,(1<<64)-1]:
  for count in [0,1,65]:
   add(f'total-{total}-count-{count}',512,1184,0,count,0,total)
 for used in [0,1,63]:
  for count in [0,1,64,128]:
   add(f'arbitrary-chain-used-{used}-count-{count}',512,1200,0,count,used,17,True)
 for il in [0,1,63,257]:
  add(f'huge-count-input-{il}',il,1184,0,(1<<64)-1,0)
 rows=[];libc=ctypes.CDLL(None,use_errno=True)
 for number,(label,il,wl,start,count,state)in enumerate(cases):
  folder=out/f'append-{number:03}';folder.mkdir(mode=0o700)
  shared=mmap.mmap(-1,8192,flags=mmap.MAP_SHARED|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE)
  cell=(ctypes.c_ubyte*8192).from_buffer(shared);address=ctypes.addressof(cell)
  initial=bytearray(b'\x5a'*8192);initial[64:576]=input_bytes;initial[1024:2224]=state
  struct.pack_into('<8Q',initial,4096,address+64,il,address+1024,wl,start,0x1717171717171717,count,0x2323232323232323)
  initial[6144:6168]=b'\xa5'*24;initial=bytes(initial)
  (folder/'shared.before.bin.gz').write_bytes(gzip.compress(initial,mtime=0));snapshots=[];statuses=[];returns=[]
  for which,module in [('original',original),('bulk',base),('bulk-lowered',candidate)]:
   shared[:]=initial
   function=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_void_p)(module._address+42918)
   parent=os.getpid();pid=os.fork()
   if pid==0:
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_CPU,(5,5))
    if libc.prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(119)
    if libc.prctl(4,0,0,0,0)!=0:os._exit(120)
    code=function(address+4096,address+6144);struct.pack_into('<Q',shared,6160,code);os._exit(0)
   _,status=os.waitpid(pid,0);status=os.waitstatus_to_exitcode(status);captured=shared[:]
   (folder/(which+'.shared.after.bin.gz')).write_bytes(gzip.compress(captured,mtime=0));statuses.append(status);snapshots.append(captured);returns.append(struct.unpack_from('<Q',captured,6160)[0]if status==0 else None)
  row={'label':label,'input_length':il,'workspace_length':wl,'start':start,'count':count,'exits':statuses,'raw_returns':returns,'full_shared_sha256':[SHA(v)for v in snapshots],'shared_bytes':8192,'equal':statuses[0]==statuses[1]==statuses[2]and snapshots[0]==snapshots[1]==snapshots[2]}
  (folder/'receipt.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');rows.append(row);del cell;shared.close()
  assert row['equal'],row
  assert statuses[0]in [0,-signal.SIGILL],row
 return rows

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 for name in ['base','candidate','stage','composition','output','original']:ap.add_argument('--'+name,type=Path,required=True)
 args=ap.parse_args();out=args.output;out.mkdir(mode=0o700,exist_ok=False);(out/'driver.py').write_bytes(Path(__file__).read_bytes());start=time.monotonic();report={}
 composition_raw=args.composition.read_bytes();composition=json.loads(composition_raw);binding=composition['input_binding']
 identities={}
 for name in ['base','candidate','stage','original']:
  p=getattr(args,name);raw=p.read_bytes();meta=json.loads(raw);identities[name]={'manifest_sha256':SHA(raw),'image_sha256':meta['image_sha256'],'source_sha256':meta['source_sha256']}
 assert identities['original']['image_sha256']=='469f2b555224499b2d9d3c95cc3d772f65fcbe6705fb79804f31fa7c473debe2'
 assert identities['base']['image_sha256']==BASE and identities['candidate']['image_sha256']==FINAL and identities['stage']['source_sha256']==STAGE
 (out/'identities.json').write_text(json.dumps(identities,sort_keys=True,indent=2)+'\n')
 try:
  with closed(args.original)as original,closed(args.base)as base,closed(args.candidate)as candidate,closed(args.stage)as stage:
   bm=json.loads(args.base.read_bytes());cm=json.loads(args.candidate.read_bytes());base_bytes=(args.base.parent/bm['image']).read_bytes();final_bytes=(args.candidate.parent/cm['image']).read_bytes()
   private=private_calls(base,candidate,binding,out);controls=constructor(stage,base_bytes,final_bytes,out)
   assert len(private)==273 and len(controls)==14
   append=append_calls(original,base,candidate,binding,out)
  assert args.composition.read_bytes()==composition_raw
  for name,expected in identities.items():
   p=getattr(args,name);assert SHA(p.read_bytes())==expected['manifest_sha256'];meta=json.loads(p.read_bytes());assert SHA((p.parent/meta['image']).read_bytes())==expected['image_sha256']
  report={'status':'EXACT_PRIVATE_CALLS_TRAPS_FULL_WRITES_AND_CONSTRUCTION','private_calls':len(private),'native_private_invocations':2*len(private),'normal_private_calls':sum(r['original_exit']==0 for r in private),'original_traps':sum(r['original_exit']<0 for r in private),'constructor_controls':len(controls),'seconds':time.monotonic()-start,'append_calls':len(append),'append_native_invocations':3*len(append),'append_rows':append,'private_rows':private,'constructor_rows':controls,'public_worker_qualified':False}
 except BaseException as e:
  report={'status':'FAILED','error':repr(e),'traceback':traceback.format_exc(),'seconds':time.monotonic()-start};raise
 finally:
  (out/'terminal.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in report.items()if not k.endswith('_rows')}),flush=True)
if __name__=='__main__':main()
