# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare bound original HIA span calls with actual HIA-produced lowering."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,mmap,os,random,resource,signal,struct,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'scripts'))
from hia_native_loader import NativeModule
SHA=lambda b:hashlib.sha256(b).hexdigest()
BASE='8672da88a6f557a3136155844d3c6e786a103346f03bdd4ac0855960bc21e654'
FINAL='63adac374cbbff5c67ca1e2669accda29a6292675c8439dd71c40314d626d7e3'
STAGE='c34a6e8bf615ee095a2527193c62703e9125753b60932a79b3139c48515e76c2'
def closed(path):
 return NativeModule(path,manifest_sha256=SHA(path.read_bytes()))
def encoded(value,kind):
 if kind in [0,1]:return bytes([value])
 if kind==4:return bytes([value]).hex().encode()
 if value in [34,92]:return b'\\'+bytes([value])
 if value<32:
  short={8:b'b',9:b't',10:b'n',12:b'f',13:b'r'}.get(value)
  return b'\\'+short if short else ('\\u%04x'%value).encode()
 if kind==3 and value>=128:return chr(value).encode('utf-8')
 return bytes([value])
def cases():
 rows=[];rng=random.Random(0x5350414e484941)
 def add(label,payload,kind=2,space=0,cap=256,**kw):
  row={'label':label,'payload':payload,'kind':kind,'space':space,'cap':cap,'at':0,'position':0,'amount':len(payload),'pointer':1024,'workspace_length':8192,'input_length':4096,'source_offset':3 if space==0 else 2048,'output_base':8192,'expected_valid':True}
  row.update(kw);rows.append(row)
 for value in range(256):
  for kind in [2,3,4]:
   for space in [0,1]:
    add(f'every-byte-{value}-kind-{kind}-space-{space}',bytes([value])*17+b'end',kind,space,137,at=value%3)
 for value in [0,7,8,9,10,12,13,31,34,92,127,128,255]:
  for kind in [2,3,4]:
   for space in [0,1]:
    for cap in [0,1,2,5,6,7]:
     add(f'capacity-byte-{value}-kind-{kind}-space-{space}-cap-{cap}',bytes([value])*9+b'"\\',kind,space,cap)
 for n in [0,1,63,64,65,255,256,257,1024]:
  payload=rng.randbytes(n)
  for kind in [0,1,2,3,4]:
   for space in [0,1]:
    for cap in [0,1,5,6,31,127,4096]:
     add(f'mixed-{n}-kind-{kind}-space-{space}-cap-{cap}',payload,kind,space,cap)
 for length in [0,1,39,40,783,784,791,792,1023,1024,1031,1063,1064,8192]:
  for pointer in [0,1024]:
   add(f'workspace-{length}-record-{pointer}',b'abc\0"\\end',workspace_length=length,pointer=pointer,expected_valid=False)
 for pointer in [8192-40,8192-39,8191,8192,(1<<64)-1,(1<<64)-8,(1<<64)-32]:
  add(f'record-boundary-{pointer}',b'x'*17,pointer=pointer,expected_valid=False)
 for at in [0,1,31,32,33,255,256,(1<<64)-1]:
  for kind in [0,2,3,4]:
   add(f'output-position-{at}-kind-{kind}',bytes(range(32)),kind,0,32,at=at,expected_valid=False)
 for position in [0,1,15,16,17,18,(1<<64)-1]:
  for kind in [0,2,3,4]:
   add(f'position-{position}-kind-{kind}',b'\0abcdef"\\01234567',kind,0,127,position=position,expected_valid=position<=17)
 for offset,amount in [(4095,2),(4096,1),(4097,0),((1<<64)-1,1),((1<<64)-8,16),(3,(1<<64)-1)]:
  for kind in [0,2,3,4]:
   add(f'input-span-{offset}-{amount}-kind-{kind}',b'x'*32,kind,0,64,source_offset=offset,amount=amount,expected_valid=False)
 for offset,amount in [(8191,2),(8192,1),(8193,0),((1<<64)-1,1)]:
  for kind in [0,2,3,4]:
   add(f'workspace-span-{offset}-{amount}-kind-{kind}',b'x'*32,kind,1,64,source_offset=offset,amount=amount,expected_valid=False)
 for kind in [5,6,(1<<64)-1]:
  add(f'unknown-kind-{kind}',bytes(range(32))+b'abc"\\',kind,0,512,expected_valid=False)
 for space in [2,3,(1<<64)-1]:
  add(f'nonzero-space-{space}',bytes(range(32))+b'abc"\\',3,space,512)
 for output_base in [64,65,66,64+4095,18432,18432+770,18432+1000,18432+2048,18432+4096]:
  for kind in [0,2,3,4]:
   add(f'ownership-alias-{output_base}-kind-{kind}',bytes(range(32))+b'abc"\\',kind,0,127,output_base=output_base,expected_valid=False)
 return rows
def private_calls(base,candidate,binding,out):
 assert binding['function_offset']==127273 and binding['function']=='f35'
 catalog=cases();rows=[];libc=ctypes.CDLL(None,use_errno=True)
 (out/'catalog.json').write_text(json.dumps([{**{k:v for k,v in row.items()if k!='payload'},'payload_hex':row['payload'].hex()}for row in catalog],sort_keys=True,indent=2)+'\n')
 rng=random.Random(0x574f524b53504143);seed=rng.randbytes(32768)
 for number,case in enumerate(catalog):
  folder=out/f'private-{number:04}';folder.mkdir(mode=0o700)
  shared=mmap.mmap(-1,32768,flags=mmap.MAP_SHARED|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE);cell=(ctypes.c_ubyte*32768).from_buffer(shared);address=ctypes.addressof(cell)
  initial=bytearray(seed);ib=64;ob=case['output_base'];wb=18432;args=30000;result=31000
  initial[ob:ob+case['cap']]=b'\xa5'*case['cap']
  payload=case['payload'];source_at=ib+3 if case['space']==0 else wb+2048;initial[source_at:source_at+len(payload)]=payload
  rp=case['pointer']if 0<=case['pointer']<=8192-40 else 1024
  struct.pack_into('<5Q',initial,wb+rp,0,case['kind'],case['space'],case['source_offset'],case['amount'])
  struct.pack_into('<Q',initial,wb+784,case['at'])
  struct.pack_into('<10Q',initial,args,address+ib,case['input_length'],address+ob,case['cap'],address+wb,case['workspace_length'],case['pointer'],0x1717171717171717,case['position'],0x2323232323232323)
  initial[result:result+24]=b'\xa5'*24;initial=bytes(initial);(folder/'shared.before.bin.gz').write_bytes(gzip.compress(initial,mtime=0));snapshots=[];statuses=[];returns=[]
  for which,module in [('original',base),('lowered',candidate)]:
   shared[:]=initial;function=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_void_p)(module._address+127273)
   parent=os.getpid();pid=os.fork()
   if pid==0:
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_CPU,(5,5))
    if libc.prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(119)
    if libc.prctl(4,0,0,0,0)!=0:os._exit(120)
    code=function(address+args,address+result);struct.pack_into('<Q',shared,result+16,code);os._exit(0)
   _,status=os.waitpid(pid,0);status=os.waitstatus_to_exitcode(status);captured=shared[:]
   (folder/(which+'.shared.after.bin.gz')).write_bytes(gzip.compress(captured,mtime=0));statuses.append(status);snapshots.append(captured);returns.append(struct.unpack_from('<Q',captured,result+16)[0]if status==0 else None)
  expected_equal=None
  if case['expected_valid']:
   expected=bytearray(initial);encoded_bytes=bytearray();advanced=0;position=case['position']
   while position<case['amount']:
    part=encoded(payload[position],case['kind'])
    if len(part)>case['cap']-case['at']-len(encoded_bytes):break
    encoded_bytes.extend(part);advanced+=1;position+=1
   expected[ob+case['at']:ob+case['at']+len(encoded_bytes)]=encoded_bytes;struct.pack_into('<Q',expected,wb+784,case['at']+len(encoded_bytes));struct.pack_into('<Q',expected,result,advanced);struct.pack_into('<Q',expected,result+16,advanced)
   expected_equal=statuses[0]==0 and snapshots[0]==bytes(expected)
  row={**{k:v for k,v in case.items()if k!='payload'},'original_exit':statuses[0],'lowered_exit':statuses[1],'raw_returns':returns,'original_full_sha256':SHA(snapshots[0]),'lowered_full_sha256':SHA(snapshots[1]),'full_shared_bytes':32768,'equal':statuses[0]==statuses[1]and snapshots[0]==snapshots[1],'independent_byte_encoding_equal':expected_equal}
  (folder/'receipt.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');rows.append(row);del cell;shared.close()
  assert row['equal'],row
  assert statuses[0]in [0,-signal.SIGILL],row
  if expected_equal is not None:assert expected_equal,row
  if (number+1)%512==0:print(json.dumps({'completed':number+1,'catalog':len(catalog)}),flush=True)
 return rows
def constructor(stage,base_bytes,final_bytes,out,binding):
 frame=b'HSTX6401'+struct.pack('<Q',len(base_bytes))+base_bytes;n=len(final_bytes)
 controls=[('valid',frame,n,1184,n),('short-input',frame[:-1],n,1184,0xffffffff),('extra-input',frame+b'\0',n,1184,0xffffffff),('short-output',frame,n-1,1184,0xfffffffe),('empty-output',frame,0,1184,0xfffffffe),('short-workspace',frame,n,1183,0xfffffffe),('empty-workspace',frame,n,0,0xfffffffe)]
 for at in [0,7,8,15,16,16+binding['function_offset'],16+binding['function_offset']+10,16+binding['function_end'],len(frame)-1]:
  raw=bytearray(frame);raw[at]^=1;controls.append((f'input-mutation-{at}',bytes(raw),n,1184,0xffffffff))
 rows=[]
 for number,(label,raw,oc,wc,wanted)in enumerate(controls):
  folder=out/f'constructor-{number:02}';folder.mkdir(mode=0o700);(folder/'input.bin').write_bytes(raw)
  value,output,workspace=stage.invoke_raw(raw,output_capacity=oc,workspace_capacity=wc,output_fill=0xa5,workspace_fill=0x5a)
  (folder/'output.full.gz').write_bytes(gzip.compress(output,mtime=0));(folder/'workspace.full.gz').write_bytes(gzip.compress(workspace,mtime=0))
  row={'label':label,'return':value,'wanted':wanted,'output_sha256':SHA(output),'workspace_sha256':SHA(workspace)};(folder/'receipt.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');rows.append(row)
  assert value==wanted,row
  assert output==(final_bytes if label=='valid'else b'\xa5'*oc),row
 assert len(rows)==16
 return rows
def main():
 ap=argparse.ArgumentParser(description=__doc__)
 for name in ['base','candidate','stage','composition','output']:ap.add_argument('--'+name,type=Path,required=True)
 args=ap.parse_args();out=args.output;out.mkdir(mode=0o700,exist_ok=False);(out/'driver.py').write_bytes(Path(__file__).read_bytes());t=time.monotonic();report={}
 composition_raw=args.composition.read_bytes();composition=json.loads(composition_raw);binding=composition['input_binding'];identities={}
 for name in ['base','candidate','stage']:
  path=getattr(args,name);raw=path.read_bytes();meta=json.loads(raw);identities[name]={'manifest_sha256':SHA(raw),'image_sha256':meta['image_sha256'],'source_sha256':meta['source_sha256']}
 assert identities['base']['image_sha256']==BASE and identities['candidate']['image_sha256']==FINAL and identities['stage']['source_sha256']==STAGE
 (out/'identities.json').write_text(json.dumps(identities,sort_keys=True,indent=2)+'\n')
 try:
  with closed(args.base)as base,closed(args.candidate)as candidate,closed(args.stage)as stage:
   bm=json.loads(args.base.read_bytes());cm=json.loads(args.candidate.read_bytes());base_bytes=(args.base.parent/bm['image']).read_bytes();final_bytes=(args.candidate.parent/cm['image']).read_bytes()
   rows=private_calls(base,candidate,binding,out);controls=constructor(stage,base_bytes,final_bytes,out,binding)
  assert args.composition.read_bytes()==composition_raw
  for name,identity in identities.items():
   path=getattr(args,name);assert SHA(path.read_bytes())==identity['manifest_sha256'];meta=json.loads(path.read_bytes());assert SHA((path.parent/meta['image']).read_bytes())==identity['image_sha256']
  report={'status':'EXACT_PRIVATE_STREAM_CALLS_TRAPS_FULL_WRITES_AND_CONSTRUCTOR','private_cases':len(rows),'native_invocations':2*len(rows),'normal_original_cases':sum(r['original_exit']==0 for r in rows),'original_traps':sum(r['original_exit']<0 for r in rows),'independent_encoder_cases':sum(r['independent_byte_encoding_equal']is True for r in rows),'constructor_controls':len(controls),'seconds':time.monotonic()-t,'public_worker_qualified':False,'whole_runtime_qualified':False}
 except BaseException as e:
  report={'status':'FAILED','error':repr(e),'traceback':traceback.format_exc(),'seconds':time.monotonic()-t};raise
 finally:
  (out/'terminal.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True)
if __name__=='__main__':main()
