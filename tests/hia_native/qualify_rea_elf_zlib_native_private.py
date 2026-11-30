# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the full private inflater view, failures, traps and HIA constructor."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,mmap,os,resource,signal,struct,sys,time,traceback,zlib
SHA=lambda b:hashlib.sha256(b).hexdigest()
BASE='254a4ffc76de7c9847d53556193f86a11d0d971cbd9384efa67bb626410e8c4d'
FINAL='0aa86ecf78a42c17287f91c0265d867ad65752d5e4c1acc2ef1af39e6cf96051'
STAGE='8ee1376ed9175f8aebd2a455c571a23e200346f5047bf2ba3680453ff3893960'
def closed(path):return NativeModule(path,manifest_sha256=SHA(path.read_bytes()))
def cases():
 rows=[]
 def add(label,plain=b'abc'*85,mode='fixed',kind='valid',**extra):
  c=zlib.compressobj(0 if mode=='stored'else 6,zlib.DEFLATED,15,8,zlib.Z_FIXED if mode=='fixed'else zlib.Z_DEFAULT_STRATEGY)
  packed=c.compress(plain)+c.flush();limit=max(1,len(plain))
  if kind=='truncated':packed=packed[:-1]
  if kind=='checksum':packed=packed[:-1]+bytes([packed[-1]^1])
  if kind=='limit':limit=max(1,len(plain)-1)
  wire=b'HREDECO1'+struct.pack('<5Q',1,limit,len(packed),0,0)+packed
  row={'label':label,'wire':wire,'limit':limit,'input_base':128,'input_length':len(wire),'output_base':65536,'output_length':32+max(128,limit),'workspace_base':262144,'workspace_length':200704,'fields':{},'used':0,'committed':0,'phase':1}
  row.update(extra);rows.append(row)
 for n in(0,1,2,257,258,259,16383,16384,16385,32768,32769):
  for pattern in('zero','period251'):
   plain=bytes(n)if pattern=='zero'else(bytes(range(251))*((n+250)//251))[:n]
   for mode in('stored','dynamic','fixed'):
    for kind in('valid','limit','truncated','checksum'):add(f'phase1-{n}-{pattern}-{mode}-{kind}',plain,mode,kind)
 for n in(0,1,7,8,15,71,72,79,80,127,128,143,144,2047,2048,200703,200704):
  for phase in(1,7):add(f'workspace-{n}-phase-{phase}',workspace_length=n,phase=phase)
 for n in(0,1,31,32,33,127,128,1024):add(f'output-view-{n}',output_length=n)
 for n in(0,1,47,48,49,50,51):add(f'input-view-{n}',input_length=n)
 for phase in(0,7,8,255,(1<<64)-1):add(f'phase-{phase}',phase=phase)
 for field,value in((0,1),(0,19),(8,0),(8,536870913),(16,1),(24,258),(32,16385),(40,1<<63),(48,23),(48,64),(56,0),(56,(1<<64)-1),(64,0),(112,65521),(120,65521)):
  add(f'noncanonical-field-{field}-{value}',phase=7,fields={field:value})
 for used in(0,1,16383,16384):
  for value in(0,255,256,65520,(1<<63)-1):
   add(f'literal-used-{used}-value-{value}',plain=b'',limit=16384,output_length=16416,used=used,phase=4,fields={88:value,56:56})
 for distance in(0,1,2,32768,32769):
  for amount in(0,1,3,258,259):
   add(f'match-distance-{distance}-amount-{amount}',plain=b'',limit=65536,output_length=65568,committed=32768,phase=5,fields={96:distance,104:amount,56:56})
 for where in(128,129,262144,262144+172032,262144+196608):
  add(f'output-alias-{where}',plain=b'A'*16385,output_base=where,output_length=16417)
 for where in(65536,65537,262144,262144+2048):
  add(f'input-alias-{where}',input_base=where)
 for delta in(1,3,7):add(f'unaligned-workspace-{delta}',workspace_base=262144+delta)
 return rows
def private_calls(base,candidate,binding,out):
 assert binding['function_offset']==52641 and binding['function']=='f18'
 catalog=cases();rows=[];libc=ctypes.CDLL(None,use_errno=True)
 (out/'catalog.json').write_text(json.dumps([{**{k:v for k,v in c.items()if k!='wire'},'wire_sha256':SHA(c['wire'])}for c in catalog],sort_keys=True,indent=2)+'\n')
 size=524288;seed=bytes(range(256))*(size//256)
 for number,case in enumerate(catalog):
  folder=out/f'private-{number:04}';folder.mkdir(mode=0o700)
  shared=mmap.mmap(-1,size,flags=mmap.MAP_SHARED|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE);cell=(ctypes.c_ubyte*size).from_buffer(shared);address=ctypes.addressof(cell)
  initial=bytearray(seed);ib=case['input_base'];ob=case['output_base'];wb=case['workspace_base'];args=505000;result=506000
  initial[ob:ob+case['output_length']]=bytes([165])*case['output_length'];initial[ib:ib+len(case['wire'])]=case['wire']
  initial[wb:wb+2048]=bytes(2048)
  fields={0:0,8:case['limit'],16:case['committed']+case['used'],24:case['committed'],32:case['used'],40:0,48:0,56:50,64:len(case['wire']),72:case['phase'],112:1,120:0}
  fields.update(case['fields'])
  for at,value in fields.items():struct.pack_into('<Q',initial,wb+at,value)
  struct.pack_into('<6Q',initial,args,address+ib,case['input_length'],address+ob,case['output_length'],address+wb,case['workspace_length'])
  initial[result:result+24]=bytes([165])*24;initial=bytes(initial);(folder/'shared.before.gz').write_bytes(gzip.compress(initial,compresslevel=1,mtime=0))
  outputs=[];statuses=[];returns=[]
  for label,module in(('original',base),('candidate',candidate)):
   shared[:]=initial;fn=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_void_p)(module._address+52641);parent=os.getpid();pid=os.fork()
   if pid==0:
    resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_CPU,(5,5))
    if libc.prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(119)
    if libc.prctl(4,0,0,0,0)!=0:os._exit(120)
    value=fn(address+args,address+result);struct.pack_into('<Q',shared,result+16,value);os._exit(0)
   _,status=os.waitpid(pid,0);status=os.waitstatus_to_exitcode(status);raw=shared[:];(folder/(label+'.shared.after.gz')).write_bytes(gzip.compress(raw,compresslevel=1,mtime=0));outputs.append(raw);statuses.append(status);returns.append(struct.unpack_from('<Q',raw,result+16)[0]if status==0 else None)
  row={'label':case['label'],'status':'EXACT'if statuses[0]==statuses[1]and outputs[0]==outputs[1]else'DIFFERENCE','exits':statuses,'raw_returns':returns,'full_shared_bytes':size,'full_shared_sha256':[SHA(raw)for raw in outputs]};rows.append(row);(folder/'receipt.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');del cell;shared.close()
  assert row['status']=='EXACT',row
  assert statuses[0]in(0,-signal.SIGILL),row
  if (number+1)%64==0:print(json.dumps({'completed':number+1,'private_cases':len(catalog)}),flush=True)
 return rows
def constructor(stage,base_bytes,final_bytes,out,binding):
 frame=b'HZIX6401'+struct.pack('<Q',len(base_bytes))+base_bytes;n=len(final_bytes)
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
 for name in('loader','base','candidate','stage','composition','output'):ap.add_argument('--'+name,type=Path,required=True)
 a=ap.parse_args();sys.path.insert(0,str(a.loader));global NativeModule;from hia_native_loader import NativeModule
 out=a.output;out.mkdir(mode=0o700,exist_ok=False);(out/'driver.py').write_bytes(Path(__file__).read_bytes());start=time.monotonic();report={};composition_raw=a.composition.read_bytes();composition=json.loads(composition_raw);binding=composition['input_binding'];ids={}
 for name in('base','candidate','stage'):
  p=getattr(a,name);raw=p.read_bytes();m=json.loads(raw);ids[name]={'manifest_sha256':SHA(raw),'image_sha256':m['image_sha256'],'source_sha256':m['source_sha256']}
 assert ids['base']['image_sha256']==BASE and ids['candidate']['image_sha256']==FINAL and ids['stage']['source_sha256']==STAGE
 (out/'identities.json').write_text(json.dumps(ids,sort_keys=True,indent=2)+'\n')
 try:
  with closed(a.base)as base,closed(a.candidate)as candidate,closed(a.stage)as stage:
   bm=json.loads(a.base.read_bytes());cm=json.loads(a.candidate.read_bytes());base_bytes=(a.base.parent/bm['image']).read_bytes();final_bytes=(a.candidate.parent/cm['image']).read_bytes()
   rows=private_calls(base,candidate,binding,out);controls=constructor(stage,base_bytes,final_bytes,out,binding)
  assert a.composition.read_bytes()==composition_raw
  for name,identity in ids.items():
   p=getattr(a,name);assert SHA(p.read_bytes())==identity['manifest_sha256'];m=json.loads(p.read_bytes());assert SHA((p.parent/m['image']).read_bytes())==identity['image_sha256']
  report={'status':'PASS','private_cases':len(rows),'native_private_invocations':len(rows)*2,'normal_original_calls':sum(r['exits'][0]==0 for r in rows),'original_traps':sum(r['exits'][0]<0 for r in rows),'constructor_controls':len(controls),'seconds':time.monotonic()-start,'full_shared_bytes_per_call':524288,'public_worker_qualified':False,'whole_runtime_qualified':False}
 except BaseException as e:report={'status':'FAILED','error':repr(e),'traceback':traceback.format_exc(),'seconds':time.monotonic()-start};raise
 finally:(out/'terminal.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True)
if __name__=='__main__':main()
