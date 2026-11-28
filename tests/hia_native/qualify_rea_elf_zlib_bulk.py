# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe complete zlib buffers and the admitted large-input performance boundary."""
from pathlib import Path
import argparse,gzip,hashlib,json,os,resource,struct,sys,time,traceback,zlib
SHA=lambda b:hashlib.sha256(b).hexdigest()
def snapshot(path,raw):
 data=gzip.compress(raw,compresslevel=1,mtime=0);path.write_bytes(data);return {'bytes':len(raw),'sha256':SHA(raw),'gzip_bytes':len(data),'gzip_sha256':SHA(data)}
def identity(path):
 raw=path.read_bytes();m=json.loads(raw);assert SHA((path.parent/m['source']).read_bytes())==m['source_sha256']and SHA((path.parent/m['image']).read_bytes())==m['image_sha256'];return m,SHA(raw)
def main():
 ap=argparse.ArgumentParser(description=__doc__)
 for key in('loader','original','candidate','captured','large','output'):ap.add_argument('--'+key,type=Path,required=True)
 ap.add_argument('--mode',choices=('pairs','large'),required=True);a=ap.parse_args();a.output.mkdir(mode=0o700,exist_ok=False);out=a.output;(out/'driver.py').write_bytes(Path(__file__).read_bytes());sys.path.insert(0,str(a.loader));from hia_native_loader import NativeModule
 old,op=identity(a.original);new,np=identity(a.candidate)
 assert old['image_sha256']=='c91dee31b9c15bee1d7224a5597fbf318350ea0b3fc245fd74c49c5a5cab2d7d'
 assert new['source_sha256']=='7331129c89d15a2938728a0d68bd46ae8564cf7bd54d39867552c40285d1c16a'and new['image_sha256']=='1e2fc876610f96834eba705b4e068721206b3fd1fef86e1ac550390f2b7f65ad'
 start=time.monotonic();rows=[];report={}
 try:
  if a.mode=='large':
   resource.setrlimit(resource.RLIMIT_CPU,(20,20));resource.setrlimit(resource.RLIMIT_AS,(2147483648,2147483648));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
   frame=a.large.read_bytes();assert SHA(frame)=='b8d05224ab4e37c185a4379a542ea7656995af4aac5709d45fcdbb703db4658f';hn=struct.unpack_from('<I',frame)[0];data=frame[4+hn:];at,n=struct.unpack_from('<QQ',data,128+24);kind,zero,decoded,alignment=struct.unpack_from('<IIQQ',data,at);assert(kind,zero,decoded,alignment)==(1,0,134217728,1);payload=data[at+24:at+n];wire=b'HREDECO1'+struct.pack('<5Q',1,decoded,len(payload),0,0)+payload
   (out/'input.bin').write_bytes(wire)
   with NativeModule(a.candidate,manifest_sha256=np)as module:
    tick=time.monotonic();code,raw,state=module.invoke_raw(wire,output_capacity=32+decoded,workspace_capacity=200704,output_fill=0xa5,workspace_fill=0x5a);seconds=time.monotonic()-tick
   assert code==32+decoded and raw[:8]==b'HREDECR1'and struct.unpack_from('<3Q',raw,8)==(0,decoded,0)
   assert SHA(raw[32:])=='2e54c01d335b9755244e2db33f84bf7b7d4c256e68868c677b0d8edf4623b7e2'
   report={'status':'PASS','native_invoke_seconds':seconds,'seconds':time.monotonic()-start,'declared_decoded_bytes':decoded,'return':code,'output':snapshot(out/'output.full.gz',raw),'workspace':snapshot(out/'workspace.full.gz',state),'original_cpu_seconds':20,'public_worker_qualified':False}
  else:
   cases=[]
   for p in sorted(a.captured.glob('*/child-*/input.bin')):
    raw=p.read_bytes()
    if raw[:8]==b'HREDECO1'and struct.unpack_from('<Q',raw,8)[0]==1:cases.append(('captured-'+str(len(cases)).zfill(4),raw,str(p),None))
   captured_count=len(cases);assert captured_count>0
   lengths=(0,1,2,257,258,259,16383,16384,16385,32767,32768,32769,65535,65536,65537,131073)
   for size in lengths:
    for pattern in('zero','period251'):
     plain=bytes(size)if pattern=='zero'else(bytes(range(251))*((size+250)//251))[:size]
     for mode in('stored','dynamic','fixed'):
      compressor=zlib.compressobj(0 if mode=='stored'else 6,zlib.DEFLATED,15,8,zlib.Z_FIXED if mode=='fixed'else zlib.Z_DEFAULT_STRATEGY)
      compressed=compressor.compress(plain)+compressor.flush()
      for kind,payload,limit in [('valid',compressed,max(1,size)),('limit',compressed,max(1,size-1)),('truncated',compressed[:-1],max(1,size)),('checksum',compressed[:-1]+bytes([compressed[-1]^1]),max(1,size))]:
       label=f'{size}-{pattern}-{mode}-{kind}';wire=b'HREDECO1'+struct.pack('<5Q',1,limit,len(payload),0,0)+payload;cases.append((label,wire,None,plain if kind=='valid'else None))
   with NativeModule(a.original,manifest_sha256=op)as original,NativeModule(a.candidate,manifest_sha256=np)as candidate,(out/'results.jsonl').open('x')as ledger:
    for index,(label,wire,origin,plain)in enumerate(cases):
     folder=out/label;folder.mkdir(mode=0o700);(folder/'input.bin').write_bytes(wire);limit=struct.unpack_from('<Q',wire,16)[0];results=[]
     for name,module in [('original',original),('candidate',candidate)]:
      tick=time.monotonic();code,raw,state=module.invoke_raw(wire,output_capacity=32+max(128,limit),workspace_capacity=200704,output_fill=0xa5,workspace_fill=0x5a)
      observed={'name':name,'return':code,'seconds':time.monotonic()-tick,'output':snapshot(folder/(name+'-output.full.gz'),raw),'workspace':snapshot(folder/(name+'-workspace.full.gz'),state)};results.append((code,raw,state,observed))
     equal=results[0][:3]==results[1][:3];row={'label':label,'origin':origin,'status':'EXACT'if equal else'DIFFERENT','input_sha256':SHA(wire),'observed':[v[3]for v in results]}
     if plain is not None:assert results[1][0]==32+len(plain)and results[1][1][32:32+len(plain)]==plain and struct.unpack_from('<3Q',results[1][1],8)==(0,len(plain),0)
     rows.append(row);ledger.write(json.dumps(row,sort_keys=True)+'\n');ledger.flush();(folder/'receipt.json').write_text(json.dumps(row,sort_keys=True,indent=2)+'\n')
     if index%64==0:print(json.dumps({'completed':len(rows),'different':sum(r['status']!='EXACT'for r in rows),'seconds':time.monotonic()-start}),flush=True)
   assert identity(a.original)==(old,op)and identity(a.candidate)==(new,np)
   report={'status':'PASS'if all(r['status']=='EXACT'for r in rows)else'DIFFERENCE','cases':len(rows),'captured_zlib_calls':captured_count,'additional_boundary_cases':len(rows)-captured_count,'actual_native_calls':2*len(rows),'every_full_output_and_workspace_equal':all(r['status']=='EXACT'for r in rows),'seconds':time.monotonic()-start,'public_worker_qualified':False}
   assert report['status']=='PASS',report
 except BaseException as e:
  if not report:report={'status':'FAILED','error':repr(e),'traceback':traceback.format_exc(),'completed':len(rows),'seconds':time.monotonic()-start}
  raise
 finally:
  (out/'terminal.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True)
if __name__=='__main__':main()
