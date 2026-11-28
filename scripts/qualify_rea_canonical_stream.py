"""Actual complete HIA Value stream against the locked Rust from_reader<Value>."""
from pathlib import Path
import ctypes,gzip,hashlib,json,mmap,os,struct,sys,time,traceback
B=Path(sys.argv[1]).resolve();O=Path(sys.argv[2]).resolve();O.mkdir(mode=0o700,exist_ok=False)
SHA=lambda b:hashlib.sha256(b).hexdigest()
libc=ctypes.CDLL(None,use_errno=True)
libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
CF=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
maps=[];images=[];calls=0;numeric_calls=0;rows=[];failures=[]
def image(folder,source):
 r=json.loads((folder/'compiler-observation.json').read_bytes());full=(folder/'compiler-output.full.bin').read_bytes()
 assert len(full)==1048576 and SHA(full)==r['output_sha256'] and r['source_sha256']==source and not r['forbidden_compiler_modules_loaded']
 raw=full[:r['return']];assert raw
 m=mmap.mmap(-1,len(raw),prot=mmap.PROT_READ|mmap.PROT_WRITE);m.write(raw);a=ctypes.addressof(ctypes.c_ubyte.from_buffer(m))
 assert libc.mprotect(a,len(raw),mmap.PROT_READ|mmap.PROT_EXEC)==0
 maps.append(m);images.append((a,raw));return CF(a)
def successor_image(folder):
 manifest_raw=(folder/'manifest.json').read_bytes()
 assert SHA(manifest_raw)=='60049d9401d4ce0b9ff6b78e30808f03437eb2244a274fe48c98d6f395a507c7'
 meta=json.loads(manifest_raw)
 assert meta['schema']=='hepta.runtime.native-module.v1' and meta['abi']=='hepta.runtime.borrowed-bytes.linux-x86_64.v1'
 assert meta['source']=='decode.hepta' and meta['image']=='module.image.bin'
 assert meta['compiler_commit']=='d3e2c90173cf733e42b299d0c4274df4b593a12f'
 assert meta['compiler_sha256']=='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
 assert meta['lowering']['product_is_direct_B3_output'] is False
 assert meta['source_sha256']==SHA((folder/'decode.hepta').read_bytes())=='7149d4eec320169e985a17f6e9c78f09832a401b178a1afee0df256cd28400e9'
 raw=(folder/'module.image.bin').read_bytes()
 assert len(raw)==168851 and SHA(raw)==meta['image_sha256']=='e53c8e0bc12f4d4e788f4b71f3cb3896abc8db7438e8d1facab06643d3fcbc0d'
 m=mmap.mmap(-1,len(raw),prot=mmap.PROT_READ|mmap.PROT_WRITE);m.write(raw);a=ctypes.addressof(ctypes.c_ubyte.from_buffer(m))
 assert libc.mprotect(a,len(raw),mmap.PROT_READ|mmap.PROT_EXEC)==0
 maps.append(m);images.append((a,raw));return CF(a)

def finish_successor_image(folder):
 manifest_raw=(folder/'manifest.json').read_bytes()
 assert SHA(manifest_raw)=='0cb9f905f465929383bf4e76ea7c8beae6af9245d93fbb6e1604066fd43ec12a'
 meta=json.loads(manifest_raw)
 assert meta['schema']=='hepta.runtime.native-module.v1' and meta['abi']=='hepta.runtime.borrowed-bytes.linux-x86_64.v1'
 assert meta['source']=='finish.hepta' and meta['image']=='module.image.bin'
 assert meta['compiler_commit']=='d3e2c90173cf733e42b299d0c4274df4b593a12f'
 assert meta['compiler_sha256']=='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
 assert meta['lowering']['product_is_direct_b3_output'] is False
 assert meta['source_sha256']==SHA((folder/'finish.hepta').read_bytes())=='683ef5bb4a4db08292106778056446a82d33797a5b65ffec890d4a849622c0dd'
 raw=(folder/'module.image.bin').read_bytes()
 assert len(raw)==92410 and SHA(raw)==meta['image_sha256']=='d8f70b54f55a0a0e6f0a96beb461774b0432d75d1499be7522b7c14fcc3fc6ca'
 m=mmap.mmap(-1,len(raw),prot=mmap.PROT_READ|mmap.PROT_WRITE);m.write(raw);a=ctypes.addressof(ctypes.c_ubyte.from_buffer(m))
 assert libc.mprotect(a,len(raw),mmap.PROT_READ|mmap.PROT_EXEC)==0
 maps.append(m);images.append((a,raw));return CF(a)

dec=successor_image(B/'successor-construction/decode-native-1')
fin=finish_successor_image(B/'finish-construction/finish-native-1')
value=image(B/'value-image','eb7bf96e7944d8d69fa0ee441ecbf3fc2a79daaa233a3f9706f0fc324eb39f7d')
GUARD=b'\x91'*64
sys.path.insert(0,str(Path(__file__).resolve().parent))
from hia_full_frame_capture import FrameCaptureWriter
rawlog=(O/'full-frame-preimages.bin').open('xb');log=FrameCaptureWriter(rawlog)
def invoke(fn,wire,work,cap,tag):
 global calls,numeric_calls
 ib=ctypes.create_string_buffer(GUARD+wire+GUARD)
 ob=ctypes.create_string_buffer(GUARD+b'\xa5'*cap+GUARD)
 wb=ctypes.create_string_buffer(GUARD+work+GUARD)
 result=fn(ctypes.addressof(ib)+64,len(wire),ctypes.addressof(ob)+64,cap,ctypes.addressof(wb)+64,len(work))
 out=ob.raw[64:64+cap];after=wb.raw[64:64+len(work)]
 assert ib.raw[64:64+len(wire)]==wire
 for b,n in ((ib,len(wire)),(ob,cap),(wb,len(work))):
  assert b.raw[:64]==b.raw[64+n:128+n]==GUARD
 meta=json.dumps({'number':calls,'tag':tag,'result':result,'work_before_sha256':SHA(work)},sort_keys=True).encode()
 log.write(struct.pack('<5Q',len(meta),len(wire),len(out),len(after),0));log.write(meta);log.write(wire);log.write(out);log.write(after)
 calls+=1;numeric_calls+=int(tag.startswith('number:'))
 return result,out,after
def numeric(raw,label):
 work=bytes(65536);cap=256;wire=struct.pack('<8sQQ',b'HJSVS002',1,len(raw))+raw
 for i in range(64):
  r,o,work=invoke(value,wire,work,cap,'number:'+label)
  assert r==32
  magic,status,n,needed=struct.unpack('<8sQQQ',o[:32]);assert magic==b'HJSVR002'
  if status in (0,1):return o[32:32+n] if status==0 else None
  assert status in (2,3),(status,label)
  if status==2:
   assert needed>len(work);work+=bytes(max(needed,len(work)*2)-len(work))
  else:
   assert needed>cap;cap=max(needed,cap*2)
 raise AssertionError('numeric grow budget')
def run(raw,label,chunk,sort_budget=65536,out_size=65536):
 work=bytes(262144);seq=1;pos=0;outer=0;steps=0
 wire=struct.pack('<8s7Q',b'HRAVDQ01',1,seq,0,3288334336,0,0,0)
 while True:
  r,o,after=invoke(dec,wire,work,128,'decode:'+label);steps+=1
  assert r==128,(r,label,seq)
  head=struct.unpack('<8s15Q',o);assert head[0]==b'HRAVDR01'
  status=head[1]
  if status==5:
   assert after==work and head[8]>len(work)
   work+=bytes(max(head[8],len(work)*2)-len(work));continue
  work=after;seq+=1;outer=head[12]
  if status==2:return None,steps
  if status==1:break
  if status==3:
   start,n=head[6],head[7];assert head[5]==1 and start+n<=len(work)
   canonical=numeric(work[start:start+n],label)
   valid=canonical is not None;canonical=b'' if canonical is None else canonical
   assert not valid or 0<len(canonical)<=32
   wire=struct.pack('<8s7Q',b'HRAVDQ01',4,seq,outer,int(valid),len(canonical) if valid else 13,0,0)+canonical
  elif status==4:wire=struct.pack('<8s7Q',b'HRAVDQ01',5,seq,outer,0,0,0,0)
  elif status==0:
   if pos<len(raw):
    part=raw[pos:pos+chunk];pos+=len(part)
    wire=struct.pack('<8s7Q',b'HRAVDQ01',2,seq,outer,len(part),0,0,0)+part
   else:wire=struct.pack('<8s7Q',b'HRAVDQ01',3,seq,outer,0,0,0,0)
  else:raise AssertionError(('decode status',head))
  assert steps<100000,('decode progress',label,steps,head)
 assert pos==len(raw) and outer==len(raw)
 seq=1;wire=struct.pack('<8s3Q',b'HRAVFQ01',1,seq,0);parts=[];loops=0
 while True:
  r,o,work=invoke(fin,wire,work,64+out_size,'finish:'+label);loops+=1
  assert 64<=r<=64+out_size,(r,label)
  h=struct.unpack('<8s7Q',o[:64]);assert h[0]==b'HRAVFR01' and h[2]==r-64
  assert o[r:]==b'\xa5'*(len(o)-r)
  parts.append(o[64:r]);seq+=1
  if h[1]==3:break
  assert h[1]in(1,2),('finish status',h,label)
  wire=struct.pack('<8s3Q',b'HRAVFQ01',2 if h[1]==1 else 3,seq,sort_budget if h[1]==1 else out_size)
  assert loops<100000,('finish progress',label)
 result=b''.join(parts);assert h[4]==len(result)
 return result,steps+loops
def decode_borrow(raw,label,chunk,sort_budget=65536,out_size=65536):
 work=bytes(262144);seq=1;pos=0;outer=0;steps=0
 wire=struct.pack('<8s7Q',b'HRAVDQ01',1,seq,0,3288334336,0,0,0)
 while True:
  r,o,after=invoke(dec,wire,work,128,'decode:'+label);steps+=1
  assert r==128,(r,label,seq)
  head=struct.unpack('<8s15Q',o);assert head[0]==b'HRAVDR01'
  status=head[1]
  if status==5:
   assert after==work and head[8]>len(work)
   work+=bytes(max(head[8],len(work)*2)-len(work));continue
  work=after;seq+=1;outer=head[12]
  if status==2:return None,steps
  if status==1:break
  if status==3:
   start,n=head[6],head[7];assert head[5]==1 and start+n<=len(work)
   canonical=numeric(work[start:start+n],label)
   valid=canonical is not None;canonical=b'' if canonical is None else canonical
   assert not valid or 0<len(canonical)<=32
   wire=struct.pack('<8s7Q',b'HRAVDQ01',4,seq,outer,int(valid),len(canonical) if valid else 13,0,0)+canonical
  elif status==4:wire=struct.pack('<8s7Q',b'HRAVDQ01',5,seq,outer,0,0,0,0)
  elif status==0:
   if pos<len(raw):
    part=raw[pos:pos+chunk];pos+=len(part)
    wire=struct.pack('<8s7Q',b'HRAVDQ01',2,seq,outer,len(part),0,0,0)+part
   else:wire=struct.pack('<8s7Q',b'HRAVDQ01',3,seq,outer,0,0,0,0)
  else:raise AssertionError(('decode status',head))
  assert steps<100000,('decode progress',label,steps,head)
 assert pos==len(raw) and outer==len(raw)
 seq=1;wire=struct.pack('<8s3Q',b'HRAVFQ01',1,seq,0);parts=[];loops=0
 while True:
  r,o,work=invoke(fin,wire,work,64+out_size,'finish:'+label);loops+=1
  assert 64<=r<=64+out_size,(r,label)
  h=struct.unpack('<8s7Q',o[:64]);assert h[0]==b'HRAVFR01' and h[2]==r-64
  assert o[r:]==b'\xa5'*(len(o)-r)
  parts.append(o[64:r]);seq+=1
  if h[1]==2:return work,steps+loops
  if h[1]==3:break
  assert h[1]in(1,2),('finish status',h,label)
  wire=struct.pack('<8s3Q',b'HRAVFQ01',2 if h[1]==1 else 3,seq,sort_budget if h[1]==1 else out_size)
  assert loops<100000,('finish progress',label)
 result=b''.join(parts);assert h[4]==len(result)
 return result,steps+loops

# New observation boundary; original image/invoke/numeric/run functions remain exact.
C=Path(sys.argv[3]).resolve()
report=image(C/'native-report-build-v1/build-1','9b578bcc770ce9a8ae9c56b90271c4d8e5b5c44bb81a64aa9758cfecd504bd3b')

import cProfile
_qa_profile=cProfile.Profile()
timing_log=(O/'native-timing.jsonl').open('xb',buffering=0)
class TimedNative:
 def __init__(self,fn,name):self.fn=fn;self.name=name;self.calls=0;self.nanoseconds=0
 def __call__(self,*args):
  started=time.perf_counter_ns()
  try:return self.fn(*args)
  finally:
   elapsed=time.perf_counter_ns()-started;self.nanoseconds+=elapsed;self.calls+=1
   if self.calls%128==0 or self.name=="report":
    timing_log.write((json.dumps({"at":time.monotonic(),"frame":calls,"native":{f.name:{"calls":f.calls,"nanoseconds":f.nanoseconds}for f in _native_timing_functions}},sort_keys=True)+"\n").encode())
dec=TimedNative(dec,"decode");fin=TimedNative(fin,"finish");value=TimedNative(value,"number");report=TimedNative(report,"report")
_native_timing_functions=(dec,fin,value,report)

cases=[json.loads(x)for x in(C/'report-cases.jsonl').read_bytes().split(b'\n')if x]
reference=[json.loads(x)for x in(C/'report-reference.stdout').read_bytes().split(b'\n')if x]
assert len(cases)==len(reference)
REASONS={
 'ELF worker returned a non-object response.':2,
 'ELF worker omitted its complete report.':3,
 'ELF worker omitted note tables.':4,
 'ELF worker omitted note entries.':5,
 'ELF note provider returned malformed output or changed artifact identity.':6,
}
ARCH={'x86':3,'x86_64':62,'mips':8,'powerpc':20,'arm':40,'hexagon':164,'arm64':183,'riscv':243,None:0}
def expected_status(case,want):
 if case['worker_failure_field']:
  assert 'error'in want
  return 1
 if 'ok'in want:return 0
 assert 'parse_error'not in want,want
 reason=want['error'].get('details',{}).get('reason')
 if reason in REASONS:return REASONS[reason]
 assert isinstance(reason,str)and reason.startswith('Evidence construction failed:'),want
 return 0
def context(work,case):
 root=struct.unpack_from('<Q',work,336)[0];used=struct.unpack_from('<Q',work,312)[0]
 path=case['input']['path'].encode();digest=case['digest'].encode()
 head=struct.pack('<8s15Q',b'HREARVQ1',1,root,used,case['length'],case['input']['max_file_bytes'],case['input']['max_entries'],128,len(path),128+len(path),len(digest),0,0,0,0,0)
 return head+path+digest
def check(case,want,chunk):
 raw=case['result_json'].encode();label=str(case['ordinal'])+'-'+str(chunk)
 work,steps=decode_borrow(raw,label,chunk)
 assert work is not None
 ctx=context(work,case)
 returned,out,after=invoke(report,work,ctx,256,'report:'+label)
 assert returned==128 and out[128:]==b'\xa5'*128,(returned,label)
 h=struct.unpack('<8s15Q',out[:128]);assert h[0]==b'HREARVR1'and h[1]==1
 assert h[2]==expected_status(case,want),(label,h,want)
 assert after[:96]==ctx[:96]and after[104:]==ctx[104:]and after[96:104]==bytes(8)
 assert h[11]==struct.unpack_from('<Q',work,312)[0]
 if 'ok'in want:
  record=want['ok'];r=record['normalized_result']
  assert h[8]==ARCH[record['subject']['architecture']]
  assert h[9]==len(r['tables'])and h[10]==len(r['entries'])
 rows.append({'label':label,'case':case['label'],'status':h[2],'passed':True,'decode_finish_steps':steps,'input_bytes':len(raw),'arena_bytes':len(work),'used':h[11]})
 return work,ctx
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
# QA-only observer. Same complete bytes, read-only input and all original guards.
_buffer_pool={}
libc.memcmp.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t]
libc.memcmp.restype=ctypes.c_int
def _observed_buffer(role,data_length):
 key=(role,data_length)
 if key not in _buffer_pool:_buffer_pool[key]=ctypes.create_string_buffer(data_length+129)
 buf=_buffer_pool[key];address=ctypes.addressof(buf)
 ctypes.memmove(address,GUARD,64);ctypes.memmove(address+64+data_length,GUARD,64)
 return address,buf
def invoke_observed(fn,wire,work,cap,tag):
 global calls,numeric_calls
 ia,ib=_observed_buffer(0,len(wire));oa,ob=_observed_buffer(1,cap);wa,wb=_observed_buffer(2,len(work))
 ctypes.memmove(ia+64,wire,len(wire));ctypes.memset(oa+64,0xa5,cap);ctypes.memmove(wa+64,work,len(work))
 result=fn(ia+64,len(wire),oa+64,cap,wa+64,len(work))
 out=ctypes.string_at(oa+64,cap);after=ctypes.string_at(wa+64,len(work))
 assert libc.memcmp(ia+64,ctypes.c_char_p(wire),len(wire))==0
 for address,n in((ia,len(wire)),(oa,cap),(wa,len(work))):
  assert ctypes.string_at(address,64)==ctypes.string_at(address+64+n,64)==GUARD
 meta=json.dumps({'number':calls,'tag':tag,'result':result,'work_before_sha256':SHA(work)},sort_keys=True).encode()
 log.write(struct.pack('<5Q',len(meta),len(wire),len(out),len(after),0));log.write(meta);log.write(wire);log.write(out);log.write(after)
 calls+=1;numeric_calls+=int(tag.startswith('number:'))
 return result,out,after

# Bind the fully observed, byte-equivalent reusable-buffer observer.
def invoke_captured(fn,wire,work,cap,tag):
 global calls,numeric_calls
 ia,ib=_observed_buffer(0,len(wire));oa,ob=_observed_buffer(1,cap);wa,wb=_observed_buffer(2,len(work))
 ctypes.memmove(ia+64,wire,len(wire));ctypes.memset(oa+64,0xa5,cap);ctypes.memmove(wa+64,work,len(work))
 result=fn(ia+64,len(wire),oa+64,cap,wa+64,len(work))
 out=ctypes.string_at(oa+64,cap);after=ctypes.string_at(wa+64,len(work))
 assert libc.memcmp(ia+64,ctypes.c_char_p(wire),len(wire))==0
 for address,n in((ia,len(wire)),(oa,cap),(wa,len(work))):
  assert ctypes.string_at(address,64)==ctypes.string_at(address+64+n,64)==GUARD
 meta=json.dumps({'number':calls,'tag':tag,'result':result},sort_keys=True).encode()
 log.write(struct.pack('<6Q',len(meta),len(wire),len(out),len(work),len(after),0));log.write(meta);log.write(wire);log.write(out);log.write(work);log.write(after)
 calls+=1;numeric_calls+=int(tag.startswith('number:'))
 return result,out,after

invoke=invoke_captured

def bound_image(folder,source_pin,manifest_pin,image_pin):
 raw_manifest=(folder/"manifest.json").read_bytes();assert SHA(raw_manifest)==manifest_pin
 meta=json.loads(raw_manifest);assert meta["schema"]=="hepta.runtime.native-module.v1"and meta["abi"]=="hepta.runtime.borrowed-bytes.linux-x86_64.v1"
 assert meta["source_sha256"]==source_pin==SHA((folder/"source.hepta").read_bytes())
 assert meta["compiler_commit"]=="d3e2c90173cf733e42b299d0c4274df4b593a12f"and meta["compiler_sha256"]=="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
 assert meta["lowering"]["product_is_direct_b3_output"]is False
 raw=(folder/"module.image.bin").read_bytes();assert SHA(raw)==image_pin==meta["image_sha256"]
 m=mmap.mmap(-1,len(raw),prot=mmap.PROT_READ|mmap.PROT_WRITE);m.write(raw);address=ctypes.addressof(ctypes.c_ubyte.from_buffer(m));assert libc.mprotect(address,len(raw),mmap.PROT_READ|mmap.PROT_EXEC)==0
 maps.append(m);images.append((address,raw));return CF(address)
can_base=TimedNative(image(C/"native-canonical-sha-build-v1/canonical/build-1","795abbdd9736b8a18a7df67918ec6ed094b45ade9d434cebb89f1cd982ef7b6c"),"canonical-base")
assert SHA(images[-1][1])=="6ef87c7f04adb3034e5f8f9fe7e7d8fe64d5054eda1f9272aed570569d2fd569"
can_fast=TimedNative(bound_image(C/"native-canonical-sha-lowering-build-v1/construction/canonical-native","795abbdd9736b8a18a7df67918ec6ed094b45ade9d434cebb89f1cd982ef7b6c","e8ec92b7b0dfdf410750d9adc23cbd96f395e0f469dea8e69936d550013e52eb","3b138797d2066f234d44848a3f74b699782208744b445242a0648f85d9d0432d"),"canonical-fast")
sha_base=TimedNative(image(C/"native-canonical-sha-build-v1/sha256/build-1","00031e22b4de34715b18adfd9c2e38d97f428fcd63ed96b3df6f6405a8f408a7"),"sha-base")
assert SHA(images[-1][1])=="6bd1286795ebad907ea49ece9992613680046f963e37582c61e3a2b0efba5bff"
sha_fast=TimedNative(bound_image(C/"native-canonical-sha-lowering-build-v1/construction/sha256-native","00031e22b4de34715b18adfd9c2e38d97f428fcd63ed96b3df6f6405a8f408a7","7f6c046e7e0c8f2cca5de8f5aaba6ed106aa1ebefd87ff8c1cc77c706eaaae4c","4d2f81a56f1600cad1f27ebc99fdf8ed1445624839b0b887e45a104327929c5b"),"sha-fast")
js=TimedNative(image(C/"native-js-number-build-v1/build-1","a5aacbce6e941acdfc2b34ebafaca2e75889e4d18368e166458c43b358d7fdb4"),"js-number")
assert SHA(images[-1][1])=="1fc6d2108f1a25007ef5ad2eef0d05ab83ed93b8e864cb2f401d2f04012c7142"
_native_timing_functions=(dec,fin,value,report,can_base,can_fast,sha_base,sha_fast,js)
cases=[json.loads(x)for x in(C/"canonical-cases.jsonl").read_bytes().split(b"\n")if x]
reference=[json.loads(x)for x in(C/"canonical-reference.stdout").read_bytes().split(b"\n")if x]
assert len(cases)==len(reference)
canonical_rows=[];controls=[];paired_calls=0;hash_calls=0
def canonical_request(op,seq,budget=0,mode=0,payload=b""):
 return struct.pack("<8s4Q",b"HRCAVQ01",op,seq,budget,mode)+payload
def canonical_pair(wire,work,cap,label):
 global paired_calls
 a=invoke(can_base,wire,work,cap,"canonical-base:"+label)
 b=invoke(can_fast,wire,work,cap,"canonical-fast:"+label)
 assert a==b,("canonical full base/fast frame differs",label)
 paired_calls+=1;return b
def hash_pair(op,state,chunk,work,label):
 global paired_calls,hash_calls
 wire=struct.pack("<8s2Q",b"HRSHAQ01",op,0)+state+chunk
 a=invoke(sha_base,wire,work,256,"sha-base:"+label)
 b=invoke(sha_fast,wire,work,256,"sha-fast:"+label)
 assert a==b,("SHA full base/fast frame differs",label)
 paired_calls+=1;hash_calls+=1
 result,out,after=b;expected=32 if op==3 else 128
 assert result==expected and out[result:]==b"\xa5"*(256-result)
 return out[:result],after
def js_reply(number,label):
 state=bytes(512);seq=1;wire=struct.pack("<8s3Q",b"HRJSCQ01",1,1,len(number))+number
 for unused in range(3):
  r,o,state=invoke(js,wire,state,256,"js:"+label)
  assert r==128 and o[128:]==b"\xa5"*128
  magic,status,got_seq,size,bits,reserved0,reserved1,reserved2=struct.unpack("<8s7Q",o[:64])
  assert magic==b"HRJSCR01"and got_seq==seq and status in(0,1,2)and size<=64 and(reserved0,reserved1,reserved2)==(0,0,0)and o[64+size:128]==bytes(64-size)
  if status==0:return o[:128]
  payload=o[64:64+size];assert payload[:8]==b"HSJVAL01"and struct.unpack_from("<Q",payload,8)[0]==(2 if status==1 else 3)
  assert struct.unpack_from("<Q",payload,16)[0]==len(payload)-24
  r,child,unused_work=invoke(value,payload,bytes(8192),256,"number:"+label)
  assert 0<r<=32 and child[r:]==b"\xa5"*(256-r)
  if status==1:assert r==16 and struct.unpack_from("<Q",child,0)[0]==5
  seq+=1;wire=struct.pack("<8s3Q",b"HRJSCQ01",status+1,seq,r)+child[:r]
 raise AssertionError(("JS continuation budget",label))
def preserved_value(before,after):
 assert len(before)==len(after)
 clean=bytearray(after);clean[1024:2048]=before[1024:2048]
 node=struct.unpack_from("<Q",before,320)[0];seen=set();used=struct.unpack_from("<Q",before,312)[0]
 while node:
  assert node not in seen and node>=77824 and node+96<=used;seen.add(node)
  for offset in(16,24,32):clean[node+offset:node+offset+8]=before[node+offset:node+offset+8]
  node=struct.unpack_from("<Q",before,node+72)[0]
 assert bytes(clean)==before,"canonical changed an original Value byte outside finish scratch or object ordering links"
def canonical_value(work,label,sort_budget,out_size,mode=0):
 before=work;seq=1;wire=canonical_request(1,seq,mode=mode);parts=[];hash_state,hash_work=hash_pair(1,b"",b"",bytes(1184),label+":init")
 loops=0;numbers=0
 while True:
  r,o,work=canonical_pair(wire,work,64+out_size,label);loops+=1
  assert 64<=r<=64+out_size and o[r:]==b"\xa5"*(len(o)-r),(label,r)
  h=struct.unpack("<8s7Q",o[:64]);assert h[0]==b"HRCAVR01"and h[2]==r-64 and h[3]==seq and h[7]==1
  part=o[64:r];parts.append(part)
  if part:hash_state,hash_work=hash_pair(2,hash_state,part,hash_work,label+":part")
  if h[1]==6:
   preserved_value(before,work);return None,None,work,loops,numbers
  if h[1]==3:break
  assert h[1]in(1,2,5),(label,h)
  seq+=1
  if h[1]==5:
   start,size=h[5],h[6];assert 0<size<=32 and start+size<=len(work)
   ack=js_reply(work[start:start+size],label+":number-"+str(numbers));numbers+=1
   wire=canonical_request(4,seq,payload=ack)
  else:
   wire=canonical_request(2 if h[1]==1 else 3,seq,sort_budget if h[1]==1 else out_size)
  assert loops<100000
 complete=b"".join(parts);assert h[4]==len(complete)
 digest,hash_work=hash_pair(3,hash_state,b"",hash_work,label+":final")
 preserved_value(before,work)
 return complete,digest.hex(),work,loops,numbers
def check_canonical(case,want,chunk):
 label=str(case["ordinal"])+"-"+str(chunk)
 work,steps=decode_borrow(case["value_json"].encode(),label,chunk)
 if work is None:
  assert "parse_error"in want,(label,want)
  canonical_rows.append({"label":label,"parse_rejected":True});return
 assert "parse_error"not in want,(label,want)
 result,digest,after,loops,numbers=canonical_value(work,label,case["sort_budget"],case["out_size"])
 if "error"in want:
  assert want["error"]=="REA subset canonicalization depth exceeded"and result is None and digest is None,(label,want,result)
  canonical_rows.append({"label":label,"error":want["error"],"steps":steps,"loops":loops,"numbers":numbers});return
 assert result==want["ok"].encode()and digest==want["digest"],(label,case["label"],result[:512],want)
 assert digest==SHA(result)
 canonical_rows.append({"label":label,"canonical_bytes":len(result),"sha256":digest,"steps":steps,"loops":loops,"numbers":numbers,"full_reference_exact":True})
def refusal(label,wire,work,cap,expected):
 r,o,after=canonical_pair(wire,work,cap,"control:"+label)
 assert r==expected and after==work and o==b"\xa5"*cap,(label,r)
 controls.append({"label":label,"result":r})

sha_rows=[]
def sha_refusal(label,wire,work,cap,expected):
 a=invoke(sha_base,wire,work,cap,"sha-control-base:"+label)
 b=invoke(sha_fast,wire,work,cap,"sha-control-fast:"+label)
 assert a==b and a[0]==expected and a[1]==b"\xa5"*cap and a[2]==work,(label,a[0])
 controls.append({"label":"sha:"+label,"result":expected})
def qualify_sha():
 sizes=sorted(set(range(131))|{255,256,257,511,512,513,1023,1024,1025,4095,4096,4097,65535,65536,65537,131071})
 for size in sizes:
  data=bytes((j*37+11)&255 for j in range(size));state,work=hash_pair(1,b"",b"",bytes(1184),"vector-"+str(size)+":init")
  at=0;part_number=0
  while at<size:
   count=min(size-at,(1,7,55,64,65,65536)[part_number%6]);part_number+=1;state,work=hash_pair(2,state,data[at:at+count],work,"vector-"+str(size)+":update");at+=count
  same,work=hash_pair(2,state,b"",work,"vector-"+str(size)+":empty");assert same==state
  digest,work=hash_pair(3,state,b"",work,"vector-"+str(size)+":final")
  again,work=hash_pair(3,state,b"",work,"vector-"+str(size)+":repeat");assert digest==again==hashlib.sha256(data).digest()
  sha_rows.append({"bytes":size,"sha256":digest.hex(),"passed":True})
 prefix=b"owned-state-fork"*17;state,work=hash_pair(1,b"",b"",bytes(1184),"fork:init");state,work=hash_pair(2,state,prefix,work,"fork:prefix")
 for suffix in(b"A",b"B",bytes(65536)):
  next_state,branch_work=hash_pair(2,state,suffix,work,"fork:branch");digest,branch_work=hash_pair(3,next_state,b"",branch_work,"fork:final");assert digest==hashlib.sha256(prefix+suffix).digest()
 initial,work=hash_pair(1,b"",b"",bytes(1184),"control:init")
 wire=struct.pack("<8s2Q",b"HRSHAQ01",1,0)
 for label,bad,arena,cap,expected in[
  ("short-input",wire[:23],work,256,4294967295),("magic",b"BADMAGIC"+wire[8:],work,256,4294967295),
  ("reserved",struct.pack("<8s2Q",b"HRSHAQ01",1,1),work,256,4294967295),("unknown-op",struct.pack("<8s2Q",b"HRSHAQ01",4,0),work,256,4294967295),
  ("init-payload",wire+b"\0",work,256,4294967295),("short-output",wire,work,127,4294967294),("short-work",wire,work[:-1],256,4294967294),
  ("update-short-state",struct.pack("<8s2Q",b"HRSHAQ01",2,0)+initial[:-1],work,256,4294967295),
  ("final-extra",struct.pack("<8s2Q",b"HRSHAQ01",3,0)+initial+b"\0",work,256,4294967295),
  ("oversized-chunk",struct.pack("<8s2Q",b"HRSHAQ01",2,0)+initial+bytes(65537),work,256,4294967293),
  ("short-digest",struct.pack("<8s2Q",b"HRSHAQ01",3,0)+initial,work,31,4294967294)]:
  sha_refusal(label,bad,arena,cap,expected)
 for label,offset,field_value in[("state-magic",0,0),("count-bound",8,1<<61),("pending-bound",16,64),("pending-total",16,1),("reserved-state",120,1)]:
  bad=bytearray(initial);struct.pack_into("<Q",bad,offset,field_value)
  sha_refusal(label,struct.pack("<8s2Q",b"HRSHAQ01",2,0)+bytes(bad),work,256,4294967295)
 for label,offset in[("initial-chain",24),("unused-pending",56)]:
  bad=bytearray(initial);bad[offset]^=1;sha_refusal(label,struct.pack("<8s2Q",b"HRSHAQ01",2,0)+bytes(bad),work,256,4294967295)
 for total,chunk in[((1<<32)-1,b"x"),((1<<32),b""),((1<<61)-64,bytes(63)),((1<<61)-1,b"")]:
  synthetic=bytearray(initial);struct.pack_into("<Q",synthetic,8,total);struct.pack_into("<Q",synthetic,16,total&63);synthetic[56:56+(total&63)]=b"\x23"*(total&63)
  state,after=hash_pair(2,bytes(synthetic),chunk,work,"u64:"+str(total));assert struct.unpack_from("<Q",state,8)[0]==total+len(chunk)and struct.unpack_from("<Q",state,16)[0]==(total+len(chunk))%64
  digest,after=hash_pair(3,state,b"",after,"u64-final:"+str(total));assert len(digest)==32
  if total+len(chunk)==(1<<61)-1:sha_refusal("u64-overflow-"+str(total),struct.pack("<8s2Q",b"HRSHAQ01",2,0)+state+b"x",after,256,4294967293)

start=time.monotonic();result={}
try:
 for ordinal,(case,want)in enumerate(zip(cases,reference)):
  assert ordinal==case["ordinal"];check_canonical(case,want,65536)
  if case["fragmented"]:check_canonical(case,want,7)
 baseline,unused=decode_borrow(b"null","control-baseline",65536);initial=canonical_request(1,1)
 for label,wire,arena,cap,expected in[
  ("short-input",initial[:39],baseline,256,4294967294),("long-input",initial+b"\0",baseline,256,4294967295),
  ("short-output",initial,baseline,63,4294967294),("short-arena",initial,baseline[:77823],256,4294967294),
  ("magic",b"BADMAGIC"+initial[8:],baseline,256,4294967295),("op-zero",canonical_request(0,1),baseline,256,4294967295),
  ("op-five",canonical_request(5,1),baseline,256,4294967295),("sequence-zero",canonical_request(1,0),baseline,256,4294967295),
  ("init-sequence",canonical_request(1,2),baseline,256,4294967295),("init-budget",canonical_request(1,1,1),baseline,256,4294967295),
  ("init-mode",canonical_request(1,1,0,2),baseline,256,4294967295),("semantic-nonobject",canonical_request(1,1,0,1),baseline,256,4294967295)]:
  refusal(label,wire,arena,cap,expected)
 for label,offset,field_value in[("arena-magic",0,0),("decoder-phase",40,3),("raw-context",416,1),("used",312,len(baseline)+1),("root-align",336,77825)]:
  bad=bytearray(baseline);struct.pack_into("<Q",bad,offset,field_value);refusal(label,initial,bytes(bad),256,4294967295)
 r,o,active=canonical_pair(initial,baseline,256,"control:init");assert r==64 and struct.unpack_from("<Q",o,8)[0]==1
 for label,wire,expected in[("active-init",initial,4294967295),("sort-sequence",canonical_request(2,1,65536),4294967295),("sort-zero",canonical_request(2,2,0),4294967295),("sort-over",canonical_request(2,2,65537),4294967295),("sort-mode",canonical_request(2,2,1,1),4294967295),("render-before-sort",canonical_request(3,2,8),4294967294),("ack-before-number",canonical_request(4,2,payload=bytes(128)),4294967295)]:
  refusal(label,wire,active,256,expected)
 r,o,render_state=canonical_pair(canonical_request(2,2,65536),active,256,"control:sort");assert struct.unpack_from("<Q",o,8)[0]==2
 refusal("render-small-budget",canonical_request(3,3,7),render_state,256,4294967294)
 refusal("render-small-output",canonical_request(3,3,8),render_state,71,4294967294)
 number_work,unused=decode_borrow(b"1.5","ack-controls",65536)
 r,o,number_work=canonical_pair(canonical_request(1,1),number_work,256,"control:number-init")
 r,o,number_work=canonical_pair(canonical_request(2,2,65536),number_work,256,"control:number-sort")
 r,o,pending=canonical_pair(canonical_request(3,3,64),number_work,256,"control:number-yield");h=struct.unpack("<8s7Q",o[:64]);assert h[1]==5
 reply=js_reply(pending[h[5]:h[5]+h[6]],"control:number-child");ack=canonical_request(4,4,payload=reply)
 for label,wire,expected in[("ack-short",ack[:-1],4294967295),("ack-long",ack+b"\0",4294967295),("ack-bad-seq",canonical_request(4,3,payload=reply),4294967295),("ack-budget",canonical_request(4,4,1,payload=reply),4294967295),("ack-mode",canonical_request(4,4,0,1,payload=reply),4294967295),("sort-pending",canonical_request(2,4,1),4294967295)]:
  refusal(label,wire,pending,256,expected)
 for label,offset,field_value in[("reply-magic",40,0),("reply-status",48,1),("reply-seq",56,0),("reply-empty",64,0),("reply-large",64,33),("reply-infinite",72,0x7ff0000000000000),("reply-reserved0",80,1),("reply-reserved1",88,1),("reply-reserved2",96,1)]:
  bad=bytearray(ack);struct.pack_into("<Q",bad,offset,field_value);refusal(label,bytes(bad),pending,256,4294967295)
 bad=bytearray(ack);bad[104]=120;refusal("reply-number-grammar",bytes(bad),pending,256,4294967295)
 bad=bytearray(ack);bad[-1]=1;refusal("reply-nonzero-tail",bytes(bad),pending,256,4294967295)
 r,o,resumed=canonical_pair(ack,pending,256,"control:good-ack");assert r==64 and struct.unpack_from("<Q",o,8)[0]==2
 refusal("ack-repeated",canonical_request(4,5,payload=reply),resumed,256,4294967295)
 r,o,done=canonical_pair(canonical_request(3,5,64),resumed,256,"control:finish-number");assert o[64:r]==b"1.5"and struct.unpack_from("<Q",o,8)[0]==3
 text,digest,repeated,unused,unused_numbers=canonical_value(done,"control:repeat",65536,65536)
 assert text==b"1.5"and digest==SHA(b"1.5")
 qualify_sha()
 for address,raw in images:assert ctypes.string_at(address,len(raw))==raw
 result={"state":"PASS","cases":len(cases),"observations":len(canonical_rows),"controls":len(controls),"sha_vectors":len(sha_rows),"paired_calls":paired_calls,"hash_calls":hash_calls,"calls":calls,"numeric_calls":numeric_calls,"elapsed":time.monotonic()-start,"native_component_qualified":True,"complete_evidence_qualified":False,"public_qualified":False,"whole_runtime_qualified":False}
except BaseException as error:
 result={"state":"FAIL","cases":len(cases),"observations":len(canonical_rows),"controls":len(controls),"sha_vectors":len(sha_rows),"paired_calls":paired_calls,"hash_calls":hash_calls,"calls":calls,"numeric_calls":numeric_calls,"elapsed":time.monotonic()-start,"traceback":traceback.format_exc(),"public_qualified":False,"whole_runtime_qualified":False};raise
finally:
 log.close();rawlog.close();result["lossless_frame_stream"]=log.receipt();result["native_timing"]={f.name:{"calls":f.calls,"seconds":f.nanoseconds/1e9}for f in _native_timing_functions}
 (O/"canonical-rows.json").write_text(json.dumps(canonical_rows,sort_keys=True,indent=2)+"\n")
 (O/"sha-rows.json").write_text(json.dumps(sha_rows,sort_keys=True,indent=2)+"\n")
 (O/"controls.json").write_text(json.dumps(controls,sort_keys=True,indent=2)+"\n")
 (O/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
