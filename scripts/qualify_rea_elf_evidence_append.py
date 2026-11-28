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

append=TimedNative(image(C/"native-evidence-append-build-v1/build-1","9a0e85043d354907ca861e5a0c2d619d2991dd5793f78b984c642328cb7fc409"),"evidence-append")
assert len(images[-1][1])==136212 and SHA(images[-1][1])=="bc83e92f8de565d481bb8f5ce211c6e82a0414309455a65e2f94d6ba8be571cc"
_native_timing_functions=(dec,fin,value,report,append)
reference_lines=[x for x in(C/"report-reference.stdout").read_bytes().split(b"\n")if x]
append_rows=[];controls=[];capacity_refusals=0;baseline=None
def finish_owned(work,label):
 seq=1;wire=struct.pack("<8s3Q",b"HRAVFQ01",1,seq,0);parts=[];loops=0
 while True:
  r,o,work=invoke(fin,wire,work,65600,"serialize:"+label);loops+=1
  assert 64<=r<=65600
  h=struct.unpack("<8s7Q",o[:64]);assert h[0]==b"HRAVFR01"and h[2]==r-64 and o[r:]==b"\xa5"*(len(o)-r)
  parts.append(o[64:r]);seq+=1
  if h[1]==3:break
  assert h[1]in(1,2),("serialize state",h,label)
  wire=struct.pack("<8s3Q",b"HRAVFQ01",2 if h[1]==1 else 3,seq,65536)
  assert loops<100000
 result=b"".join(parts);assert h[4]==len(result)
 return result,work
def append_context(work,h,case):
 return struct.pack("<8s15Q",b"HREACQ01",1,struct.unpack_from("<Q",work,336)[0],h[11],h[4],h[5],h[7],h[8],case["input"]["max_file_bytes"],case["input"]["max_entries"],case["length"],h[9],0,0,0,0)
def examine(case,want,chunk):
 global baseline,capacity_refusals
 work,ctx=check(case,want,chunk);label=str(case["ordinal"])+"-"+str(chunk)
 if expected_status(case,want)!=0:return
 r,o,a=invoke(report,work,ctx,256,"report-bind:"+label);h=struct.unpack("<8s15Q",o[:128]);assert r==128 and h[2]==0 and a[96:104]==bytes(8)
 request=append_context(work,h,case)
 if baseline is None and "ok"in want:baseline=(work,request)
 used=struct.unpack_from("<Q",work,312)[0]
 if case["ordinal"]%7==0:work=work[:used]
 before=work
 r,o,after=invoke(append,request,work,256,"append:"+label);a=struct.unpack("<8s15Q",o[:128])
 assert r==128 and a[0]==b"HREACR01"and a[1]==1 and o[128:]==b"\xa5"*128
 if a[2]==2:
  assert after==work and a[3]>len(work);capacity_refusals+=1
  work+=bytes(max(a[3],len(work)*2)-len(work));before=work
  r,o,after=invoke(append,request,work,256,"append-retry:"+label);a=struct.unpack("<8s15Q",o[:128])
  assert r==128 and a[0]==b"HREACR01"and a[1]==1 and o[128:]==b"\xa5"*128
 if a[2]==1:
  assert after==before and "error"in want and "limitations"in want["error"]["details"]["reason"],(label,a,want)
  append_rows.append({"label":label,"status":1,"original_failure":want["error"],"complete_evidence_qualified":False});return
 assert a[2]==0,(label,a,want)
 assert a[4]==struct.unpack_from("<Q",after,336)[0]and a[5]==struct.unpack_from("<Q",after,312)[0]and a[5]<=a[3]<=len(after)
 assert a[8]==h[4]and a[11]==used and a[12]==struct.unpack_from("<Q",before,336)[0]and a[13]==h[9]
 assert after[a[7]:a[7]+67]==b"ev_"+b"0"*64
 assert struct.unpack_from("<Q",after,a[4]+8)[0]==0 and struct.unpack_from("<Q",after,a[4]+16)[0]==0
 if h[7]and struct.unpack_from("<Q",before,h[7])[0]==5:assert a[9]!=h[7]
 actual,finished=finish_owned(after,label)
 exact=False
 if "ok"in want:
  line=reference_lines[case["ordinal"]];assert line.startswith(b'{"ok":')and line.endswith(b"}")
  expected=line[6:-1];needle=b'"evidence_id":"'+want["ok"]["evidence_id"].encode()+b'"';assert needle in expected
  expected=expected.replace(needle,b'"evidence_id":"ev_'+b"0"*64+b'"',1)
  if actual!=expected:
   (O/("mismatch-"+label+"-actual.json")).write_bytes(actual);(O/("mismatch-"+label+"-expected.json")).write_bytes(expected)
  assert actual==expected,(label,"full unverified Evidence bytes differ")
  exact=True
 else:
  reason=want["error"].get("details",{}).get("reason","");assert reason.startswith("Evidence construction failed:"),want
 decoded=json.loads(actual);assert len(decoded)==16 and decoded["evidence_id"]=="ev_"+"0"*64
 assert decoded["normalized_result"]is not None
 append_rows.append({"label":label,"status":0,"original_full_record_except_pending_id_exact":exact,"serialized_bytes":len(actual),"serialized_sha256":SHA(actual),"old_used":used,"new_used":a[5],"required_capacity":a[3],"report_node_preserved":a[8],"limits_clone":a[9],"complete_evidence_qualified":False})
start=time.monotonic()
try:
 for ordinal,(case,want)in enumerate(zip(cases,reference)):
  assert case["ordinal"]==ordinal
  examine(case,want,65536)
  if case["fragmented"]:examine(case,want,7)
 assert baseline is not None and capacity_refusals>0
 work,ctx=baseline
 for label,offset,field_value in[("magic",0,0),("version",8,2),("root",16,0),("used",24,len(work)+1),("report",32,0),("tables",40,0),("limits",48,18446744073709551615),("architecture",56,9999),("file-min",64,63),("file-max",64,536870913),("entries-min",72,0),("entries-max",72,257),("length",80,536870913),("table-count",88,18446744073709551615),("reserved96",96,1),("reserved104",104,1),("reserved112",112,1),("reserved120",120,1)]:
  bad=bytearray(ctx);struct.pack_into("<Q",bad,offset,field_value)
  r,o,a=invoke(append,bytes(bad),work,256,"append-control:"+label);h=struct.unpack("<8s15Q",o[:128]);assert r==128 and h[2]in(254,255)and a==work and o[128:]==b"\xa5"*128,(label,r,h)
  controls.append({"label":label,"status":h[2]})
 for label,wire,arena,cap in[("short-input",ctx[:127],work,256),("long-input",ctx+b"\0",work,256),("short-output",ctx,work,127),("short-arena",ctx,work[:77919],256)]:
  r,o,a=invoke(append,wire,arena,cap,"append-control:"+label);assert r==4294967294 and a==arena and o==b"\xa5"*cap
  controls.append({"label":label,"result":r})
 for label,offset,field_value in[("arena-magic",0,0),("decoder-phase",40,3),("raw-active",416,1),("root-parent",struct.unpack_from("<Q",work,336)[0]+8,77824),("root-next",struct.unpack_from("<Q",work,336)[0]+16,77824),("allocation-next",struct.unpack_from("<Q",work,328)[0]+72,77824)]:
  bad=bytearray(work);struct.pack_into("<Q",bad,offset,field_value);r,o,a=invoke(append,ctx,bytes(bad),256,"append-control:"+label)
  assert r==128 and struct.unpack_from("<Q",o,16)[0]==255 and a==bytes(bad)and o[128:]==b"\xa5"*128
  controls.append({"label":label,"status":255})
 for address,raw in images:assert ctypes.string_at(address,len(raw))==raw
 result={"state":"PASS","cases":len(cases),"report_observations":len(rows),"append_observations":len(append_rows),"exact_original_success_records":sum(r.get("original_full_record_except_pending_id_exact",False)for r in append_rows),"constructor_controls":len(controls),"capacity_refusals":capacity_refusals,"calls":calls,"numeric_calls":numeric_calls,"elapsed":time.monotonic()-start,"native_component_qualified":True,"complete_evidence_qualified":False,"public_qualified":False,"whole_runtime_qualified":False}
except BaseException as error:
 result={"state":"FAIL","cases":len(cases),"report_observations":len(rows),"append_observations":len(append_rows),"constructor_controls":len(controls),"calls":calls,"numeric_calls":numeric_calls,"elapsed":time.monotonic()-start,"traceback":traceback.format_exc(),"public_qualified":False,"whole_runtime_qualified":False};raise
finally:
 log.close();rawlog.close();result["lossless_frame_stream"]=log.receipt();result["native_timing"]={f.name:{"calls":f.calls,"seconds":f.nanoseconds/1e9}for f in _native_timing_functions}
 (O/"report-rows.json").write_text(json.dumps(rows,sort_keys=True,indent=2)+"\n")
 (O/"append-rows.json").write_text(json.dumps(append_rows,sort_keys=True,indent=2)+"\n")
 (O/"constructor-controls.json").write_text(json.dumps(controls,sort_keys=True,indent=2)+"\n")
 (O/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
