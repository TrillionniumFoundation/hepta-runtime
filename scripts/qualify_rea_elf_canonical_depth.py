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
from hia_full_frame_capture_groups import FrameCaptureWriter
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

def bound_image(folder,source_pin,manifest_pin,image_pin):
 raw_manifest=(folder/"manifest.json").read_bytes();assert SHA(raw_manifest)==manifest_pin
 meta=json.loads(raw_manifest);assert meta["schema"]=="hepta.runtime.native-module.v1"and meta["abi"]=="hepta.runtime.borrowed-bytes.linux-x86_64.v1"
 assert meta["source_sha256"]==source_pin==SHA((folder/"source.hepta").read_bytes())
 assert meta["compiler_commit"]=="d3e2c90173cf733e42b299d0c4274df4b593a12f"and meta["compiler_sha256"]=="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
 assert meta["lowering"]["product_is_direct_b3_output"]is False
 raw=(folder/"module.image.bin").read_bytes();assert SHA(raw)==image_pin==meta["image_sha256"]
 m=mmap.mmap(-1,len(raw),prot=mmap.PROT_READ|mmap.PROT_WRITE);m.write(raw);address=ctypes.addressof(ctypes.c_ubyte.from_buffer(m));assert libc.mprotect(address,len(raw),mmap.PROT_READ|mmap.PROT_EXEC)==0
 maps.append(m);images.append((address,raw));return CF(address)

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
can_base=TimedNative(image(C/"native-canonical-sha-build-v1/canonical/build-1","795abbdd9736b8a18a7df67918ec6ed094b45ade9d434cebb89f1cd982ef7b6c"),"canonical-base")
assert SHA(images[-1][1])=="6ef87c7f04adb3034e5f8f9fe7e7d8fe64d5054eda1f9272aed570569d2fd569"
can_fast=TimedNative(bound_image(C/"native-canonical-sha-lowering-build-v1/construction/canonical-native","795abbdd9736b8a18a7df67918ec6ed094b45ade9d434cebb89f1cd982ef7b6c","e8ec92b7b0dfdf410750d9adc23cbd96f395e0f469dea8e69936d550013e52eb","3b138797d2066f234d44848a3f74b699782208744b445242a0648f85d9d0432d"),"canonical-fast")
sha_base=TimedNative(image(C/"native-canonical-sha-build-v1/sha256/build-1","00031e22b4de34715b18adfd9c2e38d97f428fcd63ed96b3df6f6405a8f408a7"),"sha-base")
assert SHA(images[-1][1])=="6bd1286795ebad907ea49ece9992613680046f963e37582c61e3a2b0efba5bff"
sha_fast=TimedNative(bound_image(C/"native-canonical-sha-lowering-build-v1/construction/sha256-native","00031e22b4de34715b18adfd9c2e38d97f428fcd63ed96b3df6f6405a8f408a7","7f6c046e7e0c8f2cca5de8f5aaba6ed106aa1ebefd87ff8c1cc77c706eaaae4c","4d2f81a56f1600cad1f27ebc99fdf8ed1445624839b0b887e45a104327929c5b"),"sha-fast")
js=TimedNative(image(C/"native-js-number-build-v1/build-1","a5aacbce6e941acdfc2b34ebafaca2e75889e4d18368e166458c43b358d7fdb4"),"js-number")
assert SHA(images[-1][1])=="1fc6d2108f1a25007ef5ad2eef0d05ab83ed93b8e864cb2f401d2f04012c7142"
_native_timing_functions=(dec,fin,value,report,can_base,can_fast,sha_base,sha_fast,js)


finalize=TimedNative(image(C/"native-evidence-finalize-build-v1/build-1","2cc6acd70fe34f214d9cc2b967cfcbead6d4a9a8c0f2145d276e1e723173cda7"),"evidence-finalize")
assert len(images[-1][1])==71819 and SHA(images[-1][1])=="7abdf7399fc49b74f95654ab2be439f8387c07608ea09b37de519095288fa425"
_native_timing_functions=(dec,fin,value,report,append,can_base,can_fast,sha_base,sha_fast,js,finalize)
paired_calls=0;hash_calls=0;complete_rows=[];finalize_controls=[];finalize_baseline=None;limitations_baseline=None
FINAL_ERRORS={1:"subject.sha256 cannot be empty",2:"invalid lowercase SHA-256 digest shape",3:"nonstring evidence limitation",4:"REA semantic digest mismatch (including relationship_coverage)"}
def finalize_request(op,a,digest=b""):
 return struct.pack("<8s9Q",b"HREFNQ01",1,op,a[4],a[5],a[6],a[7],a[8],a[9],0)+digest
def finalize_call(op,a,work,label,digest=b""):
 r,o,after=invoke(finalize,finalize_request(op,a,digest),work,256,"finalize:"+str(op)+":"+label)
 assert r==128 and o[128:]==b"\xa5"*128,(label,op,r)
 h=struct.unpack("<8s7Q",o[:64]);assert h[0]==b"HREFNR01"and h[1]==1 and h[3:7]==(a[4],a[5],a[6],a[7])and h[7]<=64
 message=o[64:64+h[7]].decode("ascii");assert o[64+h[7]:128]==bytes(64-h[7])
 assert h[2]in(0,1,2,3,4,254,255)
 assert message==FINAL_ERRORS.get(h[2],"")
 if op==2 and h[2]==0:
  at=a[7];assert after[:at]==work[:at]and after[at+67:]==work[at+67:]and after[at:at+67]==b"ev_"+digest.hex().encode()
 else:assert after==work
 return h[2],message,after
def evidence_failure(case,want,label,message,stage):
 assert "error"in want,(label,stage,message,want)
 expected="Evidence construction failed: "+message
 assert want["error"]["details"]["reason"]==expected,(label,stage,message,want)
 complete_rows.append({"label":label,"status":"original_error","stage":stage,"reason":expected,"original_error_exact":True})
def examine_complete(case,want,chunk):
 global baseline,capacity_refusals,finalize_baseline,limitations_baseline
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
  append_rows.append({"label":label,"status":1,"original_failure":want["error"]})
  evidence_failure(case,want,label,"Evidence observation.limitations must be array","append");return
 assert a[2]==0,(label,a,want)
 assert a[4]==struct.unpack_from("<Q",after,336)[0]and a[5]==struct.unpack_from("<Q",after,312)[0]and a[5]<=a[3]<=len(after)
 assert a[8]==h[4]and a[11]==used and a[12]==struct.unpack_from("<Q",before,336)[0]and a[13]==h[9]
 assert after[a[7]:a[7]+67]==b"ev_"+b"0"*64
 assert struct.unpack_from("<Q",after,a[4]+8)[0]==0 and struct.unpack_from("<Q",after,a[4]+16)[0]==0
 if h[7]and struct.unpack_from("<Q",before,h[7])[0]==5:assert a[9]!=h[7]
 row={"label":label,"status":0,"original_full_record_except_pending_id_exact":False,"old_used":used,"new_used":a[5],"required_capacity":a[3],"report_node_preserved":a[8],"limits_clone":a[9]}
 append_rows.append(row)
 status,message,after=finalize_call(1,a,after,label)
 if status:
  assert status in(1,2);evidence_failure(case,want,label,message,"subject-admission");return
 canonical1,digest1,after,loops1,numbers1=canonical_value(after,"first:"+label,65536,65536,mode=1)
 if canonical1 is None:
  evidence_failure(case,want,label,"REA subset canonicalization depth exceeded","first-semantic-digest");return
 status,message,after=finalize_call(2,a,after,label,bytes.fromhex(digest1));assert status==0
 status,message,after=finalize_call(3,a,after,label)
 if status:
  assert status==3;evidence_failure(case,want,label,message,"fresh-record-verification");return
 canonical2,digest2,after,loops2,numbers2=canonical_value(after,"second:"+label,65536,65536,mode=1)
 assert canonical2 is not None and canonical2==canonical1 and digest2==digest1
 status,message,after=finalize_call(4,a,after,label,bytes.fromhex(digest2));assert status==0
 assert "ok"in want and want["ok"]["evidence_id"]=="ev_"+digest2,(label,digest1,digest2,want)
 if finalize_baseline is None:finalize_baseline=(after,a,bytes.fromhex(digest2))
 if limitations_baseline is None and struct.unpack_from("<Q",after,a[9]+24)[0]:limitations_baseline=(after,a,bytes.fromhex(digest2))
 actual,finished=finish_owned(after,label)
 line=reference_lines[case["ordinal"]];assert line.startswith(b'{"ok":')and line.endswith(b"}")
 expected=line[6:-1]
 if actual!=expected:
  (O/("mismatch-"+label+"-actual.json")).write_bytes(actual);(O/("mismatch-"+label+"-expected.json")).write_bytes(expected)
 assert actual==expected,(label,"complete verified Evidence bytes differ")
 row.update({"original_full_record_except_pending_id_exact":True,"original_complete_record_exact":True,"serialized_bytes":len(actual),"serialized_sha256":SHA(actual)})
 complete_rows.append({"label":label,"status":"success","evidence_id":"ev_"+digest2,"canonical_bytes":len(canonical1),"first_second_canonical_equal":True,"first_second_native_digest_equal":True,"canonical_sha256":digest2,"first_loops":loops1,"second_loops":loops2,"first_numbers":numbers1,"second_numbers":numbers2,"serialized_bytes":len(actual),"serialized_sha256":SHA(actual),"complete_original_record_exact":True})
def finalizer_refusal(label,wire,work,cap,expected):
 r,o,after=invoke(finalize,wire,work,cap,"finalize-control:"+label)
 assert after==work
 if expected==4294967294:assert r==expected and o==b"\xa5"*cap
 else:
  assert r==128 and o[128:]==b"\xa5"*(cap-128)
  h=struct.unpack("<8s7Q",o[:64]);assert h[0]==b"HREFNR01"and h[1]==1 and h[2]==expected and h[7]<=64,(label,h,expected)
  assert o[64:64+h[7]].decode()==FINAL_ERRORS.get(expected,"")and o[64+h[7]:128]==bytes(64-h[7])
 finalize_controls.append({"label":label,"status":expected})
def arena_field(work,object,key):
 used=struct.unpack_from("<Q",work,312)[0];node=struct.unpack_from("<Q",work,object+24)[0];seen=set()
 while node:
  assert 77824<=node<=used-96 and node not in seen;seen.add(node)
  at,size=struct.unpack_from("<2Q",work,node+40)
  if work[at:at+size]==key:
   while struct.unpack_from("<Q",work,node)[0]==8:node=struct.unpack_from("<Q",work,node+24)[0]
   return node
  node=struct.unpack_from("<Q",work,node+16)[0]
 raise AssertionError(("missing QA field",key))
def qualify_finalizer_controls():
 assert finalize_baseline is not None and limitations_baseline is not None
 work,a,digest=finalize_baseline;wire=finalize_request(1,a)
 for label,offset,field_value,expected in[
  ("request-magic",0,0,254),("request-version",8,2,254),("op-zero",16,0,254),("op-five",16,5,254),("reserved",72,1,254),
  ("root",24,0,255),("used",32,len(work)+1,255),("identity-node",40,0,255),("identity-data",48,0,255),("report",56,0,255),("limits",64,0,255)]:
  bad=bytearray(wire);struct.pack_into("<Q",bad,offset,field_value);finalizer_refusal(label,bytes(bad),work,256,expected)
 for label,request,arena,cap,expected in[
  ("short-input",wire[:79],work,256,4294967294),("long-input",wire+b"\0",work,256,254),
  ("short-output",wire,work,127,4294967294),("short-work",wire,work[:77919],256,4294967294),
  ("missing-digest",finalize_request(2,a),work,256,254),("extra-digest",finalize_request(4,a,digest)+b"\0",work,256,254)]:
  finalizer_refusal(label,request,arena,cap,expected)
 for label,offset,field_value in[
  ("arena-magic",0,0),("decoder-phase",40,3),("raw-active",416,1),("arena-used",312,a[5]+1),("arena-root",336,0),("root-parent",a[4]+8,77824),("root-next",a[4]+16,77824)]:
  bad=bytearray(work);struct.pack_into("<Q",bad,offset,field_value);finalizer_refusal(label,wire,bytes(bad),256,255)
 subject=arena_field(work,a[4],b"subject");digest_node=arena_field(work,subject,b"digest");sha_node=arena_field(work,digest_node,b"sha256")
 digest_at=struct.unpack_from("<Q",work,sha_node+56)[0]
 for label,size,character,expected in[("subject-empty",0,None,1),("subject-short",63,None,2),("subject-long",65,None,2),("subject-upper",64,65,2),("subject-nonhex",64,103,2)]:
  bad=bytearray(work);struct.pack_into("<Q",bad,sha_node+64,size)
  if character is not None:bad[digest_at]=character
  finalizer_refusal(label,wire,bytes(bad),256,expected)
 changed=bytes([digest[0]^1])+digest[1:];finalizer_refusal("second-digest-mismatch",finalize_request(4,a,changed),work,256,4)
 bad=bytearray(work);bad[a[7]]=120;finalizer_refusal("identity-prefix",finalize_request(3,a),bytes(bad),256,255)
 finalizer_refusal("compare-invalid-prefix",finalize_request(4,a,digest),bytes(bad),256,4)
 status,message,after=finalize_call(2,a,work,"control-idempotent",digest);assert status==0 and after==work
 status,message,after=finalize_call(4,a,work,"control-repeated-compare",digest);assert status==0 and after==work
 limit_work,limit_a,limit_digest=limitations_baseline
 node=struct.unpack_from("<Q",limit_work,limit_a[9]+24)[0]
 while struct.unpack_from("<Q",limit_work,node)[0]==8:node=struct.unpack_from("<Q",limit_work,node+24)[0]
 bad=bytearray(limit_work);struct.pack_into("<Q",bad,node,0)
 finalizer_refusal("nonstring-limit",finalize_request(3,limit_a),bytes(bad),256,3)


def canonical_depth_value(work,label,sort_budget,out_size,mode=0):
 before=work;seq=1;wire=canonical_request(1,seq,mode=mode);parts=[];hash_state,hash_work=hash_pair(1,b"",b"",bytes(1184),label+":init")
 loops=0;numbers=0
 while True:
  r,o,work=canonical_pair(wire,work,64+out_size,label);loops+=1
  assert 64<=r<=64+out_size and o[r:]==b"\xa5"*(len(o)-r),(label,r)
  h=struct.unpack("<8s7Q",o[:64]);assert h[0]==b"HRCAVR01"and h[2]==r-64 and h[3]==seq and h[7]==1
  part=o[64:r];parts.append(part)
  if part:hash_state,hash_work=hash_pair(2,hash_state,part,hash_work,label+":part")
  if h[1]==6:
   preserved_value(before,work);return "depth_error",b"".join(parts),None,work,loops,numbers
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
 return "success",complete,digest.hex(),work,loops,numbers

def qa_programmatic_depth_fixture(work,container,levels,label):
 """QA fixture for Rust's programmatically wrapped Value; never a product constructor."""
 assert container in ("array","object") and 0<=levels<=256
 before=work;w=bytearray(work)
 def u(at):return struct.unpack_from("<Q",w,at)[0]
 def put(at,value):struct.pack_into("<Q",w,at,value)
 assert w[:8]==b"HRAVDW01" and u(40)==4 and u(416)==0
 used=u(312);root=u(336);old_root=root;tail=u(328);old_tail=tail
 assert 77824<=root<=used-96 and u(root+8)==u(root+16)==0
 old_nodes=[];p=u(320);seen=set()
 while p:
  assert 77824<=p<=used-96 and p not in seen;seen.add(p);old_nodes.append(p);p=u(p+72)
 assert old_nodes[-1]==tail and root in seen
 key_at=0
 if levels and container=="object":
  key_at=(used+7)&~7;w[key_at:key_at+5]=b"value";used=key_at+5
 added=[]
 for depth in range(levels):
  at=(used+7)&~7;assert at+96<=len(w);w[at:at+96]=bytes(96)
  put(at,5 if container=="array"else 6);put(at+24,root);put(at+32,root)
  put(root+8,at);put(root+16,0);put(root+40,key_at);put(root+48,5 if container=="object"else 0)
  put(tail+72,at);tail=at;root=at;used=at+96;added.append(at)
 put(312,used);put(328,tail);put(336,root);w[1024:2048]=bytes(1024)
 assert u(root+8)==u(root+16)==0
 p=root
 for depth in range(levels):
  assert u(p)==(5 if container=="array"else 6)
  child=u(p+24);assert child==u(p+32)and u(child+8)==p and u(child+16)==0
  assert u(child+48)==(5 if container=="object"else 0)
  if container=="object":assert w[u(child+40):u(child+40)+u(child+48)]==b"value"
  p=child
 assert p==old_root
 chain=[];p=u(320);seen=set()
 while p:
  assert p not in seen and 77824<=p<=used-96;seen.add(p);chain.append(p);p=u(p+72)
 assert chain==old_nodes+added and chain[-1]==tail
 restored=bytearray(w[:len(before)])
 for at,size in [(312,8),(328,8),(336,8),(1024,1024)]:
  restored[at:at+size]=before[at:at+size]
 if levels:
  for at,size in [(old_root+8,8),(old_root+16,8),(old_root+40,16),(old_tail+72,8)]:
   restored[at:at+size]=before[at:at+size]
  old_used=struct.unpack_from("<Q",before,312)[0];restored[old_used:]=before[old_used:]
 assert bytes(restored)==before,"QA wrapper changed existing payload"
 final=bytes(w)
 (O/("fixture-"+label+".arena.bin")).write_bytes(final)
 return final,{"label":label,"fixture_only":True,"original_decoder_arena_sha256":SHA(before),"fixture_arena_sha256":SHA(final),"shallow_root":old_root,"root":root,"used":used,"existing_nodes":len(old_nodes),"added_nodes":len(added),"container":container,"levels":levels,"original_payload_unchanged":True}

depth_cases_raw=(C/"canonical-depth-cases-v1.json").read_bytes()
depth_reference_raw=(C/"canonical-depth-original-reference-v1.stdout").read_bytes()
assert SHA(depth_cases_raw)=="b84b50b654323c30f9e8414b1e6ef5dfa907dac6ce51f913cee4afdf604ee62e"
assert SHA(depth_reference_raw)=="b1695d93fb002a4ebbcc7fe7e57db06cdc9debe50071f2e81f23b49a5183b2c3"
depth_cases=json.loads(depth_cases_raw);depth_reference=[json.loads(x)for x in depth_reference_raw.splitlines()]
assert len(depth_cases)==len(depth_reference)==24
assert sum("ok"in r for r in depth_reference)==14
depth_rows=[];depth_fixtures=[];start=time.monotonic();result={"state":"FAIL"}
try:
 for case,want in zip(depth_cases,depth_reference):
  label=case["label"];shallow=json.dumps(case["value"],ensure_ascii=False,separators=(",",":")).encode()
  work,steps=decode_borrow(shallow,label,7);assert work is not None
  fixture,identity=qa_programmatic_depth_fixture(work,case["container"],case["levels"],label)
  depth_fixtures.append(identity)
  status,actual,digest,after,loops,numbers=canonical_depth_value(fixture,label,65536,65536)
  if "ok"in want:
   assert status=="success"and actual==want["ok"].encode()and digest==want["digest"],(label,status,digest,want)
  else:
   assert want["error"]=="REA subset canonicalization depth exceeded"and status=="depth_error"and digest is None
   assert actual==want["partial"].encode(),(label,actual,want)
  (O/(label+".canonical.bin")).write_bytes(actual)
  depth_rows.append({"label":label,"status":status,"actual_bytes":len(actual),"actual_sha256":SHA(actual),"digest":digest,"original_bytes_exact":True,"decode_steps":steps,"canonical_loops":loops,"numbers":numbers})
 assert len(depth_rows)==24 and sum(x["status"]=="success"for x in depth_rows)==14 and sum(x["status"]=="depth_error"for x in depth_rows)==10
 for address,raw in images:assert ctypes.string_at(address,len(raw))==raw
 assert (C/"canonical-depth-cases-v1.json").read_bytes()==depth_cases_raw and(C/"canonical-depth-original-reference-v1.stdout").read_bytes()==depth_reference_raw
 result={"state":"PASS","scope":"canonical_depth_original_24","cases":24,"successes":14,"original_depth_errors":10,"all_success_bytes_and_native_digests_exact":True,"all_error_partial_bytes_exact":True,"paired_calls":paired_calls,"hash_calls":hash_calls,"calls":calls,"numeric_calls":numeric_calls,"fixture_is_explicit_QA_programmatic_Value":True,"production_decoder_depth_policy_changed":False,"native_sources_changed":False,"public_qualified":False,"whole_runtime_qualified":False,"elapsed":time.monotonic()-start}
except BaseException:
 result.update(error=traceback.format_exc(),completed=len(depth_rows),calls=calls,elapsed=time.monotonic()-start);raise
finally:
 log.close();rawlog.close();timing_log.close()
 result["lossless_frame_stream"]=log.receipt()
 result["native_timing"]={f.name:{"calls":f.calls,"seconds":f.nanoseconds/1e9}for f in _native_timing_functions}
 for name,value in [("rows.json",depth_rows),("fixtures.json",depth_fixtures),("terminal.json",result)]:
  (O/name).write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
 print(json.dumps(result),flush=True)
