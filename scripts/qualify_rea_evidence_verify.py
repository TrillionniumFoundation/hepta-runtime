"""Actual HIA general verify_record against every frozen original result.
Python is a declared QA caller only. Schema, errors, full text, projections,
finite numeric classification and comparison all execute in native HIA.
The separate public UniqueJson parser/owned file route remains unqualified.
"""
from pathlib import Path
import ctypes,hashlib,json,mmap,os,resource,struct,sys,time,traceback
O=Path(sys.argv[1]).resolve();O.mkdir(mode=0o700,exist_ok=False)
B=Path("/home/qian-qi/hia-runtime-rea-value-stream-v4-20261128-2ac5")
C=Path("/home/qian-qi/hia-runtime-rea-public-envelope-reference-v1-20261128-2ac5")
SHA=lambda b:hashlib.sha256(b).hexdigest()
libc=ctypes.CDLL(None,use_errno=True)
libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
libc.memcmp.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t];libc.memcmp.restype=ctypes.c_int
CF=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
maps=[];images=[];calls=0;numeric_calls=0;observations=[];controls=[];digest_observations=[];timing={};_buffer_pool={}
GUARD=b"\x91"*64
sys.path.insert(0,str(Path(__file__).resolve().parent))
from hia_full_frame_capture_nativecmp import FrameCaptureWriter
rawlog=(O/"full-frame-preimages.bin").open("xb");log=FrameCaptureWriter(rawlog)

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

def _observed_buffer(role,data_length):
 key=(role,data_length)
 if key not in _buffer_pool:_buffer_pool[key]=ctypes.create_string_buffer(data_length+129)
 buf=_buffer_pool[key];address=ctypes.addressof(buf)
 ctypes.memmove(address,GUARD,64);ctypes.memmove(address+64+data_length,GUARD,64)
 return address,buf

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

def load_lowered(folder,source_pin,manifest_pin,image_pin):
 raw=(folder/"manifest.json").read_bytes();assert SHA(raw)==manifest_pin
 meta=json.loads(raw);assert meta["source_sha256"]==source_pin==SHA((folder/"source.hepta").read_bytes())
 assert meta["compiler_commit"]=="d3e2c90173cf733e42b299d0c4274df4b593a12f"and meta["compiler_sha256"]=="bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
 assert meta["lowering"]["product_is_direct_b3_output"]is False
 raw=(folder/"module.image.bin").read_bytes();assert SHA(raw)==image_pin==meta["image_sha256"]
 m=mmap.mmap(-1,len(raw),prot=mmap.PROT_READ|mmap.PROT_WRITE);m.write(raw);a=ctypes.addressof(ctypes.c_ubyte.from_buffer(m))
 assert libc.mprotect(a,len(raw),mmap.PROT_READ|mmap.PROT_EXEC)==0
 maps.append(m);images.append((a,raw));return CF(a)

def timed(name,fn):
 def actual(*args):
  start=time.perf_counter_ns();result=fn(*args);timing[name]=timing.get(name,0)+time.perf_counter_ns()-start;return result
 return actual

dec=timed("decode",successor_image(B/"successor-construction/decode-native-1"))
fin=timed("finish",finish_successor_image(B/"finish-construction/finish-native-1"))
value=timed("numeric",image(B/"value-image","eb7bf96e7944d8d69fa0ee441ecbf3fc2a79daaa233a3f9706f0fc324eb39f7d"))
verify=timed("verify",image(C/"native-generic-verify-build-v1/build-1","9cee06a2e532d7d869291db16414c05b86ab57ad712643efe08a1f93878cf5c4"))
assert len(images[-1][1])==349459 and SHA(images[-1][1])=="62339e77089ee4b56309b26efaeb2338dc4e62f9b20ae0bba9f069c3f4865311"
can=timed("canonical",image(C/"native-generic-canonical-build-v1/build-1","4ed7fd760aa87da2044301fd182547fb1db35a2038e4bb07316058ae10e66822"))
assert len(images[-1][1])==163457 and SHA(images[-1][1])=="e789a24de67249065443e86d5b0025a0ad96a2b5afdcf9c3c28b8a927f106e0b"
js=timed("js",image(C/"native-js-number-build-v1/build-1","a5aacbce6e941acdfc2b34ebafaca2e75889e4d18368e166458c43b358d7fdb4"))
sha_native=timed("sha",load_lowered(C/"native-canonical-sha-lowering-build-v1/construction/sha256-native","00031e22b4de34715b18adfd9c2e38d97f428fcd63ed96b3df6f6405a8f408a7","7f6c046e7e0c8f2cca5de8f5aaba6ed106aa1ebefd87ff8c1cc77c706eaaae4c","4d2f81a56f1600cad1f27ebc99fdf8ed1445624839b0b887e45a104327929c5b"))
cases_raw=(C/"generic-verify-original-v1/cases.jsonl").read_bytes()
assert len(cases_raw)==6195616 and SHA(cases_raw)=="85890a7cec16871f0da1a37bb93b2b03f94686ee22363e0adcc47860983139a2"
cases=[json.loads(x)for x in cases_raw.splitlines()];assert len(cases)==1583
samples={};started=time.monotonic()

def invoke(fn,wire,work,cap,tag):
 result=invoke_captured(fn,wire,work,cap,tag)
 if calls%1000==0:(O/"progress.json").write_text(json.dumps({"calls":calls,"observations":len(observations),"elapsed":time.monotonic()-started,"native_seconds":{k:v/1e9 for k,v in timing.items()}})+"\n")
 return result

def hash_native(op,state,part,work,label):
 wire=struct.pack("<8s2Q",b"HRSHAQ01",op,0)+state+part
 r,out,work=invoke(sha_native,wire,work,256,"sha:"+label+":"+str(op))
 expected=32 if op==3 else 128
 assert r==expected and out[r:]==b"\xa5"*(256-r)
 return out[:r],work

def canonical_digest(arena,node,mode,label,sort_budget=65536,out_size=65536,reference=None):
 before=arena;seq=1;wire=struct.pack("<8s4Q",b"HRCAVQ01",1,1,0,mode)
 if mode==2:wire+=struct.pack("<Q",node)
 parts=[];numbers=0;loops=0;state,work=hash_native(1,b"",b"",bytes(1184),label)
 while True:
  r,out,arena=invoke(can,wire,arena,64+out_size,"canonical:"+label+":"+str(seq));loops+=1
  assert 64<=r<=64+out_size and out[r:]==b"\xa5"*(len(out)-r),(label,r)
  h=struct.unpack("<8s7Q",out[:64]);assert h[0]==b"HRCAVR01"and h[2]==r-64 and h[3]==seq and h[7]==1,(label,h)
  part=out[64:r];parts.append(part)
  if part:state,work=hash_native(2,state,part,work,label)
  if h[1]==6:
   preserved_value(before,arena);complete=b"".join(parts)
   assert reference is not None and reference.get("error")=="REA subset canonicalization depth exceeded"
   digest=bytes(32);status=1;break
  if h[1]==3:
   complete=b"".join(parts);assert h[4]==len(complete)
   digest,work=hash_native(3,state,b"",work,label);status=0
   if reference is not None:
    assert "ok"in reference and complete==reference["ok"].encode() and digest.hex()==reference["digest"],("canonical reference",label,digest.hex(),reference)
   preserved_value(before,arena);break
  assert h[1]in(1,2,5),(label,h)
  seq+=1
  if h[1]==5:
   at,size=h[5],h[6];assert 0<size<=32 and at+size<=len(arena)
   answer=js_reply(arena[at:at+size],label+":number-"+str(numbers));numbers+=1
   wire=struct.pack("<8s4Q",b"HRCAVQ01",4,seq,0,0)+answer
  else:wire=struct.pack("<8s4Q",b"HRCAVQ01",2 if h[1]==1 else 3,seq,sort_budget if h[1]==1 else out_size,0)
  assert loops<100000
 folder=O/"canonical";folder.mkdir(exist_ok=True);(folder/(label+".bin")).write_bytes(complete)
 digest_observations.append({"label":label,"mode":mode,"node":node,"status":status,"bytes":len(complete),"sha256":SHA(complete),"native_digest":digest.hex(),"loops":loops,"numbers":numbers})
 used=struct.unpack_from("<Q",arena,312)[0]
 return struct.pack("<8s5Q",b"HREGDR01",1,status,mode,node,used)+digest,arena

def request(state,op,seq,root,used,payload=b"",budget=0,actual=None):
 data=bytearray(state);data[:256]=bytes(256)
 if actual is None:actual=len(payload)
 data[:80]=struct.pack("<8s9Q",b"HREVRQ01",1,op,seq,root,used,len(payload),actual,budget,0)
 data[80:80+len(payload)]=payload;return bytes(data)

def expected_text(case):
 answer=case["reference"];raw=bytes.fromhex(case["original_line_hex"])
 if "ok"in answer:
  assert raw.startswith(b'{"ok":')and raw.endswith(b"}")
  return 0,raw[6:-1]
 return 4,answer["error"].encode()

def one(case,lane="primary",chunk=65536,sort_budget=65536,can_chunk=65536,text_chunk=65536):
 label=str(case["ordinal"])+"-"+lane;before_calls=calls
 raw=case["record_json"].encode();arena,steps=decode_borrow(raw,label,chunk,sort_budget)
 assert arena is not None and isinstance(arena,bytes)
 root=struct.unpack_from("<Q",arena,336)[0];used=struct.unpack_from("<Q",arena,312)[0]
 state=bytes(2048);seq=1;wire=request(state,1,seq,root,used);samples.setdefault("initial",(arena,wire))
 initial=arena;pending=[];loops=0
 while True:
  r,out,state=invoke(verify,arena,wire,128,"verify:"+label+":"+str(seq));loops+=1
  assert r==128,(label,r)
  h=struct.unpack("<8s15Q",out);assert h[0]==b"HREVRR01"and h[1]==1 and h[3]==seq and h[4]==root and h[5]==used and h[12:]==(0,0,0,0),(label,h)
  status=h[2]
  if status in(0,4):
   samples.setdefault("verified"if status==0 else"rejected",(arena,state));break
  assert status in(1,2,3),(label,h)
  seq+=1
  if status==1:
   node=h[10];at,size=struct.unpack_from("<2Q",arena,node+56);assert size<=32 and at+size<=used
   payload=js_reply(arena[at:at+size],label+":location")
   wire=request(state,2,seq,root,used,payload)
   samples.setdefault("number-ack",(arena,wire))
   pending.append({"kind":"number","node":node,"bits":struct.unpack_from("<Q",payload,32)[0]})
  else:
   mode=h[11];assert mode==(2 if status==2 else 1)
   reference=case.get("profile_reference"if mode==2 else"semantic_reference")
   assert reference is not None,("missing actual original canonical",label,mode)
   payload,arena=canonical_digest(arena,h[10],mode,label+"-mode"+str(mode),sort_budget,can_chunk,reference)
   wire=request(state,3,seq,root,used,payload)
   samples.setdefault("profile-ack"if status==2 else"semantic-ack",(arena,wire))
   pending.append({"kind":"digest","mode":mode,"node":h[10],"native_digest":payload[48:].hex()})
  assert loops<10000
 wanted,text=expected_text(case)
 assert status==wanted,("verify disposition",label,status,wanted,h,case["reference"])
 pieces=[]
 while True:
  seq+=1;wire=request(state,4,seq,root,used,budget=text_chunk)
  r,out,state=invoke(verify,arena,wire,128+text_chunk,"verify-text:"+label+":"+str(seq));h=struct.unpack("<8s15Q",out[:128])
  assert 128<=r<=128+text_chunk and out[r:]==b"\xa5"*(len(out)-r)
  assert h[0]==b"HREVRR01"and h[1]==1 and h[2]in(5,6)and h[3]==seq and h[4]==root and h[5]==used and h[12]==r-128 and h[13]==len(text)and h[14]==wanted and h[15]==0,(label,h,r,len(text))
  pieces.append(out[128:r])
  if h[2]==6:break
 actual=b"".join(pieces);assert actual==text,("native full text",label,len(actual),len(text),actual[:400],text[:400])
 samples.setdefault("rendered",(arena,state))
 folder=O/"results";folder.mkdir(exist_ok=True);(folder/(label+".bin")).write_bytes(actual)
 observations.append({"label":label,"ordinal":case["ordinal"],"lane":lane,"status":wanted,"bytes":len(actual),"sha256":SHA(actual),"calls":calls-before_calls,"pending":pending,"decode_steps":steps,"schema_calls":loops,"text_chunks":len(pieces),"input_used":used,"readonly_verifier":True})
 return observations[-1]

def reject_control(label,arena,state,returned=128,status=254,cap=128):
 r,out,after=invoke(verify,arena,state,cap,"control:"+label)
 assert r==returned,(label,r,returned)
 if returned==128:
  h=struct.unpack("<8s15Q",out[:128]);assert h[:3]==(b"HREVRR01",1,status),(label,h)
 assert after==state,("refusal mutated validator state",label)
 controls.append({"label":label,"return":r,"status":status if r==128 else None,"input_sha256":SHA(arena),"state_sha256":SHA(state),"state_unchanged":True})

def qualify_controls():
 arena,state=samples["initial"]
 for off,value in [(0,0),(8,0),(8,2),(16,0),(16,5),(24,0),(24,2),(32,0),(32,77832),(40,0),(40,len(arena)+1),(48,1),(56,1),(64,1),(72,1)]:
  x=bytearray(state);struct.pack_into("<Q",x,off,value);reject_control("init-header-"+str(off)+"-"+str(value),arena,bytes(x))
 reject_control("short-output",arena,state,4294967294,cap=127)
 reject_control("short-context",arena,state[:2047],4294967294)
 reject_control("short-arena",arena[:77823],state)
 for off,value in [(0,0),(40,0),(416,1),(312,len(arena)+1),(336,0)]:
  x=bytearray(arena);struct.pack_into("<Q",x,off,value);reject_control("arena-header-"+str(off),bytes(x),state)
 for name in ["number-ack","profile-ack","semantic-ack"]:
  arena,state=samples[name]
  for off,value in [(24,0),(24,struct.unpack_from("<Q",state,24)[0]+1),(48,0),(56,0),(64,1),(72,1),(80,0),(256,0),(272,0),(280,0)]:
   x=bytearray(state);struct.pack_into("<Q",x,off,value);reject_control(name+"-field-"+str(off),arena,bytes(x))
 if "number-ack"in samples:
  arena,state=samples["number-ack"]
  for off,value in [(88,1),(96,99),(104,0),(104,33),(112,0x7ff0000000000000),(120,1),(128,1),(136,1)]:
   x=bytearray(state);struct.pack_into("<Q",x,off,value);reject_control("number-shape-"+str(off),arena,bytes(x))
 for name in ["profile-ack","semantic-ack"]:
  arena,state=samples[name]
  for off,value in [(88,0),(96,2),(104,3),(112,0),(120,0)]:
   x=bytearray(state);struct.pack_into("<Q",x,off,value);reject_control(name+"-receipt-"+str(off),arena,bytes(x))
 for name in ["verified","rejected","rendered"]:
  arena,state=samples[name];root,used=struct.unpack_from("<2Q",state,272);seq=struct.unpack_from("<Q",state,264)[0]+1
  if name=="rendered":reject_control("render-after-end",arena,request(state,4,seq,root,used,budget=1))
  else:
   reject_control(name+"-zero-budget",arena,request(state,4,seq,root,used,budget=0))
   reject_control(name+"-oversized-budget",arena,request(state,4,seq,root,used,budget=65537))
   reject_control(name+"-text-capacity",arena,request(state,4,seq,root,used,budget=2),4294967294,cap=129)

result={"state":"FAIL"};baseline_tasks=sorted(os.listdir("/proc/self/task"));baseline_fds=sorted(os.listdir("/proc/self/fd"))
try:
 for case in cases:one(case)
 assert len(observations)==1583 and sum(r["status"]==0 for r in observations)==591 and sum(r["status"]==4 for r in observations)==992
 one(cases[0],"one-byte",1,1,8,7)
 one(cases[2],"utf16-chunks",7,7,17,31)
 prof=next(c for c in cases if c["label"]=="committed-profile-valid");one(prof,"profile-chunks",7,17,64,1)
 long=next(c for c in cases if c["label"].startswith("root-extra-")and len(c["record_json"].encode())>100000);one(long,"long-error",1024,65536,65536,257)
 qualify_controls()
 assert sorted(os.listdir("/proc/self/task"))==baseline_tasks and sorted(os.listdir("/proc/self/fd"))==baseline_fds
 result.update(state="PASS",primary_cases=1583,primary_success=591,primary_errors=992,observations=len(observations),controls=len(controls),calls=calls,numeric_calls=numeric_calls,elapsed=time.monotonic()-started,native_seconds={k:v/1e9 for k,v in timing.items()},scope="pure original general verify_record and selected actual canonical/SHA continuations",unique_json_parser_qualified=False,public_qualified=False,whole_runtime_qualified=False,tasks_fds_unchanged=True)
except BaseException:result.update(error=traceback.format_exc(),calls=calls,observations=len(observations),controls=len(controls),elapsed=time.monotonic()-started,native_seconds={k:v/1e9 for k,v in timing.items()});raise
finally:
 try:
  log.close();result["capture"]=log.receipt()
 finally:rawlog.close()
 (O/"observations.json").write_text(json.dumps(observations,ensure_ascii=False,sort_keys=True,indent=2)+"\n")
 (O/"digest-observations.json").write_text(json.dumps(digest_observations,ensure_ascii=False,sort_keys=True,indent=2)+"\n")
 (O/"controls.json").write_text(json.dumps(controls,sort_keys=True,indent=2)+"\n")
 (O/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
 print(json.dumps(result,sort_keys=True),flush=True)
sys.exit(0 if result["state"]=="PASS"else 1)
