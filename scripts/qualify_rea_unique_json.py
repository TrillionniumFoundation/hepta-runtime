# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual bounded UniqueJson HIA parser, numeric callee, Value finish and native diagnostics."""
from pathlib import Path
import ctypes,hashlib,json,mmap,os,resource,struct,sys,time,traceback
O=Path(sys.argv[1]).resolve();O.mkdir(mode=0o700,exist_ok=False)
B=Path("/home/qian-qi/hia-runtime-rea-value-stream-v4-20261128-2ac5")
C=Path("/home/qian-qi/hia-runtime-rea-public-envelope-reference-v1-20261128-2ac5")
F=Path("/home/qian-qi/hia-runtime-rea-unique-json-original-v1-20261128-2ac5")
SHA=lambda b:hashlib.sha256(b).hexdigest()
libc=ctypes.CDLL(None,use_errno=True)
libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
libc.memcmp.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t];libc.memcmp.restype=ctypes.c_int
CF=ctypes.CFUNCTYPE(ctypes.c_uint32,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
maps=[];images=[];calls=0;numeric_calls=0;observations=[];controls=[];timing={};_buffer_pool={}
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

def timed(name,fn):
 def actual(*args):
  start=time.perf_counter_ns();result=fn(*args);timing[name]=timing.get(name,0)+time.perf_counter_ns()-start;return result
 return actual

dec=timed("unique_decode",image(C/"native-unique-json-build-v1/build-1","69ea8d81a665fd5328d8014f5cd557fe60afadf46009aab9395ee160ce77370d"))
assert len(images[-1][1])==187502 and SHA(images[-1][1])=="31e0a66f589e22dcfe77eed150f0fd4dadb1aa02b1127af0c47fe5a34c89e5e3"
fin=timed("finish",finish_successor_image(B/"finish-construction/finish-native-1"))
value=timed("numeric",image(B/"value-image","eb7bf96e7944d8d69fa0ee441ecbf3fc2a79daaa233a3f9706f0fc324eb39f7d"))
err=timed("unique_error",image(C/"native-unique-json-error-build-v2/build-1","ab1a8ba3e85efd8f4b5e67d1a3924828e5a3dc886bba74b191f9c0e05657973a"))
cases_raw=(C/"unique-json-cases-v1/cases.jsonl").read_bytes()
assert len(cases_raw)==52625210 and SHA(cases_raw)=="3e632a238ee4afbac52470d3577799bcb22bc2fe49c1ab18745f9e0bd77ec449"
cases=[json.loads(x)for x in cases_raw.splitlines()];assert len(cases)==576 and sum(len(c["lanes"])for c in cases)==728
reference_raw=(F/"qualification/unique-original.stdout").read_bytes()
assert SHA(reference_raw)=="540d4b340db6df2cd9054f4a59c33da4c87ddc2b8abf345b87f1b766977c3b8d"
references=[json.loads(x)for x in reference_raw.splitlines()];assert len(references)==len(cases)
samples={};started=time.monotonic()
def invoke(fn,wire,work,cap,tag):
    result=invoke_captured(fn,wire,work,cap,tag)
    if calls%500==0:(O/"progress.json").write_text(json.dumps({"calls":calls,"observations":len(observations),"elapsed":time.monotonic()-started,"native_seconds":{k:v/1e9 for k,v in timing.items()}})+"\n")
    return result
def parse(raw,label,chunk):
    work=bytes(262144);seq=1;pos=0;outer=0;steps=0
    wire=struct.pack("<8s7Q",b"HRAUDQ01",1,seq,0,8388608,0,0,0)
    samples.setdefault("decode-init",(wire,work))
    while True:
        op=struct.unpack_from("<Q",wire,8)[0]
        if op==2:samples.setdefault("decode-feed",(wire,work))
        if op==4 and struct.unpack_from("<Q",wire,32)[0]==1:samples.setdefault("decode-number",(wire,work))
        r,out,after=invoke(dec,wire,work,128,"decode:"+label);steps+=1
        assert r==128,(label,seq,r)
        h=struct.unpack("<8s15Q",out);assert h[0]==b"HRAUDR01"and h[15]==1 and h[11]==0
        if h[1]==5:
            assert after==work and h[8]>len(work)
            work+=bytes(max(h[8],len(work)*2)-len(work));continue
        work=after;seq+=1;outer=h[12]
        assert h[14]==seq-1
        if h[1]in(1,2):
            samples.setdefault("decode-done"if h[1]==1 else"decode-error",(struct.pack("<8s7Q",b"HRAUDQ01",2,seq,outer,1,0,0,0)+b"x",work))
            if h[1]==1:assert pos==len(raw)and outer==len(raw)
            return work,h,steps
        if h[1]==3:
            at,n=h[6],h[7];assert h[5]==1 and at+n<=len(work)
            answer=numeric(work[at:at+n],label)
            valid=answer is not None;answer=b""if answer is None else answer
            assert not valid or 0<len(answer)<=32
            wire=struct.pack("<8s7Q",b"HRAUDQ01",4,seq,outer,int(valid),len(answer)if valid else 13,0,0)+answer
        elif h[1]==4:wire=struct.pack("<8s7Q",b"HRAUDQ01",5,seq,outer,0,0,0,0)
        elif h[1]==0:
            if pos<len(raw):
                part=raw[pos:pos+chunk];pos+=len(part)
                wire=struct.pack("<8s7Q",b"HRAUDQ01",2,seq,outer,len(part),0,0,0)+part
            else:wire=struct.pack("<8s7Q",b"HRAUDQ01",3,seq,outer,0,0,0,0)
        else:raise AssertionError(("decode status",label,h))
        assert steps<100000,(label,steps,h)
def validate_index(arena):
    u=lambda p:struct.unpack_from("<Q",arena,p)[0]
    used=u(312);node=u(320);objects=0;members=0;maximum=0;allocated=set()
    while node:
        assert node not in allocated and 77824<=node<=used-96 and node%8==0;allocated.add(node)
        if u(node)==6:
            linked=[];linked_set=set();child=u(node+24)
            while child:
                assert child not in linked_set and u(child+8)==node
                linked.append(child);linked_set.add(child);child=u(child+16)
            seen=set()
            def visit(at,low=None,high=None):
                if not at:return 0
                assert at in linked_set and at not in seen;seen.add(at)
                key=arena[u(at+40):u(at+40)+u(at+48)]
                assert low is None or low<key
                assert high is None or key<high
                packed=u(at+80);left=packed&((1<<56)-1);height=packed>>56
                lh=visit(left,low,key);rh=visit(u(at+88),key,high)
                assert abs(lh-rh)<=1 and height==max(lh,rh)+1
                return height
            maximum=max(maximum,visit(u(node+56)));assert seen==linked_set
            objects+=1;members+=len(linked)
        node=u(node+72)
    return {"objects":objects,"members":members,"maximum_height":maximum}
def finish(arena,label,small):
    seq=1;wire=struct.pack("<8s3Q",b"HRAVFQ01",1,seq,0);parts=[];loops=0
    sort_budget=17 if small else 65536;output=257 if small else 65536
    while True:
        r,out,arena=invoke(fin,wire,arena,64+output,"finish:"+label+":"+str(seq));loops+=1
        assert 64<=r<=64+output and out[r:]==b"\xa5"*(len(out)-r)
        h=struct.unpack("<8s7Q",out[:64]);assert h[0]==b"HRAVFR01"and h[2]==r-64 and h[3]==seq and h[7]==1
        parts.append(out[64:r])
        if h[1]==3:
            result=b"".join(parts);assert len(result)==h[4];return result,arena,loops
        assert h[1]in(1,2),(label,h)
        seq+=1;wire=struct.pack("<8s3Q",b"HRAVFQ01",2 if h[1]==1 else 3,seq,sort_budget if h[1]==1 else output)
        assert loops<100000
def error_request(arena,raw,op,seq,budget,mode):
    state=bytearray(arena);state[1024:1088]=struct.pack("<8s7Q",b"HRAUEQ01",1,op,seq,budget,mode,len(raw),0);return bytes(state)
def error_text(arena,raw,label,mode,reference,small):
    original=arena;work=error_request(arena,raw,1,1,0,mode);seq=1;parts=[];budget=7 if small and len(raw)<2048 else 65536
    samples.setdefault("error-init",(raw,work))
    if struct.unpack_from("<Q",arena,48)[0]==106:samples.setdefault("error-duplicate",(raw,work))
    while True:
        if seq>1:samples.setdefault("error-cont",(raw,work))
        r,out,after=invoke(err,raw,work,64+budget,"error:"+label+":"+str(mode)+":"+str(seq))
        assert 64<=r<=64+budget and out[r:]==b"\xa5"*(len(out)-r)
        h=struct.unpack("<8s7Q",out[:64]);assert h[0]==b"HRAUER01"and h[2]==seq and h[6]==r-64
        category={"Syntax":1,"Eof":2,"Data":3}[reference["class"]]
        assert h[3:6]==(category,reference["line"],reference["column"]),(label,mode,h,reference)
        check=bytearray(after);check[1024:1088]=original[1024:1088];check[1152:1280]=original[1152:1280]
        assert bytes(check)==original,"native diagnostic modified parser data"
        parts.append(out[64:r]);work=after
        if h[1]==2:
            samples.setdefault("error-ended",(raw,error_request(work,raw,2,seq+1,budget,mode)));break
        assert h[1]==(0 if seq==1 else 1)
        seq+=1;work=error_request(work,raw,2,seq,budget,mode)
    actual=b"".join(parts);wanted=[reference["detail"],reference["error"],"REA evidence must have no duplicate JSON object keys: "+reference["detail"]][mode].encode()
    assert len(actual)==h[7]and actual==wanted,("native error text",label,mode,len(actual),len(wanted),actual[:400],wanted[:400])
    (O/"errors").mkdir(exist_ok=True);(O/"errors"/(label+"-"+str(mode)+".bin")).write_bytes(actual)
    return {"mode":mode,"bytes":len(actual),"sha256":SHA(actual),"chunks":len(parts),"category":category,"line":h[4],"column":h[5]}
def one(case,chunk):
    label=str(case["id"])+"-"+str(chunk);raw=bytes.fromhex(case["hex"]);assert len(raw)==case["bytes"]and SHA(raw)==case["sha256"]
    before=calls;arena,h,steps=parse(raw,label,chunk);reference=references[case["id"]]
    row={"label":label,"ordinal":case["id"],"chunk":chunk,"decode_steps":steps,"status":h[1],"error_code":h[2],"error_offset":h[3],"used":h[10]}
    if h[1]==1:
        assert "ok"in reference,(label,"unexpected parse success",reference)
        row["avl"]=validate_index(arena);rendered,arena,loops=finish(arena,label,chunk<65536)
        assert rendered==reference["encoded"].encode(),("native serialized UniqueJson",label,rendered[:300],reference["encoded"][:300])
        (O/"values").mkdir(exist_ok=True);(O/"values"/(label+".bin")).write_bytes(rendered)
        row.update(bytes=len(rendered),sha256=SHA(rendered),finish_steps=loops)
    else:
        assert "error"in reference,(label,"unexpected parse rejection",h,reference)
        row["texts"]=[error_text(arena,raw,label,mode,reference,chunk<65536)for mode in range(3)]
    row["calls"]=calls-before;observations.append(row)
def reject(label,fn,wire,work,ret=4294967295,cap=128):
    r,out,after=invoke(fn,wire,work,cap,"control:"+label)
    assert r==ret and after==work and out==b"\xa5"*cap,(label,r,ret)
    controls.append({"label":label,"return":r,"input_sha256":SHA(wire),"work_sha256":SHA(work),"state_and_output_unchanged":True})
def qualify_controls():
    wire,work=samples["decode-init"]
    for off,v in [(0,0),(8,0),(8,6),(16,0),(16,2),(24,1),(32,0),(32,8388609),(40,1),(48,1),(56,1)]:
        x=bytearray(wire);struct.pack_into("<Q",x,off,v);reject("decode-init-"+str(off)+"-"+str(v),dec,bytes(x),work)
    reject("decode-short-request",dec,wire[:63],work,4294967294)
    reject("decode-long-request",dec,wire+b"x",work)
    reject("decode-short-output",dec,wire,work,4294967294,127)
    reject("decode-short-work",dec,wire,work[:77823],4294967294)
    wire,work=samples["decode-feed"]
    for off,v in [(0,0),(16,0),(16,struct.unpack_from("<Q",wire,16)[0]+1),(24,struct.unpack_from("<Q",wire,24)[0]+1),(32,0),(32,65537),(40,1),(48,1),(56,1)]:
        x=bytearray(wire);struct.pack_into("<Q",x,off,v);reject("decode-feed-"+str(off)+"-"+str(v),dec,bytes(x),work)
    wire,work=samples["decode-number"]
    for off,v in [(32,2),(40,0),(40,33),(16,0),(24,struct.unpack_from("<Q",wire,24)[0]+1),(48,1),(56,1)]:
        x=bytearray(wire);struct.pack_into("<Q",x,off,v);reject("decode-number-"+str(off),dec,bytes(x),work)
    for name in("decode-done","decode-error"):
        wire,work=samples[name];reject(name+"-terminal",dec,wire,work)
    wire,work=samples["error-init"]
    for off,v in [(1024,0),(1032,2),(1040,0),(1048,0),(1048,2),(1056,1),(1064,3),(1072,len(wire)+1),(1080,1),(0,0),(40,4),(48,107),(56,len(wire)+1),(312,len(work)+1),(416,1)]:
        x=bytearray(work);struct.pack_into("<Q",x,off,v);reject("error-init-"+str(off)+"-"+str(v),err,wire,bytes(x))
    reject("error-short-output",err,wire,work,4294967294,63)
    reject("error-short-work",err,wire,work[:77823],4294967294)
    wire,work=samples["error-cont"]
    for off,v in [(1040,1),(1048,0),(1048,struct.unpack_from("<Q",work,1048)[0]+1),(1056,0),(1056,65537),(1064,3),(1152,0),(1224,1),(1216,struct.unpack_from("<Q",work,1216)[0]+1)]:
        x=bytearray(work);struct.pack_into("<Q",x,off,v);reject("error-cont-"+str(off),err,wire,bytes(x))
    reject("error-chunk-capacity",err,wire,work,4294967294,63+struct.unpack_from("<Q",work,1056)[0])
    wire,work=samples["error-duplicate"]
    for off,v in [(464,0),(472,len(work)+1)]:
        x=bytearray(work);struct.pack_into("<Q",x,off,v);reject("error-key-span-"+str(off),err,wire,bytes(x))
    wire,work=samples["error-ended"];reject("error-after-terminal",err,wire,work)
    assert len(controls)==63,len(controls)
result={"state":"FAIL"};baseline_tasks=sorted(os.listdir("/proc/self/task"));baseline_fds=sorted(os.listdir("/proc/self/fd"))
try:
    for case in cases:
        for chunk in case["lanes"]:one(case,chunk)
    assert len(observations)==728
    qualify_controls()
    assert sorted(os.listdir("/proc/self/task"))==baseline_tasks and sorted(os.listdir("/proc/self/fd"))==baseline_fds
    result.update(state="PASS",cases=576,observations=len(observations),controls=len(controls),calls=calls,numeric_calls=numeric_calls,successes=sum(x["status"]==1 for x in observations),errors=sum(x["status"]==2 for x in observations),elapsed=time.monotonic()-started,native_seconds={k:v/1e9 for k,v in timing.items()},scope="bounded original UniqueJson raw parsing, all numeric acknowledgments, exact serialized owned Value and complete native error streams",public_qualified=False,whole_runtime_qualified=False,tasks_fds_unchanged=True)
except BaseException:result.update(error=traceback.format_exc(),calls=calls,observations=len(observations),controls=len(controls),elapsed=time.monotonic()-started,native_seconds={k:v/1e9 for k,v in timing.items()});raise
finally:
    try:log.close();result["capture"]=log.receipt()
    finally:rawlog.close()
    (O/"observations.json").write_text(json.dumps(observations,sort_keys=True,indent=2)+"\n")
    (O/"controls.json").write_text(json.dumps(controls,sort_keys=True,indent=2)+"\n")
    (O/"terminal.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True),flush=True)
sys.exit(0 if result["state"]=="PASS"else 1)
