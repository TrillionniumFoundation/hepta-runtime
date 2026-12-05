#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Whole original GNU finder/remove oracle, persistent graph/data and complete buffer comparison."""
from pathlib import Path
import argparse,copy,ctypes,gzip,hashlib,json,random,struct,sys,time
WORD=lambda s:int.from_bytes(s.encode(),"little")
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
Q=lambda b,at=0:struct.unpack_from("<Q",b,at)[0]
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
CB=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.POINTER(ctypes.c_void_p),ctypes.POINTER(ctypes.c_uint64))
INVALID=0xffffffff;GW=0xffffffef;GO=0xffffffee;MORE=0xfffffff0
def request(name,dirs=(b"/locale",),env=(b"",b"",b""),initial=0):
 path=b"".join(x+b"\0"for x in dirs)if dirs is not None else b""
 return PACK(WORD("HGFIRQ01"),1,1,len(name),int(dirs is not None),len(path),*map(len,env),initial,0,0,0,0,0,0)+name+path+b"".join(env)
def remove(token,initial=0):
 return PACK(WORD("HGFIRQ01"),1,2,0,0,0,0,0,0,initial,token,0,0,0,0,0)
def data_reply(spec,token,initial,renamed=None):
 if spec is None:return PACK(WORD("HGFDRS01"),1,0,initial,0,0,0,0,0,0,len(renamed or b""),int(renamed is not None))+(renamed or b"")
 code=spec.get("codeset",b"UTF-8");name=spec.get("name");name_bytes=name or b""
 return PACK(WORD("HGFDRS01"),0,token,initial,spec.get("usage",0),spec.get("translit",0),spec.get("alloc",0),int(name is not None),len(name_bytes),len(code),len(renamed or b""),int(renamed is not None))+code+name_bytes+(renamed or b"")
class Fixture:
 def __init__(self,config=None):
  self.config=copy.deepcopy(config or {});self.log=[];self.loads=0;self.next_token=100;self.archive_tokens={}
 def child(self,kind,raw):
  c=self.config;initial=Q(raw,8);err=(initial if c.get("preserve_errno",False)else c.get("errno",{}).get(kind,10+kind))
  if kind in(3,4):
   assert len(raw)>=24 and Q(raw,16)==len(raw)-24;name=raw[24:]
   if kind==3:
    assert raw[:8]==b"HGFARQ01";value=c.get("aliases",{}).get(name)
    reply=PACK(WORD("HGFARS01"),int(value is not None),len(value or b""),err)+(value or b"")
   else:
    assert raw[:8]==b"HGFVRQ01";spec=c.get("archives",{}).get(name);renamed=c.get("archive_renames",{}).get(name)
    if spec is not None and name not in self.archive_tokens:self.archive_tokens[name]=self.next_token;self.next_token+=1
    reply=data_reply(spec,self.archive_tokens.get(name,0),err,renamed)
  elif kind==2:
   assert raw[:8]==b"HGFLRQ01"and Q(raw,16)==len(raw)-32 and Q(raw,24)==0
   path=raw[32:];index=self.loads;self.loads+=1
   threshold=c.get("success_after",0);allowed=threshold is not None and index>=threshold
   if "load_paths"in c:allowed=path in c["load_paths"]
   spec=c.get("load_spec",{})if allowed else None
   if allowed:
    token=c.get("shared_token",self.next_token)
    if "shared_token"not in c:self.next_token+=1
   else:token=0
   reply=data_reply(spec,token,err)
  elif kind==5:
   assert raw[:8]==b"HGFCRQ01"and Q(raw,16)+Q(raw,24)==len(raw)-32
   a=raw[32:32+Q(raw,16)];b=raw[32+Q(raw,16):]
   mode=c.get("compare","zero")
   different=mode=="nonzero"or(mode=="exact"and a!=b)
   if mode=="alnum":different=bytes(x for x in a if chr(x).isalnum())!=bytes(x for x in b if chr(x).isalnum())
   reply=PACK(WORD("HGFCRS01"),int(different),err,0)
  elif kind==6:
   assert len(raw)==32 and raw[:8]==b"HGFURQ01"
   reply=PACK(WORD("HGFURS01"),err,0,0)
  else:raise AssertionError(kind)
  self.log.append((kind,raw,reply));return reply
def original_snapshot_parts(raw):
 assert raw[:8]==b"HGFSNP01"and Q(raw,24)==len(raw)-32
 at=32
 for _ in range(Q(raw,8)):
  n,count=Q(raw,at),Q(raw,at+24);at+=32+n+8*(count+1)
 return Q(raw,8),raw[32:at],Q(raw,16),raw[at:]
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","manifest","reference","output"):p.add_argument("--"+name,type=Path,required=True)
 for name in("manifest-sha256","reference-sha256"):p.add_argument("--"+name,required=True)
 p.add_argument("--smoke",action="store_true");a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 assert PIN(a.reference.read_bytes())["sha256"]==a.reference_sha256
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);fn=FN(module._address);ref=ctypes.CDLL(str(a.reference))
 create=ref.original_locale_find_create;create.argtypes=[];create.restype=ctypes.c_void_p
 destroy=ref.original_locale_find_destroy;destroy.argtypes=[ctypes.c_void_p];destroy.restype=None
 original=ref.original_locale_find_invoke;original.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,CB,ctypes.c_void_p];original.restype=ctypes.c_uint64
 snapshot=ref.original_locale_find_snapshot;snapshot.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64];snapshot.restype=ctypes.c_uint64
 corpus=gzip.open(out/"whole-buffers.bin.gz","xb",compresslevel=1);digest=hashlib.sha256();events=gzip.open(out/"complete-child-observations.jsonl.gz","xt",compresslevel=1)
 rows=[];calls=0;growths=0;sessions=0;actions=0;copies_only=0;negative_controls=0;started=time.monotonic()
 def native(raw,output,work):
  nonlocal calls
  before=[bytes(raw),bytes(output),bytes(work)]
  images=[ctypes.create_string_buffer(b"\xb7"*32+x+b"\xd3"*32,len(x)+64)for x in before]
  code=int(fn(*sum(([ctypes.addressof(x)+32,len(y)]for x,y in zip(images,before)),[])));after=[x.raw[32:-32]for x in images]
  copies=[ctypes.create_string_buffer(b"\xb7"*32+x+b"\xd3"*32,len(x)+64)for x in before]
  again=int(fn(*sum(([ctypes.addressof(x)+32,len(y)]for x,y in zip(copies,before)),[])))
  assert code==again and after==[x.raw[32:-32]for x in copies]and before[0]==after[0]
  assert all(x.raw[:32]==b"\xb7"*32 and x.raw[-32:]==b"\xd3"*32 for x in images+copies)
  record=PACK(code,*map(len,before),*map(len,after))+b"".join(before+after);cursor=corpus.tell();corpus.write(record);digest.update(record);calls+=1
  return code,bytearray(after[1]),bytearray(after[2]),cursor
 def pure(raw,work,outcap=64):
  nonlocal growths
  output=bytearray(b"\xa5"*outcap)
  for _ in range(100000):
   code,output,work,_=native(raw,output,work)
   if code==GW:
    need=Q(work,208);assert len(work)<need<=536870912;work.extend(b"\0"*(need+31-len(work)));growths+=1;continue
   if code==GO:
    need=Q(work,216);assert len(output)<need<=536870912;output.extend(b"\xa5"*(need+17-len(output)));growths+=1;continue
   assert code<0xffff0000,(code,raw[:24]);assert output[code:]==b"\xa5"*(len(output)-code);return bytes(output[:code]),work
  raise AssertionError("nonterminal pure child")
 class Session:
  def __init__(self,config=None):
   nonlocal sessions
   self.context=create();assert self.context;self.work=bytearray(224);self.graph=bytearray(224)
   self.reference_fixture=Fixture(config);self.fixture=Fixture(config);self.sequence=0;self.cache=None;self.snap=b"";self.callback_buffers=[];self.callback_error=None;sessions+=1
   @CB
   def cb(opaque,kind,ptr,size,reply,extent):
    try:
     value=self.reference_fixture.child(kind,ctypes.string_at(ptr,size));buf=ctypes.create_string_buffer(value,len(value));self.callback_buffers.append(buf);reply[0]=ctypes.addressof(buf);extent[0]=len(value);return 0
    except BaseException as e:self.callback_error=e;return 1
   self.callback=cb
  def close(self):
   if self.context:destroy(self.context);self.context=None
  def call(self,label,raw,outcap=97,ack_controls=False):
   nonlocal growths,actions,copies_only,negative_controls
   (out/"current-input.bin").write_bytes(raw);(out/"current-case.json").write_text(json.dumps(dict(label=label,input=PIN(raw),completed=len(rows),native_calls=calls))+"\n")
   expected_capacity=max(4194304,len(raw)*40+len(self.snap)*3+4096)
   expected=ctypes.create_string_buffer(b"\xa5"*expected_capacity,expected_capacity);inp=ctypes.create_string_buffer(raw,max(1,len(raw)))
   self.callback_buffers=[];want=int(original(self.context,inp,len(raw),expected,expected_capacity,self.callback,None));assert self.callback_error is None,self.callback_error
   assert want!=0xfffffffe,(label,"observer output capacity",expected_capacity)
   output=bytearray(b"\xa5"*outcap);trace=[];codes=[]
   for turn in range(100000):
    code,output,self.work,position=native(raw,output,self.work);trace.append(position);codes.append(code)
    if code==GW:
     need=Q(self.work,208);assert len(self.work)<need<=536870912;self.work.extend(b"\0"*(need+31-len(self.work)));growths+=1;continue
    if code==GO:
     need=Q(self.work,216);assert len(output)<need<=536870912;output.extend(b"\xa5"*(need+17-len(output)));growths+=1;continue
    if code==MORE:
     magic,seq,kind,rp,rn,op,cap,res=struct.unpack_from("<8Q",self.work,256)
     assert magic==WORD("HGFIA001")and not res and rp+rn<=len(self.work)and op+cap<=len(self.work)
     child_input=bytes(self.work[rp:rp+rn])
     if seq==self.sequence:
      assert self.cache is not None and self.cache[:2]==(kind,child_input)
      reply=self.cache[2];copies_only+=1
     else:
      assert seq==self.sequence+1
      if kind==1:reply,self.graph=pure(child_input,self.graph)
      else:reply=self.fixture.child(kind,child_input)
      self.sequence=seq;self.cache=(kind,child_input,reply);actions+=1
     if ack_controls and turn<20:
      for at,value in[(320,seq+1),(352,1),(376,1),(336,1),(344,cap+1)]:
       poisoned=bytearray(self.work);struct.pack_into("<8Q",poisoned,320,seq,len(reply),0,min(len(reply),cap),0,0,0,0);struct.pack_into("<Q",poisoned,at,value)
       bad,bo,bw,_=native(raw,output,poisoned);assert bad==INVALID and bo==output and bw==poisoned,(label,"ACK",at,bad);negative_controls+=1
     if len(reply)>cap:struct.pack_into("<8Q",self.work,320,seq,0,75,len(reply),0,0,0,0)
     else:
      self.work[op:op+len(reply)]=reply;struct.pack_into("<8Q",self.work,320,seq,len(reply),0,len(reply),0,0,0,0)
     continue
    if code!=want or bytes(output)!=expected.raw[:len(output)]:
     (out/"failing-input.bin").write_bytes(raw);(out/"failing-native-output.bin").write_bytes(output);(out/"failing-original-output.bin").write_bytes(expected.raw[:max(len(output),want if want<0xffff0000 else 0)]);(out/"failing-native-workspace.bin").write_bytes(self.work)
     (out/"failing-callbacks.json").write_text(json.dumps(dict(original=[(k,x.hex(),y.hex())for k,x,y in self.reference_fixture.log],native=[(k,x.hex(),y.hex())for k,x,y in self.fixture.log]),indent=2))
     raise AssertionError((label,code,want,[(i,x,y)for i,(x,y)in enumerate(zip(output,expected.raw))if x!=y][:30]))
    assert self.fixture.log==self.reference_fixture.log,(label,"complete callback observations differ")
    if code<0xffff0000:
     self.snap=bytes(output[:code])
     snap_out=ctypes.create_string_buffer(expected_capacity);extent=int(snapshot(self.context,snap_out,expected_capacity));assert extent<0xffff0000
     original_state=snap_out.raw[:extent];node_count,graph_payload,data_count,data_payload=original_snapshot_parts(original_state)
     graph_result,self.graph=pure(PACK(WORD("HGLGSQ01"),1,0),self.graph)
     data_result,self.work=pure(PACK(WORD("HGFISQ01"),1,0),self.work)
     if Q(graph_result,32)!=node_count or graph_result[64:]!=graph_payload or Q(data_result,8)!=data_count or data_result[24:]!=data_payload:
      (out/"failing-original-snapshot.bin").write_bytes(original_state);(out/"failing-native-graph.bin").write_bytes(graph_result);(out/"failing-native-data.bin").write_bytes(data_result);(out/"failing-native-workspace.bin").write_bytes(self.work)
      raise AssertionError((label,"whole persistent cache/data state differs",PIN(original_state),PIN(graph_result),PIN(data_result)))
    events.write(json.dumps(dict(label=label,events=[dict(kind=k,request=x.hex(),response=y.hex())for k,x,y in self.fixture.log]),sort_keys=True)+"\n")
    rows.append(dict(label=label,input=PIN(raw),code=code,output=PIN(bytes(output)),workspace=PIN(bytes(self.work)),callback_count=len(self.fixture.log),snapshot=PIN(self.snap),records=trace,codes=codes))
    return self.snap
   raise AssertionError((label,"nonterminal"))
 active=[]
 def new(config=None):
  obj=Session(config);active.append(obj);return obj
 try:
  names=[b"",b"C",b"POSIX",b"en",b"en_US",b"en_US.UTF-8",b"en_US.utf8@translit",b"en_US.UTF8@TRANSLIT",b"en_US.UTF-8@",b"en_US.@translit",b"en_US.---",b"en_US.123",b"en_.@",b"en..@x",b"_US",b".UTF-8",b"@modifier",b"en@a@b",b"en_A.B.C@M",b"/absolute",b"/x/y",b"/x//y",b"a/b",b"..",b"../x",b"x/..",b"/x/../y",b"//",b"x"*255,b"x"*256,b"zh_\xe4\xb8\xad\xe5\x9b\xbd.UTF8@x",bytes(range(128,256))+b".123@x"]
  directories=[(b"/locale",),(b"/a",b"/b"),(b"",),(b"/a",b"/a"),(b"/a/",b"/a"),(b"/a:/b",),(b"/a",b"",b"/z"),(b"relative",b"/absolute"),None]
  if a.smoke:names=names[:10];directories=directories[:2]+[None]
  for di,dirs in enumerate(directories):
   for success in([0,2,None]if not a.smoke else[0,None]):
    obj=new(dict(success_after=success))
    for i,name in enumerate(names):
     obj.call("matrix/"+str((di,success,i)),request(name,dirs,initial=7),ack_controls=(i==3))
     obj.call("cached/"+str((di,success,i)),request(name,dirs,initial=91))
    obj.close()
  envs=[(b"",b"",b""),(b"C",b"en",b"de"),(b"POSIX",b"x",b"x"),(b"",b"C",b"en"),(b"",b"",b"POSIX"),(b"en_US.UTF-8",b"C",b"C"),(b"",b"en_US.UTF8",b"C"),(b"",b"",b"en_US@translit"),(b"a/b",b"C",b"C"),(b"",b"x"*256,b"C"),(b"\xff",b"",b"")]
  obj=new()
  for i,env in enumerate(envs):
   obj.call("environment/"+str(i),request(b"",env=env,initial=123))
   obj.call("explicit-over-environment/"+str(i),request(b"fr_FR",env=env))
  obj.close()
  alias_values=[b"en_US.UTF-8@translit",b"",b"C",b"POSIX",b"../unvalidated",b"a/b",b"/x/y",b".",b"x"*256,b"en_US."+b"c"*4097]
  if a.smoke:alias_values=alias_values[:3]
  for i,value in enumerate(alias_values):
   for dirs in((b"/a",),None):
    obj=new(dict(aliases={b"alias":value}))
    obj.call("alias/"+str((i,dirs)),request(b"alias",dirs));obj.call("alias-cached/"+str((i,dirs)),request(b"alias",dirs,initial=42));obj.close()
  for renamed in(None,b"renamed",b"",b"en_US.UTF8"):
   for first_success in(False,True):
    conf=dict(archives={b"one":dict(name=b"archive-one",codeset=b"X",usage=4294967295,alloc=2)}if first_success else{},aliases={b"one":b"alias"})
    if renamed is not None:conf["archive_renames"]={b"one":renamed}
    if not first_success:conf["archives"]={b"alias":dict(name=b"archive-two",usage=3,alloc=2)}
    obj=new(conf);obj.call("archive/"+str((renamed,first_success)),request(b"one",None));obj.call("archive-repeat/"+str((renamed,first_success)),request(b"one",None,initial=18));obj.close()
  if not a.smoke:
   for usage in(0,1,2,4294967293,4294967294,4294967295):
    for alloc in(0,1,2):
     obj=new(dict(load_spec=dict(usage=usage,alloc=alloc,codeset=b"utf8")))
     result=obj.call("usage/"+str((usage,alloc)),request(b"en_US.UTF8@TRANSLIT"));token=Q(result,24)
     result=obj.call("usage-remove/"+str((usage,alloc)),remove(token,99))
     if usage==0:
      obj.call("usage-reload/"+str((usage,alloc)),request(b"en_US.UTF8"))
     else:obj.call("usage-same/"+str((usage,alloc)),request(b"en_US.UTF8@TRANSLIT"))
     obj.close()
   for compare in("zero","nonzero","exact","alnum"):
    obj=new(dict(compare=compare,load_spec=dict(codeset=b"u-t_f.8//x",name=b"preexisting")))
    for code in(b"utf8",b"UTF-8",b"",b"u-t_f.8//x",b"\xffA/xx/yy",b"a+b c",b"123",b"-_-"):
     obj.call("codeset/"+str((compare,code)),request(b"en_US."+code,dirs=(b"/l",)))
     obj.call("codeset-repeat/"+str((compare,code)),request(b"en_US."+code,dirs=(b"/l",),initial=9))
    obj.close()
   for translit in(0,1):
    obj=new(dict(shared_token=500,load_spec=dict(translit=translit)))
    for modifier in(b"translit",b"TRANSLIT",b"TrAnSlIt",b"other",b"",b"TRANSLITx",b"\xff",b"transliT"):
     obj.call("shared/translit/"+str((translit,modifier)),request(b"xx_"+str(len(obj.fixture.log)).encode()+b"@"+modifier))
    obj.close()
   rng=random.Random(0x4746494e)
   for group in range(12):
    obj=new(dict(success_after=rng.choice([0,1,2,4,None]),compare=rng.choice(["zero","nonzero","exact"]),preserve_errno=bool(group%2)))
    for j in range(24):
     name=bytes(rng.choice(b"abcXYZ012_")for _ in range(rng.randrange(1,10)))+rng.choice([b"",b"_US",b"_",b"_Ab"])+rng.choice([b"",b".utf8",b".UTF-8",b".123",b".",b".-_-"])+rng.choice([b"",b"@",b"@M",b"@TRANSLIT"])
     dirs=tuple(b"/"+bytes(rng.choice(b"abcXYZ0:")for _ in range(rng.randrange(0,12)))for _ in range(rng.randrange(1,5)))
     obj.call("random/"+str((group,j)),request(name,dirs,initial=rng.randrange(256)),outcap=31)
    obj.close()
   for i,(name,dirs,conf)in enumerate([(b"en_US.UTF-8@M",tuple(("/l"+str(j)).encode()for j in range(64)),dict(success_after=9)),(b"wide",(b"/"+b"d"*65537,),dict()),(b"wide",(b"/wide",),dict(aliases={b"wide":b"x"*65537+b".UTF-8"})),(b"wide",(b"/wide",),dict(load_spec=dict(codeset=b"X"*65537,name=b"N"*65537)))]):
    obj=new(conf);obj.call("wide/"+str(i),request(name,dirs));obj.call("wide-repeat/"+str(i),request(name,dirs));obj.close()
  obj=new();valid=request(b"en_US.UTF-8");obj.call("negative-base",valid)
  invalid=[valid[:i]for i in range(128)]
  for at,value in[(0,0),(8,0),(8,2),(16,0),(16,3),(24,2**64-1),(32,2),(40,2**64-1),(48,2**64-1),(56,2**64-1),(64,2**64-1),(72,2**32),(80,1)]+[(x,1)for x in range(88,128,8)]:
   raw=bytearray(valid);struct.pack_into("<Q",raw,at,value);invalid.append(bytes(raw))
  bad=bytearray(valid);bad[128]=0;invalid.append(bytes(bad))
  bad=bytearray(valid);bad[-1]=1;invalid.append(bytes(bad))
  invalid.extend([remove(0),remove(999999),remove(1)+b"x"])
  for i,raw in enumerate(invalid):obj.call("invalid/"+str(i),raw,outcap=113)
  obj.call("after-all-invalid",valid,ack_controls=True);obj.close()
  for cap in range(0,224,7):
   code,output,work,_=native(valid,b"\xa5"*113,bytes(cap));assert code==INVALID and output==b"\xa5"*113 and work==bytes(cap);negative_controls+=1
  report=dict(schema="hepta.runtime.gnu-locale-find.native.v1",status="PASS",smoke=a.smoke,whole_original_cases=len(rows),sessions=sessions,native_calls=calls,complete_three_buffer_replays=calls,growths=growths,child_actions=actions,child_completed_response_copy_retries=copies_only,private_controls=negative_controls,original_complete_findlocale_remove_graph=True,all_original_return_errno_names_usage_translit_allocation_graph_data_and_child_observations_compared=True,original_allocator_success_domain=True,actual_filesystem_alias_archive_gconv_qualified=False,manifest_sha256=a.manifest_sha256,reference=PIN(a.reference.read_bytes()),corpus_sha256=digest.hexdigest(),cases=rows,elapsed_seconds=time.monotonic()-started)
  corpus.close();events.close();(out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in("status","smoke","whole_original_cases","sessions","native_calls","growths","child_actions","child_completed_response_copy_retries","private_controls","elapsed_seconds")}),flush=True)
 except BaseException as error:
  (out/"failure.json").write_text(json.dumps(dict(error=repr(error),cases=rows,native_calls=calls,growths=growths),sort_keys=True,indent=2)+"\n");raise
 finally:
  for obj in active:obj.close()
  corpus.close();events.close();module.close()
if __name__=="__main__":main()
