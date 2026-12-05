#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Fixed pure child growth, exact scopes, full factories and retained nested glob ownership."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,os,struct,sys,time
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
ROLE_NAMES={13:"python_json",14:"python_repr",15:"python_exception",16:"codec_registry",17:"python_glob"}
class Arena:
 def __init__(self,raw):
  self.n=len(raw);self.b=ctypes.create_string_buffer(self.n+64);self.p=ctypes.addressof(self.b)+32;ctypes.memset(self.p-32,0x53,32);ctypes.memmove(self.p,raw,self.n);ctypes.memset(self.p+self.n,0xe9,32)
 def raw(self):
  assert ctypes.string_at(self.p-32,32)==b"\x53"*32 and ctypes.string_at(self.p+self.n,32)==b"\xe9"*32
  return ctypes.string_at(self.p,self.n)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","children","library","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--library-sha256",required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);out=a.output;started=time.monotonic()
 sys.path.insert(0,str(a.runtime/"tests/hia_native"));from host_python_popen_helper_actual_native import Helper
 from host_python_capture_kernel_native import fd_snapshot
 rows=json.loads(a.children.read_bytes());h=Helper(a.runtime,rows,a.library,a.library_sha256);assert h.destroy(h.ctx)==0;h.ctx=0
 oldcreate=h.lib.host_observation_locale_mapping_create;oldcreate.argtypes=[ctypes.c_void_p,ctypes.c_uint64];oldcreate.restype=ctypes.c_int64
 helpercreate=h.lib.host_python_helper_create;helpercreate.argtypes=oldcreate.argtypes;helpercreate.restype=ctypes.c_int64
 state={};failures=[];events=[];archive=gzip.open(out/"complete-native-buffers.bin.gz","xb",compresslevel=1);digest=hashlib.sha256();baseline=fd_snapshot();counts={"pure_actual":0,"scope_controls":0,"growth_refusals":0,"pending_controls":0,"factory_controls":0,"nested_mutation_controls":0};child_calls={"glob":0,"stub":0}
 def record(tag,parts):
  data=PACK([tag,len(parts),*[len(x)for x in parts]])+b"".join(parts);archive.write(data);digest.update(data)
 def root(ip,ni,op,no,wp,nw):
  try:
   at=4096;dest=(at+ni+7)&~7
   def get(at):return ctypes.c_uint64.from_address(wp+at).value
   def put(at,n):ctypes.c_uint64.from_address(wp+at).value=n
   if nw<dest+state["capacity"]:put(208,dest+state["capacity"]);return 0xffffffef
   if state["waiting"]:
    ack=struct.unpack("<8Q",ctypes.string_at(wp+320,64));assert ack[0]==state["sequence"]and ack[2:]==(0,)*6,ack
    state["waiting"]=False;size=ack[1];assert size<0xffff0000;state["size"]=size
    if size>state["capacity"]:
     state["pending"]+=1
     if state.get("onpending"):state["onpending"]();state["onpending"]=None
     state["capacity"]=size
     if state.get("corrupt")=="request"and ni:ctypes.c_ubyte.from_address(wp+at).value^=1
     if state.get("corrupt")=="role":state["role"]=14 if state["role"]==13 else 13
     if nw<dest+size:put(208,dest+size);return 0xffffffef
    else:state["done"]=True
   if state.get("done"):
    size=state["size"];needed=32+size
    if no<needed:put(216,needed);return 0xffffffee
    ctypes.memmove(op,PACK([WORD("HOBLRS01"),1,size,0]),32);ctypes.memmove(op+32,wp+dest,size);return needed
   if not state["started"]:ctypes.memmove(wp+at,ip,ni);state["started"]=True
   seq=get(16)+1;put(16,seq);state["sequence"]=seq;state["waiting"]=True
   ctypes.memmove(wp+256,PACK([WORD("HJAUA001"),seq,state["opcode"],state["role"],at,ni,dest,state["capacity"],0,0,0,0,0,0,0,0]),128);return 0xfffffff0
  except BaseException as e:failures.append(repr(e));return 0xffffffff
 root_cb=FN(root);rootptr=ctypes.cast(root_cb,ctypes.c_void_p).value
 def glob(ip,ni,op,no,wp,nw):
  before=[ctypes.string_at(p,n)for p,n in((ip,ni),(op,no),(wp,nw))];child_calls["glob"]+=1;code=h.modules["python_glob"]._entry(ip,ni,op,no,wp,nw);after=[ctypes.string_at(p,n)for p,n in((ip,ni),(op,no),(wp,nw))];assert before[0]==after[0];record(17,[PACK([code]),*before,*after]);return code
 glob_cb=FN(glob)
 stub_profile={}
 def stub(ip,ni,op,no,wp,nw):
  child_calls["stub"]+=1
  before=[ctypes.string_at(p,n)for p,n in((ip,ni),(op,no),(wp,nw))]
  fields=[stub_profile.get("magic",WORD("HGRWS002")),stub_profile.get("kind",1),stub_profile["need"](no,nw),stub_profile.get("reserved",0)];assert no>=32;ctypes.memmove(op,PACK(fields),32)
  code=stub_profile.get("code",0xffffffd0);after=[ctypes.string_at(p,n)for p,n in((ip,ni),(op,no),(wp,nw))];record(99,[PACK([code]),*before,*after]);return code
 stub_cb=FN(stub)
 def descriptor(scope,override=None):
  d=bytearray(h.descriptor);struct.pack_into("<Q",d,0,WORD(scope));struct.pack_into("<Q",d,16,rootptr)
  for role,ptr in(override or {}).items():struct.pack_into("<Q",d,8*(role+13),ptr)
  return bytes(d if scope=="HPPNVC01"else d[:256])
 def call(name,role,wire,*,scope="HPPNVC01",opcode=37,bad=False,override=None,corrupt=None,onpending=None):
  raw=descriptor(scope,override);d=Arena(raw);create=h.create if scope=="HPPNVC01"else(helpercreate if scope=="HPCMVC01"else oldcreate);ctx=create(d.p,d.n);assert ctx>0 and d.raw()==raw
  state.clear();state.update(role=role,opcode=opcode,capacity=1,waiting=False,started=False,done=False,pending=0,corrupt=corrupt,onpending=onpending)
  src=Arena(wire);before=child_calls.copy();code=h.invoke(ctx,src.p,src.n);assert src.raw()==wire and not failures,(name,code,failures)
  cstate=ctypes.string_at(ctx,16384);fields=struct.unpack_from("<64Q",cstate);wb=ctypes.string_at(fields[13],fields[14])if fields[13]else b"";ob=ctypes.string_at(fields[15],fields[16])if fields[15]else b""
  record(0,[PACK([code]),wire,raw,cstate,wb,ob])
  payload=None
  if bad:assert code>=0xffff0000 and not h.output(ctx),(name,code)
  else:
   ptr=h.output(ctx);assert ptr and 32<=code<=len(ob);assert struct.unpack_from("<4Q",ob)==(WORD("HOBLRS01"),1,code-32,0);payload=ob[32:code]
   assert h.destroy(ctx)==-16 and h.invoke(ctx,src.p,src.n)==0xfffffffc and ctypes.string_at(ptr,len(ob))==ob
   assert h.release(ctx)==0 and not h.output(ctx)
  assert h.destroy(ctx)==0 and fd_snapshot()==baseline,(name,"lifetime")
  events.append({"name":name,"role":role,"scope":scope,"opcode":opcode,"code":code,"pending_retries":state["pending"],"calls_before":before,"calls_after":child_calls.copy(),"input":PIN(wire),"result":PIN(payload)if payload is not None else None})
  return payload
 def pure(role,wire):
  m=h.modules[ROLE_NAMES[role]];ob=b"\xc7"*max(16384,2*len(wire)+64);wb=b"\xa5"*max(8192,2*len(wire)+8960)if role==16 else b"\xa5"*8192
  for _ in range(64):
   s=Arena(wire);o=Arena(ob);w=Arena(wb);code=m._entry(s.p,s.n,o.p,o.n,w.p,w.n);oa=o.raw();wa=w.raw();assert s.raw()==wire;record(role,[PACK([code]),wire,ob,wb,oa,wa])
   if code==0xffffffd0:
    magic,kind,need,z=struct.unpack_from("<4Q",oa);assert magic==WORD("HGRWS002")and z==0
    if kind==1:assert need>len(wb);wb=wa+b"\xa5"*(need-len(wb));ob=oa
    else:assert kind==2 and need>len(ob);ob=oa+b"\xc7"*(need-len(ob));wb=wa
    continue
   if code==0xfffffffe:assert role==16;ob=oa+b"\xc7"*len(ob);wb=wa+b"\xa5"*len(wb);continue
   assert 32<=code<=len(oa)and code<0xffff0000;return oa[:code]
  raise AssertionError("pure progress")
 try:
  payloads=[b"",b"ordinary",b"\0"*65537,("一🙂\ud800\udfff\n"*20000).encode("utf8","surrogatepass")]
  requests={13:[PACK([WORD("HPJQRQ01"),1,len(x),0])+x for x in payloads],14:[PACK([WORD("HPRPRQ01"),1,len(x),0])+x for x in payloads]}
  requests[15]=[PACK([WORD("HPYERQ01"),1,5,n,1,0,0,0,0,0,0,0,0,0,0,0])for n in(0,1,41,58,133,134,4095)]
  argv=[b"ip",b"'"*65537,b"line\n"];av=b"".join(PACK([len(x)])+x for x in argv);requests[15].append(PACK([WORD("HPYERQ01"),1,2,10,0,len(av),len(argv),0,0,0,0,0,0,0,0,0])+av)
  names=["utf-8","UTF_8"," ascii ","latin-1","cp1252","shift_jis","big5","gb18030","utf-16","utf-32","idna","rot_13","base64_codec","unknown","a"*65537,"\ud800"]
  requests[16]=[PACK([WORD("HPCNRQ01"),1,len(x.encode("utf8","surrogatepass")),0,0,0,0,0])+x.encode("utf8","surrogatepass")for x in names]
  for role,items in requests.items():
   for i,wire in enumerate(items):expected=pure(role,wire);got=call("fixed-pure-%d-%d"%(role,i),role,wire);assert got==expected;(out/("pure-%d-%d.bin"%(role,i))).write_bytes(expected);counts["pure_actual"]+=1
  seed=requests[13][1]
  for role in range(13,19):call("old-factory-refuses-new-role-"+str(role),role,seed,scope="HLOMVC01",bad=True);counts["scope_controls"]+=1
  for role in(0,17,18,19,(1<<64)-1):call("new-factory-pure-role-refusal-"+str(role),role,seed,bad=True);counts["scope_controls"]+=1
  for scope in("HLOMVC01","HPPNVC01"):
   for role in(0,1,12,13,14,15,16,18,(1<<64)-1):
    call("effect42-scope-role-refusal-"+scope+"-"+str(role),role,seed,scope=scope,opcode=42,bad=True);counts["scope_controls"]+=1
  call("old-factory-refuses-glob17",17,seed,scope="HLOMVC01",opcode=42,bad=True);counts["scope_controls"]+=1
  profiles=[{"magic":0,"need":lambda o,w:w+1},{"reserved":1,"need":lambda o,w:w+1},{"kind":0,"need":lambda o,w:w+1},{"kind":3,"need":lambda o,w:w+1},{"kind":1,"need":lambda o,w:0},{"kind":1,"need":lambda o,w:w},{"kind":1,"need":lambda o,w:1207959553},{"kind":2,"need":lambda o,w:0},{"kind":2,"need":lambda o,w:o},{"kind":2,"need":lambda o,w:1073741825},{"code":(1<<32)+32,"need":lambda o,w:0}]
  for role in(13,14,15):
   for i,profile in enumerate(profiles):
    stub_profile.clear();stub_profile.update(profile);before=child_calls["stub"];call("invalid-growth-%d-%d"%(role,i),role,b"complete-request",override={role:ctypes.cast(stub_cb,ctypes.c_void_p).value},bad=True);assert child_calls["stub"]==before+1;counts["growth_refusals"]+=1
  for fault in("request","role"):
   call("retained-pure-request-"+fault,13,seed,corrupt=fault,bad=True);counts["pending_controls"]+=1
  folder=out/"retained-directory";folder.mkdir();(folder/"first").write_bytes(b"");path=os.fsencode(folder);globwire=PACK([WORD("HPGLRQ01"),1,0,1,len(path),0,0,0])+path;seen=[]
  def mutate():
   (folder/"first").rename(folder/"second");seen.append(child_calls["glob"])
  got=call("retained-glob-result-across-directory-mutation",17,globwire,opcode=42,override={17:ctypes.cast(glob_cb,ctypes.c_void_p).value},onpending=mutate)
  assert len(seen)==1 and child_calls["glob"]==seen[0]
  from host_python_glob_actual import parse
  assert parse(got,0,1)==[[b"first".hex(),b"first".hex()]];counts["nested_mutation_controls"]+=1
  got=call("next-glob-observes-new-directory",17,globwire,opcode=42,override={17:ctypes.cast(glob_cb,ctypes.c_void_p).value})
  assert parse(got,0,1)==[[b"second".hex(),b"second".hex()]];counts["nested_mutation_controls"]+=1
  for fault in("request","role"):
   call("retained-glob-request-"+fault,17,globwire,opcode=42,corrupt=fault,bad=True);counts["pending_controls"]+=1
  for scope in("HLOMVC01","HPCMVC01"):
   for selector in range(20):
    call("old-scope-refuses-Popen-45-"+scope+"-"+str(selector),selector,seed,scope=scope,opcode=45,bad=True);counts["scope_controls"]+=1
  for selector in(20,21,(1<<64)-1):
   call("Popen-refuses-unknown-selector-"+str(selector),selector,seed,opcode=45,bad=True);counts["scope_controls"]+=1
  call("cycle-promotion-refuses-unowned-token",19,seed,opcode=45,bad=True);counts["scope_controls"]+=1
  call("parent-refuses-child-owned-dup2",18,seed,opcode=45,bad=True);counts["scope_controls"]+=1
  good=descriptor("HPPNVC01")
  for size in(*range(272),273,4096):
   d=Arena(good);assert h.create(d.p,size)==-22 and d.raw()==good;counts["factory_controls"]+=1
  controls=[(0,0),(8,0),(8,2),(104,3)]+[(8*i,0)for i in list(range(2,13))+list(range(16,22))+list(range(24,32))]+[(8*i,1)for i in(14,15,22,23)]+[(256,0),(264,1),(264,(1<<64)-1)]
  for at,value in controls:
   raw=bytearray(good);struct.pack_into("<Q",raw,at,value);d=Arena(bytes(raw));assert h.create(d.p,d.n)==-22 and d.raw()==bytes(raw),(at,value);counts["factory_controls"]+=1
  assert h.create(None,272)==-22;counts["factory_controls"]+=1
  assert not failures and fd_snapshot()==baseline
 finally:archive.close();h.close()
 report={"schema":"hepta.runtime.host-python-helper.fixed-carrier-controls.v1","passed":True,"counts":counts,"events":events,"actual_fixed_pure_children_and_full_results_equal":True,"all_new_factory_bytes_and_pointer_controls":True,"original_HLOMVC01_new_roles_refused":True,"effect37_refuses_17_and_18":True,"effect42_only_new_scope_fixed17":True,"all_malformed_explicit_growth_records_refused":True,"pending_request_role_and_full_bytes_checked":True,"actual_glob_directory_mutation_does_not_replay_retained_child":True,"all_parent_FDs_and_inheritability_unchanged":True,"complete_uncompressed_buffers_sha256":digest.hexdigest(),"library":PIN(a.library.read_bytes()),"elapsed_seconds":time.monotonic()-started,"qualification_root_callbacks_only_mechanical_forwarding":True,"whole_public_Host_qualified":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({"passed":True,"counts":counts,"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
if __name__=="__main__":main()
