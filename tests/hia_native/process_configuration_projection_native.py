#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare complete RuntimeConfig and hosts-map Serialize with the whole f398 Rust source."""
from pathlib import Path
import argparse,contextlib,ctypes,hashlib,importlib.util,json,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule,NativeRejected
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda b,at:struct.unpack_from("<Q",b,at)[0]
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def frame(arena,kind=3):return (b"HCFCPQ01"if kind==3 else b"HCFMPQ01")+PACK(0,len(arena))+arena
def hosts_member(serialized):
 """Extract the exact original JSON byte span; do not reserialize its values."""
 decoder=json.JSONDecoder();at=1
 while at<len(serialized):
  while serialized[at].isspace():at+=1
  if serialized[at]=="}":break
  key,end=decoder.raw_decode(serialized,at);at=end
  while serialized[at].isspace():at+=1
  assert serialized[at]==":";at+=1
  while serialized[at].isspace():at+=1
  start=at;_,end=decoder.raw_decode(serialized,at)
  if key=="hosts":return serialized[start:end].encode()
  at=end
  while serialized[at].isspace():at+=1
  if serialized[at]==",":at+=1
 raise AssertionError("complete original RuntimeConfig lacks hosts")
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["build","config-build","retained-source","oracle","oracle-proof","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic();counts={};rows=[];failures=[]
 def count(k):counts[k]=counts.get(k,0)+1
 build=json.loads(a.build.read_bytes());cfg=json.loads(a.config_build.read_bytes());assert build["status"]==cfg["status"]=="PASS"
 pm=Path(build["manifest"]);jm=Path(cfg["members"]["json"]["manifest"]);assert SHA(pm.read_bytes())==build["manifest_sha256"]
 proof=json.loads(a.oracle_proof.read_bytes());assert proof["status"]=="PASS" and proof["current_config_source"]==dict(bytes=29552,sha256="229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc")
 inputs=[Path(__file__),a.build,a.config_build,a.oracle,a.oracle_proof,ROOT/"authoring/process_owner/author_configuration_projection.py",ROOT/"authoring/process_owner/configuration_projection.pseudo",ROOT/"native/process_configuration_projection.hepta",ROOT/"native/process_host_projection.hepta",ROOT/"tests/hia_native/process_config_cases.py",a.retained_source/"tests/hia_native/config_typed_cases.py"]
 before={str(p):dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))for p in inputs}
 old=module("_configuration_projection_retained",inputs[-1]).cases()
 assert len(old)==6491 and SHA(b"".join(w.hex().encode()+b"\n"for _,w in old))=="87a619c1f79f22d4e8f5074856d0e49ed4fd475bf2809deb91e79d492f65b7c1"
 current=module("_configuration_projection_current",ROOT/"tests/hia_native/process_config_cases.py")
 cases=[]
 for index,(name,request)in enumerate(old):
  if WORD(request,16)==100 and WORD(request,8)==1:
   raw=request[40+WORD(request,24):]
   try:text=raw.decode()
   except UnicodeDecodeError:continue
   cases.append(("retained/"+str(index)+"/"+name,text))
 for name,kind,raw in current.cases():
  if kind==100:cases.append(("current/"+name,raw))
  elif kind==101:cases.append(("current-host/"+name,'{"state_dir":"/state","hosts":{"selected":'+raw+'}}'))
 whole={"state_dir":"/state/中🙂","hosts":{"z":{"native_jobs":current.jobs(),"ssh_target":"original","remote_state_dir":"/remote","execution_mode":"operator","platform":"linux","protected_argument_substrings":["\u0000","a\nb","☃"],"privileged_actions":{"original":{"executable":"/bin/true","fixed_args":["a","中🙂"]}}},"a":{"ssh_target":"mac","remote_state_dir":"/remote-mac","platform":"macos","native_jobs":None}}}
 compact=lambda v:json.dumps(v,ensure_ascii=False,separators=(",",":"))
 cases.extend([("empty",r'{"state_dir":"/empty","hosts":{}}'),("whole-some-none",compact(whole)),("default-state",r'{"hosts":{"default":{"ssh_target":"original","remote_state_dir":"/remote"}}}')])
 wide=json.loads(compact(whole));wide["hosts"]["z"]["protected_argument_substrings"]=["x"*(9<<20)+"中🙂"]
 wide["hosts"]["a"]["privileged_actions"]={"wide":{"executable":"/bin/true","fixed_args":["y"*(9<<20)]}}
 cases.append(("wide-over18MiB",compact(wide)))
 rust=subprocess.Popen([str(a.oracle)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=(a.output/"oracle.stderr").open("xb"),text=True,bufsize=1)
 observation=(a.output/"observations.jsonl").open("x");base=None;report=dict(status="RUNNING")
 try:
  with contextlib.ExitStack()as stack:
   parser=stack.enter_context(NativeModule(jm,manifest_sha256=SHA(jm.read_bytes())))
   projection=stack.enter_context(NativeModule(pm,manifest_sha256=SHA(pm.read_bytes())))
   parse=stack.enter_context(parser.session(output_capacity=128<<20,workspace_capacity=256<<20))
   call=stack.enter_context(projection.session(output_capacity=128<<20,workspace_capacity=256<<20))
   for index,(name,raw)in enumerate(cases):
    rust.stdin.write(json.dumps(dict(type=100,json=raw,default="/default-state"),ensure_ascii=False)+"\n");rust.stdin.flush();line=rust.stdout.readline();assert line,"complete original observer terminated"
    expected=json.loads(line);data=raw.encode();wire=b"HRCFGJ01"+PACK(2,100,14,len(data))+b"/default-state"+data
    row=dict(index=index,name=name,source_bytes=len(data),source_sha256=SHA(data))
    try:
     if not expected["typed_ok"]:
      try:parse(wire);raise AssertionError("native source parser accepted original typed refusal")
      except NativeRejected as err:assert err.code==0xffffffff,(name,err.code)
      count("original_source_admission_refusals");row["typed_ok"]=False
     else:
      arena=parse(wire);assert arena[:8]==b"HRCFGA01" and WORD(arena,24)==100
      wanted=expected["serialized"].encode();request=frame(arena);header=call(request);root=WORD(arena,16)
      assert header==b"HCFHPR01"+PACK(0,len(wanted),0,root,3,0,0),(name,"complete header",header.hex())
      result=ctypes.string_at(ctypes.addressof(call._output)+64,len(wanted))
      assert result==wanted,(name,"original complete Serialize mismatch",result[:300],wanted[:300])
      if name=="wide-over18MiB":assert len(result)>18<<20
      hosts=hosts_member(expected["serialized"]);ft=WORD(arena,root+16);selected=ft+2*64
      assert WORD(arena,selected)==300
      mh=call(frame(arena,4))
      assert mh==b"HCFHPR01"+PACK(0,len(hosts),0,selected,4,0,0),(name,"complete hosts header",mh.hex())
      actual_hosts=ctypes.string_at(ctypes.addressof(call._output)+64,len(hosts))
      assert actual_hosts==hosts,(name,"complete original hosts Serialize mismatch")
      count("complete_original_hosts_map_serializations")
      if name=="whole-some-none":base=(request,arena,wanted,hosts)
      row.update(typed_ok=True,arena_bytes=len(arena),arena_sha256=SHA(arena),serialized_bytes=len(result),serialized_sha256=SHA(result));count("complete_original_runtime_serializations")
     row["status"]="PASS"
    except BaseException as ex:row.update(status="FAILED",error=repr(ex));failures.append(row)
    observation.write(json.dumps(row,ensure_ascii=False,sort_keys=True)+"\n")
   assert not failures,failures[:3];assert base
   request,arena,wanted,hosts=base;wo=64+len(wanted);ww=32768+len(arena);root=WORD(arena,16)
   for oc in [0,1,31,32,63,64,wo-1,wo,wo+1]:
    for wc in [0,1,32767,ww-1,ww,ww+37]:
     code,out,work=projection.invoke_raw(request,output_capacity=oc,workspace_capacity=wc,output_fill=0xc7,workspace_fill=0xd1)
     expect=bytearray(b"\xc7"*oc)
     if wc<ww:
      ret=0xfffffffe if oc<32 else 0xffffffd0
      if oc>=32:expect[:32]=b"HGRWS002"+PACK(1,ww,0)
      assert work==b"\xd1"*wc
     elif oc<wo:
      ret=0xfffffffe if oc<32 else 0xffffffd0
      if oc>=32:expect[:32]=b"HGRWS002"+PACK(2,wo,0)
     else:ret=64;expect[:wo]=b"HCFHPR01"+PACK(0,len(wanted),0,root,3,0,0)+wanted
     assert (code,out)==(ret,bytes(expect)),(oc,wc,code,ret)
     assert work[ww:]==b"\xd1"*max(0,wc-ww)
     rows.append(dict(name="buffer",output_capacity=oc,workspace_capacity=wc,raw_return=code,output_sha256=SHA(out),workspace_sha256=SHA(work)));count("whole_buffer_controls")
   selected=WORD(arena,root+16)+2*64
   map_request=frame(arena,4);mo=64+len(hosts)
   for oc in [0,1,31,32,63,64,mo-1,mo,mo+1]:
    for wc in [0,1,32767,ww-1,ww,ww+37]:
     code,out,work=projection.invoke_raw(map_request,output_capacity=oc,workspace_capacity=wc,output_fill=0xc7,workspace_fill=0xd1)
     expect=bytearray(b"\xc7"*oc)
     if wc<ww:
      ret=0xfffffffe if oc<32 else 0xffffffd0
      if oc>=32:expect[:32]=b"HGRWS002"+PACK(1,ww,0)
      assert work==b"\xd1"*wc
     elif oc<mo:
      ret=0xfffffffe if oc<32 else 0xffffffd0
      if oc>=32:expect[:32]=b"HGRWS002"+PACK(2,mo,0)
     else:ret=64;expect[:mo]=b"HCFHPR01"+PACK(0,len(hosts),0,selected,4,0,0)+hosts
     assert(code,out)==(ret,bytes(expect)),("hosts",oc,wc,code,ret)
     assert work[ww:]==b"\xd1"*max(0,wc-ww)
     rows.append(dict(name="hosts-buffer",output_capacity=oc,workspace_capacity=wc,raw_return=code,output_sha256=SHA(out),workspace_sha256=SHA(work)));count("hosts_whole_buffer_controls")
   # Reproduce the complete predecessor's admitted byte-valued PathBuf domain.
   changed=bytearray(arena);ft=WORD(changed,root+16);path=WORD(changed,ft+32)
   struct.pack_into("<Q",changed,ft,7);changed[path]=255
   header=call(frame(bytes(changed),4))
   assert header==b"HCFHPR01"+PACK(0,len(hosts),0,selected,4,0,0)
   assert ctypes.string_at(ctypes.addressof(call._output)+64,len(hosts))==hosts
   count("unrelated_non_utf8_state_path_hosts_map")
   bad=[("short",request[:23]),("extent",request[:-1]),("trailing",request+b"x"),("opaque",request[:8]+PACK(1)+request[16:]),("magic",b"NOSELECT"+request[8:])]
   for at,value in [(24,0),(32,len(arena)-1),(40,1),(48,101),(24+root,101),(24+root+24,0)]:
    b=bytearray(request);struct.pack_into("<Q",b,at,value);bad.append(("arena-"+str(at),bytes(b)))
   bad += [("hosts-"+name,b"HCFMPQ01"+wire[8:])for name,wire in list(bad)if name!="magic"]
   for name,wire in bad:
    code,out,work=projection.invoke_raw(wire,output_capacity=wo+17,workspace_capacity=ww+23,output_fill=0xc7,workspace_fill=0xd1)
    assert code==0xffffffff and out==b"\xc7"*(wo+17),(name,code)
    rows.append(dict(name=name,raw_return=code,input_sha256=SHA(wire),output_sha256=SHA(out)));count("invalid_binding_controls")
  assert before=={str(p):dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))for p in inputs}
  report.update(status="PASS",schema="hepta.runtime.complete-config-projection.native.v1",cases=len(cases),counts=counts,complete_original_runtime_serialize=True,complete_original_hosts_map_serialize=True,unrelated_non_utf8_state_path_retained=True,all_Host20_and_original_None_fields_retained=True,complete_arena_validation_retained=True,new_payload_cap=None,wide_serialization_bytes_greater_than_18MiB=True,source_inputs=before,controls=rows,public_method_qualified=False,elapsed_seconds=time.monotonic()-start)
 except BaseException as ex:report.update(status="FAILED",error=repr(ex),traceback=traceback.format_exc(),counts=counts,source_inputs=before,failures=failures);raise
 finally:
  observation.close();rust.stdin.close();rust.wait(timeout=30);assert rust.returncode==0
  (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
  print(json.dumps({k:v for k,v in report.items()if k not in ["source_inputs","controls","traceback","failures"]}),flush=True)
if __name__=="__main__":main()
